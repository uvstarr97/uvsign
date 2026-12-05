//! A quote-free floor for `minOut` from Chainlink USD feeds.

use crate::{
    abi,
    chains::{Chain, Feed},
    rpc::Rpc,
    verify::{Refusal, Swap},
};
use alloy_primitives::{Address, U256};
use alloy_sol_types::SolCall;

pub const BELOW_FLOOR: Refusal = Refusal { code: "BELOW_PRICE_FLOOR", reason: "the swap's minimum output is below the Chainlink price less the tolerance" };
pub const UNPRICED: Refusal = Refusal { code: "UNPRICED", reason: "no Chainlink feed is configured for both tokens, and this key was not allowed to swap unpriced pairs" };
pub const FEED_UNAVAILABLE: Refusal = Refusal {
    code: "FEED_UNAVAILABLE",
    reason: "both tokens have a Chainlink feed but it cannot be used right now (stale, sequencer down, or the RPC failed); a key without a person watching never swaps without the floor",
};

/// The outcome of the price check when minOut was not below the floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Priced {
    /// minOut clears the floor.
    Floor(U256),
    /// uvsign has no feed for at least one of the tokens.
    NoFeed,
    /// Both tokens have feeds, but a feed or the sequencer check failed.
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Price {
    pub answer: U256,
    pub decimals: u8,
}

/// The least output worth `amount_in` at the two prices, less `tolerance_bps`.
pub fn floor(amount_in: U256, dec_in: u8, p_in: Price, dec_out: u8, p_out: Price, tolerance_bps: u64) -> Option<U256> {
    if p_in.answer.is_zero() || p_out.answer.is_zero() || tolerance_bps > 10_000 {
        return None;
    }
    let ten = |e: u8| U256::from(10u8).checked_pow(U256::from(e));
    let num = amount_in.checked_mul(p_in.answer)?.checked_mul(ten(dec_out)?)?.checked_mul(ten(p_out.decimals)?)?;
    let den = ten(dec_in)?.checked_mul(ten(p_in.decimals)?)?.checked_mul(p_out.answer)?;
    let fair = num / den;
    Some(fair.checked_mul(U256::from(10_000 - tolerance_bps))? / U256::from(10_000u32))
}

/// Reads a feed; `None` if it is not the expected feed, stale, or not positive.
pub async fn read(rpc: &Rpc, f: &Feed, now: u64) -> Option<Price> {
    let desc = rpc.call(f.address, &abi::descriptionCall {}.abi_encode()).await.ok()?;
    let desc = abi::descriptionCall::abi_decode_returns(&desc).ok()?;
    if desc != f.description {
        return None;
    }
    let dec = rpc.call(f.address, &abi::decimalsCall {}.abi_encode()).await.ok()?;
    let decimals = abi::decimalsCall::abi_decode_returns(&dec).ok()?;
    let r = rpc.call(f.address, &abi::latestRoundDataCall {}.abi_encode()).await.ok()?;
    let r = abi::latestRoundDataCall::abi_decode_returns(&r).ok()?;
    if r.answer.is_negative() || r.answer.is_zero() {
        return None;
    }
    let updated: u64 = r.updatedAt.try_into().ok()?;
    if updated.saturating_add(f.max_age_secs) < now {
        return None;
    }
    Some(Price { answer: r.answer.into_raw(), decimals })
}

/// L2 feeds can be stale while the sequencer is down: answer 0 means up, and
/// `startedAt` is when that status began.
async fn sequencer_up(rpc: &Rpc, feed: Address, now: u64) -> bool {
    let Ok(r) = rpc.call(feed, &abi::latestRoundDataCall {}.abi_encode()).await else { return false };
    let Ok(r) = abi::latestRoundDataCall::abi_decode_returns(&r) else { return false };
    let since: u64 = r.startedAt.try_into().unwrap_or(u64::MAX);
    r.answer.is_zero() && since != 0 && since.saturating_add(crate::chains::SEQUENCER_GRACE_SECS) < now
}

/// `Err` when minOut is below the floor.
pub async fn check(rpc: &Rpc, chain: &Chain, s: &Swap, tolerance_bps: u64, now: u64) -> Result<Priced, Refusal> {
    let buy: Address = s.buy();
    let (Some(fi), Some(fo), Some(di), Some(do_)) = (chain.feed_of(s.sell), chain.feed_of(buy), chain.decimals(s.sell), chain.decimals(buy)) else {
        return Ok(Priced::NoFeed);
    };
    if let Some(seq) = chain.sequencer {
        if !sequencer_up(rpc, seq, now).await {
            return Ok(Priced::Unavailable);
        }
    }
    let (Some(pi), Some(po)) = (read(rpc, &fi, now).await, read(rpc, &fo, now).await) else { return Ok(Priced::Unavailable) };
    match floor(s.amount_in, di, pi, do_, po, tolerance_bps) {
        Some(f) if s.min_out >= f => Ok(Priced::Floor(f)),
        Some(_) => Err(BELOW_FLOOR),
        None => Ok(Priced::Unavailable),
    }
}

pub const BELOW_QUOTE: Refusal = Refusal {
    code: "BELOW_QUOTE",
    reason: "the swap's minimum output is more than the tolerance below uvsign's own quote (the best route it found in the pools on chain just now); ask for a new quote, or raise price_tolerance_bps (at most 300) if the market moves fast",
};
pub const NO_REFERENCE: Refusal = Refusal {
    code: "NO_PRICE_REFERENCE",
    reason: "no usable Chainlink feed for both tokens, and the swap is worth more than your unpriced limit (unpriced_max_usd, default $25) or its value is unknown; pool prices alone never authorize a larger swap. From your own wallet you may pass allowUnpriced for this one swap and check the price yourself",
};
/// The most `price_tolerance_bps` uvsign uses, whatever the config says.
pub const MAX_TOLERANCE_BPS: u64 = 300;

/// uvsign's own price for `s` (H1): the best output of any route through the
/// chain's UvRouter venues and hop tokens, read from the DEXes' quoters on
/// the user's RPC, after the swap's fee. None: the chain has no route table
/// or no route answered.
pub async fn own_quote(rpc: &Rpc, chain: &Chain, s: &Swap) -> Option<U256> {
    use crate::{chains::NATIVE, route};
    let (venues, mids) = route::of_chain(chain.id)?;
    let w = |t: Address| if t == NATIVE { chain.wnative } else { t };
    let code = rpc.code(route::CL_QUOTER).await.ok();
    let overrides = code.and_then(|c| route::patched_overrides(venues, &c));
    let patched = overrides.is_some();
    let view = |calls: Vec<(Address, Vec<u8>)>| async move { rpc.view_batch(&calls).await };
    let quote = |calls: Vec<(Address, Vec<u8>)>| {
        let o = overrides.clone();
        async move { rpc.quote_each(&calls, o.as_ref()).await }
    };
    let f = route::best_route(venues, mids, w(s.sell), w(s.buy()), s.amount_in, false, None, patched, true, route::unsearched(chain.id), view, quote).await?;
    f.out.checked_mul(U256::from(10_000u64.saturating_sub(s.fee_bps))).map(|x| x / U256::from(10_000u64))
}

/// The USD value of `amount` of `token` at Chainlink (None: no usable feed).
pub async fn usd_value(rpc: &Rpc, chain: &Chain, token: Address, amount: U256, now: u64) -> Option<f64> {
    let (f, d) = (chain.feed_of(token)?, chain.decimals(token)?);
    let p = read(rpc, &f, now).await?;
    let x = |v: U256, dec: u8| v.to_string().parse::<f64>().ok().map(|n| n / 10f64.powi(dec as i32));
    Some(x(amount, d)? * x(p.answer, p.decimals)?)
}

/// Who signs: your own wallet (a person reviews it; `allow_unpriced`: the
/// user opted in for this one swap), or a key without a person watching
/// (`unpriced`: the refusal for a pair without feeds, None when this key may
/// swap such pairs, still capped at `max_usd`).
pub enum Who {
    Main { max_usd: f64, allow_unpriced: bool },
    Hot { max_usd: f64, unpriced: Option<Refusal> },
}

/// What the price checks found, as lines for the page.
#[derive(Debug, Default)]
pub struct Assessed {
    pub checks: Vec<String>,
    pub warnings: Vec<String>,
}

/// Every price check of a swap, the same for signing and `uvsign verify`.
///
/// Launch policy (recheck #2, R4): only Chainlink authorizes. With feeds for
/// both tokens, minOut must clear the Chainlink floor. Without (or with a
/// feed that cannot be used now), the swap is signed only up to `max_usd`,
/// valued at the sell token's feed, for every key; above it only your own
/// wallet with `allow_unpriced` for this swap. uvsign's own on-chain quote
/// is advisory: it can refuse (BELOW_QUOTE), never authorize.
pub async fn assess(rpc: &Rpc, chain: &Chain, s: &Swap, tolerance_bps: u64, who: &Who, now: u64) -> Result<Assessed, Refusal> {
    let tol = tolerance_bps.min(MAX_TOLERANCE_BPS);
    let pct = tol as f64 / 100.0;
    let mut a = Assessed::default();
    let cl = check(rpc, chain, s, tol, now).await?;
    // R3: a key with no person watching swaps no pair without feeds unless created to (README).
    if let (Priced::NoFeed, Who::Hot { unpriced: Some(r), .. }) = (cl, who) {
        return Err(*r);
    }
    match cl {
        Priced::Floor(_) => a.checks.push(format!("minimum output within {pct:.1}% of the Chainlink price")),
        Priced::Unavailable if matches!(who, Who::Hot { .. }) => return Err(FEED_UNAVAILABLE),
        Priced::NoFeed | Priced::Unavailable => {
            let (max_usd, opt_in) = match who {
                Who::Main { max_usd, allow_unpriced } => (*max_usd, *allow_unpriced),
                Who::Hot { max_usd, .. } => (*max_usd, false),
            };
            match usd_value(rpc, chain, s.sell, s.amount_in, now).await {
                Some(v) if v <= max_usd => a.warnings.push(format!(
                    "No Chainlink price for this pair. It is small (about ${v:.2}, your limit is ${max_usd:.0}), so it may be signed: check the minimum output yourself."
                )),
                _ if opt_in => a.warnings.push(format!(
                    "UNPRICED SWAP ABOVE YOUR ${max_usd:.0} LIMIT: no Chainlink price for this pair, and you allowed this one swap anyway. Only pool prices back the minimum output, and pools can be thin or manipulated. Check the minimum output yourself before you approve."
                )),
                _ => return Err(NO_REFERENCE),
            }
        }
    }
    match own_quote(rpc, chain, s).await {
        Some(best) => {
            let least = best.checked_mul(U256::from(10_000 - tol)).map_or(U256::ZERO, |x| x / U256::from(10_000u64));
            if s.min_out < least {
                return Err(BELOW_QUOTE);
            }
            a.checks.push(format!("minimum output within {pct:.1}% of uvsign's own on-chain quote (advisory)"));
        }
        None => a.warnings.push("uvsign's own on-chain quote (advisory) found no complete route, so it did not check this swap.".to_string()),
    }
    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floor_math() {
        let eth = Price { answer: U256::from(300_000_000_000u64), decimals: 8 };
        let usdc = Price { answer: U256::from(1_00000000u64), decimals: 8 };
        // 1 ETH -> USDC (6 decimals), 3% tolerance: 2910 USDC.
        let f = floor(U256::from(10u64).pow(U256::from(18)), 18, eth, 6, usdc, 300).unwrap();
        assert_eq!(f, U256::from(2_910_000_000u64));
        // 3000 USDC -> ETH, 1%: 0.99 ETH.
        let f = floor(U256::from(3_000_000_000u64), 6, usdc, 18, eth, 100).unwrap();
        assert_eq!(f, U256::from(990_000_000_000_000_000u64));
        assert!(floor(U256::from(1), 18, Price { answer: U256::ZERO, decimals: 8 }, 6, usdc, 300).is_none());
    }
}
