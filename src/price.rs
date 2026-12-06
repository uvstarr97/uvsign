use crate::{
    abi,
    chains::{Chain, Feed},
    rpc::Rpc,
    verify::{Refusal, Swap},
};
use alloy_primitives::{Address, U256};
use alloy_sol_types::SolCall;

pub const BELOW_FLOOR: Refusal = Refusal { code: "BELOW_PRICE_FLOOR", reason: "the swap's minimum output is below the Chainlink price less the tolerance" };
pub const UNPRICED: Refusal =
    Refusal { code: "UNPRICED", reason: "no Chainlink feed is configured for both tokens, and this key was not allowed to swap unpriced pairs" };
pub const FEED_UNAVAILABLE: Refusal = Refusal {
    code: "FEED_UNAVAILABLE",
    reason: "both tokens have a Chainlink feed but it cannot be used right now (stale, sequencer down, or the RPC failed); a key without a person watching never swaps without the floor",
};

pub const SOURCES_DISAGREE: Refusal = Refusal {
    code: "PRICE_SOURCES_DISAGREE",
    reason: "your configured RPC and uvsign's built-in RPC report different Chainlink prices; one of them is wrong, so nothing was signed. Check the rpc entries in config.toml",
};
/// How far two RPCs' reads of the same feed may differ (a round can change between the reads).
pub const CROSS_CHECK_BPS: u64 = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Priced {
    Floor(U256),
    NoFeed,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Price {
    pub answer: U256,
    pub decimals: u8,
}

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

pub fn agree(a: Price, b: Price) -> bool {
    let (hi, lo) = if a.answer > b.answer { (a.answer, b.answer) } else { (b.answer, a.answer) };
    a.decimals == b.decimals && (hi - lo).saturating_mul(U256::from(10_000u64)) <= lo.saturating_mul(U256::from(CROSS_CHECK_BPS))
}

/// Reads `f` from the user's RPC and, if given, the built-in one; `high` keeps the larger answer.
pub async fn read_checked(rpc: &Rpc, reference: Option<&Rpc>, f: &Feed, now: u64, high: bool) -> Result<Option<Price>, Refusal> {
    let Some(a) = read(rpc, f, now).await else { return Ok(None) };
    let Some(r) = reference else { return Ok(Some(a)) };
    let Some(b) = read(r, f, now).await else { return Ok(None) };
    if !agree(a, b) {
        return Err(SOURCES_DISAGREE);
    }
    Ok(Some(if (a.answer >= b.answer) == high { a } else { b }))
}

/// Sequencer uptime feed: answer 0 means up; `startedAt` is when that status began.
async fn sequencer_up(rpc: &Rpc, feed: Address, now: u64) -> bool {
    let Ok(r) = rpc.call(feed, &abi::latestRoundDataCall {}.abi_encode()).await else { return false };
    let Ok(r) = abi::latestRoundDataCall::abi_decode_returns(&r) else { return false };
    let since: u64 = r.startedAt.try_into().unwrap_or(u64::MAX);
    r.answer.is_zero() && since != 0 && since.saturating_add(crate::chains::SEQUENCER_GRACE_SECS) < now
}

/// With a `reference` RPC both must agree, and the floor uses the higher of the two.
pub async fn check(rpc: &Rpc, reference: Option<&Rpc>, chain: &Chain, s: &Swap, tolerance_bps: u64, now: u64) -> Result<Priced, Refusal> {
    let buy: Address = s.buy();
    let (Some(fi), Some(fo), Some(di), Some(do_)) = (chain.feed_of(s.sell), chain.feed_of(buy), chain.decimals(s.sell), chain.decimals(buy)) else {
        return Ok(Priced::NoFeed);
    };
    if let Some(r) = reference {
        if r.chain_id().await.ok() != Some(chain.id) {
            return Ok(Priced::Unavailable);
        }
    }
    if let Some(seq) = chain.sequencer {
        for x in std::iter::once(rpc).chain(reference) {
            if !sequencer_up(x, seq, now).await {
                return Ok(Priced::Unavailable);
            }
        }
    }
    let pi = read_checked(rpc, reference, &fi, now, true).await?;
    let po = read_checked(rpc, reference, &fo, now, false).await?;
    let (Some(pi), Some(po)) = (pi, po) else { return Ok(Priced::Unavailable) };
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

pub async fn usd_value(rpc: &Rpc, reference: Option<&Rpc>, chain: &Chain, token: Address, amount: U256, now: u64) -> Result<Option<f64>, Refusal> {
    let (Some(f), Some(d)) = (chain.feed_of(token), chain.decimals(token)) else { return Ok(None) };
    let Some(p) = read_checked(rpc, reference, &f, now, true).await? else { return Ok(None) };
    let x = |v: U256, dec: u8| v.to_string().parse::<f64>().ok().map(|n| n / 10f64.powi(dec as i32));
    Ok(x(amount, d).zip(x(p.answer, p.decimals)).map(|(a, b)| a * b))
}

pub enum Who {
    Main { max_usd: f64, allow_unpriced: bool },
    Hot { max_usd: f64, unpriced: Option<Refusal> },
}

#[derive(Debug, Default)]
pub struct Assessed {
    pub checks: Vec<String>,
    pub warnings: Vec<String>,
}

/// Only Chainlink authorizes; the own on-chain quote can refuse, never authorize.
pub async fn assess(rpc: &Rpc, reference: Option<&Rpc>, chain: &Chain, s: &Swap, tolerance_bps: u64, who: &Who, now: u64) -> Result<Assessed, Refusal> {
    let tol = tolerance_bps.min(MAX_TOLERANCE_BPS);
    let pct = tol as f64 / 100.0;
    let mut a = Assessed::default();
    let cl = check(rpc, reference, chain, s, tol, now).await?;
    if let (Priced::NoFeed, Who::Hot { unpriced: Some(r), .. }) = (cl, who) {
        return Err(*r);
    }
    match cl {
        Priced::Floor(_) if reference.is_some() => {
            a.checks.push(format!("minimum output within {pct:.1}% of the Chainlink price, read from your RPC and uvsign's built-in one"))
        }
        Priced::Floor(_) => a.checks.push(format!("minimum output within {pct:.1}% of the Chainlink price")),
        Priced::Unavailable if matches!(who, Who::Hot { .. }) => return Err(FEED_UNAVAILABLE),
        Priced::NoFeed | Priced::Unavailable => {
            let (max_usd, opt_in) = match who {
                Who::Main { max_usd, allow_unpriced } => (*max_usd, *allow_unpriced),
                Who::Hot { max_usd, .. } => (*max_usd, false),
            };
            match usd_value(rpc, reference, chain, s.sell, s.amount_in, now).await? {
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
        let f = floor(U256::from(10u64).pow(U256::from(18)), 18, eth, 6, usdc, 300).unwrap();
        assert_eq!(f, U256::from(2_910_000_000u64));
        let f = floor(U256::from(3_000_000_000u64), 6, usdc, 18, eth, 100).unwrap();
        assert_eq!(f, U256::from(990_000_000_000_000_000u64));
        assert!(floor(U256::from(1), 18, Price { answer: U256::ZERO, decimals: 8 }, 6, usdc, 300).is_none());
    }

    #[test]
    fn cross_check_tolerance() {
        let p = |a: u64, d: u8| Price { answer: U256::from(a), decimals: d };
        assert!(agree(p(300_000_000_000, 8), p(300_000_000_000, 8)));
        assert!(agree(p(300_000_000_000, 8), p(301_500_000_000, 8)));
        assert!(!agree(p(300_000_000_000, 8), p(301_500_000_001, 8)));
        assert!(!agree(p(301_500_000_001, 8), p(300_000_000_000, 8)));
        assert!(!agree(p(300_000_000_000, 8), p(300_000_000_000, 18)));
    }
}
