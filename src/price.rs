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
