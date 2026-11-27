//! Budget mode: reads a delegation (MetaMask Delegation Framework v1.3.0)
//! back into plain limits, on our own, and refuses anything outside the one
//! shape uvsign accepts: the agent may only call UvRouter's swapWithAllowance
//! with no native value, single hop, output to the delegator, before an
//! expiry, a limited number of times.

use crate::{
    abi::{self, dm},
    chains::{df, Chain},
    verify::{self, Refusal, ROOT_AUTHORITY},
};
use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_sol_types::{Eip712Domain, SolCall, SolValue};
use serde_json::Value;

pub const MAX_LOSS: &str = "The agent key can spend at most your UvRouter allowance for the budgeted tokens, which this sets to the budget. A stolen or tricked agent key can lose all of it through a bad-price swap, because the agent chooses the minimum output and nothing on chain checks the price. Any later approval of these tokens to UvRouter raises what it can spend: uvsign refuses such approvals while these limits are live, but other apps do not know about them.";

const fn no(code: &'static str, reason: &'static str) -> Refusal {
    Refusal { code, reason }
}
pub const BAD: Refusal = no("BAD_LIMITS", "the limits are not well-formed");
pub const WRONG_PARTIES: Refusal = no("LIMITS_PARTIES", "the limits are not from your address to this machine's agent key");
pub const SHAPE: Refusal = no("LIMITS_SHAPE", "the limits allow more than UvRouter swaps to your own address (unknown, missing or changed rules)");
pub const EXPIRY: Refusal = no("LIMITS_EXPIRY", "the limits have no expiry, are already expired, or run longer than 90 days");
pub const BUDGET_TX: Refusal = no("LIMITS_BUDGET", "a budget transaction is not an approval of a budgeted token to the pinned UvRouter");
pub const AUTHORIZATION: Refusal = no("LIMITS_UPGRADE", "the account upgrade is not to MetaMask's EIP7702StatelessDeleGator on this chain");

const MAX_EXPIRY_SECS: u64 = 90 * 86_400;
const MAX_CALLS: u64 = 10_000;

/// Calldata offsets in a canonical swapWithAllowance call.
const AT_TOKEN_IN: u64 = 4;
const AT_PARAMS_OFFSET: u64 = 4 + 64;
const AT_TOKEN_OUT: u64 = 4 + 0x80;
const AT_RECIPIENT: u64 = 4 + 0x80 + 64;
const AT_HOPS_OFFSET: u64 = 4 + 0x80 + 5 * 32;
const AT_HOPS_LEN: u64 = 4 + 0x80 + 6 * 32;
const AT_HOP_VENUE: u64 = AT_HOPS_LEN + 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    pub delegator: Address,
    pub delegate: Address,
    pub sell_tokens: Vec<Address>,
    pub buy_tokens: Vec<Address>,
    pub venues: Vec<(u8, u8)>,
    pub expiry: u64,
    pub max_swaps: u64,
    pub hash: B256,
}

fn word_addr(v: &[u8]) -> Option<Address> {
    (v.len() == 32 && v[..12].iter().all(|b| *b == 0)).then(|| Address::from_slice(&v[12..]))
}

fn word_u(v: &[u8]) -> Option<U256> {
    (v.len() == 32).then(|| U256::from_be_slice(v))
}

fn pin(c: &dm::Caveat) -> Option<(u64, Vec<u8>)> {
    if c.enforcer != df::ALLOWED_CALLDATA || c.terms.len() < 33 {
        return None;
    }
    let off: u64 = U256::from_be_slice(&c.terms[..32]).try_into().ok()?;
    Some((off, c.terms[32..].to_vec()))
}

pub fn parse_delegation(v: &Value) -> Result<dm::Delegation, Refusal> {
    let o = v.as_object().ok_or(BAD)?;
    let addr = |k: &str| o.get(k).and_then(Value::as_str).and_then(|s| s.parse::<Address>().ok()).ok_or(BAD);
    let hex = |v: Option<&Value>| -> Result<Bytes, Refusal> {
        match v {
            None | Some(Value::Null) => Ok(Bytes::new()),
            Some(s) => s.as_str().and_then(|s| s.parse().ok()).ok_or(BAD),
        }
    };
    let authority: B256 = o.get("authority").and_then(Value::as_str).and_then(|s| s.parse().ok()).ok_or(BAD)?;
    let salt = match o.get("salt") {
        Some(Value::String(s)) if s.starts_with("0x") => U256::from_str_radix(&s[2..], 16).map_err(|_| BAD)?,
        Some(Value::String(s)) => U256::from_str_radix(s, 10).map_err(|_| BAD)?,
        Some(Value::Number(n)) => U256::from(n.as_u64().ok_or(BAD)?),
        _ => return Err(BAD),
    };
    let caveats = o
        .get("caveats")
        .and_then(Value::as_array)
        .filter(|l| l.len() <= 32)
        .ok_or(BAD)?
        .iter()
        .map(|c| {
            let enforcer = c.get("enforcer").and_then(Value::as_str).and_then(|s| s.parse().ok()).ok_or(BAD)?;
            Ok(dm::Caveat { enforcer, terms: hex(c.get("terms"))?, args: Bytes::new() })
        })
        .collect::<Result<Vec<_>, Refusal>>()?;
    Ok(dm::Delegation { delegate: addr("delegate")?, delegator: addr("delegator")?, authority, caveats, salt, signature: hex(o.get("signature"))? })
}

/// The limits in `d`, if `d` has exactly the accepted shape.
pub fn read(chain: &Chain, d: &dm::Delegation, owner: Address, agent: Address, now: u64) -> Result<Limits, Refusal> {
    if d.delegator != owner || d.delegate != agent || d.authority != ROOT_AUTHORITY {
        return Err(WRONG_PARTIES);
    }
    if chain.router.is_zero() {
        return Err(verify::NO_ROUTER);
    }
    let (mut targets, mut methods, mut value, mut window, mut calls) = (None, None, None, None, None);
    // offset -> allowed values
    let mut pins: Vec<(u64, Vec<Vec<u8>>)> = vec![];
    let mut add_pin = |off: u64, vals: Vec<Vec<u8>>| -> Result<(), Refusal> {
        if pins.iter().any(|(o, _)| *o == off) {
            return Err(SHAPE);
        }
        pins.push((off, vals));
        Ok(())
    };
    let once = |slot: &mut Option<Bytes>, t: &Bytes| -> Result<(), Refusal> {
        if slot.replace(t.clone()).is_some() {
            return Err(SHAPE);
        }
        Ok(())
    };
    for c in &d.caveats {
        match c.enforcer {
            e if e == df::ALLOWED_TARGETS => once(&mut targets, &c.terms)?,
            e if e == df::ALLOWED_METHODS => once(&mut methods, &c.terms)?,
            e if e == df::VALUE_LTE => once(&mut value, &c.terms)?,
            e if e == df::TIMESTAMP => once(&mut window, &c.terms)?,
            e if e == df::LIMITED_CALLS => once(&mut calls, &c.terms)?,
            e if e == df::ALLOWED_CALLDATA => {
                let (off, v) = pin(c).ok_or(SHAPE)?;
                add_pin(off, vec![v])?;
            }
            e if e == df::LOGICAL_OR => {
                let groups = Vec::<dm::CaveatGroup>::abi_decode(&c.terms).map_err(|_| SHAPE)?;
                if groups.is_empty() || groups.abi_encode() != c.terms[..] {
                    return Err(SHAPE);
                }
                let mut off = None;
                let mut vals = vec![];
                for g in &groups {
                    // Each alternative: one or more pins at the same offset
                    // (a venue is two words, written as one 64-byte pin).
                    let [p] = &g.caveats[..] else { return Err(SHAPE) };
                    let (o, v) = pin(p).ok_or(SHAPE)?;
                    if off.replace(o).is_some_and(|x| x != o) {
                        return Err(SHAPE);
                    }
                    vals.push(v);
                }
                add_pin(off.ok_or(SHAPE)?, vals)?;
            }
            _ => return Err(SHAPE),
        }
    }
    let (Some(targets), Some(methods), Some(value), Some(window), Some(calls)) = (targets, methods, value, window, calls) else {
        return Err(SHAPE);
    };
    if targets[..] != chain.router[..] || methods[..] != abi::swapWithAllowanceCall::SELECTOR || word_u(&value) != Some(U256::ZERO) {
        return Err(SHAPE);
    }
    if window.len() != 32 {
        return Err(SHAPE);
    }
    let before = u128::from_be_bytes(window[16..].try_into().unwrap());
    if before == 0 || (before as u64 as u128) != before || before as u64 <= now || before as u64 > now + MAX_EXPIRY_SECS {
        return Err(EXPIRY);
    }
    let max_swaps: u64 = word_u(&calls).and_then(|n| n.try_into().ok()).filter(|n| (1..=MAX_CALLS).contains(n)).ok_or(SHAPE)?;
    let get = |off: u64| pins.iter().find(|(o, _)| *o == off).map(|(_, v)| v.clone());
    let fixed = |off: u64, want: U256| get(off).is_some_and(|v| v.len() == 1 && word_u(&v[0]) == Some(want));
    if !fixed(AT_PARAMS_OFFSET, U256::from(0x80)) || !fixed(AT_HOPS_OFFSET, U256::from(0xc0)) || !fixed(AT_HOPS_LEN, U256::from(1)) {
        return Err(SHAPE);
    }
    let addrs = |off: u64| -> Result<Vec<Address>, Refusal> { get(off).ok_or(SHAPE)?.iter().map(|v| word_addr(v).ok_or(SHAPE)).collect() };
    let sell_tokens = addrs(AT_TOKEN_IN)?;
    let buy_tokens = addrs(AT_TOKEN_OUT)?;
    if addrs(AT_RECIPIENT)? != [owner] {
        return Err(SHAPE);
    }
    let venues = get(AT_HOP_VENUE)
        .ok_or(SHAPE)?
        .iter()
        .map(|v| {
            let (k, i) = (word_u(v.get(..32).ok_or(SHAPE)?).ok_or(SHAPE)?, word_u(v.get(32..).ok_or(SHAPE)?).ok_or(SHAPE)?);
            Ok((u8::try_from(k).map_err(|_| SHAPE)?, u8::try_from(i).map_err(|_| SHAPE)?))
        })
        .collect::<Result<Vec<_>, Refusal>>()?;
    if pins.len() != 7 {
        return Err(SHAPE);
    }
    Ok(Limits { delegator: owner, delegate: agent, sell_tokens, buy_tokens, venues, expiry: before as u64, max_swaps, hash: verify::delegation_hash(d) })
}

pub fn domain(chain_id: u64) -> Eip712Domain {
    Eip712Domain::new(Some("DelegationManager".into()), Some("1".into()), Some(U256::from(chain_id)), Some(df::DELEGATION_MANAGER), None)
}

pub fn typed(d: &dm::Delegation) -> abi::typed::Delegation {
    abi::typed::Delegation {
        delegate: d.delegate,
        delegator: d.delegator,
        authority: d.authority,
        caveats: d.caveats.iter().map(|c| abi::typed::Caveat { enforcer: c.enforcer, terms: c.terms.clone() }).collect(),
        salt: d.salt,
    }
}

/// The `eth_signTypedData_v4` JSON for a browser wallet, built here.
pub fn typed_json(chain_id: u64, d: &dm::Delegation) -> Value {
    serde_json::json!({
        "types": {
            "EIP712Domain": [{"name": "name", "type": "string"}, {"name": "version", "type": "string"}, {"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"}],
            "Delegation": [{"name": "delegate", "type": "address"}, {"name": "delegator", "type": "address"}, {"name": "authority", "type": "bytes32"}, {"name": "caveats", "type": "Caveat[]"}, {"name": "salt", "type": "uint256"}],
            "Caveat": [{"name": "enforcer", "type": "address"}, {"name": "terms", "type": "bytes"}],
        },
        "primaryType": "Delegation",
        "domain": {"name": "DelegationManager", "version": "1", "chainId": chain_id, "verifyingContract": df::DELEGATION_MANAGER},
        "message": {
            "delegate": d.delegate, "delegator": d.delegator, "authority": d.authority,
            "caveats": d.caveats.iter().map(|c| serde_json::json!({"enforcer": c.enforcer, "terms": c.terms})).collect::<Vec<_>>(),
            "salt": d.salt.to_string(),
        },
    })
}

pub fn delegation_json(d: &dm::Delegation) -> Value {
    serde_json::json!({
        "delegate": d.delegate, "delegator": d.delegator, "authority": d.authority, "salt": d.salt.to_string(),
        "caveats": d.caveats.iter().map(|c| serde_json::json!({"enforcer": c.enforcer, "terms": c.terms})).collect::<Vec<_>>(),
        "signature": d.signature,
    })
}

/// Plain words for the confirm page.
pub fn describe(chain: &Chain, l: &Limits) -> Vec<(String, String)> {
    let list = |v: &[Address]| v.iter().map(|a| chain.label(*a)).collect::<Vec<_>>().join(", ");
    vec![
        ("Action".into(), "Give an agent key spending limits on your account".into()),
        ("Chain".into(), format!("{} ({})", chain.name, chain.id)),
        ("Your account".into(), l.delegator.to_string()),
        ("Agent key".into(), l.delegate.to_string()),
        ("It may only".into(), format!("swap through UvRouter {} (swapWithAllowance), single pool, no native coin sent", chain.router)),
        ("Sell".into(), list(&l.sell_tokens)),
        ("Buy".into(), list(&l.buy_tokens)),
        ("Output goes to".into(), format!("{} (you) only", l.delegator)),
        ("At most".into(), format!("{} swaps", l.max_swaps)),
        ("Expires (unix time)".into(), l.expiry.to_string()),
    ]
}
