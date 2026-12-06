//! Decode and policy checks: no network, and every refusal is a fixed sentence.

use crate::{
    abi::{self, dm},
    chains::{df, Chain, NATIVE},
};
use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_sol_types::{SolCall, SolStruct, SolValue};
use serde_json::{json, Value};

pub const MAX_FEE_BPS: u64 = 30;
pub const MAX_APPROVAL: U256 = U256::from_limbs([0, 0, 1, 0]);
pub const MAX_HOPS: usize = 4;
pub const MAX_DEADLINE_SECS: u64 = 600;
pub const MAX_GAS: u64 = 3_000_000;
pub const ROOT_AUTHORITY: B256 = B256::repeat_byte(0xff);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    pub code: &'static str,
    pub reason: &'static str,
}

const fn no(code: &'static str, reason: &'static str) -> Refusal {
    Refusal { code, reason }
}

impl Refusal {
    pub fn json(&self) -> Value {
        json!({"status": "refused", "code": self.code, "reason": format!("not signed: {}", self.reason)})
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "not signed: {} ({})", self.reason, self.code)
    }
}

pub const BAD_TX: Refusal = no("BAD_TRANSACTION", "the transaction is not well-formed (to, value, data, gas, chainId)");
pub const BAD_REQUEST: Refusal = no("BAD_REQUEST", "the request is not well-formed (sellToken, sellAmount, buyToken, minBuyAmount)");
pub const WRONG_CHAIN: Refusal = no("WRONG_CHAIN", "the transaction's chain is not the chain you asked for");
pub const UNKNOWN_CHAIN: Refusal = no("UNKNOWN_CHAIN", "uvsign does not know this chain");
pub const NO_ROUTER: Refusal = no("NO_ROUTER", "the UvRouter address for this chain is not set in uvsign");
pub const WRONG_SENDER: Refusal = no("WRONG_SENDER", "the transaction is not from the address that would sign it");
pub const UNKNOWN_CALL: Refusal = no("UNKNOWN_CALL", "the transaction is not a UvRouter swap, a UvRouter approval or another call uvsign knows");
pub const NOT_CANONICAL: Refusal = no("NOT_CANONICAL", "the calldata is not in canonical ABI encoding");
pub const WRONG_VALUE: Refusal = no("WRONG_VALUE", "the native coin sent does not match the swap");
pub const GAS_LIMIT: Refusal = no("GAS_LIMIT", "the gas limit is above 3,000,000");
pub const ROUTE: Refusal = no("ROUTE", "the swap's route is empty, too long, or does not end in the output token");
pub const FEE: Refusal = no("FEE", "the swap's fee is above the 0.3% uvmcp states");
pub const HOP_TOKEN: Refusal =
    no("HOP_TOKEN", "the swap's route passes through a token other than the chain's allowed hop tokens (on Base: WETH, USDC, cbBTC)");
pub const APPROVE_UNBOUNDED: Refusal = no("APPROVAL_UNBOUNDED", "the approval is for 2^128 base units or more, which is unlimited in effect");
pub const NO_MIN_OUT: Refusal = no("NO_MIN_OUT", "the swap has no minimum output");
pub const DEADLINE: Refusal = no("DEADLINE", "the swap's deadline is in the past or more than 10 minutes away");
pub const UNWRAP: Refusal = no("UNWRAP", "the swap unwraps an output token that is not the wrapped native coin");
pub const RECIPIENT: Refusal = no("RECIPIENT", "the swap's output does not go to your address");
pub const SELL_TOKEN: Refusal = no("SELL_TOKEN", "the token sold is not the one you asked to sell");
pub const SELL_AMOUNT: Refusal = no("SELL_AMOUNT", "the amount sold is not the amount you asked for");
pub const BUY_TOKEN: Refusal = no("BUY_TOKEN", "the token bought is not the one you asked for");
pub const MIN_OUT_LOW: Refusal = no("MIN_OUT_BELOW_YOURS", "the swap's minimum output is below the minimum you asked for");
pub const SPENDER: Refusal = no("SPENDER", "the approval is for a spender other than the pinned UvRouter");
pub const APPROVE_AMOUNT: Refusal = no("APPROVAL_AMOUNT", "the approval is for a different token or more than the amount you sell");
pub const TRANSFER: Refusal = no("TRANSFER", "this key may not send funds to that address");
pub const NOT_FOR_ROLE: Refusal = no("NOT_ALLOWED_FOR_THIS_KEY", "this kind of transaction is not allowed for this key");
pub const DELEGATION: Refusal = no("DELEGATION", "the redemption does not use a delegation you signed for this agent key");
pub const DELEGATION_SHAPE: Refusal = no("DELEGATION_SHAPE", "the redemption is not a single call through one root delegation");
pub const REFERRAL: Refusal = no("REFERRAL_TAG", "the data after the swap is not a well-formed referral tag");
pub const NEEDS_REQUEST: Refusal = no("NEEDS_REQUEST", "a swap needs the request (sellToken, sellAmount, buyToken) to check it against");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tx {
    pub chain_id: u64,
    pub from: Option<Address>,
    pub to: Address,
    pub value: U256,
    pub data: Bytes,
    pub gas: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request {
    pub sell: Address,
    pub amount: U256,
    pub buy: Address,
    pub min_out: Option<U256>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Swap {
    pub sell: Address,
    pub amount_in: U256,
    pub token_out: Address,
    pub unwrap: bool,
    pub min_out: U256,
    pub recipient: Address,
    pub fee_bps: u64,
    pub deadline: u64,
    pub hops: Vec<abi::Hop>,
    /// Display only: the contract never reads it.
    pub referral: Option<String>,
}

impl Swap {
    pub fn buy(&self) -> Address {
        if self.unwrap {
            NATIVE
        } else {
            self.token_out
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Swap(Swap),
    Approve { token: Address, spender: Address, amount: U256 },
    Transfer { token: Address, to: Address, amount: U256 },
    Redeem { delegation: dm::Delegation, hash: B256, swap: Swap },
    Disable { delegation: dm::Delegation, hash: B256 },
}

#[derive(Debug, Clone, Copy)]
pub enum Role<'a> {
    Main { user: Address },
    Agent { agent: Address, signed: &'a [B256] },
    Burner { burner: Address, funder: Address },
}

impl Role<'_> {
    pub fn address(&self) -> Address {
        match self {
            Role::Main { user } => *user,
            Role::Agent { agent, .. } => *agent,
            Role::Burner { burner, .. } => *burner,
        }
    }
}

fn parse_u256(v: &Value) -> Option<U256> {
    match v {
        Value::String(s) if s.starts_with("0x") || s.starts_with("0X") => U256::from_str_radix(&s[2..], 16).ok().filter(|_| s.len() > 2),
        Value::String(s) if !s.is_empty() && s.len() <= 78 && s.bytes().all(|b| b.is_ascii_digit()) => U256::from_str_radix(s, 10).ok(),
        Value::Number(n) => n.as_u64().map(U256::from),
        _ => None,
    }
}

fn parse_addr(v: &Value) -> Option<Address> {
    v.as_str().filter(|s| s.len() == 42).and_then(|s| s.parse().ok())
}

pub fn parse_token(v: &Value) -> Option<Address> {
    match v.as_str() {
        Some(s) if s.eq_ignore_ascii_case("native") || s.eq_ignore_ascii_case("eth") || s.eq_ignore_ascii_case("bnb") => Some(NATIVE),
        _ => parse_addr(v),
    }
}

pub fn parse_tx(v: &Value, chain_arg: Option<u64>) -> Result<Tx, Refusal> {
    let o = v.as_object().ok_or(BAD_TX)?;
    let chain_id = match (o.get("chainId"), chain_arg) {
        (Some(c), arg) => {
            let c: u64 = parse_u256(c).and_then(|c| c.try_into().ok()).ok_or(BAD_TX)?;
            if arg.is_some_and(|a| a != c) {
                return Err(WRONG_CHAIN);
            }
            c
        }
        (None, Some(a)) => a,
        (None, None) => return Err(BAD_TX),
    };
    let from = match o.get("from") {
        None | Some(Value::Null) => None,
        Some(f) => Some(parse_addr(f).ok_or(BAD_TX)?),
    };
    let to = parse_addr(o.get("to").ok_or(BAD_TX)?).ok_or(BAD_TX)?;
    let value = match o.get("value") {
        None => U256::ZERO,
        Some(v) => parse_u256(v).ok_or(BAD_TX)?,
    };
    let data: Bytes = match o.get("data").or_else(|| o.get("input")) {
        None => Bytes::new(),
        Some(d) => d.as_str().filter(|s| s.len() <= 2 + 2 * 64 * 1024).and_then(|s| s.parse().ok()).ok_or(BAD_TX)?,
    };
    let gas = match o.get("gas").or_else(|| o.get("gasLimit")) {
        None | Some(Value::Null) => None,
        Some(g) => Some(parse_u256(g).and_then(|g| g.try_into().ok()).ok_or(BAD_TX)?),
    };
    Ok(Tx { chain_id, from, to, value, data, gas })
}

pub fn parse_request(v: &Value) -> Result<Request, Refusal> {
    let o = v.as_object().ok_or(BAD_REQUEST)?;
    let sell = o.get("sellToken").and_then(parse_token).ok_or(BAD_REQUEST)?;
    let buy = o.get("buyToken").and_then(parse_token).ok_or(BAD_REQUEST)?;
    let amount = o.get("sellAmount").and_then(parse_u256).filter(|a| !a.is_zero()).ok_or(BAD_REQUEST)?;
    let min_out = match o.get("minBuyAmount") {
        None | Some(Value::Null) => None,
        Some(m) => Some(parse_u256(m).ok_or(BAD_REQUEST)?),
    };
    Ok(Request { sell, amount, buy, min_out })
}

fn canonical<C: SolCall>(data: &[u8]) -> Result<Option<C>, Refusal> {
    if data.len() < 4 || data[..4] != C::SELECTOR {
        return Ok(None);
    }
    let c = C::abi_decode(data).map_err(|_| NOT_CANONICAL)?;
    if c.abi_encode() != data {
        return Err(NOT_CANONICAL);
    }
    Ok(Some(c))
}

fn swap_checks(chain: &Chain, s: Swap, now: u64) -> Result<Swap, Refusal> {
    if s.hops.is_empty() || s.hops.len() > MAX_HOPS || s.hops.last().map(|h| h.tokenOut) != Some(s.token_out) {
        return Err(ROUTE);
    }
    if s.fee_bps > MAX_FEE_BPS {
        return Err(FEE);
    }
    // Through the pinned UvRouter a route may pass only through the chain's hop tokens.
    if let Some((_, mids)) = crate::route::of_chain(chain.id).filter(|_| chain.router_code.is_some()) {
        if s.hops[..s.hops.len() - 1].iter().any(|h| !mids.contains(&h.tokenOut)) {
            return Err(HOP_TOKEN);
        }
    }
    if s.min_out.is_zero() {
        return Err(NO_MIN_OUT);
    }
    if s.unwrap && s.token_out != chain.wnative {
        return Err(UNWRAP);
    }
    if s.deadline.saturating_add(60) < now || s.deadline > now.saturating_add(MAX_DEADLINE_SECS) {
        return Err(DEADLINE);
    }
    Ok(s)
}

fn swap_of(p: abi::SwapParams, sell: Address, amount_in: U256, deadline: U256) -> Result<Swap, Refusal> {
    Ok(Swap {
        sell,
        amount_in,
        token_out: p.tokenOut,
        unwrap: p.unwrapNative,
        min_out: p.minOut,
        recipient: p.recipient,
        fee_bps: p.feeBps.try_into().map_err(|_| FEE)?,
        deadline: deadline.try_into().map_err(|_| DEADLINE)?,
        hops: p.hops,
        referral: None,
    })
}

const TAG_MARKER: [u8; 16] = [0x80, 0x21, 0x80, 0x21, 0x80, 0x21, 0x80, 0x21, 0x80, 0x21, 0x80, 0x21, 0x80, 0x21, 0x80, 0x21];

/// ERC-8021 schema 0: `body || codes || len || 0x00 || TAG_MARKER`; the contract ignores trailing bytes.
fn split_tag(data: &[u8]) -> Result<(&[u8], Option<String>), Refusal> {
    let n = data.len();
    if n < 16 || data[n - 16..] != TAG_MARKER {
        return Ok((data, None));
    }
    if n < 19 || data[n - 17] != 0 {
        return Err(REFERRAL);
    }
    let len = data[n - 18] as usize;
    if len == 0 || len > 96 || n < 18 + len {
        return Err(REFERRAL);
    }
    let codes = &data[n - 18 - len..n - 18];
    let ok = |c: &[u8]| !c.is_empty() && c.iter().all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.');
    if codes.split(|&b| b == b',').count() > 3 || !codes.split(|&b| b == b',').all(ok) {
        return Err(REFERRAL);
    }
    Ok((&data[..n - 18 - len], Some(String::from_utf8_lossy(codes).into_owned())))
}

fn decode_swap(chain: &Chain, data: &[u8], value: U256, now: u64) -> Result<Swap, Refusal> {
    let s = if let Some(c) = canonical::<abi::swapWithAllowanceCall>(data)? {
        if !value.is_zero() {
            return Err(WRONG_VALUE);
        }
        swap_of(c.p, c.tokenIn, c.amountIn, c.deadline)?
    } else if let Some(c) = canonical::<abi::swapNativeCall>(data)? {
        if value.is_zero() {
            return Err(WRONG_VALUE);
        }
        swap_of(c.p, NATIVE, value, c.deadline)?
    } else {
        return Err(UNKNOWN_CALL);
    };
    swap_checks(chain, s, now)
}

pub fn delegation_hash(d: &dm::Delegation) -> B256 {
    abi::typed::Delegation {
        delegate: d.delegate,
        delegator: d.delegator,
        authority: d.authority,
        caveats: d.caveats.iter().map(|c| abi::typed::Caveat { enforcer: c.enforcer, terms: c.terms.clone() }).collect(),
        salt: d.salt,
    }
    .eip712_hash_struct()
}

fn decode_redeem(chain: &Chain, c: dm::redeemDelegationsCall, now: u64) -> Result<Action, Refusal> {
    if c._permissionContexts.len() != 1 || c._modes.len() != 1 || c._executionCallDatas.len() != 1 || c._modes[0] != B256::ZERO {
        return Err(DELEGATION_SHAPE);
    }
    let ctx = &c._permissionContexts[0];
    let chain_of: Vec<dm::Delegation> = Vec::<dm::Delegation>::abi_decode(ctx).map_err(|_| NOT_CANONICAL)?;
    if chain_of.abi_encode() != ctx[..] {
        return Err(NOT_CANONICAL);
    }
    let [delegation]: [dm::Delegation; 1] = chain_of.try_into().map_err(|_| DELEGATION_SHAPE)?;
    if delegation.authority != ROOT_AUTHORITY {
        return Err(DELEGATION_SHAPE);
    }
    let exec = &c._executionCallDatas[0];
    if exec.len() < 52 {
        return Err(DELEGATION_SHAPE);
    }
    let target = Address::from_slice(&exec[..20]);
    let value = U256::from_be_slice(&exec[20..52]);
    if target != chain.router {
        return Err(UNKNOWN_CALL);
    }
    if !value.is_zero() {
        return Err(WRONG_VALUE);
    }
    let inner = &exec[52..];
    let swap = match canonical::<abi::swapWithAllowanceCall>(inner)? {
        Some(s) => swap_checks(chain, swap_of(s.p, s.tokenIn, s.amountIn, s.deadline)?, now)?,
        None => return Err(UNKNOWN_CALL),
    };
    let hash = delegation_hash(&delegation);
    Ok(Action::Redeem { delegation, hash, swap })
}

pub fn decode(chain: &Chain, tx: &Tx, now: u64) -> Result<Action, Refusal> {
    if tx.chain_id != chain.id {
        return Err(WRONG_CHAIN);
    }
    if tx.gas.is_some_and(|g| g > MAX_GAS) {
        return Err(GAS_LIMIT);
    }
    if !chain.router.is_zero() && tx.to == chain.router {
        let (body, referral) = split_tag(&tx.data)?;
        return decode_swap(chain, body, tx.value, now).map(|s| Action::Swap(Swap { referral, ..s }));
    }
    if tx.to == df::DELEGATION_MANAGER {
        if !tx.value.is_zero() {
            return Err(WRONG_VALUE);
        }
        let (body, referral) = split_tag(&tx.data)?;
        if let Some(c) = canonical::<dm::redeemDelegationsCall>(body)? {
            if chain.router.is_zero() {
                return Err(NO_ROUTER);
            }
            return match decode_redeem(chain, c, now)? {
                Action::Redeem { delegation, hash, swap } => Ok(Action::Redeem { delegation, hash, swap: Swap { referral, ..swap } }),
                other => Ok(other),
            };
        }
        if referral.is_some() {
            return Err(NOT_CANONICAL);
        }
        if let Some(c) = canonical::<dm::disableDelegationCall>(&tx.data)? {
            let hash = delegation_hash(&c._delegation);
            return Ok(Action::Disable { delegation: c._delegation, hash });
        }
        return Err(UNKNOWN_CALL);
    }
    if tx.data.is_empty() {
        return Ok(Action::Transfer { token: NATIVE, to: tx.to, amount: tx.value });
    }
    if let Some(c) = canonical::<abi::approveCall>(&tx.data)? {
        if !tx.value.is_zero() {
            return Err(WRONG_VALUE);
        }
        if c.amount >= MAX_APPROVAL {
            return Err(APPROVE_UNBOUNDED);
        }
        return Ok(Action::Approve { token: tx.to, spender: c.spender, amount: c.amount });
    }
    if let Some(c) = canonical::<abi::transferCall>(&tx.data)? {
        if !tx.value.is_zero() {
            return Err(WRONG_VALUE);
        }
        return Ok(Action::Transfer { token: tx.to, to: c.to, amount: c.amount });
    }
    if chain.router.is_zero() {
        return Err(NO_ROUTER);
    }
    Err(UNKNOWN_CALL)
}

pub fn matches_request(chain: &Chain, s: &Swap, r: &Request) -> Result<(), Refusal> {
    if s.sell != r.sell {
        return Err(SELL_TOKEN);
    }
    if s.amount_in != r.amount {
        return Err(SELL_AMOUNT);
    }
    let buy_ok = if r.buy == NATIVE { s.unwrap && s.token_out == chain.wnative } else { !s.unwrap && s.token_out == r.buy };
    if !buy_ok {
        return Err(BUY_TOKEN);
    }
    if r.min_out.is_some_and(|m| s.min_out < m) {
        return Err(MIN_OUT_LOW);
    }
    Ok(())
}

pub fn check(chain: &Chain, tx: &Tx, role: Role<'_>, req: Option<&Request>, now: u64) -> Result<Action, Refusal> {
    if tx.from.is_some_and(|f| f != role.address()) {
        return Err(WRONG_SENDER);
    }
    let action = decode(chain, tx, now)?;
    let swap_req = |s: &Swap| -> Result<(), Refusal> { matches_request(chain, s, req.ok_or(NEEDS_REQUEST)?) };
    match (&role, &action) {
        (Role::Main { user }, Action::Swap(s)) => {
            if s.recipient != *user {
                return Err(RECIPIENT);
            }
            swap_req(s)?;
        }
        (Role::Main { .. }, Action::Approve { token, spender, amount }) => {
            // A zero approval is a revoke and is fine for any spender.
            if !amount.is_zero() {
                if chain.router.is_zero() {
                    return Err(NO_ROUTER);
                }
                if *spender != chain.router {
                    return Err(SPENDER);
                }
                let r = req.ok_or(NEEDS_REQUEST)?;
                if *token != r.sell || *amount > r.amount {
                    return Err(APPROVE_AMOUNT);
                }
            }
        }
        (Role::Main { user }, Action::Disable { delegation, .. }) => {
            if delegation.delegator != *user {
                return Err(DELEGATION);
            }
        }
        (Role::Agent { agent, signed }, Action::Redeem { delegation, hash, swap }) => {
            if delegation.delegate != *agent || !signed.contains(hash) {
                return Err(DELEGATION);
            }
            if swap.recipient != delegation.delegator {
                return Err(RECIPIENT);
            }
            swap_req(swap)?;
        }
        (Role::Burner { burner, .. }, Action::Swap(s)) => {
            if s.recipient != *burner {
                return Err(RECIPIENT);
            }
            swap_req(s)?;
        }
        (Role::Burner { .. }, Action::Approve { spender, .. }) => {
            if chain.router.is_zero() {
                return Err(NO_ROUTER);
            }
            if *spender != chain.router {
                return Err(SPENDER);
            }
        }
        (Role::Burner { funder, .. }, Action::Transfer { to, .. }) => {
            if to != funder {
                return Err(TRANSFER);
            }
        }
        (_, Action::Transfer { .. }) => return Err(TRANSFER),
        (_, Action::Approve { .. }) => return Err(SPENDER),
        _ => return Err(NOT_FOR_ROLE),
    }
    Ok(action)
}

pub fn fmt_amount(raw: U256, decimals: Option<u8>) -> String {
    let Some(d) = decimals else { return format!("{raw} (raw units)") };
    let s = raw.to_string();
    let d = d as usize;
    if d == 0 {
        return s;
    }
    let s = format!("{s:0>width$}", width = d + 1);
    let (i, f) = s.split_at(s.len() - d);
    let f = f.trim_end_matches('0');
    if f.is_empty() {
        i.to_string()
    } else {
        format!("{i}.{f}")
    }
}

pub fn fmt_short(raw: U256, decimals: Option<u8>) -> String {
    let s = fmt_amount(raw, decimals);
    match s.split_once('.') {
        Some((i, f)) if decimals.is_some() && f.len() > 6 => {
            let f = f[..6].trim_end_matches('0');
            if f.is_empty() {
                i.to_string()
            } else {
                format!("{i}.{f}")
            }
        }
        _ => s,
    }
}

pub fn parse_amount(s: &str, decimals: u8) -> Option<U256> {
    let (i, f) = s.split_once('.').unwrap_or((s, ""));
    if i.is_empty() && f.is_empty() || f.len() > decimals as usize || !i.bytes().chain(f.bytes()).all(|b| b.is_ascii_digit()) {
        return None;
    }
    let digits = format!("{i}{f:0<width$}", width = decimals as usize);
    U256::from_str_radix(if digits.is_empty() { "0" } else { &digits }, 10).ok()
}

pub fn describe(chain: &Chain, a: &Action, me: Address, dec: &dyn Fn(Address) -> Option<u8>) -> Vec<(String, String)> {
    let amt = |t: Address, x: U256| format!("{} {}", fmt_amount(x, dec(t)), chain.label(t));
    let who = |x: Address| if x == me { format!("{x} (you)") } else { x.to_string() };
    let swap_rows = |s: &Swap| {
        vec![
            ("You send".to_string(), amt(s.sell, s.amount_in)),
            ("You get at least".to_string(), amt(s.buy(), s.min_out)),
            ("Recipient".to_string(), who(s.recipient)),
            ("Fee".to_string(), format!("{:.2}%", s.fee_bps as f64 / 100.0)),
            ("Router".to_string(), format!("{} (pinned ✓)", chain.router)),
            ("Router pin".to_string(), chain.router_source.to_string()),
            ("Route".to_string(), {
                let name = |a: Address| {
                    if a == NATIVE {
                        chain.native_symbol.to_string()
                    } else {
                        chain.token(a).map_or_else(|| a.to_string(), |t| t.symbol.to_string())
                    }
                };
                std::iter::once(name(s.sell)).chain(s.hops.iter().map(|h| name(h.tokenOut))).collect::<Vec<_>>().join(" → ")
            }),
            ("Deadline".to_string(), crate::ui::utc(s.deadline)),
        ]
        .into_iter()
        .chain(s.referral.iter().map(|r| ("Referral".to_string(), format!("{r} (tag after the calldata; the contract ignores it)"))))
        .collect::<Vec<_>>()
    };
    let mut rows = vec![("Chain".to_string(), format!("{} ({})", chain.name, chain.id))];
    match a {
        Action::Swap(s) => {
            rows.push(("Action".into(), "Swap through UvRouter".into()));
            rows.extend(swap_rows(s));
        }
        Action::Approve { token, spender, amount } => {
            rows.push(("Action".into(), if amount.is_zero() { "Revoke an ERC-20 approval".into() } else { "Approve (exact amount)".into() }));
            rows.push(("Token".into(), chain.label(*token)));
            let pinned = *spender == chain.router;
            rows.push(("Spender".into(), if pinned { format!("UvRouter {spender} (pinned ✓)") } else { spender.to_string() }));
            if pinned {
                rows.push(("Router pin".into(), chain.router_source.into()));
            }
            rows.push(("Amount".into(), amt(*token, *amount)));
        }
        Action::Transfer { token, to, amount } => {
            rows.push(("Action".into(), "Transfer".into()));
            rows.push(("You send".into(), amt(*token, *amount)));
            rows.push(("To".into(), who(*to)));
        }
        Action::Redeem { delegation, swap, .. } => {
            rows.push(("Action".into(), "Swap under your spending limits (agent key)".into()));
            rows.push(("From account".into(), who(delegation.delegator)));
            rows.extend(swap_rows(swap));
        }
        Action::Disable { hash, .. } => {
            rows.push(("Action".into(), "Revoke the agent's spending limits".into()));
            rows.push(("Delegation".into(), hash.to_string()));
        }
    }
    rows
}

pub fn passed(a: &Action, role: &Role<'_>, req: Option<&Request>) -> Vec<&'static str> {
    let mut v = vec!["chain id matches"];
    let swap = |v: &mut Vec<&'static str>, s: &Swap| {
        v.push("calls the pinned UvRouter");
        v.push("canonical ABI encoding");
        v.push(if matches!(role, Role::Burner { .. }) { "recipient is the burner itself" } else { "recipient is you" });
        // The request comes from the agent: these lines only say it matches the agent's claim.
        if req.is_some() {
            v.push("sell token and amount match the agent's stated request");
            v.push("buy token matches the agent's stated request");
        }
        v.push(if req.and_then(|r| r.min_out).is_some() { "minimum output set, at or above the agent's stated minimum" } else { "minimum output set" });
        v.push(if s.sell == NATIVE { "native value equals the amount sold" } else { "no native coin sent" });
        v.push("fee within 0.3%");
        v.push("deadline within 10 minutes");
        v.push("no approval to unknown spenders");
    };
    match a {
        Action::Swap(s) => swap(&mut v, s),
        Action::Redeem { swap: s, .. } => {
            v.push("redeems a delegation you signed for this agent key");
            swap(&mut v, s);
        }
        Action::Approve { amount, .. } if amount.is_zero() => v.push("a zero ERC-20 approval (revoke)"),
        Action::Approve { .. } => {
            v.push("spender is the pinned UvRouter");
            if matches!(role, Role::Main { .. }) {
                v.push("amount and token match the agent's stated request");
            }
        }
        Action::Transfer { .. } => v.push("goes back to the funding address"),
        Action::Disable { .. } => v.push("revokes a delegation from your account"),
    }
    v
}
