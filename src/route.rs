//! UvRouter's venues and the on-chain route search: the best output for a
//! swap, read from each DEX's own quoter. Shared by uvsign (its own price
//! reference, H1) and uvmcp (Base routing), which includes this very file
//! with `#[path]`: keep it free of either crate's types (alloy, serde_json
//! and std only).
//!
//! Routes: one hop, or two through one of the chain's hop tokens, each on
//! any venue and tier. Round 1 quotes every first hop, round 2 every second
//! hop from the best first-hop output per middle token. Quoters see pool
//! prices only (no transfer taxes, no UvRouter fee).
//!
//! Fail closed (audit rechecks R1, R4): every pool that exists and holds any
//! of the hop's output token is quoted (a pool holding none can pay
//! nothing), each quote in its own eth_call with its own gas
//! ([`QUOTE_GAS`]), so one pool cannot starve another. If a pool's quote
//! fails while it holds more of the output token than the best answer, or
//! Uniswap V4 (not searched) holds any of a non-hop token of the swap, the
//! search answers None (no reference) rather than the best of what is left.

use alloy_primitives::{
    address, b256,
    aliases::{I24, U24},
    keccak256, Address, Bytes, B256, U160, U256,
};
use alloy_sol_types::{sol, SolCall};
use serde_json::{json, Value};
use std::future::Future;

sol! {
    function getAmountsOut(uint256 amountIn, address[] path) view returns (uint256[] amounts);
    struct QuoteExactInputSingleParams { address tokenIn; address tokenOut; uint256 amountIn; uint24 fee; uint160 sqrtPriceLimitX96; }
    function quoteExactInputSingle(QuoteExactInputSingleParams params) returns (uint256 amountOut, uint160 sqrtPriceX96After, uint32 initializedTicksCrossed, uint256 gasEstimate);
    struct Call3 { address target; bool allowFailure; bytes callData; }
    struct Result3 { bool success; bytes returnData; }
    function aggregate3(Call3[] calls) payable returns (Result3[] returnData);
    function getPair(address a, address b) view returns (address);
    function balanceOf(address a) view returns (uint256);
}

/// Pool lookups that differ only by the third argument.
mod v3f {
    alloy_sol_types::sol! { function getPool(address a, address b, uint24 fee) view returns (address); }
}
mod solf {
    alloy_sol_types::sol! { function getPool(address a, address b, bool stable) view returns (address); }
}
mod clf {
    alloy_sol_types::sol! { function getPool(address a, address b, int24 tickSpacing) view returns (address); }
}

/// Aerodrome's router.
pub mod solidly {
    alloy_sol_types::sol! {
        struct Route { address from; address to; bool stable; address factory; }
        function getAmountsOut(uint256 amountIn, Route[] routes) view returns (uint256[] amounts);
    }
}

/// Aerodrome Slipstream's QuoterV2 (tick spacing instead of fee).
pub mod cl {
    alloy_sol_types::sol! {
        struct QuoteExactInputSingleParams { address tokenIn; address tokenOut; uint256 amountIn; int24 tickSpacing; uint160 sqrtPriceLimitX96; }
        function quoteExactInputSingle(QuoteExactInputSingleParams params) returns (uint256 amountOut, uint160 sqrtPriceX96After, uint32 initializedTicksCrossed, uint256 gasEstimate);
    }
}

pub const MULTICALL3: Address = address!("cA11bde05977b3631167028862bE2a173976CA11");
/// Pool lookups (getPool / getPair, balanceOf: a few thousand gas
/// each) per Multicall3 eth_call, and that eth_call's gas.
pub const VIEW_CHUNK: usize = 100;
pub const CALL_GAS: u64 = 6_000_000;
/// The gas of one quoter call, run alone in its own eth_call: far below a
/// node's RPC gas cap (16.7M on ours, M2). A thin Slipstream WETH/USDC
/// pool (tick spacing 1) needs over 2M for 0.1 WETH, measured.
pub const QUOTE_GAS: u64 = 6_000_000;

/// How a DEX is quoted and its pools found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DexKind {
    /// Uniswap V2 style: router `getAmountsOut(amount, address[])`, factory `getPair`.
    V2,
    /// Solidly (Aerodrome): router `getAmountsOut(amount, Route[])`, factory `getPool(a, b, stable)`.
    Solidly,
    /// Uniswap V3 style: QuoterV2 with uint24 fees, factory `getPool(a, b, fee)`.
    V3,
    /// Concentrated liquidity with tick spacings (Aerodrome Slipstream).
    Cl,
}

/// One of UvRouter's venues: its (kind, index) in UvRouter, how it is quoted.
#[derive(Debug, PartialEq, Eq)]
pub struct UvVenue {
    pub kind: u8,
    pub index: u8,
    pub name: &'static str,
    pub dex: DexKind,
    /// V2 / Solidly: the router; V3 / CL: the QuoterV2.
    pub quoter: Address,
    /// The factory UvRouter derives this venue's pools from (PancakeSwap V3:
    /// the factory, whose PoolDeployer UvRouter holds).
    pub factory: Address,
    /// V3 fee tiers or CL tick spacings; V2: [0]; Solidly: 0 volatile, 1 stable.
    pub tiers: &'static [i32],
    /// A CL factory without a quoter of its own: Slipstream's QuoterV2 code
    /// (keccak [`CL_QUOTER_CODEHASH`]) with this factory written over the one
    /// it was built for, run at `quoter` (one of [`PATCHED_QUOTERS`]) by state override.
    pub patched: bool,
}

pub const CL_QUOTER_CODEHASH: B256 = b256!("fb0ab713266d089d5b6ac48d50455c4fadc9cd49a1efcc83a091e7c2e48dad0e");
pub const CL_QUOTER: Address = address!("254cF9E1E6e233aa1AC962CB9B05b2cfeAaE15b0");
pub const CL_QUOTER_FACTORY: Address = address!("5e7BB104d84c7CB9B682AaC2F3d509f5F406809A");
/// Empty addresses the patched quoters run at.
pub const PATCHED_QUOTERS: [Address; 2] = [address!("00000000000000000000000000000000000c0de2"), address!("00000000000000000000000000000000000c0de3")];

const CL_TIERS: &[i32] = &[1, 10, 50, 100, 200, 2000];

/// UvRouter 1.2.0 on Base (BaseConfig.sol), in its (kind, index) order.
pub static BASE_VENUES: [UvVenue; 9] = [
    UvVenue { kind: 0, index: 0, name: "Uniswap V2", dex: DexKind::V2, quoter: address!("4752ba5DBc23f44D87826276BF6Fd6b1C372aD24"), factory: address!("8909Dc15e40173Ff4699343b6eB8132c65e18eC6"), tiers: &[0], patched: false },
    UvVenue { kind: 0, index: 1, name: "SushiSwap V2", dex: DexKind::V2, quoter: address!("6BDED42c6DA8FBf0d2bA55B2fa120C5e0c8D7891"), factory: address!("71524B4f93c58fcbF659783284E38825f0622859"), tiers: &[0], patched: false },
    UvVenue { kind: 1, index: 0, name: "PancakeSwap V3", dex: DexKind::V3, quoter: address!("B048Bbc1Ee6b733FFfCFb9e9CeF7375518e25997"), factory: address!("0BFbCF9fa4f9C56B0F40a671Ad40E0805A091865"), tiers: &[100, 500, 2500, 10_000], patched: false },
    UvVenue { kind: 1, index: 1, name: "Uniswap V3", dex: DexKind::V3, quoter: address!("3d4e44Eb1374240CE5F1B871ab261CD16335B76a"), factory: address!("33128a8fC17869897dcE68Ed026d694621f6FDfD"), tiers: &[100, 500, 3000, 10_000], patched: false },
    UvVenue { kind: 2, index: 0, name: "Aerodrome (volatile)", dex: DexKind::Solidly, quoter: address!("cF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43"), factory: address!("420DD381b31aEf6683db6B902084cB0FFECe40Da"), tiers: &[0], patched: false },
    UvVenue { kind: 3, index: 0, name: "Aerodrome (stable)", dex: DexKind::Solidly, quoter: address!("cF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43"), factory: address!("420DD381b31aEf6683db6B902084cB0FFECe40Da"), tiers: &[1], patched: false },
    UvVenue { kind: 4, index: 0, name: "Aerodrome Slipstream", dex: DexKind::Cl, quoter: CL_QUOTER, factory: CL_QUOTER_FACTORY, tiers: CL_TIERS, patched: false },
    UvVenue { kind: 4, index: 1, name: "Aerodrome Slipstream 2", dex: DexKind::Cl, quoter: PATCHED_QUOTERS[0], factory: address!("f8f2eB4940CFE7d13603DDDD87f123820Fc061Ef"), tiers: CL_TIERS, patched: true },
    UvVenue { kind: 4, index: 2, name: "Aerodrome Slipstream 3", dex: DexKind::Cl, quoter: PATCHED_QUOTERS[1], factory: address!("aDe65c38CD4849aDBA595a4323a8C7DdfE89716a"), tiers: CL_TIERS, patched: true },
];

/// UvRouter on BNB Chain, `swap::bsc_venues` order.
pub static BSC_VENUES: [UvVenue; 4] = [
    UvVenue { kind: 0, index: 0, name: "PancakeSwap V2", dex: DexKind::V2, quoter: address!("10ED43C718714eb63d5aA57B78B54704E256024E"), factory: address!("cA143Ce32Fe78f1f7019d7d551a6402fC5350c73"), tiers: &[0], patched: false },
    UvVenue { kind: 0, index: 1, name: "Uniswap V2", dex: DexKind::V2, quoter: address!("4752ba5DBc23f44D87826276BF6Fd6b1C372aD24"), factory: address!("8909Dc15e40173Ff4699343b6eB8132c65e18eC6"), tiers: &[0], patched: false },
    UvVenue { kind: 1, index: 0, name: "PancakeSwap V3", dex: DexKind::V3, quoter: address!("B048Bbc1Ee6b733FFfCFb9e9CeF7375518e25997"), factory: address!("0BFbCF9fa4f9C56B0F40a671Ad40E0805A091865"), tiers: &[100, 500, 2500, 10_000], patched: false },
    UvVenue { kind: 1, index: 1, name: "Uniswap V3", dex: DexKind::V3, quoter: address!("78D78E420Da98ad378D7799bE8f4AF69033EB077"), factory: address!("dB1d10011AD0Ff90774D0C6Bb92e5C5c8b4461F7"), tiers: &[100, 500, 3000, 10_000], patched: false },
];

/// The only middle tokens a route may pass through.
pub const BASE_HOPS: [Address; 3] = [
    address!("4200000000000000000000000000000000000006"), // WETH
    address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"), // USDC
    address!("cbB7C0000aB88B473b1f5aFd9ef808440eed33Bf"), // cbBTC
];
pub const BSC_HOPS: [Address; 5] = [
    address!("bb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c"), // WBNB
    address!("55d398326f99059fF775485246999027B3197955"), // USDT
    address!("8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d"), // USDC
    address!("7130d2A12B9BCbFAe4f2634d864A1Ee1Ce3Ead9c"), // BTCB
    address!("2170Ed0880ac9A755fd29B2688956BD959F933F8"), // ETH
];

/// Uniswap V4's PoolManager on Base: one contract holds every V4 pool's
/// tokens. V4 is not a UvRouter venue and is not searched.
pub const BASE_V4_POOL_MANAGER: Address = address!("498581fF718922c3f8e6A244956aF099B2652b2b");

/// Where a chain keeps liquidity the search does not quote (Base: V4).
pub fn unsearched(chain_id: u64) -> Option<Address> {
    (chain_id == 8453).then_some(BASE_V4_POOL_MANAGER)
}

/// The venues and hop tokens of UvRouter on `chain_id`.
pub fn of_chain(chain_id: u64) -> Option<(&'static [UvVenue], &'static [Address])> {
    match chain_id {
        8453 => Some((&BASE_VENUES, &BASE_HOPS)),
        56 => Some((&BSC_VENUES, &BSC_HOPS)),
        _ => None,
    }
}

/// A hop as quoted: venue, tier, tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HopQ {
    pub venue: &'static UvVenue,
    pub tier: i32,
    pub token_in: Address,
    pub token_out: Address,
}

impl HopQ {
    /// UvRouter's hop fields: (kind, venue, fee, tokenOut).
    pub fn fields(&self) -> (u8, u8, U24, Address) {
        let fee = match self.venue.dex {
            DexKind::V3 | DexKind::Cl => self.tier.max(0) as u32,
            _ => 0,
        };
        (self.venue.kind, self.venue.index, U24::from(fee), self.token_out)
    }

    /// The quoter call for `amount` through this hop.
    pub fn call(&self, amount: U256) -> (Address, Vec<u8>) {
        let (s, b, v) = (self.token_in, self.token_out, self.venue);
        let data = match v.dex {
            DexKind::V2 => getAmountsOutCall { amountIn: amount, path: vec![s, b] }.abi_encode(),
            DexKind::Solidly => solidly::getAmountsOutCall {
                amountIn: amount,
                routes: vec![solidly::Route { from: s, to: b, stable: v.kind == 3, factory: v.factory }],
            }
            .abi_encode(),
            DexKind::V3 => quoteExactInputSingleCall {
                params: QuoteExactInputSingleParams { tokenIn: s, tokenOut: b, amountIn: amount, fee: U24::from(self.tier as u32), sqrtPriceLimitX96: U160::ZERO },
            }
            .abi_encode(),
            DexKind::Cl => cl::quoteExactInputSingleCall {
                params: cl::QuoteExactInputSingleParams { tokenIn: s, tokenOut: b, amountIn: amount, tickSpacing: I24::try_from(self.tier).unwrap_or_default(), sqrtPriceLimitX96: U160::ZERO },
            }
            .abi_encode(),
        };
        (v.quoter, data)
    }

    /// The pool lookup: (factory, getPool / getPair calldata).
    pub fn pool_call(&self) -> (Address, Vec<u8>) {
        let (a, b, v) = (self.token_in, self.token_out, self.venue);
        let data = match v.dex {
            DexKind::V2 => getPairCall { a, b }.abi_encode(),
            DexKind::Solidly => solf::getPoolCall { a, b, stable: v.kind == 3 }.abi_encode(),
            DexKind::V3 => v3f::getPoolCall { a, b, fee: U24::from(self.tier as u32) }.abi_encode(),
            DexKind::Cl => clf::getPoolCall { a, b, tickSpacing: I24::try_from(self.tier).unwrap_or_default() }.abi_encode(),
        };
        (v.factory, data)
    }

    /// The output in a quoter's answer to [`Self::call`] (None: no answer or zero).
    pub fn out(&self, ret: &[u8]) -> Option<U256> {
        match self.venue.dex {
            DexKind::V2 => getAmountsOutCall::abi_decode_returns(ret).ok()?.last().copied(),
            DexKind::Solidly => solidly::getAmountsOutCall::abi_decode_returns(ret).ok()?.last().copied(),
            DexKind::V3 => Some(quoteExactInputSingleCall::abi_decode_returns(ret).ok()?.amountOut),
            DexKind::Cl => Some(cl::quoteExactInputSingleCall::abi_decode_returns(ret).ok()?.amountOut),
        }
        .filter(|x| !x.is_zero())
    }
}

/// A route: its hops and its pool output (before UvRouter's fee).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub hops: Vec<HopQ>,
    pub out: U256,
}

/// The eth_call state override that puts a patched Slipstream quoter at
/// each patched venue's address, from `code` read at [`CL_QUOTER`]. None:
/// no patched venue, or `code` is not the pinned quoter (they are skipped).
pub fn patched_overrides(venues: &[UvVenue], code: &[u8]) -> Option<Value> {
    if keccak256(code) != CL_QUOTER_CODEHASH || !venues.iter().any(|v| v.patched) {
        return None;
    }
    let hex = alloy_primitives::hex::encode(code);
    let from = alloy_primitives::hex::encode(CL_QUOTER_FACTORY.as_slice());
    let mut o = serde_json::Map::new();
    for v in venues.iter().filter(|v| v.patched) {
        let to = alloy_primitives::hex::encode(v.factory.as_slice());
        o.insert(v.quoter.to_string(), json!({"code": format!("0x{}", hex.replace(&from, &to))}));
    }
    Some(Value::Object(o))
}

/// Every (venue, tier) hop from `s` to `b`, on `only` venues if given.
pub fn hops(venues: &'static [UvVenue], s: Address, b: Address, only: Option<&[(u8, u8)]>, patched: bool) -> Vec<HopQ> {
    venues
        .iter()
        .filter(|v| only.is_none_or(|l| l.contains(&(v.kind, v.index))))
        .filter(|v| patched || !v.patched)
        .flat_map(|v| v.tiers.iter().map(move |t| HopQ { venue: v, tier: *t, token_in: s, token_out: b }))
        .collect()
}

/// Multicall3 `aggregate3` calldata for `calls` (each may fail).
pub fn aggregate3_data(calls: &[(Address, Vec<u8>)]) -> Vec<u8> {
    aggregate3Call { calls: calls.iter().map(|(t, d)| Call3 { target: *t, allowFailure: true, callData: d.clone().into() }).collect() }.abi_encode()
}

/// Each call's return data from an `aggregate3` answer (None: it failed).
pub fn aggregate3_out(ret: &[u8], n: usize) -> Vec<Option<Bytes>> {
    match aggregate3Call::abi_decode_returns(ret) {
        Ok(r) if r.len() == n => r.into_iter().map(|x| x.success.then_some(x.returnData)).collect(),
        _ => vec![None; n],
    }
}

/// The 32-byte word at the start of a view answer.
fn word(a: &Option<Bytes>) -> Option<U256> {
    a.as_ref()?.get(..32).map(U256::from_be_slice)
}

/// The hops among `cands` whose pool exists and holds some of the hop's
/// output token, with the pool. A V3 / Slipstream pool with no liquidity in
/// range still counts (its price may sit just outside its positions, R4);
/// a pool that holds none of the output token cannot pay anything. `view`
/// answers a batch of view calls (e.g. Multicall3 in [`VIEW_CHUNK`]s).
/// None: a lookup failed, so the search cannot be complete.
async fn live<V, VF>(cands: &[HopQ], view: &V) -> Option<Vec<(HopQ, Address)>>
where
    V: Fn(Vec<(Address, Vec<u8>)>) -> VF,
    VF: Future<Output = Vec<Option<Bytes>>>,
{
    if cands.is_empty() {
        return Some(vec![]);
    }
    let pools = view(cands.iter().map(HopQ::pool_call).collect()).await;
    let mut with = vec![];
    for (h, a) in cands.iter().zip(pools.iter().chain(std::iter::repeat(&None))) {
        let pool = Address::from_word(word(a)?.into());
        if !pool.is_zero() {
            with.push((*h, pool));
        }
    }
    if with.is_empty() {
        return Some(vec![]);
    }
    let held = view(with.iter().map(|(h, p)| (h.token_out, balanceOfCall { a: *p }.abi_encode())).collect()).await;
    let mut out = vec![];
    for (hp, a) in with.iter().zip(held.iter().chain(std::iter::repeat(&None))) {
        if !word(a)?.is_zero() {
            out.push(*hp);
        }
    }
    Some(out)
}

/// One quote: Ok(output, None when zero) or Err(()) when the call failed.
type Answer = Result<Option<U256>, ()>;

/// Quotes each hop at its amount. None: a live pool sits on a venue that
/// cannot be quoted here (no patched quoter), so the search is incomplete.
async fn quote_live<Q, QF>(hops: &[(HopQ, Address, U256)], patched: bool, quote: &Q) -> Option<Vec<Answer>>
where
    Q: Fn(Vec<(Address, Vec<u8>)>) -> QF,
    QF: Future<Output = Vec<Option<Bytes>>>,
{
    if !patched && hops.iter().any(|(h, ..)| h.venue.patched) {
        return None;
    }
    if hops.is_empty() {
        return Some(vec![]);
    }
    let answers = quote(hops.iter().map(|(h, _, a)| h.call(*a)).collect()).await;
    Some(hops.iter().zip(answers.iter().chain(std::iter::repeat(&None))).map(|((h, ..), a)| a.as_ref().map(|a| h.out(a)).ok_or(())).collect())
}

/// Whether every failed quote (hop, pool, the best answer it competed
/// with) is harmless: its pool holds no more of the hop's output token than
/// that best answer, so it could not have beaten it (a pool never pays out
/// more than it holds). A failure with nothing to compare, or an unreadable
/// balance, is not harmless.
async fn harmless<V, VF>(failed: &[(HopQ, Address, Option<U256>)], view: &V) -> bool
where
    V: Fn(Vec<(Address, Vec<u8>)>) -> VF,
    VF: Future<Output = Vec<Option<Bytes>>>,
{
    if failed.is_empty() {
        return true;
    }
    let bal = view(failed.iter().map(|(h, p, _)| (h.token_out, balanceOfCall { a: *p }.abi_encode())).collect()).await;
    failed.iter().zip(bal.iter().chain(std::iter::repeat(&None))).all(|((.., best), b)| word(b).is_some_and(|held| held <= best.unwrap_or_default()))
}

/// The best route for `amount` of `s` into `b` (wrapped tokens, s != b).
/// `view` answers batches of view calls (Multicall3 is fine); `quote` must
/// run EACH quoter call in its own eth_call of [`QUOTE_GAS`] (with the
/// patched quoters' override), answering in order, None when it failed.
/// `mids`: allowed middle tokens (empty or `single`: one hop); `only`:
/// these (kind, index) venues; `patched`: the override is in.
///
/// `strict`: a price reference (uvsign), not just a route (uvmcp, where
/// Chainlink or the $25 unpriced cap authorize the swap and a route is the
/// best that answered). Pools whose quote fails are common (out of range
/// far from the price, out of gas), so only a reference fails closed;
/// `unsearched`: a contract holding liquidity the search does not quote
/// ([`unsearched`]), checked only when strict.
///
/// Strict, it fails closed (R1, R4): a quote that fails (out of gas, revert, RPC) is
/// ignored only if its pool holds less of the output token than the best
/// answer it competed with; if `unsearched` holds any of `s` or `b` (unless
/// it is a hop token, held there by every chain), or any lookup fails, the
/// answer is None: no reference, as when no route exists.
#[allow(clippy::too_many_arguments)]
pub async fn best_route<V, VF, Q, QF>(
    venues: &'static [UvVenue],
    mids: &[Address],
    s: Address,
    b: Address,
    amount: U256,
    single: bool,
    only: Option<&[(u8, u8)]>,
    patched: bool,
    strict: bool,
    unsearched: Option<Address>,
    view: V,
    quote: Q,
) -> Option<Found>
where
    V: Fn(Vec<(Address, Vec<u8>)>) -> VF,
    VF: Future<Output = Vec<Option<Bytes>>>,
    Q: Fn(Vec<(Address, Vec<u8>)>) -> QF,
    QF: Future<Output = Vec<Option<Bytes>>>,
{
    if s == b || amount.is_zero() {
        return None;
    }
    // R4: a token with Uniswap V4 liquidity may trade better there; the
    // search cannot see it, so it gives no reference at all.
    if let Some(pm) = unsearched.filter(|_| strict) {
        let odd: Vec<Address> = [s, b].into_iter().filter(|t| !mids.contains(t)).collect();
        if !odd.is_empty() {
            let held = view(odd.iter().map(|t| (*t, balanceOfCall { a: pm }.abi_encode())).collect()).await;
            if held.iter().any(|h| word(h).is_none_or(|x| !x.is_zero())) {
                return None;
            }
        }
    }
    let mids: Vec<Address> = if single { vec![] } else { mids.iter().copied().filter(|m| *m != s && *m != b).collect() };
    let mut cands: Vec<HopQ> = hops(venues, s, b, only, true);
    for m in &mids {
        cands.extend(hops(venues, s, *m, only, true));
    }
    let first: Vec<(HopQ, Address, U256)> = live(&cands, &view).await?.into_iter().map(|(h, p)| (h, p, amount)).collect();
    let outs = quote_live(&first, patched, &quote).await?;
    let mut best: Option<Found> = None;
    let mut consider = |f: Found| {
        if best.as_ref().is_none_or(|x| f.out > x.out) {
            best = Some(f);
        }
    };
    // Failed quotes: (hop, pool, Some(best mid output) for a first hop into
    // a middle token; None for a hop into `b`, compared with the final best).
    let mut failed: Vec<(HopQ, Address, Option<U256>)> = vec![];
    let mut into_b: Vec<(HopQ, Address)> = vec![];
    for ((h, p, _), o) in first.iter().zip(&outs) {
        match (o, h.token_out == b) {
            (Ok(Some(o)), true) => consider(Found { hops: vec![*h], out: *o }),
            (Err(()), true) => into_b.push((*h, *p)),
            _ => {}
        }
    }
    // Round 2: from the best first hop into each middle token.
    let mut second: Vec<(HopQ, Address, U256)> = vec![];
    let mut via: Vec<HopQ> = vec![];
    for m in &mids {
        let into_m = || first.iter().zip(&outs).filter(|((h, ..), _)| h.token_out == *m);
        let top = into_m().filter_map(|((h, ..), o)| Some((*h, (*o.as_ref().ok()?)?))).max_by_key(|x| x.1);
        failed.extend(into_m().filter(|(_, o)| o.is_err()).map(|((h, p, _), _)| (*h, *p, top.map(|t| t.1))));
        if let Some((h1, mid_out)) = top {
            for (h2, p2) in live(&hops(venues, *m, b, only, true), &view).await? {
                second.push((h2, p2, mid_out));
                via.push(h1);
            }
        }
    }
    let outs2 = quote_live(&second, patched, &quote).await?;
    for (h1, ((h2, p2, _), o)) in via.iter().zip(second.iter().zip(outs2)) {
        match o {
            Ok(Some(o)) => consider(Found { hops: vec![*h1, *h2], out: o }),
            Ok(None) => {}
            Err(()) => into_b.push((*h2, *p2)),
        }
    }
    let top = best.as_ref().map(|f| f.out);
    failed.extend(into_b.into_iter().map(|(h, p)| (h, p, top)));
    if strict && !harmless(&failed, &view).await {
        return None;
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    const USDC: Address = BASE_HOPS[1];
    const WETH: Address = BASE_HOPS[0];

    #[test]
    fn hops_cover_every_base_venue_and_tier() {
        let all = hops(&BASE_VENUES, USDC, WETH, None, true);
        // 2 V2 + 4 + 4 V3 + 2 Aerodrome + 3 x 6 Slipstream.
        assert_eq!(all.len(), 2 + 8 + 2 + 18);
        assert_eq!(hops(&BASE_VENUES, USDC, WETH, None, false).len(), 2 + 8 + 2 + 6, "no patched quoter: Slipstream 2/3 skipped");
        let only = hops(&BASE_VENUES, USDC, WETH, Some(&[(1, 1)]), true);
        assert!(only.iter().all(|h| h.venue.name == "Uniswap V3") && only.len() == 4);
        let c = all.iter().find(|h| h.venue.kind == 4 && h.venue.index == 2 && h.tier == 100).unwrap();
        assert_eq!(c.fields(), (4, 2, U24::from(100), WETH));
        assert_eq!(c.call(U256::from(1)).0, PATCHED_QUOTERS[1]);
        let aero = all.iter().find(|h| h.venue.kind == 3).unwrap();
        assert_eq!(aero.fields().2, U24::ZERO);
        assert!(solidly::getAmountsOutCall::abi_decode(&aero.call(U256::from(1)).1).unwrap().routes[0].stable, "kind 3 is Aerodrome stable");
    }

    #[test]
    fn patched_code_must_be_the_pinned_quoter() {
        assert!(patched_overrides(&BASE_VENUES, b"not the quoter").is_none());
        assert!(patched_overrides(&BSC_VENUES, b"x").is_none());
    }

    const POOL: Address = address!("00000000000000000000000000000000000000f1");

    /// A fake chain: only venue 0 (Uniswap V2) has pools, all liquid; direct
    /// pays 100, via USDC pays 2x the amount then 60 per unit. `fail`: the
    /// quote of this first-hop token out fails (out of gas); `held`: what
    /// each pool holds of any token.
    type Answers = std::future::Ready<Vec<Option<Bytes>>>;
    #[allow(clippy::type_complexity)]
    fn fake(fail: Option<Address>, held: u64) -> (impl Fn(Vec<(Address, Vec<u8>)>) -> Answers, impl Fn(Vec<(Address, Vec<u8>)>) -> Answers) {
        let view = move |calls: Vec<(Address, Vec<u8>)>| {
            std::future::ready(
                calls
                    .iter()
                    .map(|(to, _)| {
                        let w = if *to == BASE_VENUES[0].factory {
                            POOL.into_word()
                        } else if [WETH, USDC].contains(to) {
                            U256::from(held).into()
                        } else {
                            B256::ZERO
                        };
                        let mut v = w.to_vec();
                        v.extend_from_slice(B256::with_last_byte(1).as_slice());
                        Some(Bytes::from(v))
                    })
                    .collect(),
            )
        };
        let quote = move |calls: Vec<(Address, Vec<u8>)>| {
            std::future::ready(
                calls
                    .iter()
                    .map(|(to, d)| {
                        assert_eq!(*to, BASE_VENUES[0].quoter, "only live pools are quoted");
                        let c = getAmountsOutCall::abi_decode(d).ok()?;
                        if Some(c.path[1]) == fail && c.path[0] != USDC {
                            return None;
                        }
                        let out = if c.path[1] == USDC { c.amountIn * U256::from(2) } else if c.path[0] == USDC { c.amountIn * U256::from(60) } else { U256::from(100) };
                        Some(getAmountsOutCall::abi_encode_returns(&vec![c.amountIn, out]).into())
                    })
                    .collect(),
            )
        };
        (view, quote)
    }

    #[tokio::test]
    async fn the_search_takes_the_best_and_fails_closed() {
        let atk = address!("a77ac4e7a77ac4e7a77ac4e7a77ac4e7a77ac4e7");
        let (v, q) = fake(None, 1000);
        let f = best_route(&BASE_VENUES, &BASE_HOPS, atk, WETH, U256::from(1), false, None, false, true, None, &v, &q).await.unwrap();
        assert_eq!((f.hops.len(), f.out), (2, U256::from(120)));
        assert_eq!(f.hops[0].token_out, USDC);
        let f = best_route(&BASE_VENUES, &BASE_HOPS, atk, WETH, U256::from(1), true, None, false, true, None, &v, &q).await.unwrap();
        assert_eq!((f.hops.len(), f.out), (1, U256::from(100)), "single: direct only");
        assert!(best_route(&BASE_VENUES, &BASE_HOPS, atk, WETH, U256::from(1), false, Some(&[(1, 1)]), false, true, None, &v, &q).await.is_none(), "no live pool there");
        // R1: a live pool's quote fails (gas) and it holds more than the best
        // answer: no reference at all, not the best of the rest.
        let (v, q) = fake(Some(USDC), 1000);
        assert!(best_route(&BASE_VENUES, &BASE_HOPS, atk, WETH, U256::from(1), false, None, false, true, None, &v, &q).await.is_none());
        let (v, q) = fake(Some(WETH), 1000);
        assert!(best_route(&BASE_VENUES, &BASE_HOPS, atk, WETH, U256::from(1), false, None, false, true, None, &v, &q).await.is_none());
        // Not strict (a route, not a reference): the best that answered.
        assert_eq!(best_route(&BASE_VENUES, &BASE_HOPS, atk, WETH, U256::from(1), false, None, false, false, None, &v, &q).await.unwrap().out, U256::from(120), "direct failed: via USDC");
        // A failing pool that holds less than the best answer could not have beaten it.
        let (v, q) = fake(Some(WETH), 120);
        assert_eq!(best_route(&BASE_VENUES, &BASE_HOPS, atk, WETH, U256::from(1), false, None, false, true, None, &v, &q).await.unwrap().out, U256::from(120));
        // R4 / V4: Uniswap V4 holds none of the token: searched as usual; any: no reference.
        let pm = address!("0000000000000000000000000000000000000444");
        assert!(best_route(&BASE_VENUES, &BASE_HOPS, atk, WETH, U256::from(1), false, None, false, true, Some(pm), &v, &q).await.is_some());
        let v4 = |calls: Vec<(Address, Vec<u8>)>| std::future::ready(calls.iter().map(|_| Some(Bytes::from(U256::from(1).to_be_bytes_vec()))).collect::<Vec<_>>());
        assert!(best_route(&BASE_VENUES, &BASE_HOPS, atk, WETH, U256::from(1), false, None, false, true, Some(pm), &v4, &q).await.is_none());
    }

    #[test]
    fn pool_lookups() {
        let h = hops(&BASE_VENUES, USDC, WETH, Some(&[(4, 1)]), true)[0];
        assert_eq!(h.pool_call().0, BASE_VENUES[7].factory, "Slipstream 2's own factory");
    }
}
