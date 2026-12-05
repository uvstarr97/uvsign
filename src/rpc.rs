//! A small JSON-RPC client. Errors are fixed codes: text from the node is
//! never passed on.

use crate::{abi, chains::Chain};
use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_sol_types::SolCall;
use serde_json::{json, Value};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcError {
    Unreachable,
    BadAnswer,
    InsufficientFunds,
    NonceTooLow,
    Underpriced,
    Rejected,
    Reverted,
    FeeTooHigh,
}

impl RpcError {
    pub fn code(&self) -> &'static str {
        match self {
            RpcError::Unreachable => "RPC_UNREACHABLE",
            RpcError::BadAnswer => "RPC_BAD_ANSWER",
            RpcError::InsufficientFunds => "INSUFFICIENT_FUNDS",
            RpcError::NonceTooLow => "NONCE_TOO_LOW",
            RpcError::Underpriced => "UNDERPRICED",
            RpcError::Rejected => "RPC_REJECTED",
            RpcError::Reverted => "REVERTED",
            RpcError::FeeTooHigh => "FEE_TOO_HIGH",
        }
    }

    pub fn reason(&self) -> &'static str {
        match self {
            RpcError::Unreachable => "the RPC could not be reached",
            RpcError::BadAnswer => "the RPC gave an answer uvsign could not read",
            RpcError::InsufficientFunds => "the account does not have enough native coin for gas and value",
            RpcError::NonceTooLow => "the account's nonce changed; try again",
            RpcError::Underpriced => "the gas price was too low; try again",
            RpcError::Rejected => "the RPC refused the transaction",
            RpcError::Reverted => "the transaction would revert (estimate failed)",
            RpcError::FeeTooHigh => "the network fee is above uvsign's cap for this chain",
        }
    }
}

/// The HTTP client for everything uvsign talks to: no system proxy, or only Tor.
pub fn http_client(tor_proxy: Option<&str>) -> reqwest::Client {
    let mut b = reqwest::Client::builder()
        .no_proxy()
        .user_agent(concat!("uvsign/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(if tor_proxy.is_some() { 60 } else { 15 }))
        .timeout(Duration::from_secs(if tor_proxy.is_some() { 120 } else { 60 }))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(p) = tor_proxy {
        b = b.proxy(reqwest::Proxy::all(p).expect("valid proxy url"));
    }
    b.build().expect("http client")
}

#[derive(Clone)]
pub struct Rpc {
    http: reqwest::Client,
    url: String,
}

fn q(v: &Value) -> Result<U256, RpcError> {
    v.as_str().and_then(|s| s.strip_prefix("0x")).and_then(|s| U256::from_str_radix(s, 16).ok()).ok_or(RpcError::BadAnswer)
}

impl Rpc {
    pub fn new(http: reqwest::Client, url: String) -> Self {
        Rpc { http, url }
    }

    pub async fn raw(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let r = self.http.post(&self.url).json(&body).send().await.map_err(|_| RpcError::Unreachable)?;
        let v: Value = r.json().await.map_err(|_| RpcError::BadAnswer)?;
        if let Some(e) = v.get("error") {
            let m = e.get("message").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
            return Err(if m.contains("insufficient funds") {
                RpcError::InsufficientFunds
            } else if m.contains("nonce too low") || m.contains("already known") {
                RpcError::NonceTooLow
            } else if m.contains("underpriced") || m.contains("fee too low") {
                RpcError::Underpriced
            } else if m.contains("revert") || m.contains("execution") {
                RpcError::Reverted
            } else {
                RpcError::Rejected
            });
        }
        v.get("result").cloned().ok_or(RpcError::BadAnswer)
    }

    pub async fn call(&self, to: Address, data: &[u8]) -> Result<Bytes, RpcError> {
        let v = self.raw("eth_call", json!([{"to": to, "data": Bytes::copy_from_slice(data)}, "latest"])).await?;
        v.as_str().and_then(|s| s.parse().ok()).ok_or(RpcError::BadAnswer)
    }

    /// View calls (pool lookups) in Multicall3 batches of
    /// `route::VIEW_CHUNK`, each eth_call limited to `route::CALL_GAS`. A
    /// failed batch answers None for its calls.
    pub async fn view_batch(&self, calls: &[(Address, Vec<u8>)]) -> Vec<Option<Bytes>> {
        use crate::route;
        let mut out = vec![];
        for chunk in calls.chunks(route::VIEW_CHUNK) {
            let tx = json!({"to": route::MULTICALL3, "data": Bytes::from(route::aggregate3_data(chunk)), "gas": format!("{:#x}", route::CALL_GAS)});
            match self.raw("eth_call", json!([tx, "latest"])).await.ok().and_then(|v| v.as_str().and_then(|s| s.parse::<Bytes>().ok())) {
                Some(ret) => out.extend(route::aggregate3_out(&ret, chunk.len())),
                None => out.extend(vec![None; chunk.len()]),
            }
        }
        out
    }

    /// Quoter calls, EACH in its own eth_call of `route::QUOTE_GAS` (so one
    /// pool cannot use up another's gas, R1), sent as JSON-RPC batches of 20,
    /// with an optional state override (patched quoters). None: that call failed.
    pub async fn quote_each(&self, calls: &[(Address, Vec<u8>)], overrides: Option<&Value>) -> Vec<Option<Bytes>> {
        let gas = format!("{:#x}", crate::route::QUOTE_GAS);
        let mut out = vec![];
        for chunk in calls.chunks(20) {
            let body: Vec<Value> = chunk
                .iter()
                .enumerate()
                .map(|(i, (to, d))| {
                    let tx = json!({"to": to, "data": Bytes::copy_from_slice(d), "gas": gas});
                    let params = match overrides {
                        Some(o) => json!([tx, "latest", o]),
                        None => json!([tx, "latest"]),
                    };
                    json!({"jsonrpc": "2.0", "id": i, "method": "eth_call", "params": params})
                })
                .collect();
            let mut answers = vec![None; chunk.len()];
            let got: Option<Vec<Value>> = match self.http.post(&self.url).json(&body).send().await {
                Ok(r) => r.json().await.ok(),
                Err(_) => None,
            };
            for a in got.unwrap_or_default() {
                let (Some(i), Some(r)) = (a.get("id").and_then(Value::as_u64), a.get("result").and_then(Value::as_str)) else { continue };
                if let Some(slot) = answers.get_mut(i as usize) {
                    *slot = r.parse::<Bytes>().ok();
                }
            }
            out.extend(answers);
        }
        out
    }

    pub async fn chain_id(&self) -> Result<u64, RpcError> {
        q(&self.raw("eth_chainId", json!([])).await?)?.try_into().map_err(|_| RpcError::BadAnswer)
    }

    pub async fn nonce(&self, a: Address) -> Result<u64, RpcError> {
        q(&self.raw("eth_getTransactionCount", json!([a, "pending"])).await?)?.try_into().map_err(|_| RpcError::BadAnswer)
    }

    pub async fn balance(&self, a: Address) -> Result<U256, RpcError> {
        q(&self.raw("eth_getBalance", json!([a, "latest"])).await?)
    }

    pub async fn token_balance(&self, token: Address, owner: Address) -> Result<U256, RpcError> {
        let r = self.call(token, &abi::balanceOfCall { owner }.abi_encode()).await?;
        abi::balanceOfCall::abi_decode_returns(&r).map_err(|_| RpcError::BadAnswer)
    }

    pub async fn decimals(&self, token: Address) -> Option<u8> {
        let r = self.call(token, &abi::decimalsCall {}.abi_encode()).await.ok()?;
        abi::decimalsCall::abi_decode_returns(&r).ok()
    }

    pub async fn code(&self, a: Address) -> Result<Bytes, RpcError> {
        let v = self.raw("eth_getCode", json!([a, "latest"])).await?;
        v.as_str().and_then(|s| s.parse().ok()).ok_or(RpcError::BadAnswer)
    }

    /// (maxFeePerGas, maxPriorityFeePerGas). The RPC chooses both numbers, so
    /// the tip is capped and a base fee above the chain's cap is refused.
    pub async fn fees(&self, chain: &Chain) -> Result<(u128, u128), RpcError> {
        let block = self.raw("eth_getBlockByNumber", json!(["latest", false])).await?;
        let base: u128 = q(&block["baseFeePerGas"])?.try_into().map_err(|_| RpcError::BadAnswer)?;
        if base > chain.max_base_fee_wei {
            return Err(RpcError::FeeTooHigh);
        }
        let tip: u128 = match self.raw("eth_maxPriorityFeePerGas", json!([])).await {
            Ok(v) => q(&v)?.try_into().map_err(|_| RpcError::BadAnswer)?,
            Err(_) => chain.max_tip_wei / 10,
        };
        let tip = tip.min(chain.max_tip_wei);
        Ok((base.saturating_mul(2).saturating_add(tip), tip))
    }

    /// `None` if the contract has no ERC-20 `allowance()`.
    pub async fn allowance(&self, token: Address, owner: Address, spender: Address) -> Option<U256> {
        let r = self.call(token, &abi::allowanceCall { owner, spender }.abi_encode()).await.ok()?;
        abi::allowanceCall::abi_decode_returns(&r).ok()
    }

    pub async fn estimate_gas(&self, from: Address, to: Address, value: U256, data: &Bytes) -> Result<u64, RpcError> {
        let v = self.raw("eth_estimateGas", json!([{"from": from, "to": to, "value": value, "data": data}])).await?;
        q(&v)?.try_into().map_err(|_| RpcError::BadAnswer)
    }

    pub async fn send_raw(&self, raw: &[u8]) -> Result<B256, RpcError> {
        let v = self.raw("eth_sendRawTransaction", json!([Bytes::copy_from_slice(raw)])).await?;
        v.as_str().and_then(|s| s.parse().ok()).ok_or(RpcError::BadAnswer)
    }

    pub async fn transaction(&self, h: B256) -> Result<Option<Value>, RpcError> {
        let v = self.raw("eth_getTransactionByHash", json!([h])).await?;
        Ok((!v.is_null()).then_some(v))
    }

    /// `Some(success)` once mined.
    pub async fn receipt(&self, h: B256) -> Result<Option<bool>, RpcError> {
        let v = self.raw("eth_getTransactionReceipt", json!([h])).await?;
        if v.is_null() {
            return Ok(None);
        }
        Ok(Some(q(&v["status"])? == U256::from(1)))
    }

    pub async fn wait(&self, h: B256, timeout: Duration) -> Option<bool> {
        let end = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < end {
            if let Ok(Some(ok)) = self.receipt(h).await {
                return Some(ok);
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        None
    }
}
