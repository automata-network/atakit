//! JSON-RPC transport with a read-only upstream surface and a separate owned-node surface.
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

#[derive(Clone)]
struct Transport {
    url: String,
    client: reqwest::Client,
    id: Arc<AtomicU64>,
}
impl Transport {
    fn new(url: &str) -> Result<Self> {
        let parsed = url::Url::parse(url).context("invalid RPC URL")?;
        if !matches!(parsed.scheme(), "http" | "https") {
            bail!("RPC URL must use HTTP or HTTPS");
        }
        Ok(Self {
            url: url.into(),
            client: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(120))
                .build()?,
            id: Arc::new(AtomicU64::new(1)),
        })
    }
    async fn request(&self, method: &str, params: Value) -> Result<Value> {
        let id = self.id.fetch_add(1, Ordering::Relaxed);
        let mut reply = self
            .client
            .post(&self.url)
            .json(&json!({"jsonrpc":"2.0", "id":id, "method":method, "params":params}))
            .send()
            .await
            .map_err(|e| {
                anyhow!(
                    "{method}: {}",
                    if e.is_timeout() {
                        "RPC request timed out"
                    } else {
                        "RPC connection failed"
                    }
                )
            })?;
        let code = reply.status();
        if !code.is_success() {
            bail!("{method}: RPC HTTP {code}");
        }
        let mut body = Vec::new();
        while let Some(chunk) = reply.chunk().await.context("read RPC response")? {
            if body.len() + chunk.len() > 64 * 1024 * 1024 {
                bail!("RPC response exceeds 64 MiB");
            }
            body.extend_from_slice(&chunk);
        }
        let value: Value = serde_json::from_slice(&body).context("invalid RPC JSON response")?;
        if value.get("id") != Some(&json!(id)) {
            bail!("{method}: RPC response id mismatch");
        }
        if let Some(error) = value.get("error") {
            bail!("{method}: RPC error {error}");
        }
        value
            .get("result")
            .cloned()
            .ok_or_else(|| anyhow!("{method}: RPC result is missing"))
    }
}

/// Only allows reads. The upstream supplied by the user never gets a write-capable handle.
#[derive(Clone)]
pub struct ReadRpc(Transport);
impl ReadRpc {
    pub fn new(url: &str) -> Result<Self> {
        Ok(Self(Transport::new(url)?))
    }
    pub async fn request(&self, method: &str, params: Value) -> Result<Value> {
        if !matches!(
            method,
            "eth_chainId"
                | "eth_blockNumber"
                | "eth_getBlockByNumber"
                | "eth_getBlockByHash"
                | "eth_getCode"
                | "eth_getStorageAt"
                | "eth_getBalance"
                | "eth_getTransactionCount"
                | "eth_getTransactionReceipt"
                | "eth_call"
                | "eth_estimateGas"
                | "eth_gasPrice"
                | "eth_maxPriorityFeePerGas"
                | "eth_accounts"
                | "web3_clientVersion"
                | "anvil_nodeInfo"
                | "anvil_metadata"
        ) {
            bail!("upstream RPC method is not read-only: {method}");
        }
        self.0.request(method, params).await
    }
    pub async fn chain_id(&self) -> Result<u64> {
        quantity(&self.request("eth_chainId", json!([])).await?)
    }
    pub async fn call(&self, to: &str, data: &str) -> Result<String> {
        string(
            self.request("eth_call", json!([{"to":to,"data":data},"latest"]))
                .await?,
        )
    }
}

/// Created only after spawning a node we own; never constructed from a user-supplied URL.
#[derive(Clone)]
pub struct LocalRpc(Transport);
impl LocalRpc {
    pub(crate) fn owned(port: u16) -> Result<Self> {
        Ok(Self(Transport::new(&format!("http://127.0.0.1:{port}"))?))
    }
    pub fn reads_url(&self) -> String {
        self.0.url.clone()
    }
    pub fn reads(&self) -> ReadRpc {
        ReadRpc(self.0.clone())
    }
    pub async fn request(&self, method: &str, params: Value) -> Result<Value> {
        self.0.request(method, params).await
    }
    pub async fn call(&self, to: &str, data: &str) -> Result<String> {
        self.reads().call(to, data).await
    }
    pub async fn receipt(&self, hash: &str) -> Result<Value> {
        for _ in 0..120 {
            let receipt = self
                .request("eth_getTransactionReceipt", json!([hash]))
                .await?;
            if !receipt.is_null() {
                if receipt["status"] != "0x1" {
                    bail!("local transaction reverted: {hash}");
                }
                return Ok(receipt);
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        bail!("local transaction receipt timeout: {hash}")
    }
    pub async fn send(&self, from: &str, to: Option<&str>, data: &str) -> Result<Value> {
        let mut tx = json!({"from":from,"data":data});
        if let Some(to) = to {
            tx["to"] = json!(to);
        }
        // Anvil can mine a reverting transaction if its implicit estimate fails.
        // Check first, then let Anvil choose the gas for the same request.
        let params = json!([tx]);
        let estimate = quantity(
            &self
                .request("eth_estimateGas", params.clone())
                .await
                .context("estimate local transaction gas")?,
        )?;
        eprintln!(
            "transaction to={} gas_estimate={estimate}",
            to.unwrap_or("contract-creation")
        );
        let hash = string(self.request("eth_sendTransaction", params).await?)?;
        let receipt = self.receipt(&hash).await?;
        let used = quantity(&receipt["gasUsed"]).context("read transaction gas used")?;
        eprintln!("transaction={hash} gas_estimate={estimate} gas_used={used}");
        Ok(receipt)
    }
}

pub fn string(value: Value) -> Result<String> {
    value
        .as_str()
        .map(str::to_owned)
        .context("RPC result must be a string")
}
pub fn quantity(value: &Value) -> Result<u64> {
    let raw = value.as_str().context("RPC quantity must be a string")?;
    u64::from_str_radix(
        raw.strip_prefix("0x")
            .context("RPC quantity missing 0x prefix")?,
        16,
    )
    .context("invalid RPC quantity")
}

#[cfg(test)]
mod gas_tests {
    use super::*;
    use axum::{extract::State, routing::post, Json, Router};
    use std::sync::Mutex;

    #[tokio::test]
    async fn calls_and_transactions_leave_gas_to_anvil() {
        async fn reply(
            State(calls): State<Arc<Mutex<Vec<Value>>>>,
            Json(request): Json<Value>,
        ) -> Json<Value> {
            calls.lock().unwrap().push(request.clone());
            let result = match request["method"].as_str().unwrap() {
                "eth_estimateGas" if request["params"][0]["data"] == "0xff" => {
                    return Json(json!({"jsonrpc":"2.0","id":request["id"],
                        "error":{"code":-32000,"message":"execution reverted"}}));
                }
                "eth_estimateGas" if request["params"][0].get("to").is_none() => {
                    json!("0x1312d00") // 20 million gas, above the former client ceiling.
                }
                "eth_estimateGas" => json!("0x186a0"),
                "eth_call" => json!("0x"),
                "eth_sendTransaction" => json!("0x1234"),
                "eth_getTransactionReceipt" => json!({"status":"0x1","gasUsed":"0x13880"}),
                _ => panic!("unexpected RPC method"),
            };
            Json(json!({"jsonrpc":"2.0","id":request["id"],"result":result}))
        }
        let calls = Arc::new(Mutex::new(Vec::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rpc = LocalRpc::owned(listener.local_addr().unwrap().port()).unwrap();
        let app = Router::new()
            .route("/", post(reply))
            .with_state(calls.clone());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        rpc.call("0x02", "0x00").await.unwrap();
        let read = calls.lock().unwrap().pop().unwrap();
        assert_eq!(read["method"], "eth_call");
        assert_eq!(
            read["params"],
            json!([{"to":"0x02","data":"0x00"}, "latest"])
        );

        for to in [Some("0x02"), None] {
            rpc.send("0x01", to, "0x00").await.unwrap();
            let requests = std::mem::take(&mut *calls.lock().unwrap());
            assert_eq!(requests.len(), 3);
            assert_eq!(requests[0]["method"], "eth_estimateGas");
            assert_eq!(requests[1]["method"], "eth_sendTransaction");
            assert_eq!(requests[2]["method"], "eth_getTransactionReceipt");
            let mut tx = json!({"from":"0x01","data":"0x00"});
            if let Some(to) = to {
                tx["to"] = json!(to);
            }
            assert_eq!(requests[0]["params"], json!([tx]));
            assert_eq!(requests[1]["params"], requests[0]["params"]);
        }

        let error = rpc.send("0x01", None, "0xff").await.unwrap_err();
        assert!(error.to_string().contains("estimate local transaction gas"));
        let requests = calls.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0]["method"], "eth_estimateGas");
        server.abort();
    }
}
