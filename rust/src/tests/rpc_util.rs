use crate::sdk_adapter::Hash;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::error::Error;
use std::str::FromStr;

/// Fetch latest blockhash from a real Solana RPC endpoint
pub async fn get_rpc_blockhash(rpc_url: &str) -> Result<Hash, Box<dyn Error>> {
    let client = reqwest::Client::new();

    let request_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getLatestBlockhash",
        "params": []
    });

    let response = client
        .post(rpc_url)
        .header("Content-Type", "application/json")
        .json(&request_body)
        .send()
        .await?;

    let response_json: serde_json::Value = response.json().await?;

    let blockhash_str = response_json["result"]["value"]["blockhash"]
        .as_str()
        .ok_or("Failed to get blockhash from RPC response")?;

    Hash::from_str(blockhash_str).map_err(|e| e.into())
}

/// Send a base64-encoded signed wire transaction via `sendTransaction`.
/// Returns the transaction signature.
pub async fn send_raw_transaction(
    rpc_url: &str,
    base64_tx: &str,
) -> Result<String, Box<dyn Error>> {
    let client = reqwest::Client::new();

    let request_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "sendTransaction",
        "params": [base64_tx, { "encoding": "base64", "preflightCommitment": "processed" }]
    });

    let response = client
        .post(rpc_url)
        .header("Content-Type", "application/json")
        .json(&request_body)
        .send()
        .await?;

    let response_json: serde_json::Value = response.json().await?;

    if let Some(error) = response_json.get("error") {
        return Err(format!("sendTransaction RPC error: {error}").into());
    }

    response_json["result"]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| "sendTransaction response missing result".into())
}

/// Poll `getSignatureStatuses` until the transaction is confirmed or finalized,
/// or `timeout_secs` elapses. When `base64_tx` is `Some`, the transaction is
/// rebroadcast between polls so a dropped one still lands while its blockhash
/// is valid; pass `None` when the provider owns the broadcast.
pub async fn confirm_transaction(
    rpc_url: &str,
    signature: &str,
    base64_tx: Option<&str>,
    timeout_secs: u64,
) -> Result<(), Box<dyn Error>> {
    let client = reqwest::Client::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);

    while std::time::Instant::now() < deadline {
        let request_body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "getSignatureStatuses",
            "params": [[signature], { "searchTransactionHistory": true }]
        });

        let response = client
            .post(rpc_url)
            .header("Content-Type", "application/json")
            .json(&request_body)
            .send()
            .await?;

        let response_json: serde_json::Value = response.json().await?;
        let status = &response_json["result"]["value"][0];

        if !status.is_null() {
            if let Some(err) = status.get("err").filter(|v| !v.is_null()) {
                return Err(format!("Transaction failed on-chain: {err}").into());
            }

            let confirmation = status["confirmationStatus"].as_str().unwrap_or("");
            if confirmation == "confirmed" || confirmation == "finalized" {
                return Ok(());
            }
        }

        if let Some(tx) = base64_tx {
            let _ = send_raw_transaction(rpc_url, tx).await;
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }

    Err(format!("Timed out waiting for confirmation of {signature}").into())
}

/// Fetch an account's data (`None` when it does not exist) and the slot the
/// RPC read it at, via `getAccountInfo` at `confirmed`.
pub async fn get_account_info(
    rpc_url: &str,
    address: &str,
) -> Result<(Option<Vec<u8>>, u64), Box<dyn Error>> {
    let client = reqwest::Client::new();

    let request_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getAccountInfo",
        "params": [address, { "encoding": "base64", "commitment": "confirmed" }]
    });

    let response = client
        .post(rpc_url)
        .header("Content-Type", "application/json")
        .json(&request_body)
        .send()
        .await?;

    let response_json: serde_json::Value = response.json().await?;

    if let Some(error) = response_json.get("error") {
        return Err(format!("getAccountInfo RPC error: {error}").into());
    }

    let result = &response_json["result"];
    let slot = result["context"]["slot"]
        .as_u64()
        .ok_or("getAccountInfo response missing slot")?;
    let value = &result["value"];
    if value.is_null() {
        return Ok((None, slot));
    }
    let data = value["data"][0]
        .as_str()
        .ok_or("getAccountInfo response missing data")?;
    Ok((Some(STANDARD.decode(data)?), slot))
}

/// Fetch an account's owner and data (`None` when it does not exist) via
/// `getAccountInfo` at `confirmed`.
pub async fn get_account_owner_and_data(
    rpc_url: &str,
    address: &str,
) -> Result<Option<(String, Vec<u8>)>, Box<dyn Error>> {
    let request_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getAccountInfo",
        "params": [address, { "encoding": "base64", "commitment": "confirmed" }]
    });

    let response_json: serde_json::Value = reqwest::Client::new()
        .post(rpc_url)
        .json(&request_body)
        .send()
        .await?
        .json()
        .await?;

    if let Some(error) = response_json.get("error") {
        return Err(format!("getAccountInfo RPC error: {error}").into());
    }

    let value = &response_json["result"]["value"];
    if value.is_null() {
        return Ok(None);
    }
    let owner = value["owner"]
        .as_str()
        .ok_or("getAccountInfo response missing owner")?;
    let data = value["data"][0]
        .as_str()
        .ok_or("getAccountInfo response missing data")?;
    Ok(Some((owner.to_string(), STANDARD.decode(data)?)))
}
