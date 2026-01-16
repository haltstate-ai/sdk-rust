# HaltState Rust SDK (preview)

Implements the HaltState SDK contract in `docs/haltstate/sdk/SDK_CONTRACT.md` using async `reqwest` + `tokio`.

## Features
- `check`, `guard`, `report`, `wait_for_approval`
- SSE approvals stream via `on_approval`
- Kill switch heartbeat via `start_kill_switch`
- Env fallbacks: `HALTSTATE_TENANT_ID`, `HALTSTATE_API_KEY`, `HALTSTATE_BASE_URL`, `HALTSTATE_TIMEOUT`, `HALTSTATE_FAIL_OPEN`

## Usage
```rust
use haltstate::{Client, Config};
use serde_json::json;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::new(Config {
        tenant_id: Some("your-tenant".to_string()),
        api_key: Some("hs_...".to_string()),
        ..Default::default()
    })?;

    let res = client
        .check("payment.execute", json!({"amount": 500, "currency": "USD"}), None)
        .await?;

    if res.allowed() {
        // execute action
        client.report(&res, "success", None, None, Some("payment.execute")).await;
    }

    Ok(())
}
```

## Build
```bash
cargo build
```
