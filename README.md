# HaltState Rust SDK (preview)

HaltState checks an AI agent's actions against policy before they run.
It allows the action, blocks it, or holds it for a person to review.
HaltState signs each decision as a Proof Pack that can be verified offline.

[HaltState](https://haltstate.ai) · [Documentation](https://haltstate.ai/haltstate/docs/)

Every HaltState plan starts with a 14-day trial.

[Rust SDK guide](https://haltstate.ai/haltstate/docs/rust-sdk)

## Installation

Add this checkout to your application's `Cargo.toml`:

```toml
[dependencies]
haltstate = { path = "../sdk-rust" }
```

Run `cargo test` from the SDK checkout to build and test it.

## Features
- `check`, replay-safe `guard`, durable `report_guard_outcome`, `report`, `wait_for_approval`
- Full governed operation identity: agent, action, resource, risk class, policy version, and decision event
- Single-use permit tokens with client-side expiry validation
- Terminal replay detection for operations that already started or completed
- Optional replay-activation epoch for generated guard idempotency keys
- SSE approvals stream via `on_approval`
- Kill switch heartbeat via `start_kill_switch`
- Env fallbacks: `HALTSTATE_TENANT_ID`, `HALTSTATE_API_KEY`, `HALTSTATE_BASE_URL`, `HALTSTATE_TIMEOUT`, `HALTSTATE_FAIL_OPEN`

## Usage
```rust
use haltstate::{Client, Config, GuardOutcome};
use serde_json::json;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::new(Config {
        tenant_id: Some("your-tenant".to_string()),
        api_key: Some("YOUR_HALTSTATE_API_KEY".to_string()),
        idempotency_epoch: Some(
            "11111111-2222-4333-8444-555555555555".to_string(),
        ),
        ..Default::default()
    })?;

    let operator_epoch = "11111111-2222-4333-8444-555555555555";
    let destination_key = "payment-order-123";
    let guard_key = format!("hsr1:{operator_epoch}:{destination_key}");
    let report_id = "40000000-0000-4000-8000-000000000501";
    let permit = client
        .guard_with_context(
            "payment.execute",
            json!({"amount": 500, "currency": "USD"}),
            Some(guard_key.as_str()),
            None,
            Some("order/123"),
            Some("high"),
        )
        .await?;

    // Re-check immediately before starting if the permit was queued. Audit/JSON
    // serialization omits the token; persist it separately in a secret store if
    // the permit must survive a process restart.
    permit.ensure_current()?;

    match execute_payment_once(destination_key).await {
        Ok(result) => {
            client
                .report_guard_outcome(
                    &permit,
                    report_id,
                    GuardOutcome::Success,
                    Some(result),
                    None,
                )
                .await?;
        }
        Err(action_error) => {
            let message = action_error.to_string();
            client
                .report_guard_outcome(
                    &permit,
                    report_id,
                    GuardOutcome::Error,
                    None,
                    Some(message.as_str()),
                )
                .await?;
            return Err(action_error.into());
        }
    }

    Ok(())
}
```

Persist the permit, `report_id`, outcome, and exact payload before an uncertain
report retry. Retry only `report_guard_outcome`; never rerun the destination
side effect merely to obtain a receipt.

## Replay activation

`Config::idempotency_epoch` is an opt-in cutover setting. Configure it only
with the UUID distributed by the operator during the closed replay-ledger
cutover, after guarded callers and schedulers are quiesced, ingress is closed,
legacy API workers are stopped, and old work is drained or reconciled. Reopen
with no mixed workers. Once epoch-qualified work is admitted, do not roll back
to a pre-replay binary under open ingress; remain fail closed and roll forward.
With an epoch
configured, `guard(..., None, ...)` generates
`hsr1:<canonical-epoch-uuid>:<random-uuid>`. Without it, the SDK preserves the
pre-activation behavior and generates a plain random UUID.

An explicit caller key is always sent exactly as supplied; the SDK never adds
or changes its namespace. This is deliberate: silently prefixing a queued
pre-cutover retry could turn it into a new operation. Newly admitted workloads
that need a stable guard identity should construct
`hsr1:<operator-epoch>:<logical-key>` explicitly and persist that exact key for
every retry. Persist an SDK-generated key before retrying it as well.
Keep the destination's business idempotency key separate and unchanged across
the guard epoch.

```rust
let client = Client::new(Config {
    tenant_id: Some("your-tenant".to_string()),
    api_key: Some("YOUR_HALTSTATE_API_KEY".to_string()),
    idempotency_epoch: Some(
        "11111111-2222-4333-8444-555555555555".to_string(),
    ),
    ..Default::default()
})?;
```

## Build
```bash
cargo build
```

## License

[MIT](LICENSE)
