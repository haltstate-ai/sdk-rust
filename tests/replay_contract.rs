use haltstate::{
    CheckResult, Client, Config, Decision, EvidenceCheckResult, EvidenceContext, EvidencePermit,
    GuardOutcome, GuardReceipt, HaltStateError, Permit,
};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

struct MockResponse {
    status: u16,
    body: &'static str,
}

fn spawn_server(
    responses: Vec<MockResponse>,
) -> (String, mpsc::Receiver<Value>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
    let address = listener.local_addr().expect("mock server address");
    let (request_tx, request_rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        for response in responses {
            let (mut stream, _) = listener.accept().expect("accept request");
            let request = read_request(&mut stream);
            let body = request
                .split_once("\r\n\r\n")
                .map(|(_, body)| body)
                .unwrap_or("");
            let captured = if body.is_empty() {
                Value::Null
            } else {
                serde_json::from_str(body).expect("JSON request body")
            };
            request_tx.send(captured).expect("capture request");
            let reason = match response.status {
                200 => "OK",
                401 => "Unauthorized",
                429 => "Too Many Requests",
                409 => "Conflict",
                500 => "Internal Server Error",
                other => panic!("unsupported mock status {other}"),
            };
            let wire_response = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                response.status,
                reason,
                response.body.len(),
                response.body,
            );
            stream
                .write_all(wire_response.as_bytes())
                .expect("write mock response");
        }
    });
    (format!("http://{address}"), request_rx, handle)
}

fn read_request(stream: &mut TcpStream) -> String {
    let mut request = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let read = stream.read(&mut chunk).expect("read request");
        if read == 0 {
            break;
        }
        request.extend_from_slice(&chunk[..read]);
        if let Some(header_end) = request.windows(4).position(|window| window == b"\r\n\r\n") {
            let body_start = header_end + 4;
            let headers = String::from_utf8_lossy(&request[..header_end]);
            let content_length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().expect("content length"))
                })
                .unwrap_or(0);
            if request.len() >= body_start + content_length {
                break;
            }
        }
    }
    String::from_utf8(request).expect("UTF-8 request")
}

fn client(base_url: String, retry_count: u32, fail_open: bool) -> Client {
    Client::new(Config {
        tenant_id: Some("tenant-1".to_string()),
        api_key: Some("test-api-key".to_string()),
        base_url: Some(base_url),
        timeout: Some(Duration::from_secs(2)),
        fail_open: Some(fail_open),
        retry_count: Some(retry_count),
        agent_id: Some("refund-agent".to_string()),
        ..Default::default()
    })
    .expect("client")
}

fn client_with_epoch(base_url: String, idempotency_epoch: &str) -> Client {
    Client::new(Config {
        tenant_id: Some("tenant-1".to_string()),
        api_key: Some("test-api-key".to_string()),
        base_url: Some(base_url),
        timeout: Some(Duration::from_secs(2)),
        retry_count: Some(0),
        agent_id: Some("refund-agent".to_string()),
        idempotency_epoch: Some(idempotency_epoch.to_string()),
        ..Default::default()
    })
    .expect("client")
}

#[tokio::test]
async fn evidence_helpers_keep_context_across_check_guard_and_outcome_wire_calls() {
    let (base_url, requests, server) = spawn_server(vec![
        MockResponse { status: 200, body: r#"{"decision":"ALLOW","reason":"ok","latency_ms":1,"evidence_id":"sentinel_action:one"}"# },
        MockResponse { status: 200, body: r#"{"status":"allowed","approval_id":"","operation_id":"10000000-0000-4000-8000-000000000001","policy_version":"v1","decision_event_id":"20000000-0000-4000-8000-000000000001","resource":"refund/1","risk_class":"high","permit_token":"token","permit_expires_at":"2099-07-28T10:15:00Z","evidence_id":"sentinel_action:guard-one"}"# },
        MockResponse { status: 200, body: r#"{"state":"available","attachment_id":"a-1"}"# },
        MockResponse { status: 200, body: r#"{"received":true,"duplicate":false,"start_event_id":"30000000-0000-4000-8000-000000000001","start_hash":"hash"}"# },
        MockResponse { status: 200, body: r#"{"received":true,"duplicate":false,"receipt_event_id":"30000000-0000-4000-8000-000000000001","receipt_hash":"hash"}"# },
    ]);
    let client = client(base_url, 0, false);
    let context = EvidenceContext { correlation_id: "corr-1".into(), conversation_id: None, message_id: None, customer_reference: None, request_id: None };
    let checked = client.check_with_evidence("refund.create", json!({"amount": 5}), Some("refund-agent"), context.clone()).await.unwrap();
    assert_eq!(checked.action, "refund.create");
    let guarded = client.guard_with_evidence("refund.create", json!({"amount": 5}), Some("refund-1"), Some("refund-agent"), Some("refund/1"), Some("high"), context).await.unwrap();
    assert_eq!(guarded.evidence_id.as_deref(), Some("sentinel_action:guard-one"));
    assert_eq!(client.attach_evidence_for_guard(&guarded, "a-1", b"body", "input").await.state, "available");
    client.start_evidence_guard_action(&guarded, "40000000-0000-4000-8000-000000000002").await.unwrap();
    client.report_evidence_guard_outcome(&guarded, "40000000-0000-4000-8000-000000000001", GuardOutcome::Success, None, None).await.unwrap();
    let check = requests.recv_timeout(Duration::from_secs(1)).unwrap();
    let guard = requests.recv_timeout(Duration::from_secs(1)).unwrap();
    let attachment = requests.recv_timeout(Duration::from_secs(1)).unwrap();
    let start = requests.recv_timeout(Duration::from_secs(1)).unwrap();
    let report = requests.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!(check["evidence_context"]["correlation_id"], "corr-1");
    assert_eq!(check["params"]["amount"], 5);
    assert_eq!(guard["evidence_context"]["correlation_id"], "corr-1");
    assert_eq!(report["evidence_context"]["correlation_id"], "corr-1");
    assert_eq!(start["evidence_context"]["correlation_id"], "corr-1");
    assert_eq!(attachment["evidence_id"], "sentinel_action:guard-one");
    server.join().unwrap();
}

#[tokio::test]
async fn report_with_evidence_prefers_checked_agent_then_explicit_override() {
    let (base_url, requests, server) = spawn_server(vec![
        MockResponse { status: 200, body: r#"{"decision":"ALLOW","reason":"ok","latency_ms":1}"# },
        MockResponse { status: 200, body: r#"{}"# },
        MockResponse { status: 200, body: r#"{}"# },
        MockResponse { status: 200, body: r#"{}"# },
    ]);
    let client = Client::new(Config {
        tenant_id: Some("tenant-1".to_string()), api_key: Some("test-api-key".to_string()),
        base_url: Some(base_url), timeout: Some(Duration::from_secs(2)), retry_count: Some(0),
        agent_id: Some("configured-agent".to_string()), ..Default::default()
    }).expect("client");
    let checked = client.check_with_evidence(
        "refund.create", json!({"amount": 5}), Some("checked-agent"),
        EvidenceContext { correlation_id: "corr-1".into(), conversation_id: None, message_id: None, customer_reference: None, request_id: None },
    ).await.expect("checked");
    client.report_with_evidence(&checked, "success", None, None).await;
    client.report_with_evidence(&checked, "success", None, Some("override-agent")).await;
    let mut no_stored_agent = checked.clone();
    no_stored_agent.agent_id.clear();
    client.report_with_evidence(&no_stored_agent, "success", None, None).await;
    let _check = requests.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!(requests.recv_timeout(Duration::from_secs(1)).unwrap()["agent_id"], "checked-agent");
    assert_eq!(requests.recv_timeout(Duration::from_secs(1)).unwrap()["agent_id"], "override-agent");
    assert_eq!(requests.recv_timeout(Duration::from_secs(1)).unwrap()["agent_id"], "configured-agent");
    server.join().unwrap();
}

fn governed_permit() -> Permit {
    Permit {
        approval_id: "30000000-0000-4000-8000-000000000001".to_string(),
        action: "refund.issue".to_string(),
        idempotency_key: "refund-42".to_string(),
        approved_at: Some("2026-07-28T10:00:00Z".to_string()),
        approver: Some("operator@example.com".to_string()),
        agent_id: Some("refund-agent".to_string()),
        operation_id: Some("10000000-0000-4000-8000-000000000001".to_string()),
        policy_id: Some("refund-policy".to_string()),
        policy_version: Some("policy-set-v1".to_string()),
        decision_event_id: Some("20000000-0000-4000-8000-000000000001".to_string()),
        resource: Some("refund/42".to_string()),
        risk_class: Some("high".to_string()),
        permit_token: Some("secret-permit-token".to_string()),
        permit_expires_at: Some("2099-07-28T10:15:00Z".to_string()),
        governance_active: true,
    }
}

#[test]
fn legacy_public_evidence_struct_literals_remain_source_compatible() {
    let context = EvidenceContext {
        correlation_id: "corr-legacy".into(),
        conversation_id: None,
        message_id: None,
        customer_reference: None,
        request_id: None,
    };
    let checked = EvidenceCheckResult {
        check: CheckResult {
            decision: Decision::Allow,
            reason: "ok".into(),
            policy_id: None,
            latency_ms: 0,
            request_id: "request-legacy".into(),
            approval_id: None,
        },
        context: context.clone(),
        evidence_id: None,
        action: "legacy.action".into(),
        agent_id: "legacy-agent".into(),
    };
    let guarded = EvidencePermit {
        permit: governed_permit(),
        context,
        evidence_id: None,
    };
    let receipt = GuardReceipt {
        received: true,
        receipt_event_id: "30000000-0000-4000-8000-000000000001".into(),
        receipt_hash: "hash".into(),
        duplicate: false,
    };
    assert_eq!(checked.action, "legacy.action");
    assert_eq!(guarded.permit.action, "refund.issue");
    assert!(receipt.received);
}

#[test]
fn client_rejects_non_uuid_idempotency_epoch() {
    let error = Client::new(Config {
        tenant_id: Some("tenant-1".to_string()),
        api_key: Some("test-api-key".to_string()),
        base_url: Some("http://127.0.0.1:1".to_string()),
        idempotency_epoch: Some("not-an-epoch".to_string()),
        ..Default::default()
    })
    .err()
    .expect("invalid epoch");

    assert!(
        error.to_string().contains("idempotency_epoch"),
        "unexpected error: {error}"
    );
}

#[test]
fn invalid_header_credentials_return_an_error_instead_of_panicking() {
    let result = std::panic::catch_unwind(|| {
        Client::new(Config {
            tenant_id: Some("tenant-1\nspoofed".to_string()),
            api_key: Some("test-api-key".to_string()),
            base_url: Some("http://127.0.0.1:1".to_string()),
            ..Default::default()
        })
    });
    assert!(result.is_ok(), "malformed credentials must not panic");
    assert!(result.expect("constructor result").is_err());
}

#[tokio::test]
async fn check_fail_open_applies_only_to_transport_errors() {
    for (status, body) in [
        (401, r#"{"detail":"unauthorized"}"#),
        (429, r#"{"detail":"busy"}"#),
        (409, r#"{"detail":"conflict"}"#),
        (200, "{"),
    ] {
        let (base_url, _requests, server) = spawn_server(vec![MockResponse {
            status,
            body,
        }]);
        client(base_url, 0, true)
            .check("refund.issue", json!({"amount": 42}), None)
            .await
            .expect_err("protocol and authentication failures must stay errors");
        server.join().expect("mock server");
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("reserve port");
    let address = listener.local_addr().expect("reserved address");
    drop(listener);
    let allowed = client(format!("http://{address}"), 0, true)
        .check("refund.issue", json!({"amount": 42}), None)
        .await
        .expect("transport-only fail-open");
    assert!(allowed.allowed());
    assert_eq!(allowed.reason, "fail_open");
}

#[tokio::test]
async fn wait_for_approval_fail_open_returns_non_connection_errors_immediately() {
    for (status, body, expected) in [
        (401, r#"{"detail":"unauthorized"}"#, "auth"),
        (429, r#"{"detail":"busy"}"#, "rate"),
        (500, r#"{"detail":"failed"}"#, "protocol"),
        (200, "{", "malformed"),
    ] {
        let (base_url, requests, server) = spawn_server(vec![MockResponse {
            status,
            body,
        }]);
        let error = client(base_url, 0, true)
            .wait_for_approval(
                "30000000-0000-4000-8000-000000000501",
                Duration::from_millis(20),
                Duration::from_millis(1),
                Duration::from_millis(1),
            )
            .await
            .expect_err("non-connection polling failure must return immediately");

        match expected {
            "auth" => assert!(matches!(error, HaltStateError::Auth(_))),
            "rate" => assert!(matches!(error, HaltStateError::RateLimit(_))),
            "protocol" => {
                assert!(matches!(error, HaltStateError::UnexpectedResponse(_)))
            }
            "malformed" => {
                assert!(matches!(error, HaltStateError::Serialization(_)))
            }
            _ => unreachable!(),
        }
        assert_eq!(
            requests.recv().expect("captured approval request"),
            Value::Null
        );
        assert!(
            requests.try_recv().is_err(),
            "polling must not issue a second request"
        );
        server.join().expect("mock server");
    }
}

#[tokio::test]
async fn wait_for_approval_fail_open_retries_connection_then_succeeds() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
    let address = listener.local_addr().expect("mock server address");
    let server = thread::spawn(move || {
        let (mut first, _) = listener.accept().expect("accept first request");
        let _ = read_request(&mut first);
        drop(first);

        let (mut second, _) = listener.accept().expect("accept second request");
        let _ = read_request(&mut second);
        let body = r#"{
            "status":"approved",
            "approver":"operator@example.test",
            "reason":"approved",
            "agent_id":"refund-agent",
            "action":"refund.issue",
            "decided_at":"2026-07-29T00:00:00Z"
        }"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body,
        );
        second
            .write_all(response.as_bytes())
            .expect("write approval response");
    });

    let decision = client(format!("http://{address}"), 0, true)
        .wait_for_approval(
            "30000000-0000-4000-8000-000000000501",
            Duration::from_secs(1),
            Duration::from_millis(1),
            Duration::from_millis(1),
        )
        .await
        .expect("connection-only polling failure may be retried");
    assert_eq!(decision.status, haltstate::ApprovalStatus::Approved);
    server.join().expect("mock server");
}

#[tokio::test]
async fn blank_optional_guard_inputs_fail_before_network_mutation() {
    let client = client("http://127.0.0.1:1".to_string(), 0, false);
    for (agent_id, resource, risk_class) in [
        (Some(" "), None, None),
        (None, Some("\t"), None),
        (None, None, Some("\n")),
    ] {
        client
            .guard_with_context(
                "refund.issue",
                json!({"amount": 42}),
                Some("refund-42"),
                agent_id,
                resource,
                risk_class,
            )
            .await
            .expect_err("blank optional guard identity");
    }
}

#[tokio::test]
async fn guard_generates_epoch_qualified_key_when_key_is_omitted() {
    let configured_epoch = "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE";
    let canonical_epoch = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    let (base_url, requests, server) = spawn_server(vec![MockResponse {
        status: 200,
        body: r#"{"status":"governance_inactive"}"#,
    }]);

    let error = client_with_epoch(base_url, configured_epoch)
        .guard("refund.issue", json!({"amount": 42}), None, None)
        .await
        .expect_err("inactive governance must fail closed");
    assert!(matches!(error, HaltStateError::ActionDenied { .. }));

    let request = requests
        .recv_timeout(Duration::from_secs(1))
        .expect("guard request");
    let key = request["idempotency_key"]
        .as_str()
        .expect("generated idempotency key");
    let prefix = format!("hsr1:{canonical_epoch}:");
    let generated_uuid = key
        .strip_prefix(&prefix)
        .expect("epoch-qualified key");
    assert_eq!(
        uuid::Uuid::parse_str(generated_uuid)
            .expect("generated UUID")
            .to_string(),
        generated_uuid
    );

    server.join().expect("mock server");
}

#[tokio::test]
async fn guard_leaves_explicit_key_unchanged_when_epoch_is_configured() {
    let (base_url, requests, server) = spawn_server(vec![MockResponse {
        status: 200,
        body: r#"{"status":"governance_inactive"}"#,
    }]);
    let caller_key = " caller/key:42 ";

    let error = client_with_epoch(base_url, "11111111-2222-4333-8444-555555555555")
        .guard(
            "refund.issue",
            json!({"amount": 42}),
            Some(caller_key),
            None,
        )
        .await
        .expect_err("inactive governance must fail closed");
    assert!(matches!(error, HaltStateError::ActionDenied { .. }));

    let request = requests
        .recv_timeout(Duration::from_secs(1))
        .expect("guard request");
    assert_eq!(request["idempotency_key"].as_str(), Some(caller_key));
    server.join().expect("mock server");
}

#[tokio::test]
async fn guard_preserves_preactivation_generated_key_without_epoch() {
    let (base_url, requests, server) = spawn_server(vec![MockResponse {
        status: 200,
        body: r#"{"status":"governance_inactive"}"#,
    }]);

    let error = client(base_url, 0, false)
        .guard("refund.issue", json!({"amount": 42}), None, None)
        .await
        .expect_err("inactive governance must fail closed");
    assert!(matches!(error, HaltStateError::ActionDenied { .. }));

    let request = requests
        .recv_timeout(Duration::from_secs(1))
        .expect("guard request");
    let key = request["idempotency_key"]
        .as_str()
        .expect("generated idempotency key");
    assert!(!key.starts_with("hsr1:"));
    assert_eq!(
        uuid::Uuid::parse_str(key)
            .expect("legacy generated UUID")
            .to_string(),
        key
    );
    server.join().expect("mock server");
}

#[tokio::test]
async fn guard_retains_governed_identity_and_never_audits_the_token() {
    let (base_url, requests, server) = spawn_server(vec![MockResponse {
        status: 200,
        body: r#"{
            "status":"approved",
            "approval_id":"30000000-0000-4000-8000-000000000001",
            "approved_at":"2026-07-28T10:00:00Z",
            "approver":"operator@example.com",
            "operation_id":"10000000-0000-4000-8000-000000000001",
            "policy_id":"refund-policy",
            "policy_version":"policy-set-v1",
            "decision_event_id":"20000000-0000-4000-8000-000000000001",
            "resource":"refund/42",
            "risk_class":"high",
            "permit_token":"secret-permit-token",
            "permit_expires_at":"2099-07-28T10:15:00Z"
        }"#,
    }]);

    let permit = client(base_url, 0, false)
        .guard_with_context(
            "refund.issue",
            json!({"amount": 42}),
            Some("refund-42"),
            None,
            Some("refund/42"),
            Some("high"),
        )
        .await
        .expect("governed permit");

    assert_eq!(permit.agent_id.as_deref(), Some("refund-agent"));
    assert_eq!(permit.operation_id.as_deref(), Some("10000000-0000-4000-8000-000000000001"));
    assert_eq!(permit.resource.as_deref(), Some("refund/42"));
    assert_eq!(permit.risk_class.as_deref(), Some("high"));
    assert_eq!(permit.permit_token.as_deref(), Some("secret-permit-token"));
    permit.ensure_current().expect("current permit");

    let audit = permit.to_audit_value();
    assert!(audit.get("permit_token").is_none());
    assert!(!format!("{permit:?}").contains("secret-permit-token"));
    assert!(!serde_json::to_string(&permit)
        .expect("serialize permit")
        .contains("secret-permit-token"));

    let request = requests
        .recv_timeout(Duration::from_secs(1))
        .expect("guard request");
    assert_eq!(request["idempotency_key"], "refund-42");
    assert_eq!(request["agent_id"], "refund-agent");
    assert_eq!(request["resource"], "refund/42");
    assert_eq!(request["risk_class"], "high");
    server.join().expect("mock server");
}

#[tokio::test]
async fn governed_whitespace_identity_round_trips_exactly_to_outcome_report() {
    let (base_url, requests, server) = spawn_server(vec![
        MockResponse {
            status: 200,
            body: r#"{
                "status":"allowed",
                "operation_id":"10000000-0000-4000-8000-000000000001",
                "policy_version":"policy-set-v1",
                "decision_event_id":"20000000-0000-4000-8000-000000000001",
                "resource":" refund/42 ",
                "risk_class":" high ",
                "permit_token":"secret-permit-token",
                "permit_expires_at":"2099-07-28T10:15:00Z"
            }"#,
        },
        MockResponse {
            status: 200,
            body: r#"{
                "received":true,
                "receipt_event_id":"00000000-0000-4000-8000-000000000502",
                "receipt_hash":"sha256:receipt",
                "duplicate":false
            }"#,
        },
    ]);
    let client = client(base_url, 0, false);
    let permit = client
        .guard_with_context(
            "refund.issue",
            json!({"amount": 42}),
            Some("refund-42"),
            None,
            Some("refund/42"),
            Some("high"),
        )
        .await
        .expect("governed permit");

    assert_eq!(permit.resource.as_deref(), Some(" refund/42 "));
    assert_eq!(permit.risk_class.as_deref(), Some(" high "));
    client
        .report_guard_outcome(
            &permit,
            "40000000-0000-4000-8000-000000000001",
            GuardOutcome::Success,
            None,
            None,
        )
        .await
        .expect("durable receipt");

    let _guard_request = requests
        .recv_timeout(Duration::from_secs(1))
        .expect("guard request");
    let report_request = requests
        .recv_timeout(Duration::from_secs(1))
        .expect("outcome request");
    assert_eq!(report_request["resource"], " refund/42 ");
    assert_eq!(report_request["risk_class"], " high ");
    server.join().expect("mock server");
}

#[tokio::test]
async fn guard_fails_closed_for_terminal_replay_and_missing_authority() {
    for status in ["already_started", "completed"] {
        let body = format!(
            r#"{{"status":"{status}","operation_id":"10000000-0000-4000-8000-000000000001","outcome":"success"}}"#
        );
        let leaked: &'static str = Box::leak(body.into_boxed_str());
        let (base_url, _requests, server) = spawn_server(vec![MockResponse {
            status: 200,
            body: leaked,
        }]);
        let error = client(base_url, 0, true)
            .guard(
                "refund.issue",
                json!({"amount": 42}),
                Some("refund-42"),
                None,
            )
            .await
            .expect_err("terminal replay must not execute");
        assert!(matches!(
            error,
            HaltStateError::ActionAlreadyStarted {
                status: ref actual,
                ..
            } if actual == status
        ));
        server.join().expect("mock server");
    }

    let (base_url, _requests, server) = spawn_server(vec![MockResponse {
        status: 200,
        body: r#"{
            "status":"allowed",
            "operation_id":"10000000-0000-4000-8000-000000000001",
            "policy_version":"policy-set-v1",
            "decision_event_id":"20000000-0000-4000-8000-000000000001",
            "resource":"refund/42",
            "risk_class":"high",
            "permit_expires_at":"2099-07-28T10:15:00Z"
        }"#,
    }]);
    let error = client(base_url, 0, true)
        .guard(
            "refund.issue",
            json!({"amount": 42}),
            Some("refund-42"),
            None,
        )
        .await
        .expect_err("missing permit token must fail closed");
    assert!(matches!(
        error,
        HaltStateError::InvalidPermit { ref reason }
            if reason.contains("permit_token")
    ));
    server.join().expect("mock server");
}

#[tokio::test]
async fn expired_permit_does_not_authorize_action_start() {
    let (base_url, _requests, server) = spawn_server(vec![MockResponse {
        status: 200,
        body: r#"{
            "status":"allowed",
            "operation_id":"10000000-0000-4000-8000-000000000001",
            "policy_version":"policy-set-v1",
            "decision_event_id":"20000000-0000-4000-8000-000000000001",
            "resource":"refund/42",
            "risk_class":"high",
            "permit_token":"secret-permit-token",
            "permit_expires_at":"2000-01-01T00:00:00Z"
        }"#,
    }]);

    let error = client(base_url, 0, false)
        .guard(
            "refund.issue",
            json!({"amount": 42}),
            Some("refund-42"),
            None,
        )
        .await
        .expect_err("expired permit");
    assert!(matches!(
        error,
        HaltStateError::ActionExpired {
            ref idempotency_key
        } if idempotency_key == "refund-42"
    ));
    server.join().expect("mock server");
}

#[tokio::test]
async fn outcome_report_reuses_identity_and_accepts_exact_duplicate_receipt() {
    let (base_url, requests, server) = spawn_server(vec![
        MockResponse {
            status: 500,
            body: r#"{"detail":"temporary"}"#,
        },
        MockResponse {
            status: 200,
            body: r#"{
                "received":true,
                "receipt_event_id":"00000000-0000-4000-8000-000000000502",
                "receipt_hash":"sha256:receipt",
                "duplicate":false
            }"#,
        },
        MockResponse {
            status: 200,
            body: r#"{
                "received":true,
                "receipt_event_id":"00000000-0000-4000-8000-000000000502",
                "receipt_hash":"sha256:receipt",
                "duplicate":true
            }"#,
        },
    ]);

    let client = client(base_url, 1, false);
    let permit = governed_permit();
    let receipt = client
        .report_guard_outcome(
            &permit,
            "40000000-0000-4000-8000-000000000001",
            GuardOutcome::Success,
            Some(json!({"refund_id": "refund-42"})),
            None,
        )
        .await
        .expect("durable receipt");

    assert!(receipt.received);
    assert_eq!(
        receipt.receipt_event_id,
        "00000000-0000-4000-8000-000000000502"
    );
    assert!(!receipt.duplicate);

    let duplicate = client
        .report_guard_outcome(
            &permit,
            "40000000-0000-4000-8000-000000000001",
            GuardOutcome::Success,
            Some(json!({"refund_id": "refund-42"})),
            None,
        )
        .await
        .expect("duplicate durable receipt");
    assert!(duplicate.duplicate);
    assert_eq!(duplicate.receipt_event_id, receipt.receipt_event_id);
    assert_eq!(duplicate.receipt_hash, receipt.receipt_hash);

    let first = requests
        .recv_timeout(Duration::from_secs(1))
        .expect("first report request");
    let retry = requests
        .recv_timeout(Duration::from_secs(1))
        .expect("retried report request");
    let duplicate_request = requests
        .recv_timeout(Duration::from_secs(1))
        .expect("duplicate report request");
    assert_eq!(first, retry);
    assert_eq!(retry, duplicate_request);
    assert_eq!(first["report_id"], "40000000-0000-4000-8000-000000000001");
    assert_eq!(first["idempotency_key"], "refund-42");
    assert_eq!(first["agent_id"], "refund-agent");
    assert_eq!(first["resource"], "refund/42");
    assert_eq!(first["risk_class"], "high");
    assert_eq!(first["permit_token"], "secret-permit-token");
    server.join().expect("mock server");
}

#[tokio::test]
async fn outcome_report_retries_then_rejects_receipt_without_duplicate_flag() {
    let malformed = r#"{
        "received":true,
        "receipt_event_id":"00000000-0000-4000-8000-000000000502",
        "receipt_hash":"sha256:receipt"
    }"#;
    let (base_url, requests, server) = spawn_server(vec![
        MockResponse {
            status: 200,
            body: malformed,
        },
        MockResponse {
            status: 200,
            body: malformed,
        },
    ]);

    let error = client(base_url, 1, false)
        .report_guard_outcome(
            &governed_permit(),
            "40000000-0000-4000-8000-000000000002",
            GuardOutcome::Success,
            None,
            None,
        )
        .await
        .expect_err("missing duplicate flag must not produce a receipt");

    assert!(matches!(error, HaltStateError::OutcomeReport { .. }));
    let first = requests
        .recv_timeout(Duration::from_secs(1))
        .expect("first report request");
    let retry = requests
        .recv_timeout(Duration::from_secs(1))
        .expect("malformed receipt retry");
    assert_eq!(first, retry);
    server.join().expect("mock server");
}

#[tokio::test]
async fn outcome_report_retries_then_rejects_non_uuid_receipt_event_id() {
    let malformed = r#"{
        "received":true,
        "receipt_event_id":"not-a-uuid",
        "receipt_hash":"sha256:receipt",
        "duplicate":false
    }"#;
    let (base_url, requests, server) = spawn_server(vec![
        MockResponse {
            status: 200,
            body: malformed,
        },
        MockResponse {
            status: 200,
            body: malformed,
        },
    ]);

    let error = client(base_url, 1, false)
        .report_guard_outcome(
            &governed_permit(),
            "40000000-0000-4000-8000-000000000003",
            GuardOutcome::Success,
            None,
            None,
        )
        .await
        .expect_err("non-UUID receipt event must not produce a receipt");

    assert!(matches!(error, HaltStateError::OutcomeReport { .. }));
    let first = requests
        .recv_timeout(Duration::from_secs(1))
        .expect("first report request");
    let retry = requests
        .recv_timeout(Duration::from_secs(1))
        .expect("malformed receipt retry");
    assert_eq!(first, retry);
    server.join().expect("mock server");
}

#[tokio::test]
async fn outcome_report_rejection_is_surfaced_without_leaking_the_token() {
    let (base_url, _requests, server) = spawn_server(vec![MockResponse {
        status: 409,
        body: r#"{"detail":"permit token does not match operation"}"#,
    }]);

    let error = client(base_url, 0, false)
        .report_guard_outcome(
            &governed_permit(),
            "40000000-0000-4000-8000-000000000001",
            GuardOutcome::Error,
            None,
            Some("destination rejected request"),
        )
        .await
        .expect_err("rejected report must surface");
    assert!(matches!(
        &error,
        HaltStateError::OutcomeReport {
            idempotency_key,
            report_id,
            ..
        } if idempotency_key == "refund-42" && report_id == "40000000-0000-4000-8000-000000000001"
    ));
    assert!(!error.to_string().contains("secret-permit-token"));
    server.join().expect("mock server");
}
