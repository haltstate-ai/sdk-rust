use base64::Engine;
use haltstate::{
    Client, Config, EvidenceContext, ExtendedEvidenceContext, ExternalReference, GuardOutcome,
    Observation, ObservationContext, ObservationReceipt,
};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

fn read_request(stream: &mut TcpStream) -> Value {
    let mut request = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let n = stream.read(&mut chunk).unwrap();
        if n == 0 {
            break;
        }
        request.extend_from_slice(&chunk[..n]);
        if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&request[..end]);
            let len = headers
                .lines()
                .find_map(|line| {
                    let (n, v) = line.split_once(':')?;
                    n.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if request.len() >= end + 4 + len {
                break;
            }
        }
    }
    let body = String::from_utf8(request)
        .unwrap()
        .split_once("\r\n\r\n")
        .unwrap()
        .1
        .to_string();
    serde_json::from_str(&body).unwrap()
}

fn server(
    responses: Vec<(u16, &'static str)>,
) -> (String, mpsc::Receiver<Value>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        for (status, body) in responses {
            let (mut stream, _) = listener.accept().unwrap();
            tx.send(read_request(&mut stream)).unwrap();
            let reason = if status == 200 {
                "OK"
            } else {
                "Service Unavailable"
            };
            write!(stream,"HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
        }
    });
    (format!("http://{addr}"), rx, handle)
}

fn client(base_url: String, retries: u32) -> Client {
    Client::new(Config {
        tenant_id: Some("tenant".into()),
        api_key: Some("key".into()),
        base_url: Some(base_url),
        timeout: Some(Duration::from_secs(2)),
        retry_count: Some(retries),
        agent_id: Some("default".into()),
        ..Default::default()
    })
    .unwrap()
}

#[tokio::test]
async fn record_observation_retries_the_same_stable_envelope() {
    let receipt = r#"{"evidence_id":"observation:1","activity_id":"activity-1","record_state":"recorded","content_state":"available","governance_state":"not_evaluated","duplicate":false}"#;
    let (base, requests, handle) = server(vec![(503, r#"{"detail":"later"}"#), (200, receipt)]);
    let client = client(base, 1);
    let receipt: ObservationReceipt = client
        .record_observation(Observation {
            agent_id: "signal-x".into(),
            event_id: "message-7:input".into(),
            action: "x.post.create".into(),
            direction: "input".into(),
            occurred_at: None,
            evidence_context: ObservationContext {
                activity_id: Some("activity-1".into()),
                message_id: Some("message-7".into()),
                operation_id: Some("operation-1".into()),
                ..Default::default()
            },
            external_references: vec![ExternalReference {
                kind: "url".into(),
                value: "https://example.test/post/7".into(),
            }],
            content: Some(br#"{"content":"public text"}"#.to_vec()),
        })
        .await
        .unwrap();
    assert_eq!(receipt.governance_state, "not_evaluated");
    let first = requests.recv_timeout(Duration::from_secs(1)).unwrap();
    let second = requests.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!(first, second);
    assert!(first.get("tenant_id").is_none());
    assert!(first.get("decision").is_none());
    assert_eq!(first["evidence_context"]["activity_id"], "activity-1");
    assert_eq!(first["evidence_context"]["operation_id"], "operation-1");
    handle.join().unwrap();
}

#[tokio::test]
async fn evidence_check_captures_only_safe_public_input() {
    let (base, requests, handle) = server(vec![
        (
            200,
            r#"{"decision":"ALLOW","reason":"ok","latency_ms":1,"evidence_id":"sentinel_action:one"}"#,
        ),
        (200, r#"{"state":"available"}"#),
        (200, r#"{"evidence_id":"sentinel_report:one"}"#),
        (200, r#"{"state":"available"}"#),
    ]);
    let client = client(base, 0);
    let checked = client
        .check_with_evidence_capture(
            "x.post.create",
            json!({"title":"Hello","content":"Public","api_key":"SECRET","prompt":"PRIVATE"}),
            Some("signal-x"),
            ExtendedEvidenceContext {
                context: EvidenceContext {
                    correlation_id: "corr-1".into(),
                    conversation_id: None,
                    message_id: None,
                    customer_reference: None,
                    request_id: None,
                },
                activity_id: Some("activity-1".into()),
                operation_id: Some("operation-1".into()),
            },
        )
        .await
        .unwrap();
    assert_eq!(checked.input_capture.as_ref().unwrap().state, "available");
    let _check = requests.recv_timeout(Duration::from_secs(1)).unwrap();
    let attachment = requests.recv_timeout(Duration::from_secs(1)).unwrap();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(attachment["content_base64"].as_str().unwrap())
        .unwrap();
    let captured: Value = serde_json::from_slice(&decoded).unwrap();
    assert_eq!(captured, json!({"content":"Public","title":"Hello"}));
    let output_capture = client
        .report_with_evidence_capture(&checked, "success", Some(json!({"post_id":"post-7"})), None)
        .await
        .unwrap();
    assert_eq!(output_capture.state, "available");
    let _report = requests.recv_timeout(Duration::from_secs(1)).unwrap();
    let output_attachment = requests.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!(output_attachment["evidence_id"], "sentinel_report:one");
    handle.join().unwrap();
}

#[tokio::test]
async fn capture_failure_does_not_repeat_the_business_check() {
    let (base, requests, handle) = server(vec![
        (
            200,
            r#"{"decision":"ALLOW","reason":"ok","latency_ms":1,"evidence_id":"sentinel_action:one"}"#,
        ),
        (503, r#"{"detail":"unavailable"}"#),
    ]);
    let client = client(base, 0);
    let checked = client
        .check_with_evidence_capture(
            "x.post.create",
            json!({"content":"Public"}),
            Some("signal-x"),
            ExtendedEvidenceContext {
                context: EvidenceContext {
                    correlation_id: "corr-1".into(),
                    conversation_id: None,
                    message_id: None,
                    customer_reference: None,
                    request_id: None,
                },
                activity_id: None,
                operation_id: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(checked.capture_state.as_deref(), Some("error"));
    assert!(requests.recv_timeout(Duration::from_secs(1)).is_ok());
    assert!(requests.recv_timeout(Duration::from_secs(1)).is_ok());
    assert!(requests.try_recv().is_err());
    handle.join().unwrap();
}

#[tokio::test]
async fn guard_capture_wrappers_preserve_extended_context_and_safe_fields() {
    let guard_response = r#"{"status":"allowed","approval_id":"","operation_id":"10000000-0000-4000-8000-000000000001","policy_version":"v1","decision_event_id":"20000000-0000-4000-8000-000000000001","resource":"post/7","risk_class":"low","permit_token":"token","permit_expires_at":"2099-07-28T10:15:00Z","evidence_id":"sentinel_action:guard-one"}"#;
    let report_response = r#"{"received":true,"duplicate":false,"receipt_event_id":"30000000-0000-4000-8000-000000000001","receipt_hash":"hash","evidence_id":"sentinel_report:one"}"#;
    let (base, requests, handle) = server(vec![
        (200, guard_response),
        (200, r#"{"state":"available"}"#),
        (200, report_response),
        (200, r#"{"state":"available"}"#),
    ]);
    let client = client(base, 0);
    let context = ExtendedEvidenceContext {
        context: EvidenceContext {
            correlation_id: "corr-guard".into(),
            conversation_id: None,
            message_id: None,
            customer_reference: None,
            request_id: None,
        },
        activity_id: Some("activity-guard".into()),
        operation_id: Some("operation-link".into()),
    };
    let guarded = client
        .guard_with_evidence_capture(
            "x.post.create",
            json!({"title":"Hello","content":"Public","api_key":"SECRET"}),
            Some("post-7"),
            Some("signal-x"),
            Some("post/7"),
            Some("low"),
            context,
        )
        .await
        .unwrap();
    assert_eq!(guarded.capture_state.as_deref(), Some("available"));
    let reported = client
        .report_evidence_guard_outcome_with_capture(
            &guarded,
            "40000000-0000-4000-8000-000000000001",
            GuardOutcome::Success,
            Some(json!({"post_id":"post-7","url":"https://example.test/post/7","provider_response":"SECRET"})),
            None,
        )
        .await
        .unwrap();
    assert_eq!(reported.evidence_id.as_deref(), Some("sentinel_report:one"));
    assert_eq!(reported.capture_state.as_deref(), Some("available"));

    let guard = requests.recv_timeout(Duration::from_secs(1)).unwrap();
    let input_attachment = requests.recv_timeout(Duration::from_secs(1)).unwrap();
    let report = requests.recv_timeout(Duration::from_secs(1)).unwrap();
    let output_attachment = requests.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!(guard["evidence_context"]["activity_id"], "activity-guard");
    assert_eq!(report["evidence_context"]["operation_id"], "operation-link");
    let input: Value = serde_json::from_slice(
        &base64::engine::general_purpose::STANDARD
            .decode(input_attachment["content_base64"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    let output: Value = serde_json::from_slice(
        &base64::engine::general_purpose::STANDARD
            .decode(output_attachment["content_base64"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(input, json!({"content":"Public","title":"Hello"}));
    assert_eq!(
        output,
        json!({"post_id":"post-7","url":"https://example.test/post/7"})
    );
    handle.join().unwrap();
}

#[tokio::test]
async fn record_observation_rejects_oversize_before_transport() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let client = client(format!("http://{}", listener.local_addr().unwrap()), 0);
    let result = client
        .record_observation(Observation {
            agent_id: "a".into(),
            event_id: "e".into(),
            action: "message".into(),
            direction: "event".into(),
            occurred_at: None,
            evidence_context: ObservationContext::default(),
            external_references: vec![],
            content: Some(vec![b'x'; 256 * 1024 + 1]),
        })
        .await;
    assert!(result.unwrap_err().to_string().contains("256 KiB"));
    assert!(listener.accept().is_err());
}

#[test]
fn extended_context_serializes_activity_without_changing_legacy_shape() {
    let context = ExtendedEvidenceContext {
        context: EvidenceContext {
            correlation_id: "corr-1".into(),
            conversation_id: Some("conversation-1".into()),
            message_id: None,
            customer_reference: None,
            request_id: None,
        },
        activity_id: Some("activity-1".into()),
        operation_id: Some("operation-1".into()),
    };
    let wire = serde_json::to_value(context).unwrap();
    assert_eq!(wire["correlation_id"], "corr-1");
    assert_eq!(wire["conversation_id"], "conversation-1");
    assert_eq!(wire["activity_id"], "activity-1");
    assert_eq!(wire["operation_id"], "operation-1");
}
