use base64::{engine::general_purpose::STANDARD, Engine};
use haltstate::{PrivateFlowClient, PrivateFlowScope};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread;

fn scope() -> PrivateFlowScope {
    PrivateFlowScope {
        operation_id: "op".into(),
        subject_account: "owner".into(),
        resource_account: "owner".into(),
        resource_id: "message".into(),
    }
}

struct Request(String, Vec<String>, Value);
fn serve(responses: Vec<(u16, String, String)>) -> (String, mpsc::Receiver<Request>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for (status, headers, response) in responses {
            let (mut stream, _) = listener.accept().unwrap();
            let mut source = BufReader::new(&mut stream);
            let mut lines = Vec::new();
            loop {
                let mut line = String::new();
                assert_ne!(source.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                lines.push(line.trim_end().to_owned());
            }
            let len: usize = lines
                .iter()
                .filter_map(|s| s.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .unwrap()
                .1
                .trim()
                .parse()
                .unwrap();
            let mut body = vec![0; len];
            source.read_exact(&mut body).unwrap();
            tx.send(Request(
                lines.remove(0),
                lines,
                serde_json::from_slice(&body).unwrap(),
            ))
            .unwrap();
            write!(stream, "HTTP/1.1 {status} Result\r\n{headers}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).unwrap();
        }
    });
    (url, rx)
}

fn response(body: Value) -> (u16, String, String) {
    (200, String::new(), body.to_string())
}
const READ: &str = "00000000-0000-4000-8000-000000000001";
const REPLY: &str = "00000000-0000-4000-8000-000000000002";
const CREDENTIAL: &str = concat!("hs_prr_", "fixture_", "00000000000000000000000000000000000");
const BODY_HASH: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
fn receipt(phase: &str, decision: &str, replay: bool, expiry: &str) -> Value {
    let id = if phase == "read" { READ } else { REPLY };
    let mut inner = json!({"schema_version":"haltstate.private-read-reply.v1","export_id":id,"receipt_id":id,
        "tenant_id":"tenant","agent_id":"agent","operation_id":"op","phase":phase,"decision":decision,
        "reason_code":"policy","read_receipt_id":null,"reply_sha256":null,
        "request_sha256":"3e0fdbe8e7b9e3b6eb7953a651453304ef3ca4c3af25237671f06694e35b83b2",
        "generated_at":"2025-01-01T00:00:00Z","expires_at":expiry});
    if phase == "reply" {
        inner["operation_id"] = json!("op-reply");
        inner["request_sha256"] =
            json!("3822285448879e6e3c58239311c131483b0f2c3326a92cf044e5bc33da4247f1");
        inner["read_receipt_id"] = json!(READ);
        inner["reply_sha256"] = json!(BODY_HASH);
    }
    let digest = hex::encode(Sha256::digest(serde_json::to_vec(&inner).unwrap()));
    inner["signature"] = json!({"algorithm":"Ed25519","manifest":{"schema_version":"haltstate.inline-proof-export.v1",
        "export_id":id,"tenant_id":"tenant","payload_sha256":digest,
        "signer":{"key_id":"test","public_key_fingerprint":"d".repeat(64)}},
        "value":STANDARD.encode([0;64]),"hash":format!("sha256:{digest}"),"signing_key_id":"test","signed_at":"2025-01-01T00:00:00Z"});
    inner["integrity"] = json!({"algorithm":"SHA-256","evidence_mode":"signed","hash":digest,"signed_at":"2025-01-01T00:00:00Z"});
    json!({"decision":decision,"may_proceed":decision=="ALLOW" && !replay,"receipt_id":id,"replay":replay,"receipt":inner})
}

#[tokio::test]
async fn read_then_reply_sends_only_scope_parent_and_exact_byte_hash() {
    let allow = receipt("read", "ALLOW", false, "2099-01-01T00:00:00Z");
    let deny = receipt("reply", "DENY", false, "2099-01-01T00:00:00Z");
    let (url, rx) = serve(vec![response(allow), response(deny)]);
    let client = PrivateFlowClient::new(&url, CREDENTIAL).unwrap();
    let read = client.read(&scope()).await.unwrap();
    assert!(read.may_proceed);
    assert_eq!(read.receipt_id, READ);
    assert_eq!(read.receipt["agent_id"], "agent");
    let reply_scope = PrivateFlowScope {
        operation_id: "op-reply".into(),
        ..scope()
    };
    let reply = client
        .reply(&reply_scope, &read.receipt_id, b"abc")
        .await
        .unwrap();
    assert!(!reply.may_proceed);
    assert_eq!(reply.receipt_id, REPLY);
    let mut expected = json!({"operation_id":"op","subject_account":"owner","resource_account":"owner","resource_id":"message"});
    for step in ["read", "reply"] {
        let Request(path, headers, body) = rx.recv().unwrap();
        assert_eq!(
            path,
            format!("POST /api/haltstate/private-flow/{step} HTTP/1.1")
        );
        assert!(headers.iter().any(|h| h
            .split_once(':')
            .is_some_and(|(n, v)| n.eq_ignore_ascii_case("authorization")
                && v.trim() == format!("Bearer {CREDENTIAL}"))));
        if step == "reply" {
            expected["operation_id"] = json!("op-reply");
            expected["read_receipt_id"] = json!(READ);
            expected["reply_sha256"] =
                json!("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        }
        assert_eq!(body, expected);
    }
}

#[tokio::test]
async fn malformed_or_conflicting_response_never_grants_permission() {
    let allow = receipt("read", "ALLOW", false, "2099-01-01T00:00:00Z");
    let mut responses = Vec::new();
    for (field, bad) in [
        ("/decision", json!("DENY")),
        ("/decision", json!("APPROVAL_REQUIRED")),
        ("/may_proceed", json!("true")),
        ("/receipt_id", json!(" ")),
        ("/receipt", json!([])),
        ("/receipt/receipt_id", json!(REPLY)),
        ("/receipt/operation_id", json!("other")),
        ("/receipt/request_sha256", json!("0".repeat(64))),
        ("/receipt/phase", json!("reply")),
        ("/receipt/read_receipt_id", json!(REPLY)),
        ("/receipt/reply_sha256", json!(BODY_HASH)),
        ("/receipt/signature/value", json!("missing")),
        ("/receipt/integrity/evidence_mode", json!("unsigned")),
        ("/replay", json!(true)),
        ("/replay", json!("false")),
    ] {
        let mut broken = allow.clone();
        *broken.pointer_mut(field).unwrap() = bad;
        responses.push(response(broken));
    }
    responses.push(response(receipt(
        "read",
        "ALLOW",
        false,
        "2025-01-02T00:00:00Z",
    )));
    responses.push((
        200,
        String::new(),
        allow.to_string().replacen(
            r#""decision":"ALLOW""#,
            r#""decision":"DENY","decision":"ALLOW""#,
            1,
        ),
    ));
    responses.push((403, String::new(), allow.to_string()));
    let count = responses.len();
    let (url, _rx) = serve(responses);
    let client = PrivateFlowClient::new(&url, CREDENTIAL).unwrap();
    for i in 0..count {
        assert!(client.read(&scope()).await.is_err(), "case {i}");
    }
}

#[tokio::test]
async fn replay_is_a_historical_receipt_not_a_fresh_grant() {
    let (url, _rx) = serve(vec![response(receipt(
        "read",
        "ALLOW",
        true,
        "2025-01-02T00:00:00Z",
    ))]);
    let r = PrivateFlowClient::new(&url, CREDENTIAL)
        .unwrap()
        .read(&scope())
        .await
        .unwrap();
    assert!(r.replay);
    assert!(!r.may_proceed);
}

#[tokio::test]
async fn redirects_are_not_followed_even_for_same_host() {
    let dest = TcpListener::bind("127.0.0.1:0").unwrap();
    dest.set_nonblocking(true).unwrap();
    let location = format!(
        "Location: http://{}/redirected\r\n",
        dest.local_addr().unwrap()
    );
    let (url, _rx) = serve(vec![(307, location, String::new())]);
    assert!(PrivateFlowClient::new(&url, CREDENTIAL)
        .unwrap()
        .read(&scope())
        .await
        .is_err());
    assert_eq!(
        dest.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn requires_dedicated_credential_and_secure_origin() {
    for url in [
        "http://example.org",
        "https://user@example.org",
        "https://example.org/?token=x",
        "https://example.org/#frag",
    ] {
        assert!(PrivateFlowClient::new(url, CREDENTIAL).is_err(), "{url}");
    }
    for token in ["", "foo\r\nbar", "  ", "generic-tenant-key", concat!("hs_prr_", "short")] {
        assert!(PrivateFlowClient::new("https://example.org", token).is_err());
    }
}
