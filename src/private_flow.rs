//! Server-side decisions for a private read and its linked reply. This client never
//! reads the resource or sends the reply. Only a fresh `may_proceed` grants release.
use crate::HaltStateError;
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use reqwest::{
    header::{HeaderValue, AUTHORIZATION},
    redirect::Policy,
    Client, Url,
};
use serde::{
    de::{self, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{fmt, time::Duration};
use uuid::Uuid;

#[derive(Clone, Serialize)]
pub struct PrivateFlowScope {
    pub operation_id: String,
    pub subject_account: String,
    pub resource_account: String,
    pub resource_id: String,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum PrivateFlowDecision {
    Allow,
    Deny,
}

#[derive(Debug, Deserialize)]
pub struct PrivateFlowResult {
    pub decision: PrivateFlowDecision,
    pub may_proceed: bool,
    pub receipt_id: String,
    pub replay: bool,
    pub receipt: Map<String, Value>,
}

/// Dedicated scoped bearer. No general SDK credentials, redirects, or action callbacks.
pub struct PrivateFlowClient {
    base: Url,
    auth: HeaderValue,
    http: Client,
}

fn invalid() -> HaltStateError {
    HaltStateError::UnexpectedResponse("invalid private-flow decision or receipt".into())
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
}
fn canonical_uuid(s: &str) -> bool {
    Uuid::parse_str(s).is_ok_and(|v| v.to_string() == s)
}
fn digest(v: &Value) -> Result<String, HaltStateError> {
    let mut sorted = v.clone();
    sorted.sort_all_objects();
    Ok(hex::encode(Sha256::digest(
        serde_json::to_vec(&sorted).map_err(|_| invalid())?,
    )))
}
fn hex_digest(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

impl PrivateFlowClient {
    /// Use an HTTPS service base (optional path prefix), or loopback HTTP for local testing.
    pub fn new(base_url: &str, scoped_credential: &str) -> Result<Self, HaltStateError> {
        let base = Url::parse(base_url).map_err(|_| invalid())?;
        let loopback = match base.host_str() {
            Some("localhost" | "[::1]") => true,
            Some(host) => host
                .parse::<std::net::Ipv4Addr>()
                .is_ok_and(|ip| ip.is_loopback()),
            None => false,
        };
        if base.host().is_none()
            || !(base.scheme() == "https" || (loopback && base.scheme() == "http"))
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(HaltStateError::UnexpectedResponse(
                "private-flow URL must be a trusted HTTPS service base (HTTP only on loopback)"
                    .into(),
            ));
        }
        if !scoped_credential
            .strip_prefix("hs_prr_")
            .is_some_and(|token| {
                token.len() == 43
                    && token
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            })
        {
            return Err(HaltStateError::Auth(
                "dedicated private-flow credential required".into(),
            ));
        }
        let mut auth =
            HeaderValue::from_str(&format!("Bearer {scoped_credential}")).map_err(|_| invalid())?;
        auth.set_sensitive(true);
        // A plaintext loopback exception must never traverse an ambient HTTP proxy.
        let builder = if base.scheme() == "http" {
            Client::builder().no_proxy()
        } else {
            Client::builder()
        };
        let http = builder
            .redirect(Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| HaltStateError::Connection("private-flow client unavailable".into()))?;
        Ok(Self { base, auth, http })
    }

    pub async fn read(
        &self,
        scope: &PrivateFlowScope,
    ) -> Result<PrivateFlowResult, HaltStateError> {
        self.post("read", scope, None).await
    }

    /// Use a distinct reply operation ID with the same account/resource scope.
    /// Hashes the exact outbound bytes locally; no private content is transmitted to HaltState.
    pub async fn reply(
        &self,
        scope: &PrivateFlowScope,
        read_receipt_id: &str,
        reply_bytes: &[u8],
    ) -> Result<PrivateFlowResult, HaltStateError> {
        if !canonical_uuid(read_receipt_id) {
            return Err(invalid());
        }
        self.post(
            "reply",
            scope,
            Some((read_receipt_id, hex::encode(Sha256::digest(reply_bytes)))),
        )
        .await
    }

    async fn post(
        &self,
        phase: &str,
        scope: &PrivateFlowScope,
        link: Option<(&str, String)>,
    ) -> Result<PrivateFlowResult, HaltStateError> {
        if ![
            &scope.operation_id,
            &scope.subject_account,
            &scope.resource_account,
            &scope.resource_id,
        ]
        .iter()
        .all(|v| valid_id(v))
        {
            return Err(invalid());
        }
        let mut request = json!(scope);
        if let Some((parent, hash)) = link {
            request["read_receipt_id"] = json!(parent);
            request["reply_sha256"] = json!(hash);
        }
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| invalid())?
            .pop_if_empty()
            .extend(["api", "haltstate", "private-flow", phase]);
        let mut response = self
            .http
            .post(url)
            .header(AUTHORIZATION, self.auth.clone())
            .json(&request)
            .send()
            .await
            .map_err(|_| HaltStateError::Connection("private-flow request failed".into()))?;
        if !response.status().is_success() {
            return Err(HaltStateError::UnexpectedResponse(format!(
                "private-flow HTTP {}",
                response.status().as_u16()
            )));
        }
        let mut data = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| invalid())? {
            if chunk.len() > 65536 - data.len() {
                return Err(invalid());
            }
            data.extend_from_slice(&chunk);
        }
        let StrictJson(value) = serde_json::from_slice(&data).map_err(|_| invalid())?;
        let result: PrivateFlowResult = serde_json::from_value(value).map_err(|_| invalid())?;
        result.validate(phase, &request)?;
        Ok(result)
    }
}

impl PrivateFlowResult {
    // Bind the authenticated server response to the exact request. Checking the envelope
    // shape and hashes is not independent public-key verification of an exported receipt.
    fn validate(&self, phase: &str, request: &Value) -> Result<(), HaltStateError> {
        let r = &self.receipt;
        let v = |k: &str| r.get(k).ok_or_else(invalid);
        let decision = match self.decision {
            PrivateFlowDecision::Allow => "ALLOW",
            PrivateFlowDecision::Deny => "DENY",
        };
        let nonblank = |v: &Value| v.as_str().is_some_and(|s| !s.trim().is_empty());
        let generated =
            DateTime::parse_from_rfc3339(v("generated_at")?.as_str().ok_or_else(invalid)?)
                .map_err(|_| invalid())?;
        let expires = DateTime::parse_from_rfc3339(v("expires_at")?.as_str().ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        let now = Utc::now();
        if self.may_proceed != (decision == "ALLOW" && !self.replay)
            || !canonical_uuid(&self.receipt_id)
            || v("receipt_id")? != &self.receipt_id
            || v("export_id")? != &self.receipt_id
            || v("schema_version")? != "haltstate.private-read-reply.v1"
            || v("phase")? != phase
            || v("decision")? != decision
            || !nonblank(v("reason_code")?)
            || !nonblank(v("agent_id")?)
            || !nonblank(v("tenant_id")?)
            || v("operation_id")? != &request["operation_id"]
            || v("request_sha256")? != &digest(request)?
            || v("read_receipt_id")? != &request["read_receipt_id"]
            || v("reply_sha256")? != &request["reply_sha256"]
            || generated.offset().local_minus_utc() != 0
            || expires.offset().local_minus_utc() != 0
            || expires <= generated
            || self.may_proceed && (now < generated || now >= expires)
        {
            return Err(invalid());
        }
        let s = v("signature")?;
        let m = &s["manifest"];
        let i = v("integrity")?;
        let sig = s["value"]
            .as_str()
            .and_then(|s| STANDARD.decode(s).ok())
            .ok_or_else(invalid)?;
        let mut unsigned = r.clone();
        unsigned.remove("signature");
        unsigned.remove("integrity");
        let hash = digest(&Value::Object(unsigned))?;
        if sig.len() != 64
            || s["algorithm"] != "Ed25519"
            || m["schema_version"] != "haltstate.inline-proof-export.v1"
            || m["export_id"] != self.receipt_id
            || &m["tenant_id"] != v("tenant_id")?
            || m["payload_sha256"] != hash
            || s["hash"] != format!("sha256:{hash}")
            || !nonblank(&m["signer"]["key_id"])
            || !hex_digest(&m["signer"]["public_key_fingerprint"])
            || s["signing_key_id"] != m["signer"]["key_id"]
            || &s["signed_at"] != v("generated_at")?
            || i["evidence_mode"] != "signed"
            || i["algorithm"] != "SHA-256"
            || i["hash"] != hash
            || &i["signed_at"] != v("generated_at")?
        {
            return Err(invalid());
        }
        Ok(())
    }
}

// Normal JSON maps silently discard duplicate keys, including conflicting signed claims.
struct StrictJson(Value);
impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct JsonVisitor;
        impl<'de> Visitor<'de> for JsonVisitor {
            type Value = Value;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("unambiguous JSON")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
                let mut values = Map::new();
                while let Some((k, StrictJson(v))) = a.next_entry::<String, StrictJson>()? {
                    if values.insert(k, v).is_some() {
                        return Err(de::Error::custom("duplicate key"));
                    }
                }
                Ok(Value::Object(values))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
                let mut values = Vec::new();
                while let Some(StrictJson(v)) = a.next_element()? {
                    values.push(v);
                }
                Ok(Value::Array(values))
            }
            fn visit_unit<E>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }
            fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
                Ok(v.into())
            }
            fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
                Ok(v.into())
            }
            fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
                Ok(v.into())
            }
            fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
                Ok(v.into())
            }
            fn visit_str<E>(self, v: &str) -> Result<Value, E> {
                Ok(v.into())
            }
        }
        d.deserialize_any(JsonVisitor).map(StrictJson)
    }
}
