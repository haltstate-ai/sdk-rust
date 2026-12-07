use crate::error::HaltStateError;
use crate::types::{
    ApprovalDecision, ApprovalStatus, AttachmentReceipt, CheckResult, Decision,
    EvidenceCheckCapture, EvidenceCheckResult, EvidenceContext, EvidencePermit,
    EvidencePermitCapture, ExtendedEvidenceContext, GuardOutcome, GuardOutcomeCapture,
    GuardReceipt, GuardStartReceipt, Observation, ObservationReceipt, Permit,
};
use futures_util::StreamExt;
use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::{Client as HttpClient, StatusCode, Url};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::{mpsc, watch};

#[derive(serde::Deserialize)]
struct GuardResponse {
    status: String,
    approval_id: Option<String>,
    approved_at: Option<String>,
    approver: Option<String>,
    reason: Option<String>,
    policy_id: Option<String>,
    operation_id: Option<String>,
    policy_version: Option<String>,
    decision_event_id: Option<String>,
    resource: Option<String>,
    risk_class: Option<String>,
    permit_token: Option<String>,
    permit_expires_at: Option<String>,
    outcome: Option<String>,
    evidence_id: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub tenant_id: Option<String>,
    pub api_key: Option<String>,
    pub base_url: Option<String>,
    pub timeout: Option<Duration>,
    pub fail_open: Option<bool>,
    pub retry_count: Option<u32>,
    pub agent_id: Option<String>,
    /// Operator-issued replay activation UUID for SDK-generated guard keys.
    /// Explicit caller keys are never rewritten.
    pub idempotency_epoch: Option<String>,
    pub enable_kill_switch: Option<bool>,
    pub kill_switch_interval: Option<Duration>,
}

pub struct Client {
    http: HttpClient,
    headers: HeaderMap,
    base_url: String,
    tenant_id: String,
    fail_open: bool,
    retry_count: u32,
    agent_id: String,
    idempotency_epoch: Option<uuid::Uuid>,

    sse_stop: Mutex<Option<watch::Sender<bool>>>,
    kill_stop: Mutex<Option<watch::Sender<bool>>>,
}

impl Client {
    pub fn new(config: Config) -> Result<Self, HaltStateError> {
        let tenant_id = first_non_empty(config.tenant_id, std::env::var("HALTSTATE_TENANT_ID").ok())
            .ok_or_else(|| HaltStateError::UnexpectedResponse("tenant_id is required".to_string()))?;
        let api_key = first_non_empty(config.api_key, std::env::var("HALTSTATE_API_KEY").ok())
            .ok_or_else(|| HaltStateError::UnexpectedResponse("api_key is required".to_string()))?;
        let base_url = first_non_empty(config.base_url, std::env::var("HALTSTATE_BASE_URL").ok())
            .unwrap_or_else(|| "https://haltstate.ai/ops".to_string());
        let timeout = config
            .timeout
            .or_else(|| parse_timeout_env("HALTSTATE_TIMEOUT"))
            .unwrap_or_else(|| Duration::from_secs(5));
        let fail_open = config
            .fail_open
            .or_else(|| parse_bool_env("HALTSTATE_FAIL_OPEN"))
            .unwrap_or(false);
        let retry_count = config.retry_count.unwrap_or(2);
        let agent_id = config.agent_id.unwrap_or_else(|| "default".to_string());
        let idempotency_epoch = config
            .idempotency_epoch
            .map(|value| {
                uuid::Uuid::parse_str(value.trim()).map_err(|_| {
                    HaltStateError::UnexpectedResponse(
                        "idempotency_epoch must be a UUID".to_string(),
                    )
                })
            })
            .transpose()?;
        let headers = authenticated_headers(&tenant_id, &api_key)?;

        let http = HttpClient::builder().timeout(timeout).build().map_err(|e| {
            HaltStateError::UnexpectedResponse(format!("failed to build http client: {e}"))
        })?;

        let client = Client {
            http,
            headers,
            base_url: base_url.trim_end_matches('/').to_string(),
            tenant_id,
            fail_open,
            retry_count,
            agent_id,
            idempotency_epoch,
            sse_stop: Mutex::new(None),
            kill_stop: Mutex::new(None),
        };

        if config.enable_kill_switch.unwrap_or(false) {
            let interval = config.kill_switch_interval.unwrap_or(Duration::from_secs(30));
            let _ = client.start_kill_switch(interval, None)?;
        }

        Ok(client)
    }

    pub async fn check(&self, action: &str, params: Value, agent_id: Option<&str>) -> Result<CheckResult, HaltStateError> {
        let payload = json!({
            "agent_id": self.pick_agent(agent_id),
            "action": action,
            "params": params,
        });
        let res: CheckResult = match self.post_json_with_retry("/api/sentinel/action/check", payload).await {
            Ok(value) => value,
            Err(err) => {
                if self.fail_open
                    && matches!(&err, HaltStateError::Connection(_))
                {
                    return Ok(CheckResult {
                        decision: Decision::Allow,
                        reason: "fail_open".to_string(),
                        policy_id: None,
                        latency_ms: 0,
                        request_id: String::new(),
                        approval_id: None,
                    });
                }
                return Err(err);
            }
        };
        Ok(res)
    }

    /// Additive evidence-aware check; context remains outside policy params and fingerprints.
    pub async fn check_with_evidence(&self, action: &str, params: Value, agent_id: Option<&str>, mut context: EvidenceContext) -> Result<EvidenceCheckResult, HaltStateError> {
        if context.correlation_id.trim().is_empty() { context.correlation_id = uuid::Uuid::new_v4().to_string(); }
        let selected_agent = self.pick_agent(agent_id);
        let payload = json!({"agent_id": selected_agent, "action": action, "params": params, "evidence_context": context});
        #[derive(serde::Deserialize)] struct Wire { #[serde(flatten)] check: CheckResult, evidence_id: Option<String> }
        let wire: Wire = self.post_json_with_retry("/api/sentinel/action/check", payload).await?;
        Ok(EvidenceCheckResult { check: wire.check, context, evidence_id: wire.evidence_id, action: action.to_string(), agent_id: selected_agent })
    }

    /// Capture-aware check without changing the legacy evidence result shape.
    pub async fn check_with_evidence_capture(&self, action: &str, params: Value, agent_id: Option<&str>, mut context: ExtendedEvidenceContext) -> Result<EvidenceCheckCapture, HaltStateError> {
        if context.context.correlation_id.trim().is_empty() { context.context.correlation_id = uuid::Uuid::new_v4().to_string(); }
        let selected_agent = self.pick_agent(agent_id);
        let capture_values = params.clone();
        let payload = json!({"agent_id": selected_agent, "action": action, "params": params, "evidence_context": context});
        #[derive(serde::Deserialize)] struct Wire { #[serde(flatten)] check: CheckResult, evidence_id: Option<String> }
        let wire: Wire = self.post_json_with_retry("/api/sentinel/action/check", payload).await?;
        let checked = EvidenceCheckResult { check: wire.check, context: context.context.clone(), evidence_id: wire.evidence_id, action: action.to_string(), agent_id: selected_agent };
        let input_capture = self.capture_safe_fields(checked.evidence_id.as_deref(), &checked.agent_id, action, "input", &capture_values).await;
        let capture_state = input_capture.as_ref().map(|receipt| receipt.state.clone());
        Ok(EvidenceCheckCapture { checked, context, input_capture, capture_state })
    }

    /// Explicit capture outcome, separate from best-effort action reporting.
    pub async fn attach_evidence(&self, checked: &EvidenceCheckResult, attachment_id: &str, content: &[u8], content_kind: &str) -> AttachmentReceipt {
        let Some(evidence_id) = checked.evidence_id.as_deref() else { return AttachmentReceipt { state: "error".into(), attachment_id: None, evidence_id: None, content_digest: None, expires_at: None, error: Some("check result lacks persisted evidence context".into()) }; };
        let payload = json!({"attachment_id": attachment_id, "evidence_id": evidence_id, "agent_id": checked.agent_id, "content_kind": content_kind, "content_base64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, content)});
        match self.post_json::<AttachmentReceipt>("/api/haltstate/evidence/attachments", payload).await { Ok(receipt) => receipt, Err(_) => AttachmentReceipt { state: "error".into(), attachment_id: None, evidence_id: None, content_digest: None, expires_at: None, error: Some("attachment capture failed".into()) } }
    }

    /// Record one ordinary non-governance observation. Any retry reuses the
    /// exact caller-provided event_id and serialized payload.
    pub async fn record_observation(&self, observation: Observation) -> Result<ObservationReceipt, HaltStateError> {
        if observation.agent_id.trim().is_empty() || observation.event_id.trim().is_empty() || observation.action.trim().is_empty() {
            return Err(HaltStateError::UnexpectedResponse("agent_id, event_id, and action are required".into()));
        }
        if !matches!(observation.direction.as_str(), "input" | "output" | "event") {
            return Err(HaltStateError::UnexpectedResponse("direction must be input, output, or event".into()));
        }
        if observation.content.as_ref().is_some_and(|content| content.len() > 256 * 1024) {
            return Err(HaltStateError::UnexpectedResponse("observation content exceeds the 256 KiB limit".into()));
        }
        for reference in &observation.external_references {
            if !matches!(reference.kind.as_str(), "url" | "post_id" | "comment_id" | "message_id" | "resource_id") || reference.value.trim().is_empty() { return Err(HaltStateError::UnexpectedResponse("external reference is invalid".into())); }
        }
        let mut payload = serde_json::Map::new();
        payload.insert("agent_id".into(), json!(observation.agent_id));
        payload.insert("event_id".into(), json!(observation.event_id));
        payload.insert("action".into(), json!(observation.action));
        payload.insert("direction".into(), json!(observation.direction));
        payload.insert("evidence_context".into(), json!(observation.evidence_context));
        payload.insert("external_references".into(), json!(observation.external_references));
        if let Some(occurred_at) = observation.occurred_at { payload.insert("occurred_at".into(), json!(occurred_at)); }
        if let Some(content) = observation.content { payload.insert("content_base64".into(), json!(base64::Engine::encode(&base64::engine::general_purpose::STANDARD, content))); }
        let receipt: ObservationReceipt = self.post_json_with_retry("/api/haltstate/evidence/observations", Value::Object(payload)).await?;
        if receipt.evidence_id.trim().is_empty() || receipt.activity_id.trim().is_empty() || receipt.record_state != "recorded" || receipt.governance_state != "not_evaluated" || !matches!(receipt.content_state.as_str(), "available" | "disabled" | "not_submitted" | "error") {
            return Err(HaltStateError::UnexpectedResponse("observation response did not include a valid receipt".into()));
        }
        Ok(receipt)
    }

    /// Capture input/output from a persisted guard decision without a second check.
    pub async fn attach_evidence_for_guard(&self, guarded: &EvidencePermit, attachment_id: &str, content: &[u8], content_kind: &str) -> AttachmentReceipt {
        let Some(evidence_id) = guarded.evidence_id.as_deref() else { return AttachmentReceipt { state: "error".into(), attachment_id: None, evidence_id: None, content_digest: None, expires_at: None, error: Some("guard result lacks persisted evidence reference".into()) }; };
        let agent_id = guarded.permit.agent_id.as_deref().unwrap_or("");
        if agent_id.is_empty() { return AttachmentReceipt { state: "error".into(), attachment_id: None, evidence_id: None, content_digest: None, expires_at: None, error: Some("guard result lacks agent context".into()) }; }
        let payload = json!({"attachment_id": attachment_id, "evidence_id": evidence_id, "agent_id": agent_id, "content_kind": content_kind, "content_base64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, content)});
        match self.post_json::<AttachmentReceipt>("/api/haltstate/evidence/attachments", payload).await { Ok(receipt) => receipt, Err(_) => AttachmentReceipt { state: "error".into(), attachment_id: None, evidence_id: None, content_digest: None, expires_at: None, error: Some("attachment capture failed".into()) } }
    }

    async fn capture_safe_fields(&self, evidence_id: Option<&str>, agent_id: &str, action: &str, direction: &str, values: &Value) -> Option<AttachmentReceipt> {
        let evidence_id = evidence_id.filter(|v| !v.is_empty())?;
        let object = values.as_object()?;
        let allowed: &[&str] = if direction == "output" { &["post_id","comment_id","tweet_id","reply_id","message_id","resource_id","url"] } else { &["title","content"] };
        let mut safe = serde_json::Map::new();
        for key in allowed { if let Some(value) = object.get(*key).and_then(Value::as_str).filter(|v| !v.is_empty()) { safe.insert((*key).into(), json!(value)); } }
        if safe.is_empty() { return None; }
        let content = serde_json::to_vec(&Value::Object(safe)).ok()?;
        let digest = hex::encode(Sha256::digest(format!("{evidence_id}\0{direction}\0{action}").as_bytes()));
        let payload = json!({"attachment_id":format!("sdk-{direction}-{}",&digest[..32]),"evidence_id":evidence_id,"agent_id":agent_id,"content_kind":direction,"content_base64":base64::Engine::encode(&base64::engine::general_purpose::STANDARD,content)});
        Some(match self.post_json::<AttachmentReceipt>("/api/haltstate/evidence/attachments",payload).await { Ok(r)=>r,Err(_)=>AttachmentReceipt{state:"error".into(),attachment_id:None,evidence_id:None,content_digest:None,expires_at:None,error:Some("attachment capture failed".into())} })
    }

    pub async fn guard(
        &self,
        action: &str,
        params: Value,
        idempotency_key: Option<&str>,
        agent_id: Option<&str>,
    ) -> Result<Permit, HaltStateError> {
        self.guard_with_context(
            action,
            params,
            idempotency_key,
            agent_id,
            None,
            None,
        )
        .await
    }

    /// Request a single-use permit bound to the full operation identity.
    ///
    /// `guard` remains available for callers that encode resource and risk in
    /// `params`. This method makes those identity fields explicit.
    pub async fn guard_with_context(
        &self,
        action: &str,
        params: Value,
        idempotency_key: Option<&str>,
        agent_id: Option<&str>,
        resource: Option<&str>,
        risk_class: Option<&str>,
    ) -> Result<Permit, HaltStateError> {
        let (permit, _) = self.guard_with_context_and_evidence(action, params, idempotency_key, agent_id, resource, risk_class, None).await?;
        Ok(permit)
    }

    /// Additive governed wrapper: one context survives guard and outcome replay.
    pub async fn guard_with_evidence(&self, action: &str, params: Value, idempotency_key: Option<&str>, agent_id: Option<&str>, resource: Option<&str>, risk_class: Option<&str>, mut context: EvidenceContext) -> Result<EvidencePermit, HaltStateError> {
        if context.correlation_id.trim().is_empty() { context.correlation_id = uuid::Uuid::new_v4().to_string(); }
        let (permit, evidence_id) = self.guard_with_context_and_evidence(action, params, idempotency_key, agent_id, resource, risk_class, Some(json!(context))).await?;
        Ok(EvidencePermit { permit, context, evidence_id })
    }

    /// Capture-aware guard without changing the legacy evidence permit shape.
    pub async fn guard_with_evidence_capture(&self, action: &str, params: Value, idempotency_key: Option<&str>, agent_id: Option<&str>, resource: Option<&str>, risk_class: Option<&str>, mut context: ExtendedEvidenceContext) -> Result<EvidencePermitCapture, HaltStateError> {
        if context.context.correlation_id.trim().is_empty() { context.context.correlation_id = uuid::Uuid::new_v4().to_string(); }
        let capture_values = params.clone();
        let (permit, evidence_id) = self.guard_with_context_and_evidence(action, params, idempotency_key, agent_id, resource, risk_class, Some(json!(context))).await?;
        let guarded = EvidencePermit { permit, context: context.context.clone(), evidence_id };
        let input_capture = self.capture_safe_fields(guarded.evidence_id.as_deref(), guarded.permit.agent_id.as_deref().unwrap_or(""), action, "input", &capture_values).await;
        let capture_state = input_capture.as_ref().map(|receipt| receipt.state.clone());
        Ok(EvidencePermitCapture { guarded, context, input_capture, capture_state })
    }

    async fn guard_with_context_and_evidence(&self, action: &str, params: Value, idempotency_key: Option<&str>, agent_id: Option<&str>, resource: Option<&str>, risk_class: Option<&str>, evidence_context: Option<Value>) -> Result<(Permit, Option<String>), HaltStateError> {
        validate_optional_guard_input("agent_id", agent_id)?;
        validate_optional_guard_input("resource", resource)?;
        validate_optional_guard_input("risk_class", risk_class)?;
        let key = match idempotency_key {
            Some(value) if !value.trim().is_empty() => value.to_string(),
            Some(_) => {
                return Err(HaltStateError::UnexpectedResponse(
                    "idempotency_key must not be empty".to_string(),
                ))
            }
            None => match self.idempotency_epoch.as_ref() {
                Some(epoch) => format!("hsr1:{epoch}:{}", uuid::Uuid::new_v4()),
                None => uuid::Uuid::new_v4().to_string(),
            },
        };
        let effective_agent_id = self.pick_agent(agent_id);
        if effective_agent_id.trim().is_empty() {
            return Err(HaltStateError::InvalidPermit {
                reason: "agent_id must not be empty".to_string(),
            });
        }
        let mut body = serde_json::Map::new();
        body.insert("agent_id".to_string(), json!(effective_agent_id));
        body.insert("action".to_string(), json!(action));
        body.insert("params".to_string(), params);
        body.insert("idempotency_key".to_string(), json!(key));
        body.insert("resource".to_string(), json!(resource));
        body.insert("risk_class".to_string(), json!(risk_class));
        if let Some(context) = evidence_context { body.insert("evidence_context".to_string(), context); }

        // A governed action never manufactures authority from fail-open.
        let resp: GuardResponse = self
            .post_json_with_retry("/api/sentinel/action/guard", Value::Object(body))
            .await?;

        let status = resp.status.clone();
        match status.as_str() {
            "allowed" | "approved" => {
                if resp.status == "approved"
                    && resp
                        .approval_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .is_none()
                {
                    return Err(invalid_guard_response("approval_id"));
                }
                if resp.status == "approved" {
                    required_guard_uuid(
                        resp.approval_id.as_deref(),
                        "approval_id",
                    )?;
                }
                let operation_id =
                    required_guard_uuid(resp.operation_id.as_deref(), "operation_id")?;
                let policy_version =
                    required_guard_field(resp.policy_version.as_deref(), "policy_version")?;
                let decision_event_id =
                    required_guard_uuid(
                        resp.decision_event_id.as_deref(),
                        "decision_event_id",
                    )?;
                let response_resource =
                    required_guard_field(resp.resource.as_deref(), "resource")?;
                let response_risk_class =
                    required_guard_field(resp.risk_class.as_deref(), "risk_class")?;
                let permit_token =
                    required_guard_field(resp.permit_token.as_deref(), "permit_token")?;
                let permit_expires_at =
                    required_guard_field(resp.permit_expires_at.as_deref(), "permit_expires_at")?;

                let permit = Permit {
                    approval_id: resp.approval_id.unwrap_or_default(),
                    action: action.to_string(),
                    idempotency_key: key,
                    approved_at: resp.approved_at,
                    approver: resp.approver,
                    agent_id: Some(effective_agent_id),
                    operation_id: Some(operation_id),
                    policy_id: resp.policy_id,
                    policy_version: Some(policy_version),
                    decision_event_id: Some(decision_event_id),
                    resource: Some(response_resource),
                    risk_class: Some(response_risk_class),
                    permit_token: Some(permit_token),
                    permit_expires_at: Some(permit_expires_at),
                    governance_active: true,
                };
                permit.ensure_current()?;
                Ok((permit, resp.evidence_id))
            }
            "governance_inactive" => Err(HaltStateError::ActionDenied {
                reason: resp
                    .reason
                    .unwrap_or_else(|| "governance_inactive".to_string()),
                policy_id: None,
            }),
            "already_started" | "completed" => Err(HaltStateError::ActionAlreadyStarted {
                status,
                idempotency_key: key,
                action: action.to_string(),
                operation_id: resp.operation_id,
                outcome: resp.outcome,
            }),
            "pending" => Err(HaltStateError::ApprovalPending {
                approval_id: resp.approval_id.unwrap_or_default(),
                idempotency_key: key,
                action: action.to_string(),
            }),
            "denied" => Err(HaltStateError::ActionDenied {
                reason: resp.reason.unwrap_or_else(|| "denied".to_string()),
                policy_id: resp.policy_id,
            }),
            "expired" => Err(HaltStateError::ActionExpired {
                idempotency_key: key,
            }),
            other => Err(HaltStateError::UnexpectedResponse(format!(
                "unknown guard status: {other}"
            ))),
        }
    }

    /// Record a durable, idempotent outcome for a governed permit.
    ///
    /// Callers must persist and reuse `report_id` when retrying after an
    /// ambiguous transport failure. The permit token is sent to HaltState but
    /// is deliberately omitted from Debug, serialization, and audit values.
    pub async fn report_guard_outcome(
        &self,
        permit: &Permit,
        report_id: &str,
        outcome: GuardOutcome,
        result: Option<Value>,
        error: Option<&str>,
    ) -> Result<GuardReceipt, HaltStateError> {
        self.report_guard_outcome_with_evidence(permit, report_id, outcome, result, error, None).await.map(|(receipt, _)| receipt)
    }

    /// Replays the original guard context verbatim without changing permit fields.
    pub async fn report_evidence_guard_outcome(&self, guarded: &EvidencePermit, report_id: &str, outcome: GuardOutcome, result: Option<Value>, error: Option<&str>) -> Result<GuardReceipt, HaltStateError> {
        self.report_guard_outcome_with_evidence(&guarded.permit, report_id, outcome, result, error, Some(json!(guarded.context))).await.map(|(receipt, _)| receipt)
    }

    /// Report and capture an outcome while preserving legacy receipt literals.
    pub async fn report_evidence_guard_outcome_with_capture(&self, guarded: &EvidencePermitCapture, report_id: &str, outcome: GuardOutcome, result: Option<Value>, error: Option<&str>) -> Result<GuardOutcomeCapture, HaltStateError> {
        let capture_values = result.clone().unwrap_or_else(|| json!({}));
        let (receipt, report_evidence_id) = self.report_guard_outcome_with_evidence(&guarded.guarded.permit, report_id, outcome, result, error, Some(json!(guarded.context))).await?;
        let evidence_id = report_evidence_id.or_else(|| guarded.guarded.evidence_id.clone());
        let output_capture = self.capture_safe_fields(evidence_id.as_deref(), guarded.guarded.permit.agent_id.as_deref().unwrap_or(""), &guarded.guarded.permit.action, "output", &capture_values).await;
        let capture_state = output_capture.as_ref().map(|capture| capture.state.clone());
        Ok(GuardOutcomeCapture { receipt, evidence_id, output_capture, capture_state })
    }

    /// Redeem a governed permit while retaining its audit context outside fingerprints.
    pub async fn start_evidence_guard_action(&self, guarded: &EvidencePermit, start_id: &str) -> Result<GuardStartReceipt, HaltStateError> {
        guarded.permit.ensure_current()?;
        if uuid::Uuid::parse_str(start_id).is_err() { return Err(HaltStateError::InvalidPermit { reason: "start_id must be a UUID".into() }); }
        self.post_json_with_retry("/api/sentinel/action/guard/start", json!({"idempotency_key": guarded.permit.idempotency_key, "action": guarded.permit.action, "agent_id": guarded.permit.agent_id, "resource": guarded.permit.resource, "risk_class": guarded.permit.risk_class, "permit_token": guarded.permit.permit_token, "start_id": start_id, "evidence_context": guarded.context})).await
    }

    async fn report_guard_outcome_with_evidence(&self, permit: &Permit, report_id: &str, outcome: GuardOutcome, result: Option<Value>, error: Option<&str>, evidence_context: Option<Value>) -> Result<(GuardReceipt, Option<String>), HaltStateError> {
        validate_governed_permit(permit)?;
        if uuid::Uuid::parse_str(report_id)
            .map(|parsed| parsed.to_string() != report_id.to_lowercase())
            .unwrap_or(true)
        {
            return Err(HaltStateError::InvalidPermit {
                reason: "report_id must be a canonical UUID".to_string(),
            });
        }

        let mut payload = json!({
            "idempotency_key": permit.idempotency_key,
            "action": permit.action,
            "agent_id": permit.agent_id,
            "resource": permit.resource,
            "risk_class": permit.risk_class,
            "permit_token": permit.permit_token,
            "report_id": report_id,
            "outcome": outcome.as_str(),
            "error": error,
            "result": result,
        });
        if let Some(context) = evidence_context { payload["evidence_context"] = context; }

        self.post_json_with_retry_and_validate(
            "/api/sentinel/action/guard/report",
            payload,
            true,
            validate_guard_receipt_wire,
        )
        .await
        .map_err(|error| HaltStateError::OutcomeReport {
            idempotency_key: permit.idempotency_key.clone(),
            report_id: report_id.to_string(),
            reason: report_failure_reason(&error),
        })
    }

    pub async fn report(
        &self,
        check_result: &CheckResult,
        status: &str,
        result: Option<Value>,
        agent_id: Option<&str>,
        action: Option<&str>,
    ) {
        let payload = json!({
            "request_id": check_result.request_id,
            "agent_id": self.pick_agent(agent_id),
            "action": action.unwrap_or(""),
            "status": status,
            "decision": check_result.decision,
            "policy_id": check_result.policy_id,
            "result": result.unwrap_or_else(|| json!({})),
        });
        let _ = self.post_json::<Value>("/api/sentinel/action/report", payload).await;
    }

    /// Additive report helper that carries the action/context retained by check_with_evidence.
    pub async fn report_with_evidence(&self, checked: &EvidenceCheckResult, status: &str, result: Option<Value>, agent_id: Option<&str>) {
        let effective_agent_id = agent_id
            .map(str::to_owned)
            .filter(|value| !value.trim().is_empty())
            .or_else(|| (!checked.agent_id.trim().is_empty()).then(|| checked.agent_id.clone()))
            .unwrap_or_else(|| self.pick_agent(None));
        let payload = json!({"request_id": checked.check.request_id, "agent_id": effective_agent_id, "action": checked.action, "status": status, "decision": checked.check.decision, "policy_id": checked.check.policy_id, "result": result.unwrap_or_else(|| json!({})), "evidence_context": checked.context});
        let _ = self.post_json::<Value>("/api/sentinel/action/report", payload).await;
    }

    pub async fn report_with_evidence_capture(&self, captured: &EvidenceCheckCapture, status: &str, result: Option<Value>, agent_id: Option<&str>) -> Option<AttachmentReceipt> {
        let checked = &captured.checked;
        let effective_agent_id = agent_id
            .map(str::to_owned)
            .filter(|value| !value.trim().is_empty())
            .or_else(|| (!checked.agent_id.trim().is_empty()).then(|| checked.agent_id.clone()))
            .unwrap_or_else(|| self.pick_agent(None));
        let capture_values=result.clone().unwrap_or_else(||json!({}));
        let payload = json!({"request_id": checked.check.request_id, "agent_id": effective_agent_id, "action": checked.action, "status": status, "decision": checked.check.decision, "policy_id": checked.check.policy_id, "result": result.unwrap_or_else(|| json!({})), "evidence_context": captured.context});
        let report = match self.post_json::<Value>("/api/sentinel/action/report", payload).await {
            Ok(report) => report,
            Err(_) => return Some(AttachmentReceipt{state:"error".into(),attachment_id:None,evidence_id:None,content_digest:None,expires_at:None,error:Some("action report failed before capture".into())}),
        };
        let evidence_id = report
            .get("evidence_id")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .or(checked.evidence_id.as_deref());
        self.capture_safe_fields(evidence_id,&effective_agent_id,&checked.action,"output",&capture_values).await
    }

    pub async fn wait_for_approval(
        &self,
        approval_id: &str,
        timeout: Duration,
        poll_interval: Duration,
        max_poll_interval: Duration,
    ) -> Result<ApprovalDecision, HaltStateError> {
        let timeout = if timeout.is_zero() { Duration::from_secs(3600) } else { timeout };
        let mut interval = if poll_interval.is_zero() {
            Duration::from_secs(5)
        } else {
            poll_interval
        };
        let max_interval = if max_poll_interval.is_zero() {
            Duration::from_secs(30)
        } else {
            max_poll_interval
        };
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match self.get_approval(approval_id).await {
                Ok(decision) => {
                    if decision.status != ApprovalStatus::Pending {
                        return Ok(decision);
                    }
                }
                Err(err) => {
                    if !self.fail_open
                        || !matches!(&err, HaltStateError::Connection(_))
                    {
                        return Err(err);
                    }
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(HaltStateError::ApprovalTimeout);
            }
            tokio::time::sleep(interval).await;
            let next = (interval.as_secs_f64() * 1.5).min(max_interval.as_secs_f64());
            interval = Duration::from_secs_f64(next);
        }
    }

    pub fn on_approval<F>(
        &self,
        callback: F,
        catch_up_hours: Option<i64>,
    ) -> Result<(), HaltStateError>
    where
        F: Fn(ApprovalDecision) + Send + Sync + 'static,
    {
        ensure_runtime()?;
        let mut guard = self.sse_stop.lock().map_err(|_| {
            HaltStateError::UnexpectedResponse("sse lock poisoned".to_string())
        })?;
        if guard.is_some() {
            return Err(HaltStateError::UnexpectedResponse(
                "SSE listener already running".to_string(),
            ));
        }
        let (stop_tx, mut stop_rx) = watch::channel(false);
        *guard = Some(stop_tx.clone());

        let http = self.http.clone();
        let headers = self.headers.clone();
        let base_url = self.base_url.clone();
        let tenant_id = self.tenant_id.clone();
        let fail_open = self.fail_open;
        let callback = std::sync::Arc::new(callback);

        tokio::spawn(async move {
            let mut last_seen = catch_up_hours.map(|hours| {
                let ts = chrono::Utc::now() - chrono::Duration::hours(hours);
                ts.to_rfc3339()
            });
            loop {
                if *stop_rx.borrow() {
                    break;
                }
                let res = stream_approvals(
                    http.clone(),
                    &base_url,
                    &tenant_id,
                    headers.clone(),
                    last_seen.clone(),
                    callback.clone(),
                    &mut stop_rx,
                )
                .await;
                if let Ok(new_seen) = res {
                    if new_seen.is_some() {
                        last_seen = new_seen;
                    }
                } else if !fail_open {
                    break;
                }
                if *stop_rx.borrow() {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });

        Ok(())
    }

    pub fn start_kill_switch(
        &self,
        interval: Duration,
        agent_id: Option<&str>,
    ) -> Result<mpsc::Receiver<HaltStateError>, HaltStateError> {
        ensure_runtime()?;
        let mut guard = self.kill_stop.lock().map_err(|_| {
            HaltStateError::UnexpectedResponse("kill switch lock poisoned".to_string())
        })?;
        if guard.is_some() {
            return Err(HaltStateError::UnexpectedResponse(
                "kill switch already running".to_string(),
            ));
        }
        let (stop_tx, mut stop_rx) = watch::channel(false);
        *guard = Some(stop_tx.clone());
        let (err_tx, err_rx) = mpsc::channel(1);

        let http = self.http.clone();
        let headers = self.headers.clone();
        let base_url = self.base_url.clone();
        let agent = self.pick_agent(agent_id);
        let fail_open = self.fail_open;
        let interval = if interval.is_zero() {
            Duration::from_secs(30)
        } else {
            interval
        };

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        match kill_switch_status(&http, &base_url, headers.clone(), &agent).await {
                            Ok(status) => {
                                if status == "KILL" || status == "PAUSE" {
                                    let _ = err_tx.send(HaltStateError::KillSwitchTriggered { status }).await;
                                    break;
                                }
                            }
                            Err(err) => {
                                if !fail_open {
                                    let _ = err_tx.send(err).await;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        });

        Ok(err_rx)
    }

    pub fn close(&self) {
        if let Ok(mut guard) = self.sse_stop.lock() {
            if let Some(tx) = guard.take() {
                let _ = tx.send(true);
            }
        }
        if let Ok(mut guard) = self.kill_stop.lock() {
            if let Some(tx) = guard.take() {
                let _ = tx.send(true);
            }
        }
    }

    fn pick_agent(&self, agent_id: Option<&str>) -> String {
        agent_id
            .map(|value| value.to_string())
            .unwrap_or_else(|| self.agent_id.clone())
    }

    fn headers(&self) -> HeaderMap {
        self.headers.clone()
    }

    async fn post_json<T: DeserializeOwned>(&self, path: &str, payload: Value) -> Result<T, HaltStateError> {
        let url = format!("{}{}", self.base_url, path);
        let resp = self
            .http
            .post(url)
            .headers(self.headers())
            .json(&payload)
            .send()
            .await
            .map_err(|e| HaltStateError::Connection(e.to_string()))?;
        parse_response(resp).await
    }

    async fn post_json_with_retry<T: DeserializeOwned>(
        &self,
        path: &str,
        payload: Value,
    ) -> Result<T, HaltStateError> {
        self.post_json_with_retry_and_validate(path, payload, false, Ok)
            .await
    }

    async fn post_json_with_retry_and_validate<T, U, F>(
        &self,
        path: &str,
        payload: Value,
        retry_invalid_success: bool,
        validate: F,
    ) -> Result<U, HaltStateError>
    where
        T: DeserializeOwned,
        F: Fn(T) -> Result<U, HaltStateError>,
    {
        for attempt in 0..=self.retry_count {
            let url = format!("{}{}", self.base_url, path);
            let resp = self
                .http
                .post(url)
                .headers(self.headers())
                .json(&payload)
                .send()
                .await;
            match resp {
                Ok(resp) => match resp.status() {
                    StatusCode::OK => {
                        let result = match parse_response(resp).await {
                            Ok(value) => validate(value),
                            Err(error) => Err(error),
                        };
                        match result {
                            Ok(value) => return Ok(value),
                            Err(_error)
                                if retry_invalid_success && attempt < self.retry_count =>
                            {
                                tokio::time::sleep(Duration::from_millis(
                                    300 * (attempt + 1) as u64,
                                ))
                                .await;
                            }
                            Err(error) => return Err(error),
                        }
                    }
                    StatusCode::UNAUTHORIZED => return Err(HaltStateError::Auth("unauthorized".to_string())),
                    StatusCode::TOO_MANY_REQUESTS => {
                        if attempt == self.retry_count {
                            return Err(HaltStateError::RateLimit("rate limited".to_string()));
                        }
                        tokio::time::sleep(Duration::from_millis(300 * (attempt + 1) as u64)).await;
                    }
                    status if status.is_server_error() => {
                        if attempt == self.retry_count {
                            return Err(HaltStateError::UnexpectedResponse(format!(
                                "server returned {status}"
                            )));
                        }
                        tokio::time::sleep(Duration::from_millis(
                            300 * (attempt + 1) as u64,
                        ))
                        .await;
                    }
                    _ => {
                        let status = resp.status();
                        let body = resp.text().await.unwrap_or_default();
                        return Err(HaltStateError::UnexpectedResponse(format!(
                            "status {status}: {body}"
                        )));
                    }
                },
                Err(err) => {
                    if attempt == self.retry_count {
                        return Err(HaltStateError::Connection(err.to_string()));
                    }
                    tokio::time::sleep(Duration::from_millis(200 * (attempt + 1) as u64)).await;
                }
            }
        }
        Err(HaltStateError::UnexpectedResponse("retry exhausted".to_string()))
    }

    async fn get_approval(&self, approval_id: &str) -> Result<ApprovalDecision, HaltStateError> {
        let paths = [
            format!("/api/sentinel/approval/{approval_id}"),
            format!("/api/sentinel/approvals/{approval_id}"),
        ];
        for (idx, path) in paths.iter().enumerate() {
            let url = format!("{}{}", self.base_url, path);
            let resp = self
                .http
                .get(url)
                .headers(self.headers())
                .send()
                .await
                .map_err(|e| HaltStateError::Connection(e.to_string()))?;
            if resp.status() == StatusCode::NOT_FOUND && idx == 0 {
                continue;
            }
            if resp.status() == StatusCode::UNAUTHORIZED {
                return Err(HaltStateError::Auth("unauthorized".to_string()));
            }
            if resp.status() == StatusCode::TOO_MANY_REQUESTS {
                return Err(HaltStateError::RateLimit("rate limited".to_string()));
            }
            if resp.status() != StatusCode::OK {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(HaltStateError::UnexpectedResponse(format!(
                    "status {status}: {body}"
                )));
            }
            let payload: ApprovalStatusPayload = resp.json().await.map_err(|e| {
                HaltStateError::Serialization(format!("approval parse error: {e}"))
            })?;
            let status = ApprovalStatus::from_str(&payload.status).unwrap_or(ApprovalStatus::Pending);
            return Ok(ApprovalDecision {
                request_id: approval_id.to_string(),
                status,
                approver: payload.approver,
                reason: payload.reason,
                agent_id: payload.agent_id,
                action: payload.action,
                decided_at: payload.decided_at,
                is_catchup: false,
            });
        }
        Err(HaltStateError::UnexpectedResponse("approval not found".to_string()))
    }
}

fn invalid_guard_response(field: &str) -> HaltStateError {
    HaltStateError::InvalidPermit {
        reason: format!("executable guard response is missing {field}"),
    }
}

fn required_guard_field(value: Option<&str>, field: &str) -> Result<String, HaltStateError> {
    match value {
        Some(value) if !value.trim().is_empty() => Ok(value.to_string()),
        _ => Err(invalid_guard_response(field)),
    }
}

fn required_guard_uuid(
    value: Option<&str>,
    field: &str,
) -> Result<String, HaltStateError> {
    let exact = required_guard_field(value, field)?;
    let parsed = uuid::Uuid::parse_str(&exact)
        .map_err(|_| invalid_guard_response(field))?;
    if parsed.to_string() != exact.to_lowercase() {
        return Err(invalid_guard_response(field));
    }
    Ok(exact)
}

fn validate_optional_guard_input(
    field: &str,
    value: Option<&str>,
) -> Result<(), HaltStateError> {
    if value.is_some_and(|candidate| candidate.trim().is_empty()) {
        return Err(HaltStateError::InvalidPermit {
            reason: format!("{field} must be omitted or nonempty"),
        });
    }
    Ok(())
}

fn authenticated_headers(
    tenant_id: &str,
    api_key: &str,
) -> Result<HeaderMap, HaltStateError> {
    let tenant_header = HeaderValue::from_str(tenant_id).map_err(|_| {
        HaltStateError::UnexpectedResponse(
            "tenant_id contains invalid HTTP header characters".to_string(),
        )
    })?;
    let api_key_header = HeaderValue::from_str(api_key).map_err(|_| {
        HaltStateError::UnexpectedResponse(
            "api_key contains invalid HTTP header characters".to_string(),
        )
    })?;
    let mut headers = HeaderMap::new();
    headers.insert("X-Tenant-Id", tenant_header);
    headers.insert("X-API-Key", api_key_header);
    Ok(headers)
}

fn validate_governed_permit(permit: &Permit) -> Result<(), HaltStateError> {
    if !permit.governance_active {
        return Err(HaltStateError::InvalidPermit {
            reason: "governance is inactive; there is no governed outcome to report".to_string(),
        });
    }
    if permit.idempotency_key.trim().is_empty() {
        return Err(HaltStateError::InvalidPermit {
            reason: "idempotency_key is missing".to_string(),
        });
    }
    if permit.action.trim().is_empty() {
        return Err(HaltStateError::InvalidPermit {
            reason: "action is missing".to_string(),
        });
    }
    for (field, value) in [
        ("agent_id", permit.agent_id.as_deref()),
        ("operation_id", permit.operation_id.as_deref()),
        ("policy_version", permit.policy_version.as_deref()),
        ("decision_event_id", permit.decision_event_id.as_deref()),
        ("resource", permit.resource.as_deref()),
        ("risk_class", permit.risk_class.as_deref()),
        ("permit_token", permit.permit_token.as_deref()),
        ("permit_expires_at", permit.permit_expires_at.as_deref()),
    ] {
        required_guard_field(value, field)?;
    }
    required_guard_uuid(permit.operation_id.as_deref(), "operation_id")?;
    required_guard_uuid(
        permit.decision_event_id.as_deref(),
        "decision_event_id",
    )?;
    if !permit.approval_id.is_empty() {
        required_guard_uuid(Some(&permit.approval_id), "approval_id")?;
    }
    Ok(())
}

fn validate_guard_receipt(receipt: GuardReceipt) -> Result<GuardReceipt, HaltStateError> {
    if !receipt.received {
        return Err(HaltStateError::Serialization(
            "guard receipt was not durably received".to_string(),
        ));
    }
    if uuid::Uuid::parse_str(&receipt.receipt_event_id).is_err() {
        return Err(HaltStateError::Serialization(
            "guard receipt event ID must be a UUID".to_string(),
        ));
    }
    if receipt.receipt_hash.trim().is_empty() {
        return Err(HaltStateError::Serialization(
            "guard receipt hash must not be empty".to_string(),
        ));
    }
    Ok(receipt)
}

#[derive(serde::Deserialize)]
struct GuardReceiptWire {
    #[serde(flatten)]
    receipt: GuardReceipt,
    #[serde(default)]
    evidence_id: Option<String>,
}

fn validate_guard_receipt_wire(wire: GuardReceiptWire) -> Result<(GuardReceipt, Option<String>), HaltStateError> {
    validate_guard_receipt(wire.receipt).map(|receipt| (receipt, wire.evidence_id))
}

fn report_failure_reason(error: &HaltStateError) -> String {
    match error {
        HaltStateError::Connection(_) => "transport failed after retries".to_string(),
        HaltStateError::Auth(_) => "authentication was rejected".to_string(),
        HaltStateError::RateLimit(_) => "rate limit was exhausted".to_string(),
        HaltStateError::Serialization(_) => "receipt response was invalid".to_string(),
        HaltStateError::UnexpectedResponse(message) if message.starts_with("status ") => {
            message
                .split_once(':')
                .map(|(status, _)| format!("report was rejected with {status}"))
                .unwrap_or_else(|| "report was rejected".to_string())
        }
        HaltStateError::UnexpectedResponse(message) => message.clone(),
        _ => "report failed".to_string(),
    }
}

#[derive(serde::Deserialize)]
struct ApprovalStatusPayload {
    status: String,
    approver: Option<String>,
    reason: Option<String>,
    agent_id: Option<String>,
    action: Option<String>,
    decided_at: Option<String>,
}

#[derive(serde::Deserialize)]
struct SseEnvelope {
    #[serde(rename = "type")]
    event_type: Option<String>,
    request_id: Option<String>,
    status: Option<String>,
    approver: Option<String>,
    reason: Option<String>,
    agent_id: Option<String>,
    action: Option<String>,
    decided_at: Option<String>,
    timestamp: Option<String>,
    is_catchup: Option<bool>,
}

async fn parse_response<T: DeserializeOwned>(resp: reqwest::Response) -> Result<T, HaltStateError> {
    let status = resp.status();
    match status {
        StatusCode::OK => resp
            .json::<T>()
            .await
            .map_err(|e| HaltStateError::Serialization(e.to_string())),
        StatusCode::UNAUTHORIZED => Err(HaltStateError::Auth("unauthorized".to_string())),
        StatusCode::TOO_MANY_REQUESTS => Err(HaltStateError::RateLimit("rate limited".to_string())),
        _ => {
            let body = resp.text().await.unwrap_or_default();
            Err(HaltStateError::UnexpectedResponse(format!(
                "status {status}: {body}"
            )))
        }
    }
}

async fn stream_approvals(
    http: HttpClient,
    base_url: &str,
    tenant_id: &str,
    headers: HeaderMap,
    last_seen: Option<String>,
    callback: std::sync::Arc<dyn Fn(ApprovalDecision) + Send + Sync>,
    stop_rx: &mut watch::Receiver<bool>,
) -> Result<Option<String>, HaltStateError> {
    let mut url = Url::parse(&format!("{}/api/sentinel/approvals/stream", base_url)).map_err(|e| {
        HaltStateError::UnexpectedResponse(format!("bad url: {e}"))
    })?;
    url.query_pairs_mut().append_pair("tenant_id", tenant_id);
    if let Some(ref seen) = last_seen {
        url.query_pairs_mut().append_pair("last_seen", seen);
    }

    let resp = http.get(url).headers(headers).send().await.map_err(|e| {
        HaltStateError::Connection(e.to_string())
    })?;

    if resp.status() != StatusCode::OK {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(HaltStateError::UnexpectedResponse(format!(
            "sse status {status}: {body}"
        )));
    }

    let mut buffer: Vec<u8> = Vec::new();
    let mut latest = last_seen;
    let mut stream = resp.bytes_stream();

    loop {
        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    return Ok(latest);
                }
            }
            item = stream.next() => {
                match item {
                    Some(Ok(chunk)) => {
                        buffer.extend_from_slice(&chunk);
                        while let Some(pos) = buffer.iter().position(|b| *b == b'\n') {
                            let line = buffer.drain(..=pos).collect::<Vec<u8>>();
                            let line = String::from_utf8_lossy(&line).trim().to_string();
                            if line.is_empty() || line.starts_with(':') {
                                continue;
                            }
                            if let Some(payload) = line.strip_prefix("data:") {
                                let payload = payload.trim();
                                if payload.is_empty() {
                                    continue;
                                }
                                if let Ok(envelope) = serde_json::from_str::<SseEnvelope>(payload) {
                                    if let Some(decision) = envelope_to_decision(envelope) {
                                        if decision.decided_at.is_some() {
                                            latest = decision.decided_at.clone();
                                        }
                                        callback(decision);
                                    }
                                }
                            }
                        }
                    }
                    Some(Err(err)) => return Err(HaltStateError::Connection(err.to_string())),
                    None => return Ok(latest),
                }
            }
        }
    }
}

fn envelope_to_decision(envelope: SseEnvelope) -> Option<ApprovalDecision> {
    let event_type = envelope.event_type.unwrap_or_default();
    match event_type.as_str() {
        "APPROVAL_DECISION" => {
            let status = ApprovalStatus::from_str(envelope.status.as_deref().unwrap_or("pending"))?;
            Some(ApprovalDecision {
                request_id: envelope.request_id.unwrap_or_default(),
                status,
                approver: envelope.approver,
                reason: envelope.reason,
                agent_id: envelope.agent_id,
                action: envelope.action,
                decided_at: envelope.decided_at.or(envelope.timestamp),
                is_catchup: envelope.is_catchup.unwrap_or(false),
            })
        }
        "APPROVAL_CREATED" => Some(ApprovalDecision {
            request_id: envelope.request_id.unwrap_or_default(),
            status: ApprovalStatus::Pending,
            approver: envelope.approver,
            reason: envelope.reason,
            agent_id: envelope.agent_id,
            action: envelope.action,
            decided_at: envelope.timestamp,
            is_catchup: envelope.is_catchup.unwrap_or(false),
        }),
        _ => None,
    }
}

async fn kill_switch_status(
    http: &HttpClient,
    base_url: &str,
    headers: HeaderMap,
    agent_id: &str,
) -> Result<String, HaltStateError> {
    let mut url = Url::parse(&format!("{}/api/sentinel/heartbeat", base_url)).map_err(|e| {
        HaltStateError::UnexpectedResponse(format!("bad url: {e}"))
    })?;
    url.query_pairs_mut().append_pair("agent_id", agent_id);
    let resp = http.get(url).headers(headers).send().await.map_err(|e| {
        HaltStateError::Connection(e.to_string())
    })?;
    if resp.status() == StatusCode::UNAUTHORIZED {
        return Err(HaltStateError::Auth("unauthorized".to_string()));
    }
    if resp.status() != StatusCode::OK {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(HaltStateError::UnexpectedResponse(format!(
            "status {status}: {body}"
        )));
    }
    let payload: Value = resp.json().await.map_err(|e| HaltStateError::Serialization(e.to_string()))?;
    let status = payload.get("status").and_then(|v| v.as_str()).unwrap_or("OK");
    Ok(status.to_uppercase())
}

fn first_non_empty(a: Option<String>, b: Option<String>) -> Option<String> {
    match a {
        Some(value) if !value.trim().is_empty() => Some(value),
        _ => b.filter(|value| !value.trim().is_empty()),
    }
}

fn parse_timeout_env(var: &str) -> Option<Duration> {
    let value = std::env::var(var).ok()?;
    let parsed = value.parse::<f64>().ok()?;
    if parsed <= 0.0 {
        return None;
    }
    Some(Duration::from_secs_f64(parsed))
}

fn parse_bool_env(var: &str) -> Option<bool> {
    let value = std::env::var(var).ok()?;
    let v = value.to_lowercase();
    Some(v == "1" || v == "true" || v == "yes" || v == "on")
}

fn ensure_runtime() -> Result<(), HaltStateError> {
    if tokio::runtime::Handle::try_current().is_err() {
        return Err(HaltStateError::UnexpectedResponse(
            "tokio runtime not found".to_string(),
        ));
    }
    Ok(())
}

impl Client {
    /// Return the resolved tenant ID, API key, agent ID and base URL for an integration.
    pub fn connection_settings(&self) -> (&str, &str, &str, &str) {
        let api_key = self.headers.get("x-api-key").and_then(|value| value.to_str().ok()).unwrap_or_default();
        (&self.tenant_id, api_key, &self.agent_id, &self.base_url)
    }
}
