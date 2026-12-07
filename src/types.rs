use crate::error::HaltStateError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Decision {
    Allow,
    Deny,
    ApprovalRequired,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub decision: Decision,
    pub reason: String,
    #[serde(default)]
    pub policy_id: Option<String>,
    #[serde(default)]
    pub latency_ms: u64,
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub approval_id: Option<String>,
}

/// Additive wrapper preserves public `CheckResult` struct-literal compatibility.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceContext { pub correlation_id: String, pub conversation_id: Option<String>, pub message_id: Option<String>, pub customer_reference: Option<String>, pub request_id: Option<String> }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceCheckResult { pub check: CheckResult, pub context: EvidenceContext, pub evidence_id: Option<String>, pub action: String, pub agent_id: String }
/// Additive wrapper retains guard context without changing Permit literals.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidencePermit { pub permit: Permit, pub context: EvidenceContext, pub evidence_id: Option<String> }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardStartReceipt { pub received: bool, pub duplicate: bool, pub start_event_id: String, pub start_hash: String, pub evidence_id: Option<String> }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttachmentReceipt { pub state: String, pub attachment_id: Option<String>, pub evidence_id: Option<String>, pub content_digest: Option<String>, pub expires_at: Option<String>, pub error: Option<String> }

/// Additive context for new capture-aware methods. The original
/// `EvidenceContext` remains unchanged for exhaustive struct literals.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtendedEvidenceContext {
    #[serde(flatten)]
    pub context: EvidenceContext,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceCheckCapture {
    pub checked: EvidenceCheckResult,
    pub context: ExtendedEvidenceContext,
    #[serde(default)]
    pub input_capture: Option<AttachmentReceipt>,
    #[serde(default)]
    pub capture_state: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidencePermitCapture {
    pub guarded: EvidencePermit,
    pub context: ExtendedEvidenceContext,
    #[serde(default)]
    pub input_capture: Option<AttachmentReceipt>,
    #[serde(default)]
    pub capture_state: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardOutcomeCapture {
    pub receipt: GuardReceipt,
    #[serde(default)]
    pub evidence_id: Option<String>,
    #[serde(default)]
    pub output_capture: Option<AttachmentReceipt>,
    #[serde(default)]
    pub capture_state: Option<String>,
}

/// Strict context for an ordinary observation. All fields are optional, and
/// no arbitrary policy, tenant, or provider keys can be serialized.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ObservationContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub customer_reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
}

/// An ordinary connected message or business event, never policy authority.
#[derive(Debug, Clone)]
pub struct Observation {
    pub agent_id: String,
    pub event_id: String,
    pub action: String,
    pub direction: String,
    pub occurred_at: Option<String>,
    pub evidence_context: ObservationContext,
    pub external_references: Vec<ExternalReference>,
    pub content: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalReference { pub kind: String, pub value: String }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservationReceipt {
    pub evidence_id: String,
    pub activity_id: String,
    pub record_state: String,
    pub content_state: String,
    pub governance_state: String,
    pub duplicate: bool,
    #[serde(default)]
    pub attachment_receipt: Option<AttachmentReceipt>,
}

impl CheckResult {
    pub fn allowed(&self) -> bool {
        self.decision == Decision::Allow
    }

    pub fn denied(&self) -> bool {
        self.decision == Decision::Deny
    }

    pub fn requires_approval(&self) -> bool {
        self.decision == Decision::ApprovalRequired
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Permit {
    pub approval_id: String,
    pub action: String,
    pub idempotency_key: String,
    pub approved_at: Option<String>,
    pub approver: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub operation_id: Option<String>,
    #[serde(default)]
    pub policy_id: Option<String>,
    #[serde(default)]
    pub policy_version: Option<String>,
    #[serde(default)]
    pub decision_event_id: Option<String>,
    #[serde(default)]
    pub resource: Option<String>,
    #[serde(default)]
    pub risk_class: Option<String>,
    #[serde(default, skip_serializing)]
    pub permit_token: Option<String>,
    #[serde(default)]
    pub permit_expires_at: Option<String>,
    #[serde(default = "default_governance_active")]
    pub governance_active: bool,
}

impl Permit {
    pub fn to_audit_value(&self) -> serde_json::Value {
        serde_json::json!({
            "approval_id": self.approval_id,
            "action": self.action,
            "idempotency_key": self.idempotency_key,
            "approved_at": self.approved_at,
            "approver": self.approver,
            "agent_id": self.agent_id,
            "operation_id": self.operation_id,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "decision_event_id": self.decision_event_id,
            "resource": self.resource,
            "risk_class": self.risk_class,
            "permit_expires_at": self.permit_expires_at,
            "governance_active": self.governance_active,
        })
    }

    /// Check the permit immediately before starting the external action.
    ///
    /// Inactive governance never constitutes executable authority.
    pub fn ensure_current(&self) -> Result<(), HaltStateError> {
        if !self.governance_active {
            return Err(HaltStateError::InvalidPermit {
                reason: "governance is inactive; there is no executable permit"
                    .to_string(),
            });
        }
        if self.idempotency_key.trim().is_empty() {
            return Err(HaltStateError::InvalidPermit {
                reason: "idempotency_key is missing".to_string(),
            });
        }
        if self.action.trim().is_empty() {
            return Err(HaltStateError::InvalidPermit {
                reason: "action is missing".to_string(),
            });
        }
        for (field, value) in [
            ("agent_id", self.agent_id.as_deref()),
            ("operation_id", self.operation_id.as_deref()),
            ("policy_version", self.policy_version.as_deref()),
            ("decision_event_id", self.decision_event_id.as_deref()),
            ("resource", self.resource.as_deref()),
            ("risk_class", self.risk_class.as_deref()),
            ("permit_token", self.permit_token.as_deref()),
        ] {
            if value
                .map(str::trim)
                .filter(|candidate| !candidate.is_empty())
                .is_none()
            {
                return Err(HaltStateError::InvalidPermit {
                    reason: format!("{field} is missing"),
                });
            }
        }
        for (field, value) in [
            ("operation_id", self.operation_id.as_deref()),
            ("decision_event_id", self.decision_event_id.as_deref()),
        ] {
            let exact = value.expect("required governed field checked above");
            let valid = uuid::Uuid::parse_str(exact)
                .map(|parsed| parsed.to_string() == exact.to_lowercase())
                .unwrap_or(false);
            if !valid {
                return Err(HaltStateError::InvalidPermit {
                    reason: format!("{field} must be a canonical UUID"),
                });
            }
        }
        if !self.approval_id.is_empty() {
            let valid = uuid::Uuid::parse_str(&self.approval_id)
                .map(|parsed| parsed.to_string() == self.approval_id.to_lowercase())
                .unwrap_or(false);
            if !valid {
                return Err(HaltStateError::InvalidPermit {
                    reason: "approval_id must be a canonical UUID".to_string(),
                });
            }
        }
        let expires_at = self
            .permit_expires_at
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| HaltStateError::InvalidPermit {
                reason: "permit_expires_at is missing".to_string(),
            })?;
        let parsed = DateTime::parse_from_rfc3339(expires_at).map_err(|_| {
            HaltStateError::InvalidPermit {
                reason: "permit_expires_at must be an RFC3339 timestamp with a timezone"
                    .to_string(),
            }
        })?;
        if parsed.with_timezone(&Utc) <= Utc::now() {
            return Err(HaltStateError::ActionExpired {
                idempotency_key: self.idempotency_key.clone(),
            });
        }
        Ok(())
    }
}

impl fmt::Debug for Permit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Permit")
            .field("approval_id", &self.approval_id)
            .field("action", &self.action)
            .field("idempotency_key", &self.idempotency_key)
            .field("approved_at", &self.approved_at)
            .field("approver", &self.approver)
            .field("agent_id", &self.agent_id)
            .field("operation_id", &self.operation_id)
            .field("policy_id", &self.policy_id)
            .field("policy_version", &self.policy_version)
            .field("decision_event_id", &self.decision_event_id)
            .field("resource", &self.resource)
            .field("risk_class", &self.risk_class)
            .field("permit_expires_at", &self.permit_expires_at)
            .field("governance_active", &self.governance_active)
            .finish()
    }
}

fn default_governance_active() -> bool {
    true
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum GuardOutcome {
    Success,
    Error,
}

impl GuardOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            GuardOutcome::Success => "success",
            GuardOutcome::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuardReceipt {
    pub received: bool,
    pub receipt_event_id: String,
    pub receipt_hash: String,
    pub duplicate: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Rejected,
    Expired,
}

impl ApprovalStatus {
    pub fn from_str(value: &str) -> Option<Self> {
        match value.to_lowercase().as_str() {
            "pending" => Some(ApprovalStatus::Pending),
            "approved" => Some(ApprovalStatus::Approved),
            "rejected" => Some(ApprovalStatus::Rejected),
            "expired" => Some(ApprovalStatus::Expired),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalDecision {
    pub request_id: String,
    pub status: ApprovalStatus,
    #[serde(default)]
    pub approver: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub decided_at: Option<String>,
    #[serde(default)]
    pub is_catchup: bool,
}

impl ApprovalDecision {
    pub fn approved(&self) -> bool {
        self.status == ApprovalStatus::Approved
    }

    pub fn rejected(&self) -> bool {
        self.status == ApprovalStatus::Rejected
    }

    pub fn expired(&self) -> bool {
        self.status == ApprovalStatus::Expired
    }
}
