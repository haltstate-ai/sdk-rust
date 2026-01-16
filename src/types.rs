use serde::{Deserialize, Serialize};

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Permit {
    pub approval_id: String,
    pub action: String,
    pub idempotency_key: String,
    pub approved_at: Option<String>,
    pub approver: Option<String>,
}

impl Permit {
    pub fn to_audit_value(&self) -> serde_json::Value {
        serde_json::json!({
            "approval_id": self.approval_id,
            "action": self.action,
            "idempotency_key": self.idempotency_key,
            "approved_at": self.approved_at,
            "approver": self.approver,
        })
    }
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
