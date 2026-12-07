use thiserror::Error;

#[derive(Debug, Error)]
pub enum HaltStateError {
    #[error("connection error: {0}")]
    Connection(String),
    #[error("auth error: {0}")]
    Auth(String),
    #[error("rate limit error: {0}")]
    RateLimit(String),
    #[error("approval timeout")]
    ApprovalTimeout,
    #[error("approval pending: {approval_id}")]
    ApprovalPending {
        approval_id: String,
        idempotency_key: String,
        action: String,
    },
    #[error("action denied: {reason}")]
    ActionDenied {
        reason: String,
        policy_id: Option<String>,
    },
    #[error("action expired: {idempotency_key}")]
    ActionExpired {
        idempotency_key: String,
    },
    #[error("action already started: {status} ({idempotency_key})")]
    ActionAlreadyStarted {
        status: String,
        idempotency_key: String,
        action: String,
        operation_id: Option<String>,
        outcome: Option<String>,
    },
    #[error("invalid governed permit: {reason}")]
    InvalidPermit {
        reason: String,
    },
    #[error(
        "unable to confirm durable guard outcome receipt: {reason} \
         ({idempotency_key}, report {report_id})"
    )]
    OutcomeReport {
        idempotency_key: String,
        report_id: String,
        reason: String,
    },
    #[error("kill switch triggered: {status}")]
    KillSwitchTriggered { status: String },
    #[error("unexpected response: {0}")]
    UnexpectedResponse(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}
