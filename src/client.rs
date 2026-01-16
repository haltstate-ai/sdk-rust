use crate::error::HaltStateError;
use crate::types::{ApprovalDecision, ApprovalStatus, CheckResult, Decision, Permit};
use futures_util::StreamExt;
use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::{Client as HttpClient, StatusCode, Url};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::{mpsc, watch};

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub tenant_id: Option<String>,
    pub api_key: Option<String>,
    pub base_url: Option<String>,
    pub timeout: Option<Duration>,
    pub fail_open: Option<bool>,
    pub retry_count: Option<u32>,
    pub agent_id: Option<String>,
    pub enable_kill_switch: Option<bool>,
    pub kill_switch_interval: Option<Duration>,
}

pub struct Client {
    http: HttpClient,
    base_url: String,
    tenant_id: String,
    api_key: String,
    fail_open: bool,
    retry_count: u32,
    agent_id: String,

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

        let http = HttpClient::builder().timeout(timeout).build().map_err(|e| {
            HaltStateError::UnexpectedResponse(format!("failed to build http client: {e}"))
        })?;

        let client = Client {
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
            tenant_id,
            api_key,
            fail_open,
            retry_count,
            agent_id,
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
                if self.fail_open {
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

    pub async fn guard(
        &self,
        action: &str,
        params: Value,
        idempotency_key: Option<&str>,
        agent_id: Option<&str>,
    ) -> Result<Permit, HaltStateError> {
        let mut body = serde_json::Map::new();
        body.insert("agent_id".to_string(), json!(self.pick_agent(agent_id)));
        body.insert("action".to_string(), json!(action));
        body.insert("params".to_string(), params);
        if let Some(key) = idempotency_key {
            body.insert("idempotency_key".to_string(), json!(key));
        }

        #[derive(serde::Deserialize)]
        struct GuardResponse {
            status: String,
            approval_id: Option<String>,
            approved_at: Option<String>,
            approver: Option<String>,
            reason: Option<String>,
            policy_id: Option<String>,
        }

        let resp: GuardResponse = match self.post_json_with_retry("/api/sentinel/action/guard", Value::Object(body)).await {
            Ok(value) => value,
            Err(err) => {
                if self.fail_open {
                    return Ok(Permit {
                        approval_id: String::new(),
                        action: action.to_string(),
                        idempotency_key: idempotency_key.unwrap_or("").to_string(),
                        approved_at: None,
                        approver: None,
                    });
                }
                return Err(err);
            }
        };

        match resp.status.as_str() {
            "allowed" | "approved" => Ok(Permit {
                approval_id: resp.approval_id.unwrap_or_default(),
                action: action.to_string(),
                idempotency_key: idempotency_key.unwrap_or("").to_string(),
                approved_at: resp.approved_at,
                approver: resp.approver,
            }),
            "pending" => Err(HaltStateError::ApprovalPending {
                approval_id: resp.approval_id.unwrap_or_default(),
                idempotency_key: idempotency_key.unwrap_or("").to_string(),
                action: action.to_string(),
            }),
            "denied" => Err(HaltStateError::ActionDenied {
                reason: resp.reason.unwrap_or_else(|| "denied".to_string()),
                policy_id: resp.policy_id,
            }),
            "expired" => Err(HaltStateError::ActionExpired {
                idempotency_key: idempotency_key.unwrap_or("").to_string(),
            }),
            other => Err(HaltStateError::UnexpectedResponse(format!(
                "unknown guard status: {other}"
            ))),
        }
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
                    if !self.fail_open {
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
        let base_url = self.base_url.clone();
        let tenant_id = self.tenant_id.clone();
        let api_key = self.api_key.clone();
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
                    &api_key,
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
        let base_url = self.base_url.clone();
        let tenant_id = self.tenant_id.clone();
        let api_key = self.api_key.clone();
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
                        match kill_switch_status(&http, &base_url, &tenant_id, &api_key, &agent).await {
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
        let mut headers = HeaderMap::new();
        headers.insert("X-Tenant-Id", HeaderValue::from_str(&self.tenant_id).unwrap());
        headers.insert("X-API-Key", HeaderValue::from_str(&self.api_key).unwrap());
        headers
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
                    StatusCode::OK => return parse_response(resp).await,
                    StatusCode::UNAUTHORIZED => return Err(HaltStateError::Auth("unauthorized".to_string())),
                    StatusCode::TOO_MANY_REQUESTS => {
                        if attempt == self.retry_count {
                            return Err(HaltStateError::RateLimit("rate limited".to_string()));
                        }
                        tokio::time::sleep(Duration::from_millis(300 * (attempt + 1) as u64)).await;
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
    api_key: &str,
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

    let mut headers = HeaderMap::new();
    headers.insert("X-Tenant-Id", HeaderValue::from_str(tenant_id).unwrap());
    headers.insert("X-API-Key", HeaderValue::from_str(api_key).unwrap());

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
    tenant_id: &str,
    api_key: &str,
    agent_id: &str,
) -> Result<String, HaltStateError> {
    let mut url = Url::parse(&format!("{}/api/sentinel/heartbeat", base_url)).map_err(|e| {
        HaltStateError::UnexpectedResponse(format!("bad url: {e}"))
    })?;
    url.query_pairs_mut().append_pair("agent_id", agent_id);
    let mut headers = HeaderMap::new();
    headers.insert("X-Tenant-Id", HeaderValue::from_str(tenant_id).unwrap());
    headers.insert("X-API-Key", HeaderValue::from_str(api_key).unwrap());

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
