//! Data publish handler (Redis MQ / HTTP mode)
//!
//! Email sessions and HTTP sessions are published with queue capacity limits
//! to prevent OOM when the consumer (Engine) is slower than the producer (Sniffer).
//!
//! Redis Streams are the primary durable transport for session data.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::{debug, error, warn};
use vigilyx_core::{EmailSession, HttpSession};
use vigilyx_db::mq::{StreamClient, streams};

/// Maximum XADD retry attempts before giving up.
const XADD_MAX_RETRIES: u32 = 3;
/// Base backoff duration for XADD retries (doubles each attempt: 100 → 200 → 400 ms).
const XADD_BASE_BACKOFF_MS: u64 = 100;

/// emailSessionPublishQueue largeCapacity (Prevent OOM)
///
/// When Engine Processslower than Sniffer packet, WaitPublishofemailSession
/// tokio QueueMedium. hopsPublish Alert.
const MAX_EMAIL_PUBLISH_QUEUE: u64 = 50_000;

/// dataPublishhandler - MQ HTTP mode
#[derive(Clone)]
pub struct DataPublisher {
    /// PublishMode
    mode: PublishMode,
    /// Tokio Runtimehandle (Used for Tokio ThreadFound in)
    runtime_handle: Option<tokio::runtime::Handle>,
    /// emailSessionWaitPublishcount ()
    email_pending: Arc<AtomicU64>,
    /// Email snapshots dropped at the queue limit or left unconfirmed by HTTP.
    email_dropped: Arc<AtomicU64>,
    /// XADD failures after all retries exhausted (sessions permanently lost)
    xadd_failures: Arc<AtomicU64>,
}

#[derive(Clone)]
pub enum PublishMode {
    /// Redis Streams (primary, at-least-once delivery)
    Mq { stream: Arc<StreamClient> },
    /// HTTP API (legacy fallback when Redis unavailable)
    Http {
        client: Arc<reqwest::Client>,
        api_url: String,
    },
}

#[derive(serde::Deserialize)]
struct SessionImportReply {
    success: bool,
    data: Option<SessionImportCounts>,
}

#[derive(serde::Deserialize)]
struct SessionImportCounts {
    imported: usize,
    total: usize,
}

enum SessionImportOutcome {
    Confirmed,
    TooLarge,
}

async fn post_email_sessions(
    client: &reqwest::Client,
    url: &str,
    sessions: &[EmailSession],
) -> anyhow::Result<SessionImportOutcome> {
    let response = client.post(url).json(sessions).send().await?;
    if response.status() == reqwest::StatusCode::PAYLOAD_TOO_LARGE {
        return Ok(SessionImportOutcome::TooLarge);
    }
    anyhow::ensure!(response.status().is_success(), "HTTP {}", response.status());
    let reply: SessionImportReply = response.json().await?;
    anyhow::ensure!(
        reply.success
            && reply.data.is_some_and(
                |counts| counts.imported == sessions.len() && counts.total == sessions.len()
            ),
        "API did not confirm all {} session snapshots",
        sessions.len(),
    );
    Ok(SessionImportOutcome::Confirmed)
}

/// Return the number of unconfirmed snapshots, including individual records
/// larger than the endpoint limit. Preserve input order when a batch is split.
async fn publish_http_email_sessions(
    client: &reqwest::Client,
    url: &str,
    sessions: &[EmailSession],
) -> u64 {
    let mut batches = vec![sessions];
    let mut failed = 0;
    while let Some(batch) = batches.pop() {
        for attempt in 1..=XADD_MAX_RETRIES {
            match post_email_sessions(client, url, batch).await {
                Ok(SessionImportOutcome::Confirmed) => break,
                Ok(SessionImportOutcome::TooLarge) => {
                    if batch.len() > 1 {
                        let (left, right) = batch.split_at(batch.len() / 2);
                        batches.push(right);
                        batches.push(left);
                    } else {
                        failed += 1;
                        error!(session_id = %batch[0].id, "Email snapshot exceeds HTTP import limit");
                    }
                    break;
                }
                Err(error) if attempt == XADD_MAX_RETRIES => {
                    failed += batch.len() as u64;
                    error!(count = batch.len(), attempt, %error, "HTTP email import unconfirmed after retries");
                }
                Err(_) => {
                    let backoff_ms = XADD_BASE_BACKOFF_MS * (1 << (attempt - 1));
                    tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
                }
            }
        }
    }
    failed
}

impl DataPublisher {
    /// CreateNewofPublishhandler
    pub fn new(mode: PublishMode) -> Self {
        // GetWhenfirstRuntimehandle
        let runtime_handle = tokio::runtime::Handle::try_current().ok();
        Self {
            mode,
            runtime_handle,
            email_pending: Arc::new(AtomicU64::new(0)),
            email_dropped: Arc::new(AtomicU64::new(0)),
            xadd_failures: Arc::new(AtomicU64::new(0)),
        }
    }

    /// SetRuntimehandle (Used for Tokio ContextMediuminitialize givingWorker thread)
    pub fn with_runtime_handle(mut self, handle: tokio::runtime::Handle) -> Self {
        self.runtime_handle = Some(handle);
        self
    }

    /// BatchPublishSession
    /// Note: Methodpossibly Tokio ThreadMedium,UsestoreofRuntimehandle
    pub fn publish(&self, sessions: Vec<EmailSession>) {
        if sessions.is_empty() {
            return;
        }

        let session_count = sessions.len() as u64;

        // Check: preventconsumer (Engine) slower thanproducer tokio Queueinfinite growth
        let pending = self.email_pending.load(Ordering::Relaxed);
        if pending >= MAX_EMAIL_PUBLISH_QUEUE {
            self.email_dropped
                .fetch_add(session_count, Ordering::Relaxed);
            warn!(
                pending = pending,
                capacity = MAX_EMAIL_PUBLISH_QUEUE,
                dropped = session_count,
                total_dropped = self.email_dropped.load(Ordering::Relaxed),
                "emailSessionPublishdrop! WaitPublishQueuealreadyfull (Engine 载)"
            );
            return;
        }

        // UsestoreofRuntimehandle, GetWhenfirstof
        let handle = match &self.runtime_handle {
            Some(h) => h.clone(),
            None => match tokio::runtime::Handle::try_current() {
                Ok(h) => h,
                Err(_) => {
                    debug!("无法Get Tokio Runtime，hopsPublish");
                    return;
                }
            },
        };

        // AddWaitPublishcount
        self.email_pending
            .fetch_add(session_count, Ordering::Relaxed);
        let pending_counter = self.email_pending.clone();

        match &self.mode {
            PublishMode::Mq { stream } => {
                let stream_client = stream.clone();
                let xadd_failures = self.xadd_failures.clone();
                handle.spawn(async move {
                    // Primary: Redis Streams (durable, at-least-once)
                    // Retry with exponential backoff: 100ms → 200ms → 400ms
                    let mut last_err = None;
                    for attempt in 1..=XADD_MAX_RETRIES {
                        match stream_client
                            .xadd_batch(streams::EMAIL_SESSIONS, &sessions)
                            .await
                        {
                            Ok(_) => {
                                if attempt > 1 {
                                    debug!(
                                        attempt,
                                        count = sessions.len(),
                                        "Stream XADD email sessions succeeded after retry"
                                    );
                                }
                                last_err = None;
                                break;
                            }
                            Err(e) => {
                                warn!(
                                    count = sessions.len(),
                                    attempt,
                                    max_retries = XADD_MAX_RETRIES,
                                    "Stream XADD email sessions failed: {}",
                                    e
                                );
                                last_err = Some(e);
                                if attempt < XADD_MAX_RETRIES {
                                    let backoff_ms = XADD_BASE_BACKOFF_MS * (1 << (attempt - 1));
                                    tokio::time::sleep(std::time::Duration::from_millis(
                                        backoff_ms,
                                    ))
                                    .await;
                                }
                            }
                        }
                    }
                    if let Some(e) = last_err {
                        let total = xadd_failures.fetch_add(session_count, Ordering::Relaxed)
                            + session_count;
                        error!(
                            count = sessions.len(),
                            total_xadd_failures = total,
                            "Stream XADD email sessions permanently failed after {} retries, \
                             {} sessions LOST: {}",
                            XADD_MAX_RETRIES,
                            sessions.len(),
                            e
                        );
                    }
                    let _ =
                        pending_counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                            Some(v.saturating_sub(session_count))
                        });
                });
            }
            PublishMode::Http { client, api_url } => {
                let client = client.clone();
                let api_url = api_url.clone();
                let dropped = self.email_dropped.clone();
                handle.spawn(async move {
                    let url = format!("{}/api/import/sessions", api_url);
                    let failed = publish_http_email_sessions(&client, &url, &sessions).await;
                    if failed > 0 {
                        dropped.fetch_add(failed, Ordering::Relaxed);
                    }
                    // Publishcomplete, WaitPublishcount
                    let _ =
                        pending_counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                            Some(v.saturating_sub(session_count))
                        });
                });
            }
        }
    }

    /// Publish HTTP Session data security engine (HTTP mode)
    pub fn publish_http_sessions(&self, sessions: Vec<HttpSession>) {
        if sessions.is_empty() {
            return;
        }

        let session_count = sessions.len();

        let handle = match &self.runtime_handle {
            Some(h) => h.clone(),
            None => match tokio::runtime::Handle::try_current() {
                Ok(h) => h,
                Err(_) => {
                    warn!(
                        count = session_count,
                        "HTTP dataSecuritySessionPublishFailed: 无法Get Tokio Runtimehandle，{} Session丢失!",
                        session_count
                    );
                    return;
                }
            },
        };

        match &self.mode {
            PublishMode::Http { client, api_url } => {
                let client = client.clone();
                let api_url = api_url.clone();
                handle.spawn(async move {
                    let url = format!("{}/api/data-security/import/http-sessions", api_url);
                    // SEC: Chunk into batches of 50 to avoid hitting API body size limit (CWE-400)
                    // Without chunking, a large batch triggers 413 and entire payload is lost.
                    const CHUNK_SIZE: usize = 50;
                    for chunk in sessions.chunks(CHUNK_SIZE) {
                        let mut attempts = 0u32;
                        loop {
                            attempts += 1;
                            match client.post(&url).json(&chunk).send().await {
                                Ok(resp) if resp.status().is_success() => break,
                                Ok(resp) => {
                                    warn!(
                                        count = chunk.len(),
                                        status = %resp.status(),
                                        attempt = attempts,
                                        "HTTP data-security session publish failed"
                                    );
                                    if attempts >= 2 {
                                        break;
                                    }
                                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                                }
                                Err(e) => {
                                    warn!(
                                        count = chunk.len(),
                                        error = %e,
                                        attempt = attempts,
                                        "HTTP data-security session publish network error"
                                    );
                                    if attempts >= 2 {
                                        break;
                                    }
                                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                                }
                            }
                        }
                    }
                });
            }
            PublishMode::Mq { stream } => {
                let stream_client = stream.clone();
                let xadd_failures = self.xadd_failures.clone();
                handle.spawn(async move {
                    // Primary: Redis Streams
                    // Retry with exponential backoff: 100ms → 200ms → 400ms
                    let mut last_err = None;
                    for attempt in 1..=XADD_MAX_RETRIES {
                        match stream_client
                            .xadd_batch(streams::HTTP_SESSIONS, &sessions)
                            .await
                        {
                            Ok(_) => {
                                if attempt > 1 {
                                    debug!(
                                        attempt,
                                        count = session_count,
                                        "Stream XADD HTTP sessions succeeded after retry"
                                    );
                                }
                                last_err = None;
                                break;
                            }
                            Err(e) => {
                                warn!(
                                    count = session_count,
                                    attempt,
                                    max_retries = XADD_MAX_RETRIES,
                                    "Stream XADD HTTP sessions failed: {}",
                                    e
                                );
                                last_err = Some(e);
                                if attempt < XADD_MAX_RETRIES {
                                    let backoff_ms = XADD_BASE_BACKOFF_MS * (1 << (attempt - 1));
                                    tokio::time::sleep(std::time::Duration::from_millis(
                                        backoff_ms,
                                    ))
                                    .await;
                                }
                            }
                        }
                    }
                    if let Some(e) = last_err {
                        let total = xadd_failures
                            .fetch_add(session_count as u64, Ordering::Relaxed)
                            + session_count as u64;
                        error!(
                            count = session_count,
                            total_xadd_failures = total,
                            "Stream XADD HTTP sessions permanently failed after {} retries, \
                             {} sessions LOST: {}",
                            XADD_MAX_RETRIES,
                            session_count,
                            e
                        );
                    }
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    async fn reply_import(listener: &TcpListener, status: &str, reply: &str) -> Vec<EmailSession> {
        let (socket, _) = listener.accept().await.unwrap();
        let mut request = BufReader::new(socket);
        let mut content_length = None;
        let mut line = String::new();
        loop {
            line.clear();
            assert!(request.read_line(&mut line).await.unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                content_length = Some(value.trim().parse::<usize>().unwrap());
            }
        }
        let mut body = vec![0; content_length.unwrap()];
        request.read_exact(&mut body).await.unwrap();
        let batch: Vec<EmailSession> = serde_json::from_slice(&body).unwrap();
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
            reply.len(),
        );
        request
            .get_mut()
            .write_all(response.as_bytes())
            .await
            .unwrap();
        batch
    }

    #[tokio::test]
    async fn http_import_retries_until_the_api_confirms_every_snapshot() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let session = EmailSession::new(
            vigilyx_core::Protocol::Smtp,
            "192.0.2.1".into(),
            40000,
            "198.51.100.1".into(),
            25,
        );
        let session_id = session.id;
        let server = tokio::spawn(async move {
            for reply in [
                r#"{"success":true,"data":{"imported":0,"total":1}}"#,
                r#"{"success":false,"data":{"imported":1,"total":1}}"#,
                r#"{"success":true,"data":{"imported":1,"total":1}}"#,
            ] {
                let batch = reply_import(&listener, "200 OK", reply).await;
                assert_eq!(batch.len(), 1);
                assert_eq!(batch[0].id, session_id);
            }
        });
        let publisher = DataPublisher::new(PublishMode::Http {
            client: Arc::new(reqwest::Client::builder().no_proxy().build().unwrap()),
            api_url: format!("http://{address}"),
        });
        publisher.publish(vec![session]);
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("the same batch must be retried twice")
            .unwrap();
    }

    #[tokio::test]
    async fn http_import_splits_413_in_order_and_counts_failed_single_snapshot() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let sessions = ["first", "oversized", "last"].map(|subject| {
            let mut session = EmailSession::new(
                vigilyx_core::Protocol::Smtp,
                "192.0.2.1".into(),
                40000,
                "198.51.100.1".into(),
                25,
            );
            session.subject = Some(subject.into());
            session
        });
        let server = tokio::spawn(async move {
            let accepted = r#"{"success":true,"data":{"imported":1,"total":1}}"#;
            for (subjects, status, reply) in [
                (
                    &["first", "oversized", "last"][..],
                    "413 Payload Too Large",
                    "",
                ),
                (&["first"][..], "200 OK", accepted),
                (&["oversized", "last"][..], "413 Payload Too Large", ""),
                (&["oversized"][..], "413 Payload Too Large", ""),
                (&["last"][..], "200 OK", accepted),
            ] {
                let batch = reply_import(&listener, status, reply).await;
                let actual: Vec<_> = batch
                    .iter()
                    .map(|s| s.subject.as_deref().unwrap())
                    .collect();
                assert_eq!(actual, subjects);
            }
        });
        let publisher = DataPublisher::new(PublishMode::Http {
            client: Arc::new(reqwest::Client::builder().no_proxy().build().unwrap()),
            api_url: format!("http://{address}"),
        });
        publisher.publish(Vec::from(sessions));
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            server.await.unwrap();
            while publisher.email_pending.load(Ordering::Relaxed) > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(publisher.email_dropped.load(Ordering::Relaxed), 1);
    }
}
