//! Features:
//! - New IOC Import email New
//! - timestampRange
//! - ReuseSame1 DAG Engine

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{info, warn};
use vigilyx_core::models::{
    EmailContent, EmailSession, Protocol, ReleaseRescanContext, SessionSource, SessionStatus,
};
use vigilyx_db::VigilDb;
use vigilyx_db::mq::{
    MqClient, RescanSessionReference, StreamClient, StreamRead, consumer_groups, streams,
};
use vigilyx_db::security::quarantine::QuarantineEntry;
use vigilyx_parser::mime::{MimeParser, decode_rfc2047};

use crate::engine::SecurityEngine;

/// Request
#[derive(Debug, Clone, Deserialize)]
pub struct RescanRequest {
    /// Starttimestamp (,)
    pub since: Option<String>,
    /// Endtimestamp ()
    pub until: Option<String>,
    /// session ()
    pub session_ids: Option<Vec<String>>,
}

/// Result
#[derive(Debug, Clone, Serialize)]
pub struct RescanResult {
    pub total_sessions: u64,
    pub rescanned: u64,
    pub new_threats_found: u64,
    pub upgraded_threats: u64,
    pub started_at: String,
    pub completed_at: String,
}

/// Status
#[derive(Debug, Clone, Serialize)]
pub struct RescanStatus {
    pub running: bool,
    pub progress: f64,
    pub current_session: Option<String>,
    pub total_sessions: u64,
    pub processed: u64,
}

/// handler
/// Note: engine.rs Medium
/// only ForRequest/Result datastructureAndStatustracing
#[derive(Clone)]
pub struct RescanTracker {
    status: std::sync::Arc<tokio::sync::RwLock<RescanStatus>>,
}

impl Default for RescanTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl RescanTracker {
    pub fn new() -> Self {
        Self {
            status: std::sync::Arc::new(tokio::sync::RwLock::new(RescanStatus {
                running: false,
                progress: 0.0,
                current_session: None,
                total_sessions: 0,
                processed: 0,
            })),
        }
    }

    pub async fn start(&self, total: u64) {
        let mut s = self.status.write().await;
        s.running = true;
        s.progress = 0.0;
        s.total_sessions = total;
        s.processed = 0;
        s.current_session = None;
    }

    pub async fn update(&self, session_id: &str) {
        let mut s = self.status.write().await;
        s.processed += 1;
        s.current_session = Some(session_id.to_string());
        if s.total_sessions > 0 {
            s.progress = s.processed as f64 / s.total_sessions as f64;
        }
    }

    pub async fn complete(&self) {
        let mut s = self.status.write().await;
        s.running = false;
        s.progress = 1.0;
        s.current_session = None;
    }

    pub async fn get_status(&self) -> RescanStatus {
        self.status.read().await.clone()
    }

    pub async fn is_running(&self) -> bool {
        self.status.read().await.running
    }
}

/// Hash the exact stored message bytes used at both release boundaries.
pub fn quarantine_content_sha256(raw_eml: &[u8]) -> String {
    hex::encode(Sha256::digest(raw_eml))
}

const RESCAN_IDLE_RECLAIM_MS: u64 = 60_000;
const MAX_RESCAN_DELIVERY_ATTEMPTS: u64 = 5;

/// Run the same durable rescan worker in either deployment topology. Live
/// ingestion remains owned by the selected topology.
pub async fn run_rescan_worker(db: &VigilDb, engine: &SecurityEngine, mq: MqClient) {
    loop {
        let stream = StreamClient::with_auto_consumer(mq.clone(), consumer_groups::ENGINE);
        if let Err(error) = consume_rescans(db, engine, &stream).await {
            warn!(%error, "Rescan Stream failed, retrying in 5 seconds");
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn consume_rescans(
    db: &VigilDb,
    engine: &SecurityEngine,
    stream: &StreamClient,
) -> anyhow::Result<()> {
    stream.ensure_group(streams::RESCAN_REQUESTS).await?;
    info!(
        consumer = stream.consumer_name(),
        "Rescan Stream consumer started"
    );
    let mut next_reclaim = Instant::now();
    loop {
        // Read at most one bounded batch before checking the reclamation timer.
        // Do not cancel an in-progress blocking Redis read, since Redis may
        // already have assigned entries to this consumer.
        let read = stream
            .xreadgroup_checked::<RescanSessionReference>(streams::RESCAN_REQUESTS, 25, Some(1_000))
            .await?;
        process_rescan_batch(db, engine, stream, read).await?;
        if Instant::now() >= next_reclaim {
            next_reclaim = Instant::now() + Duration::from_secs(30);
            for _ in 0..5 {
                let pending = stream
                    .xautoclaim_checked::<RescanSessionReference>(
                        streams::RESCAN_REQUESTS,
                        RESCAN_IDLE_RECLAIM_MS,
                        200,
                    )
                    .await?;
                let count = pending.len();
                process_rescan_batch(db, engine, stream, pending).await?;
                if count < 200 {
                    break;
                }
            }
        }
    }
}

async fn process_rescan_batch(
    db: &VigilDb,
    engine: &SecurityEngine,
    stream: &StreamClient,
    read: StreamRead<RescanSessionReference>,
) -> anyhow::Result<()> {
    let mut ack_ids = Vec::new();
    for message in read.poisoned.into_iter().chain(read.rejected) {
        if message.id.is_empty() {
            warn!(error = %message.error, "Malformed rescan Stream entry has no ACK-able id");
            continue;
        }
        match stream
            .xadd_dlq_raw(
                streams::RESCAN_REQUESTS_DLQ,
                &message.id,
                &message.raw_data,
                &message.error,
            )
            .await
        {
            Ok(_) => ack_ids.push(message.id),
            Err(error) => {
                warn!(message_id = %message.id, %error, "Rescan dead letter write failed; leaving entry pending")
            }
        }
    }
    for (id, reference) in read.messages {
        if read.delivery_counts.get(&id).copied().unwrap_or(1) > MAX_RESCAN_DELIVERY_ATTEMPTS {
            match stream
                .xadd_dlq(
                    streams::RESCAN_REQUESTS_DLQ,
                    &id,
                    &reference,
                    "exceeded max delivery attempts",
                )
                .await
            {
                Ok(_) => ack_ids.push(id),
                Err(error) => {
                    warn!(msg_id = %id, %error, "Rescan dead letter write failed; leaving entry pending")
                }
            }
        } else if stream_process_rescan_reference(db, engine, &id, reference).await {
            ack_ids.push(id);
        }
    }
    if !ack_ids.is_empty() {
        let ids: Vec<_> = ack_ids.iter().map(String::as_str).collect();
        stream.xack(streams::RESCAN_REQUESTS, &ids).await?;
    }
    Ok(())
}

async fn stream_process_rescan_reference(
    db: &VigilDb,
    engine: &SecurityEngine,
    msg_id: &str,
    reference: RescanSessionReference,
) -> bool {
    let session = match reference.quarantine_id.as_deref() {
        Some(quarantine_id) => {
            if reference.release_request_id.is_none() {
                warn!(
                    msg_id,
                    quarantine_id,
                    "Quarantine rescan is missing its release request id; acknowledging"
                );
                return true;
            }
            match load_quarantine_rescan_session(db, msg_id, &reference, quarantine_id).await {
                QuarantineRescanLoad::Ready(session) => session,
                // Stale or known-incomplete original: no more stream retries.
                QuarantineRescanLoad::SkipMessage => return true,
                // Transient database error: leave pending for XAUTOCLAIM retry.
                QuarantineRescanLoad::Retry => return false,
            }
        }
        None => match db.get_session(reference.session_id).await {
            Ok(Some(session)) => match prepare_rescan_session(session) {
                Some(session) => session,
                None => {
                    warn!(msg_id, session_id = %reference.session_id, "Rescan reference has no analyzable content");
                    return true;
                }
            },
            Ok(None) => {
                warn!(
                    msg_id,
                    session_id = %reference.session_id,
                    "Rescan reference targets a missing session; acknowledging"
                );
                return true;
            }
            Err(error) => {
                warn!(
                    msg_id,
                    session_id = %reference.session_id,
                    %error,
                    "Rescan reference database load failed; leaving pending"
                );
                return false;
            }
        },
    };

    match engine.submit_with_backoff(session).await {
        Ok(()) => true,
        Err(error) => {
            warn!(
                msg_id,
                session_id = %reference.session_id,
                %error,
                "Rescan reference submit failed; leaving pending"
            );
            false
        }
    }
}

#[allow(clippy::large_enum_variant)]
enum QuarantineRescanLoad {
    Ready(EmailSession),
    SkipMessage,
    Retry,
}

/// Load a quarantine-backed rescan: re-parse the stored raw_eml and rebuild
/// the session from it.
///
/// The release path relays the stored raw_eml bytes, so the pre-release rescan
/// must analyze those exact bytes. Reusing the persisted session row would
/// systematically miss content dropped by parser degradation paths (attachment
/// caps, size truncation): a poisoned raw_eml could then pass the gate.
///
/// Fail-closed: an unparseable raw message never falls back to the session
/// row. Record the coverage failure for this request without a synthetic
/// verdict so the release handler can reject it immediately.
async fn load_quarantine_rescan_session(
    db: &VigilDb,
    msg_id: &str,
    reference: &RescanSessionReference,
    quarantine_id: &str,
) -> QuarantineRescanLoad {
    let Some(release_request_id) = reference.release_request_id else {
        return QuarantineRescanLoad::SkipMessage;
    };
    let release_request_id_text = release_request_id.to_string();
    let (raw_eml, entry) = match db
        .quarantine_get_raw_eml_for_release(quarantine_id, &release_request_id_text)
        .await
    {
        Ok(Some(value)) => value,
        Ok(None) => {
            warn!(
                msg_id,
                quarantine_id, "Quarantine rescan targets a missing entry; acknowledging"
            );
            return QuarantineRescanLoad::SkipMessage;
        }
        Err(error) => {
            warn!(
                msg_id,
                quarantine_id,
                %error,
                "Quarantine rescan database load failed; leaving pending"
            );
            return QuarantineRescanLoad::Retry;
        }
    };

    if entry.session_id != reference.session_id.to_string() {
        warn!(
            msg_id,
            quarantine_id, "Quarantine rescan does not match its stored session"
        );
        return QuarantineRescanLoad::SkipMessage;
    }

    match quarantine_rescan_session_from_raw(
        reference.session_id,
        &entry,
        &raw_eml,
        reference.client_ip.as_deref(),
        release_request_id,
        quarantine_id,
    ) {
        Some(session) => QuarantineRescanLoad::Ready(session),
        None => {
            warn!(
                msg_id, quarantine_id, session_id = %reference.session_id,
                "Quarantine rescan could not parse all stored message content"
            );
            match db
                .quarantine_record_release_inspection_failure(
                    quarantine_id,
                    &release_request_id_text,
                    &entry.session_id,
                    &quarantine_content_sha256(&raw_eml),
                )
                .await
            {
                Ok(_) => QuarantineRescanLoad::SkipMessage,
                Err(error) => {
                    warn!(msg_id, quarantine_id, %error, "Could not persist quarantine rescan coverage failure");
                    QuarantineRescanLoad::Retry
                }
            }
        }
    }
}

/// Rebuild an analyzable session from the exact quarantined raw message.
///
/// Returns `None` when the raw message cannot be parsed; callers must treat
/// this as permanent (fail-closed) rather than retrying or substituting the
/// degraded session row.
///
/// `client_ip` (from the rescan reference) takes precedence over the
/// quarantine entry's own record; both beat the "unknown" placeholder. A5:
/// without the real client IP, every IP-reputation / behavior-baseline signal
/// is lost and an inline High verdict can degrade below the release gate.
fn quarantine_rescan_session_from_raw(
    session_id: uuid::Uuid,
    entry: &QuarantineEntry,
    raw_eml: &[u8],
    client_ip: Option<&str>,
    release_request_id: uuid::Uuid,
    quarantine_id: &str,
) -> Option<EmailSession> {
    let mut content = MimeParser::new().parse(raw_eml).ok()?;
    // Fail closed on degraded parses: the release gate must vouch for the
    // exact bytes being relayed, and a truncated parse means part of those
    // bytes (e.g. dropped attachments) was never inspected.
    if content.has_inspection_coverage_gap() {
        return None;
    }

    // The quarantine entry predates full transport-endpoint persistence;
    // restore the real client IP when known, keep the "unknown" placeholder
    // for the downstream server endpoint.
    let client_ip = client_ip
        .filter(|ip| !ip.is_empty())
        .or(entry.client_ip.as_deref().filter(|ip| !ip.is_empty()))
        .unwrap_or("unknown");
    let mut session = EmailSession::new(
        Protocol::Smtp,
        client_ip.to_string(),
        0,
        "unknown".to_string(),
        25,
    );
    // Keep the original session id so the release handler's verdict poll and
    // the persisted verdict row line up.
    session.id = session_id;
    session.status = SessionStatus::Completed;
    session.source = SessionSource::Import;
    session.ended_at = Some(chrono::Utc::now());
    session.mail_from = entry.mail_from.clone();
    session.rcpt_to = entry.rcpt_to.clone();
    session.subject = entry.subject.clone();
    session.total_bytes = raw_eml.len();
    session.email_count = 1;
    session.release_rescan = Some(ReleaseRescanContext {
        request_id: release_request_id,
        quarantine_id: quarantine_id.to_string(),
        content_sha256: quarantine_content_sha256(raw_eml),
    });

    // Mirror the MTA/sniffer path: RFC 2047 encoded-words must be decoded so
    // keyword detectors see the same text the MUA renders.
    if session.subject.is_none() {
        for (key, value) in &content.headers {
            if key.eq_ignore_ascii_case("subject") {
                let decoded = decode_rfc2047(value);
                let trimmed = decoded.trim();
                if !trimmed.is_empty() {
                    session.subject = Some(trimmed.to_string());
                }
                break;
            }
        }
    }

    // Antivirus and other full-message controls inspect the same stored bytes
    // whose digest authorizes release.
    content.raw_mime = Some(raw_eml.to_vec());
    session.content = content;
    session.has_analyzable_content().then_some(session)
}

/// Prepare a database-backed session for explicit historical analysis.
///
/// `Import` bypasses passive-hop and recent-session dedup while preserving the
/// normal detector, whitelist, verdict persistence, and alert paths.
fn prepare_rescan_session(mut session: EmailSession) -> Option<EmailSession> {
    // Historical rows may contain parser-derived links or attachment metadata
    // produced by an older engine version.  When the capture path retained the
    // exact MIME bytes (normally because inspection was incomplete), reparse
    // those bytes so an explicit rescan actually exercises the current parser.
    // Keep transport-only context that cannot be recovered from MIME itself.
    if let Some(raw_mime) = session.content.raw_mime.take() {
        match MimeParser::new().parse(&raw_mime) {
            Ok(mut reparsed) => {
                reconcile_rescan_coverage(&mut session, &mut reparsed);
                reparsed.is_encrypted = session.content.is_encrypted;
                reparsed.smtp_dialog = std::mem::take(&mut session.content.smtp_dialog);
                session.content = reparsed;
            }
            Err(error) => {
                // Cached entities can still be inspected, but this parser did
                // not account for the retained bytes. A later successful
                // reparse replaces this flag with its own coverage result.
                session.content.truncated = true;
                warn!(
                    session_id = %session.id,
                    ?error,
                    "Stored raw MIME could not be reparsed; using retained parsed content"
                );
            }
        }
        session.content.raw_mime = Some(raw_mime);
    }

    if !session.has_analyzable_content() {
        return None;
    }
    session.source = SessionSource::Import;
    Some(session)
}

/// Parsing retained bytes can repair a MIME gap, but cannot recover bytes
/// missed by the capture. Old passive rows did not distinguish those causes.
fn reconcile_rescan_coverage(session: &mut EmailSession, reparsed: &mut EmailContent) {
    let diagnostics = session
        .error_reason
        .as_deref()
        .and_then(|reason| reason.strip_prefix("inspection:"))
        .unwrap_or_default();
    let mut tags = diagnostics.split(';');
    let wire_gap = tags.clone().any(|tag| {
        matches!(
            tag,
            "smtp_payload_incomplete" | "smtp_stream_gap" | "stream_buffer_evicted"
        )
    });
    let generic_gap = tags.clone().any(|tag| tag == "mime_content_incomplete");
    let identified_mime_gap = tags.any(|tag| tag == "mime_parse_incomplete")
        || (session.source == SessionSource::MtaProxy && generic_gap);
    let ambiguous_capture = !session.content.is_complete
        && (generic_gap || session.source == SessionSource::Sniffer)
        && !identified_mime_gap;
    if wire_gap || ambiguous_capture {
        reparsed.is_complete = false;
        return;
    }
    if !identified_mime_gap || reparsed.has_inspection_coverage_gap() {
        return;
    }

    // Retire only the parser markers. Other inspection diagnostics and an
    // existing non-inspection error recorded as `prior:` retain their meaning.
    let other: Vec<_> = diagnostics
        .split(';')
        .filter(|tag| !matches!(*tag, "mime_content_incomplete" | "mime_parse_incomplete"))
        .collect();
    session.error_reason = match other.as_slice() {
        [] => None,
        [prior] if prior.starts_with("prior:") => prior.strip_prefix("prior:").map(str::to_owned),
        _ => Some(format!("inspection:{}", other.join(";"))),
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rescan_reference_marks_database_session_as_explicit_import() {
        let mut session = EmailSession::new(
            Protocol::Smtp,
            "10.0.0.1".to_string(),
            40_000,
            "10.0.0.2".to_string(),
            25,
        );
        session.content.body_text = Some("historical email".to_string());

        let prepared = prepare_rescan_session(session).expect("session should be analyzable");

        assert_eq!(prepared.source, SessionSource::Import);
        assert_eq!(
            prepared.content.body_text.as_deref(),
            Some("historical email")
        );
    }

    #[test]
    fn database_rescan_reparses_retained_raw_mime_with_current_parser() {
        let raw_mime = concat!(
            "From: clearing@example.invalid\r\n",
            "To: ops@example.invalid\r\n",
            "Subject: settlement interfaces\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "\r\n",
            "Interfaces: legacyABC.dbf, CLEARING01.DBF, CLEARING02.DBF. ",
            "Guide: https://example.com/interfaces\r\n"
        );
        let mut session = EmailSession::new(
            Protocol::Smtp,
            "10.0.0.1".to_string(),
            40_000,
            "10.0.0.2".to_string(),
            25,
        );
        session.content.is_complete = true;
        session.content.links_truncated = true;
        session.content.body_text = Some("stale parsed body".to_string());
        session.content.links = vec![vigilyx_core::models::EmailLink {
            url: "https://CLEARING01.DBF".to_string(),
            text: None,
            suspicious: false,
        }];
        session.content.raw_mime = Some(raw_mime.as_bytes().to_vec());

        let prepared = prepare_rescan_session(session).expect("raw MIME should be analyzable");

        assert_eq!(prepared.source, SessionSource::Import);
        assert!(prepared.content.is_complete);
        assert!(!prepared.content.links_truncated);
        assert!(
            prepared
                .content
                .body_text
                .as_deref()
                .is_some_and(|body| body.contains("CLEARING01.DBF"))
        );
        assert_eq!(prepared.content.links.len(), 1);
        assert_eq!(
            prepared.content.links[0].url,
            "https://example.com/interfaces"
        );
    }

    #[test]
    fn database_rescan_preserves_wire_gaps_and_retires_repaired_mime_gaps() {
        let raw = b"Subject: Meeting\r\nContent-Type: text/plain\r\n\r\nRoom 201\r\n";
        for (reason, complete, retained_reason) in [
            (
                "smtp_payload_incomplete;mime_content_incomplete",
                false,
                Some("smtp_payload_incomplete;mime_content_incomplete"),
            ),
            ("smtp_stream_gap", false, Some("smtp_stream_gap")),
            (
                "stream_buffer_evicted",
                false,
                Some("stream_buffer_evicted"),
            ),
            (
                "mime_content_incomplete",
                false,
                Some("mime_content_incomplete"),
            ),
            ("mime_content_incomplete;mime_parse_incomplete", true, None),
            (
                "mime_content_incomplete;mime_parse_incomplete;protocol_anomaly:2",
                true,
                Some("protocol_anomaly:2"),
            ),
            (
                "mime_content_incomplete;mime_parse_incomplete;smtp_stream_gap",
                false,
                Some("mime_content_incomplete;mime_parse_incomplete;smtp_stream_gap"),
            ),
        ] {
            let mut session = EmailSession::new(
                Protocol::Smtp,
                "10.0.0.1".into(),
                40_000,
                "10.0.0.2".into(),
                25,
            );
            session.content.raw_mime = Some(raw.to_vec());
            session.content.is_complete = false;
            session.error_reason = Some(format!("inspection:{reason}"));
            let prepared =
                prepare_rescan_session(session).expect("retained bytes must be analyzed");
            assert_eq!(prepared.content.is_complete, complete, "{reason}");
            assert_eq!(
                prepared.content.raw_mime.as_deref(),
                Some(raw.as_slice()),
                "{reason}"
            );
            assert_eq!(
                prepared.error_reason,
                retained_reason.map(|r| format!("inspection:{r}")),
                "{reason}"
            );
        }
    }

    #[test]
    fn database_rescan_keeps_mime_diagnostic_if_reparse_is_still_limited() {
        let raw =
            "Subject: Meeting\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nRoom \u{fffd}\r\n";
        let mut session = EmailSession::new(
            Protocol::Smtp,
            "10.0.0.1".into(),
            40_000,
            "10.0.0.2".into(),
            25,
        );
        session.content.raw_mime = Some(raw.as_bytes().to_vec());
        let reason = "inspection:mime_content_incomplete;mime_parse_incomplete";
        session.error_reason = Some(reason.to_string());
        let prepared = prepare_rescan_session(session).expect("retained bytes must be analyzed");
        assert!(!prepared.content.is_complete);
        assert!(prepared.content.truncated);
        assert_eq!(prepared.error_reason.as_deref(), Some(reason));
        assert_eq!(prepared.content.raw_mime.as_deref(), Some(raw.as_bytes()));
    }

    #[test]
    fn database_rescan_marks_cached_entities_limited_when_raw_parse_fails() {
        let raw = b"Subject: Draft\r\nContent-Type: multipart/mixed\r\n\r\nRoom 201\r\n";
        let mut session = EmailSession::new(
            Protocol::Smtp,
            "10.0.0.1".into(),
            40_000,
            "10.0.0.2".into(),
            25,
        );
        session.content.raw_mime = Some(raw.to_vec());
        session.content.is_complete = true;
        session.content.body_text = Some("cached preview".to_string());
        let prepared = prepare_rescan_session(session).expect("cached entities are analyzable");
        assert_eq!(
            prepared.content.body_text.as_deref(),
            Some("cached preview")
        );
        assert!(prepared.content.has_inspection_coverage_gap());
        assert_eq!(prepared.content.raw_mime.as_deref(), Some(raw.as_slice()));
    }

    #[test]
    fn database_rescan_recovers_legacy_mta_mime_gap() {
        // The proxy had received the full SMTP transaction before MIME parsing.
        let mut session = EmailSession::new(
            Protocol::Smtp,
            "10.0.0.1".into(),
            40_000,
            "10.0.0.2".into(),
            465,
        );
        session.source = SessionSource::MtaProxy;
        session.transport_tls = Some(true);
        session.content.raw_mime = Some(b"Subject: Test\r\n\r\nComplete body\r\n".to_vec());
        session.error_reason = Some("inspection:mime_content_incomplete".to_string());
        let prepared = prepare_rescan_session(session).expect("retained bytes must be analyzed");
        assert!(prepared.content.is_complete);
        assert!(prepared.error_reason.is_none());
        assert_eq!(prepared.transport_tls, Some(true));
        assert!(!prepared.content.is_encrypted);
    }

    #[test]
    fn rescan_reference_skips_empty_database_session() {
        let session = EmailSession::new(
            Protocol::Smtp,
            "10.0.0.1".to_string(),
            40_000,
            "10.0.0.2".to_string(),
            25,
        );

        assert!(prepare_rescan_session(session).is_none());
    }

    fn quarantine_entry(session_id: &uuid::Uuid) -> QuarantineEntry {
        QuarantineEntry {
            recipient_hold_reason: None,
            delivery_custody: false,
            reconciliation_attempt: None,
            id: "quar-entry-1".to_string(),
            session_id: session_id.to_string(),
            verdict_id: None,
            mail_from: Some("billing@evil-example.com".to_string()),
            rcpt_to: vec!["victim@corp.example".to_string()],
            subject: None,
            threat_level: "high".to_string(),
            direction: "inbound".to_string(),
            reason: Some("inline verdict".to_string()),
            status: "releasing".to_string(),
            created_at: "2026-08-14T00:00:00Z".to_string(),
            released_at: None,
            released_by: None,
            ttl_days: 30,
            raw_eml_size: 0,
            client_ip: None,
        }
    }

    /// A multipart message nested deeper than the parser's maximum depth.
    fn overdeep_multipart_message(depth: usize) -> Vec<u8> {
        let mut message = String::from("From: attacker@evil.example\r\nSubject: nested\r\n");
        for level in 0..depth {
            message.push_str(&format!(
                "Content-Type: multipart/mixed; boundary=\"b{level}\"\r\n\r\n--b{level}\r\n"
            ));
        }
        message.push_str("Content-Type: text/plain\r\n\r\ndeep body\r\n");
        for level in (0..depth).rev() {
            message.push_str(&format!("\r\n--b{level}--\r\n"));
        }
        message.into_bytes()
    }

    #[test]
    fn quarantine_rescan_rebuilds_session_from_stored_raw_eml() {
        // PoC for the release-rescan object mismatch: the pre-release rescan
        // must analyze the exact raw_eml bytes that the relay would deliver,
        // not the (possibly truncated / attachment-capped) session row.
        let session_id = uuid::Uuid::new_v4();
        let entry = quarantine_entry(&session_id);
        let raw_eml = concat!(
            "From: billing@evil-example.com\r\n",
            "To: victim@corp.example\r\n",
            "Subject: =?UTF-8?B?6LSm5oi35byC5bi46YCa55+l?= 请立即验证\r\n",
            "Content-Type: multipart/mixed; boundary=\"mix\"\r\n",
            "\r\n",
            "--mix\r\n",
            "Content-Type: text/plain; charset=\"utf-8\"\r\n",
            "\r\n",
            "您的账户已被冻结，请打开附件完成验证。\r\n",
            "--mix\r\n",
            "Content-Type: application/octet-stream\r\n",
            "Content-Disposition: attachment; filename=\"invoice.scr\"\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "TVpmYWtlIGV4ZSBib2R5\r\n",
            "--mix--\r\n",
        )
        .as_bytes();
        let release_request_id = uuid::Uuid::new_v4();

        let session = quarantine_rescan_session_from_raw(
            session_id,
            &entry,
            raw_eml,
            Some("198.51.100.23"),
            release_request_id,
            &entry.id,
        )
        .expect("real raw_eml must parse");

        // The session identity is preserved so the release handler's verdict
        // poll matches the verdict row this analysis will produce.
        assert_eq!(session.id, session_id);
        // A5: the real client IP must be restored so IP-reputation signals
        // survive the release rescan.
        assert_eq!(session.client_ip, "198.51.100.23");
        assert_eq!(
            session.mail_from.as_deref(),
            Some("billing@evil-example.com")
        );
        assert_eq!(session.rcpt_to, vec!["victim@corp.example".to_string()]);
        assert_eq!(session.total_bytes, raw_eml.len());
        assert_eq!(session.content.raw_mime.as_deref(), Some(raw_eml));
        assert_eq!(session.source, SessionSource::Import);
        let release_context = session.release_rescan.as_ref().expect("release context");
        assert_eq!(release_context.request_id, release_request_id);
        assert_eq!(release_context.quarantine_id, entry.id);
        assert_eq!(
            release_context.content_sha256,
            hex::encode(Sha256::digest(raw_eml))
        );
        // RFC 2047 subject fallback: the entry stored no subject, so the
        // encoded-word subject must be decoded from the raw headers.
        let subject = session.subject.as_deref().expect("decoded subject");
        assert!(subject.contains("账户异常通知"), "subject: {subject}");
        assert!(subject.contains("请立即验证"), "subject: {subject}");
        // Content comes from the raw bytes, including the attachment that a
        // degraded session row might have dropped.
        assert!(
            session
                .content
                .attachments
                .iter()
                .any(|attachment| attachment.filename == "invoice.scr"),
            "attachment from the raw message must survive the rescan rebuild"
        );
        assert!(
            session
                .content
                .body_text
                .as_deref()
                .is_some_and(|body| body.contains("账户已被冻结")),
            "body text must be re-parsed from the raw message"
        );
        assert!(session.has_analyzable_content());
    }

    #[test]
    fn quarantine_rescan_uses_entry_subject_when_present() {
        let session_id = uuid::Uuid::new_v4();
        let mut entry = quarantine_entry(&session_id);
        entry.subject = Some("stored subject".to_string());
        let raw_eml = b"From: a@b.example\r\nSubject: header subject\r\n\r\nbody\r\n";

        let session = quarantine_rescan_session_from_raw(
            session_id,
            &entry,
            raw_eml,
            None,
            uuid::Uuid::new_v4(),
            &entry.id,
        )
        .expect("message should parse");

        assert_eq!(session.subject.as_deref(), Some("stored subject"));
        // No client IP anywhere → keep the "unknown" placeholder.
        assert_eq!(session.client_ip, "unknown");
    }

    #[test]
    fn quarantine_rescan_falls_back_to_entry_client_ip() {
        // A5: references enqueued before the client_ip field existed must
        // still restore the entry's own recorded client IP.
        let session_id = uuid::Uuid::new_v4();
        let mut entry = quarantine_entry(&session_id);
        entry.client_ip = Some("203.0.113.7".to_string());
        let raw_eml = b"From: a@b.example\r\nSubject: hi\r\n\r\nbody\r\n";

        let session = quarantine_rescan_session_from_raw(
            session_id,
            &entry,
            raw_eml,
            None,
            uuid::Uuid::new_v4(),
            &entry.id,
        )
        .expect("message should parse");

        assert_eq!(session.client_ip, "203.0.113.7");
    }

    #[test]
    fn quarantine_rescan_unparseable_raw_eml_fails_closed() {
        // A partial raw parse cannot fall back to a stored session. The
        // worker reports incomplete coverage for the exact original, which
        // includes over-limit messages that the parser partially retains.
        let session_id = uuid::Uuid::new_v4();
        let entry = quarantine_entry(&session_id);
        let raw_eml = overdeep_multipart_message(12);

        let parsed = MimeParser::new()
            .parse(&raw_eml)
            .expect("parser degrades over-deep messages instead of erroring");
        assert!(
            parsed.truncated || parsed.dropped_attachments > 0,
            "test vector must exceed the parser's nesting limit"
        );
        assert!(
            quarantine_rescan_session_from_raw(
                session_id,
                &entry,
                &raw_eml,
                None,
                uuid::Uuid::new_v4(),
                &entry.id,
            )
            .is_none()
        );
    }
}
