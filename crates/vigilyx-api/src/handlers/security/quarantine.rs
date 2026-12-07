//! API

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::time::Duration;
use tracing::warn;
use uuid::Uuid;
use vigilyx_core::models::{EmailSession, Protocol};
use vigilyx_core::security::ThreatLevel;
use vigilyx_db::mq::{RescanSessionReference, streams};
use vigilyx_db::security::quarantine::{QuarantineEntry, QuarantineReleaseRescanResult};
use vigilyx_engine::rescan::quarantine_content_sha256;
use vigilyx_mta::config::MtaRelayConfig;
use vigilyx_mta::dlp::{DlpAction, DlpConfig, DlpInspection, outbound_dlp_scan_is_clean};
use vigilyx_mta::relay::downstream::{DownstreamRelay, RelayResult};
use vigilyx_mta::server::listener::run_dlp_scan_bounded;
use vigilyx_parser::MimeParser;

use super::super::{ApiResponse, clamp_i64_pagination, privacy};
use crate::AppState;
use crate::auth::AuthenticatedUser;

#[derive(Debug, Deserialize)]
pub struct QuarantineListQuery {
    pub status: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct ReleaseRequest {
    /// Ignored - operator is extracted from JWT. Kept for backward API compatibility.
    #[serde(default)]
    pub _released_by: Option<String>,
}

const QUARANTINE_PREVIEW_MAX_CHARS: usize = 12_000;

#[derive(Debug, Serialize)]
struct QuarantineAttachmentPreview {
    filename: String,
    content_type: String,
    size: usize,
    hash: String,
}

#[derive(Debug, Serialize)]
struct QuarantinePreview {
    entry: QuarantineEntry,
    body_text: Option<String>,
    /// Returned as source text only. The frontend must never inject it as HTML.
    body_html_source: Option<String>,
    attachments: Vec<QuarantineAttachmentPreview>,
    parse_warning: Option<String>,
}

fn truncate_preview(value: &str) -> String {
    let mut chars = value.chars();
    let preview: String = chars.by_ref().take(QUARANTINE_PREVIEW_MAX_CHARS).collect();
    if chars.next().is_some() {
        format!("{preview}\n…")
    } else {
        preview
    }
}

fn redact_quarantine_entry(mut entry: QuarantineEntry) -> QuarantineEntry {
    entry.mail_from = entry.mail_from.as_deref().map(privacy::mask_email_address);
    entry.rcpt_to = entry
        .rcpt_to
        .iter()
        .map(|address| privacy::mask_email_address(address))
        .collect();
    entry.subject = None;
    entry
}

fn release_requires_outbound_relay(entry: &QuarantineEntry) -> bool {
    // New rows persist the route decision at quarantine time. Keep the reason
    // prefix as a compatibility fallback for rows created before direction was
    // added; never infer outbound from a newly written row's free-form reason.
    match entry.direction.as_str() {
        "outbound" => true,
        "inbound" | "internal" => false,
        _ => entry
            .reason
            .as_deref()
            .is_some_and(|reason| reason.starts_with("DLP:")),
    }
}

async fn load_release_config(state: &AppState) -> Result<MtaRelayConfig, String> {
    let mut config = MtaRelayConfig::from_env()
        .map_err(|error| format!("Failed to load MTA release config: {error}"))?;
    if let Some(raw) = state
        .engine_db
        .get_config("deployment_mode")
        .await
        .map_err(|error| format!("Failed to load current MTA deployment settings: {error}"))?
    {
        config
            .apply_saved_config(&raw)
            .map_err(|error| format!("Invalid saved MTA deployment settings: {error}"))?;
    }
    Ok(config)
}

#[derive(Debug, PartialEq, Eq)]
enum ReleaseDlpDecision {
    Allow,
    AllowAndAlert,
    Hold(&'static str),
}

fn decide_release_dlp(inspection: &DlpInspection, config: &DlpConfig) -> ReleaseDlpDecision {
    if !inspection.complete {
        return ReleaseDlpDecision::Hold("outbound DLP inspection is incomplete");
    }
    if outbound_dlp_scan_is_clean(inspection, config.min_level) {
        return ReleaseDlpDecision::Allow;
    }
    match config.action {
        DlpAction::AllowAndAlert => ReleaseDlpDecision::AllowAndAlert,
        DlpAction::Block | DlpAction::Quarantine => {
            ReleaseDlpDecision::Hold("current outbound DLP policy does not permit this delivery")
        }
    }
}

enum ReleasePreparation {
    Ready {
        relay: Box<DownstreamRelay>,
        dlp_alert: bool,
    },
    Held(&'static str),
}

async fn prepare_release(
    state: &AppState,
    entry: &QuarantineEntry,
    raw_eml: &[u8],
) -> Result<ReleasePreparation, String> {
    let config = load_release_config(state).await?;
    let route = if release_requires_outbound_relay(entry) {
        config
            .outbound
            .as_ref()
            .ok_or("Outbound relay is not configured; refusing release")?
    } else {
        &config.downstream
    };
    let dlp = inspect_release_dlp(entry, raw_eml, &config.dlp).await;
    if let ReleaseDlpDecision::Hold(reason) = dlp {
        return Ok(ReleasePreparation::Held(reason));
    }
    let relay = DownstreamRelay::new(route)
        .await
        .map_err(|error| format!("Failed to initialize the selected release relay: {error}"))?;
    Ok(ReleasePreparation::Ready {
        relay: Box::new(relay),
        dlp_alert: dlp == ReleaseDlpDecision::AllowAndAlert,
    })
}

async fn inspect_release_dlp(
    entry: &QuarantineEntry,
    raw_eml: &[u8],
    config: &DlpConfig,
) -> ReleaseDlpDecision {
    if !config.enabled || !release_requires_outbound_relay(entry) {
        return ReleaseDlpDecision::Allow;
    }
    let Ok(content) = MimeParser::new().parse(raw_eml) else {
        return ReleaseDlpDecision::Hold("stored message could not be parsed for outbound DLP");
    };
    let mut session = EmailSession::new(
        Protocol::Smtp,
        entry.client_ip.as_deref().unwrap_or("unknown").to_string(),
        0,
        "unknown".into(),
        25,
    );
    session.subject = entry.subject.clone().or_else(|| {
        content
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("subject"))
            .map(|(_, value)| vigilyx_parser::mime::decode_rfc2047(value))
    });
    session.mail_from = entry.mail_from.clone();
    session.rcpt_to = entry.rcpt_to.clone();
    session.content = content;
    let inspection = run_dlp_scan_bounded(&session).await;
    decide_release_dlp(&inspection, config)
}

/// Default maximum time to wait for the pre-release rescan verdict before
/// failing closed. The full pipeline can spend ~8s on NLP alone, so this must
/// stay decoupled from the MTA inline budget. Override with
/// `RELEASE_RESCAN_TIMEOUT_SECS`.
const DEFAULT_RELEASE_RESCAN_TIMEOUT_SECS: u64 = 30;
/// Poll interval while waiting for the rescan verdict to be persisted.
const RELEASE_RESCAN_POLL_INTERVAL: Duration = Duration::from_millis(200);

fn parse_release_rescan_timeout(raw: Option<&str>) -> Duration {
    raw.and_then(|value| value.parse::<u64>().ok())
        .filter(|secs| *secs > 0)
        .map(|secs| Duration::from_secs(secs.min(120)))
        .unwrap_or(Duration::from_secs(DEFAULT_RELEASE_RESCAN_TIMEOUT_SECS))
}

fn release_rescan_timeout() -> Duration {
    parse_release_rescan_timeout(std::env::var("RELEASE_RESCAN_TIMEOUT_SECS").ok().as_deref())
}

/// Outcome of the mandatory pre-release rescan of the stored raw message.
enum ReleaseScanOutcome {
    /// Rescan verdict is below High; carries the rescan verdict id for audit.
    Clear(String),
    /// Rescan verdict is High or above; the release must be blocked.
    Blocked(String),
    /// The worker returned a result for these bytes with inadequate coverage.
    Incomplete,
}

/// Decide whether a rescan verdict allows the release to proceed.
fn release_scan_decision(verdict_id: Uuid, threat_level: ThreatLevel) -> ReleaseScanOutcome {
    if threat_level >= ThreatLevel::High {
        ReleaseScanOutcome::Blocked(format!("{threat_level} (verdict {verdict_id})"))
    } else {
        ReleaseScanOutcome::Clear(verdict_id.to_string())
    }
}

fn parse_release_threat_level(value: &str) -> Option<ThreatLevel> {
    match value {
        "safe" => Some(ThreatLevel::Safe),
        "low" => Some(ThreatLevel::Low),
        "medium" => Some(ThreatLevel::Medium),
        "high" => Some(ThreatLevel::High),
        "critical" => Some(ThreatLevel::Critical),
        _ => None,
    }
}

fn validate_release_scan(
    result: &QuarantineReleaseRescanResult,
    content_sha256: &str,
) -> Result<ReleaseScanOutcome, String> {
    if result.content_sha256 != content_sha256 {
        return Err("Release rescan is for different stored message bytes".to_string());
    }
    if !result.inspection_complete {
        return Ok(ReleaseScanOutcome::Incomplete);
    }
    let verdict_id = Uuid::parse_str(&result.verdict_id)
        .map_err(|_| "Release rescan returned an invalid verdict id".to_string())?;
    let threat_level = parse_release_threat_level(&result.threat_level)
        .ok_or_else(|| "Release rescan returned an invalid threat level".to_string())?;
    Ok(release_scan_decision(verdict_id, threat_level))
}

/// Re-run the engine on the exact stored message before any delivery.
///
/// Without this gate the quarantined raw_eml would reach the recipient inbox
/// with zero fresh analysis: an attacker only needs to social-engineer an
/// analyst into clicking "release". The rescan goes through the same Redis
/// rescan channel as the admin rescan API, but carries the quarantine id so
/// the engine re-parses the stored raw_eml — the exact bytes the relay would
/// deliver — instead of the persisted session row, which parser degradation
/// paths (attachment caps, size truncation) may have stripped, plus the
/// entry's client IP so IP-reputation signals survive the rescan (A5). The
/// handler then polls the quarantine row for a result bound to the unique
/// release request and exact raw-message hash.
///
/// A confirmed parse or inspection gap keeps the original quarantined.
/// Channel errors and timeouts return `Err` for temporary failure.
async fn rescan_before_release(
    state: &AppState,
    entry: &QuarantineEntry,
    release_request_id: Uuid,
    content_sha256: &str,
) -> Result<ReleaseScanOutcome, String> {
    let session_id = Uuid::parse_str(&entry.session_id)
        .map_err(|_| "Quarantine entry has an invalid session id".to_string())?;

    let Some(mq) = state.messaging.mq.as_ref() else {
        return Err("Engine rescan channel is unavailable (Redis not connected)".to_string());
    };

    let timeout = release_rescan_timeout();
    tokio::time::timeout(timeout, async {
        // Reconnection, stream publication and database reads share the same
        // budget. A late queue entry cannot authorize a rolled-back claim.
        mq.xadd(
            streams::RESCAN_REQUESTS,
            &RescanSessionReference::for_quarantine(
                session_id,
                release_request_id,
                entry.id.clone(),
                entry.client_ip.clone(),
            ),
        )
        .await
        .map_err(|e| format!("Failed to submit release rescan to engine: {e}"))?;

        let request = release_request_id.to_string();
        loop {
            let result = state
                .db
                .quarantine_release_rescan_result(&entry.id, &request)
                .await
                .map_err(|e| format!("Failed to poll release rescan verdict: {e}"))?;
            if let Some(result) = result {
                return validate_release_scan(&result, content_sha256);
            }
            tokio::time::sleep(RELEASE_RESCAN_POLL_INTERVAL).await;
        }
    })
    .await
    .map_err(|_| {
        format!(
            "Engine rescan did not produce a verdict within {}s",
            timeout.as_secs()
        )
    })?
}

fn release_claim_conflict() -> Response {
    (
        StatusCode::CONFLICT,
        ApiResponse::<serde_json::Value>::err(
            "Quarantine release authorization expired or changed",
        ),
    )
        .into_response()
}

fn release_conflict_response(status: Option<&str>) -> Response {
    match status {
        None => ApiResponse::<serde_json::Value>::not_found("Quarantine entry not found")
            .into_response(),
        Some("released") => (
            StatusCode::CONFLICT,
            ApiResponse::<serde_json::Value>::err("Quarantine entry was already released"),
        )
            .into_response(),
        Some("releasing") => (
            StatusCode::CONFLICT,
            ApiResponse::<serde_json::Value>::err(
                "Quarantine entry is already being released by another request",
            ),
        )
            .into_response(),
        Some("release_uncertain") => (
            StatusCode::CONFLICT,
            ApiResponse::<serde_json::Value>::err(
                "Delivery outcome is uncertain and requires reconciliation",
            ),
        )
            .into_response(),
        Some("quarantined") => (
            StatusCode::CONFLICT,
            ApiResponse::<serde_json::Value>::err("Quarantine entry has expired"),
        )
            .into_response(),
        Some("release_blocked") => (
            StatusCode::CONFLICT,
            ApiResponse::<serde_json::Value>::err(
                "Release of this entry was blocked because the rescan verdict is High or above",
            ),
        )
            .into_response(),
        Some(_) => (
            StatusCode::CONFLICT,
            ApiResponse::<serde_json::Value>::err(
                "Quarantine entry cannot be released from its current state",
            ),
        )
            .into_response(),
    }
}

#[allow(clippy::result_large_err)]
async fn rollback_failed_release(
    state: &AppState,
    id: &str,
    release_request_id: &Uuid,
) -> Result<(), Response> {
    match state
        .db
        .quarantine_release_reset(id, &release_request_id.to_string())
        .await
    {
        Ok(true) => Ok(()),
        Ok(false) => Err(release_claim_conflict()),
        Err(e) => Err(ApiResponse::<serde_json::Value>::server_error(
            &e,
            "Failed to restore quarantine state after release relay failure",
        )
        .into_response()),
    }
}

async fn mark_release_uncertain(
    state: &AppState,
    id: &str,
    release_request_id: &str,
    operator: &str,
    reason: &str,
) {
    if let Err(error) = state
        .db
        .quarantine_mark_release_uncertain(id, release_request_id, operator, reason)
        .await
    {
        warn!(quarantine_id = %id, %error, "Unable to persist release uncertainty; stale-claim cleanup will hold the item");
    }
}

/// GET /security/quarantine
pub async fn list_quarantine(
    State(state): State<Arc<AppState>>,
    Query(params): Query<QuarantineListQuery>,
    _user: AuthenticatedUser,
) -> impl IntoResponse {
    let (limit, offset) = clamp_i64_pagination(params.limit, params.offset, 50, 200);

    match state
        .db
        .quarantine_list(params.status.as_deref(), limit, offset)
        .await
    {
        Ok(entries) => {
            let scopes = privacy::default_scopes(&state).await;
            ApiResponse::ok(serde_json::json!({
            "items": entries.into_iter().map(|entry| {
                if privacy::is_privacy_disabled(&scopes) {
                    entry
                } else {
                    redact_quarantine_entry(entry)
                }
            }).collect::<Vec<_>>(),
            "limit": limit,
            "offset": offset,
            }))
            .into_response()
        }
        Err(e) => ApiResponse::<serde_json::Value>::internal_err(&e, "Failed to list quarantine")
            .into_response(),
    }
}

/// GET /security/quarantine/stats
pub async fn quarantine_stats(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let quarantined = state
        .db
        .quarantine_count(Some("quarantined"))
        .await
        .unwrap_or(0);
    let releasing = state
        .db
        .quarantine_count(Some("releasing"))
        .await
        .unwrap_or(0);
    let release_uncertain = state
        .db
        .quarantine_count(Some("release_uncertain"))
        .await
        .unwrap_or(0);
    let released = state
        .db
        .quarantine_count(Some("released"))
        .await
        .unwrap_or(0);
    let total = state.db.quarantine_count(None).await.unwrap_or(0);

    ApiResponse::ok(serde_json::json!({
        "quarantined": quarantined,
        "releasing": releasing,
        "release_uncertain": release_uncertain,
        "released": released,
        "total": total,
    }))
}

/// GET /security/quarantine/:id/preview
///
/// Returns a bounded, non-executable preview for an administrator reviewing a
/// quarantined message. Attachment payloads are deliberately omitted.
pub async fn preview_quarantine(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    user: AuthenticatedUser,
) -> Response {
    let (raw_eml, entry) = match state.db.quarantine_get_raw_eml(&id).await {
        Ok(Some(value)) => value,
        Ok(None) => {
            return ApiResponse::<serde_json::Value>::not_found("Quarantine entry not found")
                .into_response();
        }
        Err(error) => {
            return ApiResponse::<serde_json::Value>::server_error(
                &error,
                "Failed to load quarantine preview",
            )
            .into_response();
        }
    };

    let scopes = match privacy::active_scopes(
        &state,
        &user,
        privacy::request_id_header(&headers),
        "session",
        &entry.session_id,
    )
    .await
    {
        Ok(scopes) => scopes,
        Err(error) => {
            return ApiResponse::<serde_json::Value>::server_error(
                &error,
                "Privacy lease validation failed",
            )
            .into_response();
        }
    };
    let allow_body = privacy::can_reveal(&user, &scopes, "body");
    let allow_html = privacy::can_reveal(&user, &scopes, "html");
    let allow_headers = privacy::can_reveal(&user, &scopes, "headers");
    let allow_attachments = privacy::can_reveal(&user, &scopes, "attachment_download");

    let preview = match MimeParser::new().parse(&raw_eml) {
        Ok(content) => QuarantinePreview {
            entry: if allow_headers {
                entry.clone()
            } else {
                redact_quarantine_entry(entry.clone())
            },
            body_text: allow_body
                .then(|| content.body_text.as_deref().map(truncate_preview))
                .flatten(),
            body_html_source: allow_html
                .then(|| content.body_html.as_deref().map(truncate_preview))
                .flatten(),
            attachments: if allow_attachments {
                content
                    .attachments
                    .into_iter()
                    .map(|attachment| QuarantineAttachmentPreview {
                        filename: attachment.filename,
                        content_type: attachment.content_type,
                        size: attachment.size,
                        hash: attachment.hash,
                    })
                    .collect()
            } else {
                Vec::new()
            },
            parse_warning: if allow_body || allow_html || allow_attachments {
                None
            } else {
                Some("Privacy approval required to view message content".to_string())
            },
        },
        Err(_) => QuarantinePreview {
            entry: if allow_headers {
                entry
            } else {
                redact_quarantine_entry(entry)
            },
            body_text: None,
            body_html_source: None,
            attachments: Vec::new(),
            parse_warning: Some(
                "The message could not be parsed safely; download is not exposed from preview"
                    .to_string(),
            ),
        },
    };

    ApiResponse::ok(preview).into_response()
}

// Bound the number of stored messages loaded into API memory at once.
static QUARANTINE_RELEASE_SLOTS: Semaphore = Semaphore::const_new(8);

/// POST /security/quarantine/:id/release
pub async fn release_quarantine(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Path(id): Path<String>,
    Json(_body): Json<ReleaseRequest>,
) -> impl IntoResponse {
    let Ok(_release_slot) = QUARANTINE_RELEASE_SLOTS.try_acquire() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            ApiResponse::<serde_json::Value>::err("Quarantine release capacity is busy"),
        )
            .into_response();
    };
    // SEC: Use authenticated username from JWT, never trust client-supplied released_by
    let released_by = user.username.clone();
    let release_request_id = Uuid::new_v4();
    let release_request_id_text = release_request_id.to_string();

    let (raw_eml, entry) = match state
        .db
        .quarantine_claim_release(&id, &release_request_id_text)
        .await
    {
        Ok(Some(entry)) => entry,
        Ok(None) => {
            let status = match state.db.quarantine_status(&id).await {
                Ok(status) => status,
                Err(e) => {
                    return ApiResponse::<serde_json::Value>::server_error(
                        &e,
                        "Failed to load quarantine release status",
                    )
                    .into_response();
                }
            };
            return release_conflict_response(status.as_deref());
        }
        Err(e) => {
            return ApiResponse::<serde_json::Value>::server_error(
                &e,
                "Failed to claim quarantine entry for release",
            )
            .into_response();
        }
    };

    // SEC: the stored raw message must pass a fresh engine verdict before it
    // is allowed anywhere near a recipient inbox — the release click is the
    // last enforcement point against social-engineered analysts. Fail-closed:
    // The result must cover the exact original. A confirmed coverage gap or a
    // dependency failure returns the entry to `quarantined`.
    let content_sha256 = quarantine_content_sha256(&raw_eml);
    let rescan_verdict_id = match rescan_before_release(
        state.as_ref(),
        &entry,
        release_request_id,
        &content_sha256,
    )
    .await
    {
        Ok(ReleaseScanOutcome::Clear(verdict_id)) => verdict_id,
        Ok(ReleaseScanOutcome::Incomplete) => {
            if let Err(response) = rollback_failed_release(&state, &id, &release_request_id).await {
                return response;
            }
            return (
                StatusCode::CONFLICT,
                ApiResponse::<serde_json::Value>::err(
                    "Release refused because the original message did not complete mandatory inspection",
                ),
            ).into_response();
        }

        Ok(ReleaseScanOutcome::Blocked(reason)) => {
            match state
                .db
                .quarantine_mark_release_blocked(&id, &release_request_id_text)
                .await
            {
                Ok(true) => {}
                Ok(false) => return release_claim_conflict(),
                Err(e) => {
                    return ApiResponse::<serde_json::Value>::server_error(
                        &e,
                        "Failed to mark quarantine entry as release-blocked",
                    )
                    .into_response();
                }
            }
            crate::handlers::spawn_audit_log(
                state.engine_db.clone(),
                released_by.clone(),
                "release_quarantine_blocked",
                Some("security"),
                Some(id.clone()),
                Some(reason.clone()),
            );
            return (
                StatusCode::CONFLICT,
                ApiResponse::<serde_json::Value>::err(format!(
                    "Release blocked: rescan verdict is {reason}"
                )),
            )
                .into_response();
        }
        Err(msg) => {
            if let Err(response) =
                rollback_failed_release(state.as_ref(), &id, &release_request_id).await
            {
                return response;
            }
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                ApiResponse::<serde_json::Value>::err(format!(
                    "Release requires a fresh engine verdict, which is unavailable: {msg}"
                )),
            )
                .into_response();
        }
    };

    let (relay, dlp_alert) = match prepare_release(&state, &entry, &raw_eml).await {
        Ok(ReleasePreparation::Ready { relay, dlp_alert }) => (relay, dlp_alert),
        Ok(ReleasePreparation::Held(reason)) => {
            if let Err(response) = rollback_failed_release(&state, &id, &release_request_id).await {
                return response;
            }
            crate::handlers::spawn_audit_log(
                state.engine_db.clone(),
                released_by.clone(),
                "release_quarantine_dlp_held",
                Some("security"),
                Some(id.clone()),
                Some(reason.to_string()),
            );
            return (
                StatusCode::CONFLICT,
                ApiResponse::<serde_json::Value>::err(reason),
            )
                .into_response();
        }
        Err(message) => {
            if let Err(response) = rollback_failed_release(&state, &id, &release_request_id).await {
                return response;
            }
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                ApiResponse::<serde_json::Value>::err(message),
            )
                .into_response();
        }
    };

    // Enter the durable send phase only after scan, DLP, and route checks.
    // Recovery can retry a crashed scan but cannot automatically resend after
    // the SMTP delivery may have taken place.
    match state
        .db
        .quarantine_begin_release_delivery(&id, &release_request_id_text, &content_sha256)
        .await
    {
        Ok(true) => {}
        Ok(false) => return release_claim_conflict(),
        Err(error) => {
            return ApiResponse::<serde_json::Value>::server_error(
                &error,
                "Could not reserve quarantine delivery",
            )
            .into_response();
        }
    }
    if dlp_alert {
        crate::handlers::spawn_audit_log(
            state.engine_db.clone(),
            released_by.clone(),
            "release_quarantine_dlp_alert",
            Some("security"),
            Some(id.clone()),
            Some("Current outbound DLP policy allowed delivery with an alert".into()),
        );
    }
    match relay
        .relay_from(
            entry.mail_from.as_deref(),
            &entry.rcpt_to,
            &raw_eml,
            entry.client_ip.as_deref(),
        )
        .await
    {
        RelayResult::Accepted => {}
        RelayResult::DeliveryUncertain(message) => {
            mark_release_uncertain(
                &state,
                &id,
                &release_request_id_text,
                &released_by,
                "Downstream acceptance could not be confirmed",
            )
            .await;
            warn!(quarantine_id = %id, %message, "Quarantine release downstream acknowledgment is uncertain");
            return (
                StatusCode::CONFLICT,
                ApiResponse::<serde_json::Value>::err(
                    "Delivery outcome is uncertain. Confirm downstream delivery before reconciliation."
                ),
            ).into_response();
        }
        RelayResult::RecipientConflict(message) => {
            match state
                .db
                .quarantine_hold_release_recipients(&id, &release_request_id_text, &message)
                .await
            {
                Ok(true) => {}
                Ok(false) => return release_claim_conflict(),
                Err(error) => {
                    return ApiResponse::<serde_json::Value>::server_error(
                        &error,
                        "Could not save the latest downstream recipient replies",
                    )
                    .into_response();
                }
            }
            return (
                StatusCode::CONFLICT,
                ApiResponse::<serde_json::Value>::err(message),
            )
                .into_response();
        }
        RelayResult::TempFail(message) | RelayResult::ConnError(message) => {
            if let Err(response) = rollback_failed_release(&state, &id, &release_request_id).await {
                return response;
            }
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                ApiResponse::<serde_json::Value>::err(format!(
                    "Failed to forward released message: {message}"
                )),
            )
                .into_response();
        }
        RelayResult::PermFail(message) => {
            if let Err(response) = rollback_failed_release(&state, &id, &release_request_id).await {
                return response;
            }
            return (
                StatusCode::BAD_GATEWAY,
                ApiResponse::<serde_json::Value>::err(format!(
                    "Downstream relay rejected released message: {message}"
                )),
            )
                .into_response();
        }
    }

    match state
        .db
        .quarantine_finalize_release(&id, &release_request_id_text, &released_by)
        .await
    {
        Ok(true) => {
            if let Ok(session_id) = Uuid::parse_str(&entry.session_id)
                && let Ok(verdict_id) = Uuid::parse_str(&rescan_verdict_id)
                && let Err(error) = state
                    .db
                    .record_ioc_outcome_for_session(
                        session_id,
                        Some(verdict_id),
                        "normal",
                        "quarantine_release",
                        &released_by,
                        Some("Administrator released the quarantined message after a fresh rescan"),
                    )
                    .await
            {
                warn!(error = %error, quarantine_id = %id, "Failed to record quarantine release IOC outcome");
            }
            crate::handlers::spawn_audit_log(
                state.engine_db.clone(),
                released_by.clone(),
                "release_quarantine",
                Some("security"),
                Some(id.clone()),
                Some(format!("rescan_verdict_id={rescan_verdict_id}")),
            );
            (
                StatusCode::OK,
                ApiResponse::ok(serde_json::json!({
                    "id": id,
                    "status": "released",
                    "released_by": released_by,
                    "rescan_verdict_id": rescan_verdict_id,
                })),
            )
                .into_response()
        }
        result => {
            warn!(quarantine_id = %id, ?result, "Downstream accepted the release, but its database finalization failed");
            mark_release_uncertain(
                &state,
                &id,
                &release_request_id_text,
                &released_by,
                "Downstream accepted but finalization failed",
            )
            .await;
            (
                StatusCode::CONFLICT,
                ApiResponse::<serde_json::Value>::err(
                    "Downstream accepted the message, but release finalization could not be confirmed. The item is held for reconciliation.",
                ),
            ).into_response()
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryConfirmation {
    Delivered,
    NotDelivered,
}

#[derive(Deserialize)]
pub struct ReconcileRequest {
    attempt: String,
    outcome: DeliveryConfirmation,
    evidence: String,
}

/// Record a downstream operator's confirmation. This endpoint never sends mail.
pub async fn reconcile_quarantine(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Path(id): Path<String>,
    Json(request): Json<ReconcileRequest>,
) -> Response {
    let evidence = request.evidence.trim();
    if evidence.is_empty()
        || evidence.chars().count() > 512
        || evidence.chars().any(char::is_control)
    {
        return ApiResponse::<serde_json::Value>::bad_request(
            "Enter a single-line downstream confirmation reference of 1–512 characters",
        )
        .into_response();
    }
    let delivered = matches!(request.outcome, DeliveryConfirmation::Delivered);
    match state.db.quarantine_reconcile_release(&id, &request.attempt, delivered, &user.username, evidence).await {
        Ok(true) => ApiResponse::ok(serde_json::json!({
            "id": id, "status": if delivered { "released" } else { "quarantined" }
        })).into_response(),
        Ok(false) => (StatusCode::CONFLICT, ApiResponse::<serde_json::Value>::err(
            "This delivery attempt is no longer awaiting reconciliation. Refresh the quarantine list."
        )).into_response(),
        Err(error) => ApiResponse::<serde_json::Value>::server_error(
            &error, "Failed to record downstream delivery confirmation"
        ).into_response()
    }
}

/// DELETE /security/quarantine/:id
pub async fn delete_quarantine(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match state.db.quarantine_delete(&id).await {
        Ok(true) => {
            crate::handlers::spawn_audit_log(
                state.engine_db.clone(),
                user.username,
                "delete_quarantine",
                Some("security"),
                Some(id.clone()),
                None,
            );
            (
                StatusCode::OK,
                ApiResponse::ok(serde_json::json!({"id": id, "deleted": true})),
            )
                .into_response()
        }
        Ok(false) => ApiResponse::<serde_json::Value>::not_found("Quarantine entry not found")
            .into_response(),
        Err(e) if e.to_string().contains("cannot be deleted") => (
            StatusCode::CONFLICT,
            ApiResponse::<serde_json::Value>::err(
                "Entry has outstanding delivery custody and cannot be deleted",
            ),
        )
            .into_response(),
        Err(e) => ApiResponse::<serde_json::Value>::server_error(&e, "Failed to delete quarantine")
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_quarantine_redaction_keeps_masked_mailbox_context_only() {
        let entry = QuarantineEntry {
            recipient_hold_reason: None,
            delivery_custody: false,
            reconciliation_attempt: None,
            id: "q-1".to_string(),
            session_id: "s-1".to_string(),
            verdict_id: Some("v-1".to_string()),
            mail_from: Some("analyst@corp.example".to_string()),
            rcpt_to: vec!["reviewer@corp.example".to_string()],
            subject: Some("private subject".to_string()),
            threat_level: "High".to_string(),
            direction: "inbound".to_string(),
            reason: Some("malware".to_string()),
            status: "quarantined".to_string(),
            created_at: "2026-08-19T00:00:00Z".to_string(),
            released_at: None,
            released_by: None,
            ttl_days: 30,
            raw_eml_size: 4096,
            client_ip: Some("10.0.0.5".to_string()),
        };

        let redacted = redact_quarantine_entry(entry);

        assert_eq!(redacted.mail_from.as_deref(), Some("a****@corp.example"));
        assert_eq!(redacted.rcpt_to, vec!["r****@corp.example"]);
        assert!(redacted.subject.is_none());
        assert_eq!(redacted.raw_eml_size, 4096);
        assert_eq!(redacted.client_ip.as_deref(), Some("10.0.0.5"));
    }

    #[test]
    fn quarantine_redaction_is_idempotent_for_already_masked_mailboxes() {
        let entry = QuarantineEntry {
            recipient_hold_reason: None,
            delivery_custody: false,
            reconciliation_attempt: None,
            id: "q-2".to_string(),
            session_id: "s-2".to_string(),
            verdict_id: None,
            mail_from: Some("a****@corp.example".to_string()),
            rcpt_to: vec!["r****@corp.example".to_string()],
            subject: None,
            threat_level: "Low".to_string(),
            direction: "unknown".to_string(),
            reason: None,
            status: "quarantined".to_string(),
            created_at: "2026-08-19T00:00:00Z".to_string(),
            released_at: None,
            released_by: None,
            ttl_days: 30,
            raw_eml_size: 0,
            client_ip: None,
        };

        let redacted = redact_quarantine_entry(entry);

        assert_eq!(redacted.mail_from.as_deref(), Some("a****@corp.example"));
        assert_eq!(redacted.rcpt_to, vec!["r****@corp.example"]);
    }

    #[test]
    fn release_uses_persisted_outbound_direction_even_without_dlp_reason_prefix() {
        let entry = QuarantineEntry {
            recipient_hold_reason: None,
            delivery_custody: false,
            reconciliation_attempt: None,
            id: "q-outbound".to_string(),
            session_id: "s-outbound".to_string(),
            verdict_id: None,
            mail_from: Some("sender@corp.example".to_string()),
            rcpt_to: vec!["recipient@example.net".to_string()],
            subject: None,
            threat_level: "High".to_string(),
            direction: "outbound".to_string(),
            reason: Some("engine verdict".to_string()),
            status: "quarantined".to_string(),
            created_at: "2026-08-19T00:00:00Z".to_string(),
            released_at: None,
            released_by: None,
            ttl_days: 30,
            raw_eml_size: 128,
            client_ip: None,
        };

        assert!(release_requires_outbound_relay(&entry));
    }

    #[test]
    fn release_keeps_legacy_dlp_prefix_compatibility_for_unknown_direction() {
        let entry = QuarantineEntry {
            recipient_hold_reason: None,
            delivery_custody: false,
            reconciliation_attempt: None,
            id: "q-legacy".to_string(),
            session_id: "s-legacy".to_string(),
            verdict_id: None,
            mail_from: None,
            rcpt_to: Vec::new(),
            subject: None,
            threat_level: "High".to_string(),
            direction: "unknown".to_string(),
            reason: Some("DLP: legacy record".to_string()),
            status: "quarantined".to_string(),
            created_at: "2026-08-19T00:00:00Z".to_string(),
            released_at: None,
            released_by: None,
            ttl_days: 30,
            raw_eml_size: 0,
            client_ip: None,
        };

        assert!(release_requires_outbound_relay(&entry));
    }

    #[test]
    fn release_does_not_override_persisted_inbound_direction_from_reason_text() {
        let entry = QuarantineEntry {
            recipient_hold_reason: None,
            delivery_custody: false,
            reconciliation_attempt: None,
            id: "q-inbound".to_string(),
            session_id: "s-inbound".to_string(),
            verdict_id: None,
            mail_from: Some("sender@example.net".to_string()),
            rcpt_to: vec!["user@corp.example".to_string()],
            subject: None,
            threat_level: "High".to_string(),
            direction: "inbound".to_string(),
            reason: Some("DLP: text from legacy detector".to_string()),
            status: "quarantined".to_string(),
            created_at: "2026-08-19T00:00:00Z".to_string(),
            released_at: None,
            released_by: None,
            ttl_days: 30,
            raw_eml_size: 0,
            client_ip: None,
        };

        assert!(!release_requires_outbound_relay(&entry));
    }

    #[test]
    fn preview_truncation_preserves_unicode_boundaries_and_marks_truncation() {
        let input = "测".repeat(QUARANTINE_PREVIEW_MAX_CHARS + 2);
        let preview = truncate_preview(&input);

        assert_eq!(
            preview
                .chars()
                .filter(|character| *character == '测')
                .count(),
            QUARANTINE_PREVIEW_MAX_CHARS
        );
        assert!(preview.ends_with('…'));
    }

    #[test]
    fn preview_truncation_does_not_modify_short_content() {
        assert_eq!(truncate_preview("short body"), "short body");
    }

    #[test]
    fn exact_complete_release_verdict_is_required() {
        let fingerprint = quarantine_content_sha256(b"stored email");
        let mut row = QuarantineReleaseRescanResult {
            verdict_id: Uuid::new_v4().to_string(),
            threat_level: "safe".into(),
            content_sha256: fingerprint.clone(),
            inspection_complete: false,
        };
        assert!(matches!(
            validate_release_scan(&row, &fingerprint),
            Ok(ReleaseScanOutcome::Incomplete)
        ));
        let unscannable_original = QuarantineReleaseRescanResult {
            verdict_id: String::new(),
            threat_level: String::new(),
            ..row.clone()
        };
        assert!(matches!(
            validate_release_scan(&unscannable_original, &fingerprint),
            Ok(ReleaseScanOutcome::Incomplete)
        ));
        row.inspection_complete = true;
        let other_fingerprint = quarantine_content_sha256(b"different email");
        assert!(validate_release_scan(&row, &other_fingerprint).is_err());
        assert!(matches!(
            validate_release_scan(&row, &fingerprint),
            Ok(ReleaseScanOutcome::Clear(_))
        ));
    }

    #[test]
    fn outbound_release_holds_incomplete_dlp_even_in_alert_mode() {
        let config = DlpConfig {
            action: DlpAction::AllowAndAlert,
            ..DlpConfig::default()
        };
        assert!(matches!(
            decide_release_dlp(&DlpInspection::default(), &config),
            ReleaseDlpDecision::Hold(_)
        ));
        let complete = DlpInspection {
            complete: true,
            ..DlpInspection::default()
        };
        assert_eq!(
            decide_release_dlp(&complete, &config),
            ReleaseDlpDecision::Allow
        );
    }

    #[test]
    fn release_scan_decision_blocks_high_and_critical_verdicts() {
        // PoC: before the gate the release path relayed the stored raw_eml
        // with no verdict at all; now a High/Critical rescan verdict must
        // block the release instead of delivering the message.
        let verdict_id = Uuid::new_v4();
        for level in [ThreatLevel::High, ThreatLevel::Critical] {
            match release_scan_decision(verdict_id, level) {
                ReleaseScanOutcome::Blocked(reason) => {
                    assert!(reason.contains(&level.to_string()));
                    assert!(reason.contains(&verdict_id.to_string()));
                }
                ReleaseScanOutcome::Clear(_) | ReleaseScanOutcome::Incomplete => {
                    panic!("{level} verdict must block release")
                }
            }
        }
    }

    #[test]
    fn release_scan_decision_allows_clean_verdicts() {
        // Clean/low/medium rescan verdicts must release normally and carry
        // the rescan verdict id for the audit trail.
        let verdict_id = Uuid::new_v4();
        for level in [ThreatLevel::Safe, ThreatLevel::Low, ThreatLevel::Medium] {
            match release_scan_decision(verdict_id, level) {
                ReleaseScanOutcome::Clear(recorded) => {
                    assert_eq!(recorded, verdict_id.to_string());
                }
                ReleaseScanOutcome::Blocked(_) | ReleaseScanOutcome::Incomplete => {
                    panic!("{level} verdict must not block release")
                }
            }
        }
    }

    #[test]
    fn release_conflict_response_explains_release_blocked() {
        // A second release attempt on a blocked entry must explain why.
        let response = release_conflict_response(Some("release_blocked"));
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn release_rescan_timeout_defaults_to_30s() {
        // PoC for the systematic 503: an 8s ceiling could never fit the full
        // pipeline (NLP alone has an ~8s budget), so every release with a
        // healthy engine failed closed on timeout. The default must cover it.
        let timeout = parse_release_rescan_timeout(None);
        assert_eq!(timeout, Duration::from_secs(30));
        assert!(timeout > Duration::from_secs(8));
    }

    #[test]
    fn release_rescan_timeout_accepts_env_override_and_rejects_garbage() {
        assert_eq!(
            parse_release_rescan_timeout(Some("45")),
            Duration::from_secs(45)
        );
        // Invalid, zero and negative values must fall back to the default,
        // never disable the fail-closed gate.
        for garbage in ["abc", "0", "-5", "", "8.5"] {
            assert_eq!(
                parse_release_rescan_timeout(Some(garbage)),
                Duration::from_secs(30),
                "invalid override {garbage:?} must fall back to the default"
            );
        }
    }
}
