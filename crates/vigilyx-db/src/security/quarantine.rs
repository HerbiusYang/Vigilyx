//! MTA CRUD

//! MTA,.

use anyhow::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::VigilDb;

/// C6: TTL enforcement for quarantined raw messages. Compares in absolute
/// time (timestamptz) and never touches a release that is in flight.
const QUARANTINE_CLEANUP_EXPIRED_SQL: &str = r#"DELETE FROM quarantine
               WHERE COALESCE(retention_renewed_at, created_at::timestamptz) < NOW() - (ttl_days || ' days')::INTERVAL
                 AND status NOT IN ('releasing', 'release_uncertain')
                 AND (NOT delivery_custody OR status = 'released')"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub session_id: String,
    pub verdict_id: Option<String>,
    pub mail_from: Option<String>,
    pub rcpt_to: Vec<String>,
    pub subject: Option<String>,
    pub threat_level: String,
    /// Mail-flow direction captured at quarantine time. Old rows use
    /// `unknown` and are handled by the release compatibility fallback.
    #[serde(default = "default_quarantine_direction")]
    pub direction: String,
    pub reason: Option<String>,
    /// Outstanding delivery custody and the latest ordered downstream RCPT replies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_hold_reason: Option<String>,
    #[serde(default)]
    pub delivery_custody: bool,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciliation_attempt: Option<String>,
    pub created_at: String,
    pub released_at: Option<String>,
    pub released_by: Option<String>,
    pub ttl_days: i32,
    /// raw_eml (),
    #[serde(default)]
    pub raw_eml_size: i64,
    /// Submitting client IP at quarantine time; used to stamp the Received
    /// hop when the message is later released downstream (release audit).
    #[serde(default)]
    pub client_ip: Option<String>,
}

/// Verdict produced for one exact quarantine-release authorization request.
///
/// This record lives on the quarantine row rather than being inferred from
/// the session's latest verdict. A concurrent generic rescan of the same
/// session therefore cannot authorize delivery.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuarantineReleaseRescanResult {
    pub verdict_id: String,
    pub threat_level: String,
    pub content_sha256: String,
    pub inspection_complete: bool,
}

/// (raw_eml)
#[derive(sqlx::FromRow)]
struct QuarantineListRow {
    id: String,
    session_id: String,
    verdict_id: Option<String>,
    mail_from: Option<String>,
    rcpt_to: String,
    subject: Option<String>,
    threat_level: String,
    direction: Option<String>,
    reason: Option<String>,
    recipient_hold_reason: Option<String>,
    delivery_custody: bool,
    status: String,
    reconciliation_attempt: Option<String>,
    created_at: String,
    released_at: Option<String>,
    released_by: Option<String>,
    ttl_days: i32,
    raw_eml_size: i64,
    client_ip: Option<String>,
}

#[derive(sqlx::FromRow)]
struct QuarantineRawRow {
    id: String,
    session_id: String,
    verdict_id: Option<String>,
    mail_from: Option<String>,
    rcpt_to: String,
    subject: Option<String>,
    threat_level: String,
    direction: Option<String>,
    reason: Option<String>,
    recipient_hold_reason: Option<String>,
    delivery_custody: bool,
    status: String,
    reconciliation_attempt: Option<String>,
    created_at: String,
    released_at: Option<String>,
    released_by: Option<String>,
    ttl_days: i32,
    raw_eml: Vec<u8>,
    client_ip: Option<String>,
}

fn raw_row_to_entry(row: QuarantineRawRow) -> (Vec<u8>, QuarantineEntry) {
    let eml_size = row.raw_eml.len() as i64;
    let entry = QuarantineEntry {
        id: row.id,
        session_id: row.session_id,
        verdict_id: row.verdict_id,
        mail_from: row.mail_from,
        rcpt_to: serde_json::from_str(&row.rcpt_to).unwrap_or_default(),
        subject: row.subject,
        threat_level: row.threat_level,
        direction: row.direction.unwrap_or_else(default_quarantine_direction),
        reason: row.reason,
        recipient_hold_reason: row.recipient_hold_reason,
        delivery_custody: row.delivery_custody,
        status: row.status,
        reconciliation_attempt: row.reconciliation_attempt,
        created_at: row.created_at,
        released_at: row.released_at,
        released_by: row.released_by,
        ttl_days: row.ttl_days,
        raw_eml_size: eml_size,
        client_ip: row.client_ip,
    };

    (row.raw_eml, entry)
}

fn default_quarantine_direction() -> String {
    "unknown".to_string()
}

pub struct QuarantineStoreRequest<'a> {
    pub session_id: &'a Uuid,
    pub verdict_id: Option<&'a Uuid>,
    pub mail_from: Option<&'a str>,
    pub rcpt_to: &'a [String],
    pub subject: Option<&'a str>,
    pub raw_eml: &'a [u8],
    pub threat_level: &'a str,
    pub direction: &'a str,
    pub reason: Option<&'a str>,
    /// Submitting client IP (MTA proxy connection peer); preserved so a later
    /// release can stamp an accurate Received hop instead of "from unknown".
    pub client_ip: Option<&'a str>,
}

impl VigilDb {
    pub async fn quarantine_store(&self, req: &QuarantineStoreRequest<'_>) -> Result<String> {
        self.insert_quarantine(req, "quarantined", None).await
    }

    pub async fn quarantine_store_recipient_hold(
        &self,
        req: &QuarantineStoreRequest<'_>,
        rcpt_evidence: &str,
    ) -> Result<String> {
        self.insert_quarantine(req, "quarantined", Some(rcpt_evidence))
            .await
    }

    /// The first visible state must already prevent release and TTL cleanup:
    /// the original SMTP transaction may have completed at the downstream.
    pub async fn quarantine_store_uncertain_delivery(
        &self,
        req: &QuarantineStoreRequest<'_>,
    ) -> Result<String> {
        self.insert_quarantine(req, "release_uncertain", None).await
    }

    async fn insert_quarantine(
        &self,
        req: &QuarantineStoreRequest<'_>,
        status: &str,
        recipient_hold_reason: Option<&str>,
    ) -> Result<String> {
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let rcpt_json = serde_json::to_string(req.rcpt_to)?;

        sqlx::query(
            r#"INSERT INTO quarantine
               (id, session_id, verdict_id, mail_from, rcpt_to, subject,
                raw_eml, threat_level, direction, reason, status, created_at, ttl_days, client_ip, recipient_hold_reason, delivery_custody)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $13, $11, 30, $12, $14, $15)"#,
        )
        .bind(&id)
        .bind(req.session_id.to_string())
        .bind(req.verdict_id.map(|v| v.to_string()))
        .bind(req.mail_from)
        .bind(&rcpt_json)
        .bind(req.subject)
        .bind(req.raw_eml)
        .bind(req.threat_level)
        .bind(req.direction)
        .bind(req.reason)
        .bind(&now)
        .bind(req.client_ip)
        .bind(status)
        .bind(recipient_hold_reason)
        .bind(recipient_hold_reason.is_some() || status == "release_uncertain")
        .execute(&self.pool)
        .await?;

        Ok(id)
    }

    /// (raw_eml)
    pub async fn quarantine_list(
        &self,
        status: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<QuarantineEntry>> {
        let rows: Vec<QuarantineListRow> = sqlx::query_as(
            r#"SELECT id, session_id, verdict_id, mail_from, rcpt_to, subject,
                      threat_level, direction, reason, recipient_hold_reason, delivery_custody, status,
                      CASE WHEN status = 'release_uncertain' THEN COALESCE(release_rescan_request_id, id) END AS reconciliation_attempt,
                      created_at, released_at,
                      released_by, ttl_days, length(raw_eml)::BIGINT as raw_eml_size,
                      client_ip
               FROM quarantine
               WHERE ($1::TEXT IS NULL OR status = $1 OR
                    ($1 = 'recipient_hold' AND recipient_hold_reason IS NOT NULL AND status <> 'released'))
               ORDER BY created_at DESC
               LIMIT $2 OFFSET $3"#,
        )
        .bind(status)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| QuarantineEntry {
                id: r.id,
                session_id: r.session_id,
                verdict_id: r.verdict_id,
                mail_from: r.mail_from,
                rcpt_to: serde_json::from_str(&r.rcpt_to).unwrap_or_default(),
                subject: r.subject,
                threat_level: r.threat_level,
                direction: r.direction.unwrap_or_else(default_quarantine_direction),
                reason: r.reason,
                recipient_hold_reason: r.recipient_hold_reason,
                delivery_custody: r.delivery_custody,
                status: r.status,
                reconciliation_attempt: r.reconciliation_attempt,
                created_at: r.created_at,
                released_at: r.released_at,
                released_by: r.released_by,
                ttl_days: r.ttl_days,
                raw_eml_size: r.raw_eml_size,
                client_ip: r.client_ip,
            })
            .collect())
    }

    /// EML ()
    pub async fn quarantine_get_raw_eml(
        &self,
        id: &str,
    ) -> Result<Option<(Vec<u8>, QuarantineEntry)>> {
        let row: Option<QuarantineRawRow> = sqlx::query_as(
            "SELECT id, session_id, verdict_id, mail_from, rcpt_to, subject,
                    threat_level, direction, reason, recipient_hold_reason, delivery_custody, status,
                      CASE WHEN status = 'release_uncertain' THEN COALESCE(release_rescan_request_id, id) END AS reconciliation_attempt,
                      created_at, released_at,
                    released_by, ttl_days, raw_eml, client_ip
             FROM quarantine WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(raw_row_to_entry))
    }

    /// Atomically claim a quarantined message for release before any downstream delivery.
    pub async fn quarantine_claim_release(
        &self,
        id: &str,
        release_request_id: &str,
    ) -> Result<Option<(Vec<u8>, QuarantineEntry)>> {
        let row: Option<QuarantineRawRow> = sqlx::query_as(
            "UPDATE quarantine
             SET status = 'releasing',
                 release_claimed_at = NOW(),
                 release_delivery_started_at = NULL,
                 release_rescan_request_id = $2,
                 release_rescan_verdict_id = NULL,
                 release_rescan_threat_level = NULL,
                 release_rescan_content_sha256 = NULL,
                 release_rescan_completed_at = NULL,
                 release_rescan_inspection_complete = NULL
             WHERE id = $1 AND (status = 'quarantined' OR (status = 'release_blocked' AND delivery_custody))
               AND (delivery_custody OR
                    COALESCE(retention_renewed_at, created_at::timestamptz) > NOW() - (ttl_days || ' days')::INTERVAL)
             RETURNING id, session_id, verdict_id, mail_from, rcpt_to, subject,
                       threat_level, direction, reason, recipient_hold_reason, delivery_custody, status,
                      CASE WHEN status = 'release_uncertain' THEN COALESCE(release_rescan_request_id, id) END AS reconciliation_attempt,
                      created_at, released_at,
                       released_by, ttl_days, raw_eml, client_ip",
        )
        .bind(id)
        .bind(release_request_id)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(raw_row_to_entry))
    }

    /// Load release bytes only while the caller owns the exact release claim.
    pub async fn quarantine_get_raw_eml_for_release(
        &self,
        id: &str,
        release_request_id: &str,
    ) -> Result<Option<(Vec<u8>, QuarantineEntry)>> {
        let row: Option<QuarantineRawRow> = sqlx::query_as(
            "SELECT id, session_id, verdict_id, mail_from, rcpt_to, subject,
                    threat_level, direction, reason, recipient_hold_reason, delivery_custody, status,
                      CASE WHEN status = 'release_uncertain' THEN COALESCE(release_rescan_request_id, id) END AS reconciliation_attempt,
                      created_at, released_at,
                    released_by, ttl_days, raw_eml, client_ip
             FROM quarantine
             WHERE id = $1 AND status = 'releasing'
               AND release_rescan_request_id = $2
               AND release_rescan_completed_at IS NULL
               AND release_delivery_started_at IS NULL",
        )
        .bind(id)
        .bind(release_request_id)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(raw_row_to_entry))
    }

    /// Bind the newly persisted verdict to its release request and exact raw
    /// message hash. The conditional update is the release authorization
    /// boundary: stale workers and unrelated session rescans cannot satisfy it.
    pub async fn quarantine_complete_release_rescan(
        &self,
        id: &str,
        release_request_id: &str,
        session_id: &str,
        verdict: &QuarantineReleaseRescanResult,
    ) -> Result<bool> {
        let now = Utc::now().to_rfc3339();
        let result = sqlx::query(
            "UPDATE quarantine
             SET release_rescan_verdict_id = $4,
                 release_rescan_threat_level = $5,
                 release_rescan_content_sha256 = $6,
                 release_rescan_completed_at = $7,
                 release_rescan_inspection_complete = $8
             WHERE id = $1 AND release_rescan_request_id = $2
               AND session_id = $3 AND status = 'releasing'
               AND release_rescan_completed_at IS NULL",
        )
        .bind(id)
        .bind(release_request_id)
        .bind(session_id)
        .bind(&verdict.verdict_id)
        .bind(&verdict.threat_level)
        .bind(&verdict.content_sha256)
        .bind(&now)
        .bind(verdict.inspection_complete)
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected() == 1)
    }

    /// Record that the exact stored bytes could not be fully parsed. No
    /// verdict or threat value is manufactured for an unscannable original.
    pub async fn quarantine_record_release_inspection_failure(
        &self,
        id: &str,
        release_request_id: &str,
        session_id: &str,
        content_sha256: &str,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE quarantine SET release_rescan_content_sha256 = $4,
                 release_rescan_completed_at = $5, release_rescan_inspection_complete = FALSE
             WHERE id = $1 AND release_rescan_request_id = $2 AND session_id = $3
               AND status = 'releasing' AND release_rescan_completed_at IS NULL",
        )
        .bind(id)
        .bind(release_request_id)
        .bind(session_id)
        .bind(content_sha256)
        .bind(Utc::now().to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    /// Poll the result for one exact release request. No session-level
    /// "latest verdict" lookup is permitted at this authorization boundary.
    pub async fn quarantine_release_rescan_result(
        &self,
        id: &str,
        release_request_id: &str,
    ) -> Result<Option<QuarantineReleaseRescanResult>> {
        let row = sqlx::query_as::<_, (String, String, String, bool)>(
            "SELECT COALESCE(release_rescan_verdict_id, ''),
                    COALESCE(release_rescan_threat_level, ''), release_rescan_content_sha256,
                    COALESCE(release_rescan_inspection_complete, FALSE)
             FROM quarantine
             WHERE id = $1 AND release_rescan_request_id = $2
               AND status = 'releasing'
               AND release_rescan_completed_at IS NOT NULL",
        )
        .bind(id)
        .bind(release_request_id)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(
            |(verdict_id, threat_level, content_sha256, inspection_complete)| {
                QuarantineReleaseRescanResult {
                    verdict_id,
                    threat_level,
                    content_sha256,
                    inspection_complete,
                }
            },
        ))
    }

    /// Current status lookup used to explain release conflicts cleanly.
    pub async fn quarantine_status(&self, id: &str) -> Result<Option<String>> {
        let row = sqlx::query_scalar::<_, String>("SELECT status FROM quarantine WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row)
    }

    /// Enter the only release phase allowed to issue a downstream SMTP send.
    /// Recovery can retry stale scans, but never resends after this boundary.
    pub async fn quarantine_begin_release_delivery(
        &self,
        id: &str,
        release_request_id: &str,
        content_sha256: &str,
    ) -> Result<bool> {
        let result = sqlx::query(
            "WITH claimed AS MATERIALIZED (
                 SELECT id, release_claimed_at, delivery_custody,
                        COALESCE(retention_renewed_at, created_at::timestamptz) +
                            (ttl_days || ' days')::INTERVAL AS expires_at
                 FROM quarantine
                 WHERE id = $1 AND release_rescan_request_id = $2
                   AND status = 'releasing' AND release_delivery_started_at IS NULL
                   AND release_rescan_content_sha256 = $3
                   AND release_rescan_completed_at IS NOT NULL
                   AND release_rescan_inspection_complete = TRUE
                   AND release_rescan_threat_level IN ('safe', 'low', 'medium')
                 FOR UPDATE
             )
             UPDATE quarantine q SET release_delivery_started_at = clock_timestamp()
             FROM claimed c WHERE q.id = c.id
               AND c.release_claimed_at > clock_timestamp() - INTERVAL '5 minutes'
               AND (c.delivery_custody OR c.expires_at > clock_timestamp())",
        )
        .bind(id)
        .bind(release_request_id)
        .bind(content_sha256)
        .execute(&self.pool)
        .await?;
        if result.rows_affected() == 1 {
            return Ok(true);
        }
        let mut connection = self.pool.acquire().await?;
        Self::expire_unsent_releases(&mut connection, Some(id), Some(release_request_id)).await?;
        Ok(false)
    }

    /// Retention is final for modern claims that have provably not entered
    /// relay. Delete and audit in one statement. Legacy or sending claims
    /// still require reconciliation even if the original has expired.
    async fn expire_unsent_releases(
        connection: &mut sqlx::PgConnection,
        id: Option<&str>,
        request: Option<&str>,
    ) -> Result<u64> {
        let result = sqlx::query(
            "WITH expired AS (
                 DELETE FROM quarantine
                 WHERE status='releasing' AND release_claimed_at IS NOT NULL
                   AND NOT delivery_custody AND release_delivery_started_at IS NULL
                   AND COALESCE(retention_renewed_at, created_at::timestamptz) <= NOW() - (ttl_days || ' days')::INTERVAL
                   AND ($1::text IS NULL OR (id=$1 AND release_rescan_request_id=$2))
                 RETURNING id, session_id, release_rescan_request_id,
                           release_rescan_verdict_id, release_rescan_content_sha256
             )
             INSERT INTO audit_logs (operator, operation, resource_type, resource_id, detail)
             SELECT 'system', 'recover_quarantine_before_delivery', 'security', id,
                    json_build_object('reason', 'retention expired before delivery', 'state', 'expired',
                        'attempt', release_rescan_request_id, 'session_id', session_id,
                        'verdict_id', release_rescan_verdict_id, 'sha256', release_rescan_content_sha256)::text
             FROM expired",
        )
        .bind(id)
        .bind(request)
        .execute(connection)
        .await?;
        Ok(result.rows_affected())
    }

    /// Hold the item for operator reconciliation when downstream acceptance
    /// cannot be determined. The claim remains as delivery audit evidence.
    pub async fn quarantine_mark_release_uncertain(
        &self,
        id: &str,
        release_request_id: &str,
        operator: &str,
        reason: &str,
    ) -> Result<bool> {
        let result = sqlx::query(
            "WITH held AS (
                UPDATE quarantine SET status = 'release_uncertain'
                WHERE id = $1 AND release_rescan_request_id = $2
                  AND status = 'releasing' AND release_delivery_started_at IS NOT NULL
                RETURNING id, session_id, release_rescan_verdict_id, release_rescan_content_sha256
             )
             INSERT INTO audit_logs (operator, operation, resource_type, resource_id, detail)
             SELECT $3, 'release_quarantine_uncertain', 'security', id,
                    json_build_object('attempt', $2::text, 'session_id', session_id,
                        'verdict_id', release_rescan_verdict_id, 'sha256', release_rescan_content_sha256,
                        'reason', $4::text)::text FROM held",
        )
        .bind(id)
        .bind(release_request_id)
        .bind(operator)
        .bind(reason)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Record downstream confirmation against the exact uncertain attempt. A
    /// stale browser cannot settle a newer attempt at delivering the same item.
    pub async fn quarantine_reconcile_release(
        &self,
        id: &str,
        expected_attempt: &str,
        delivered: bool,
        operator: &str,
        evidence: &str,
    ) -> Result<bool> {
        let mut transaction = self.pool.begin().await?;
        let detail: Option<String> = sqlx::query_scalar(
            "SELECT json_build_object('attempt', COALESCE(release_rescan_request_id, id),
                 'session_id', session_id, 'verdict_id', COALESCE(release_rescan_verdict_id, verdict_id),
                 'sha256', COALESCE(release_rescan_content_sha256, encode(sha256(raw_eml), 'hex')),
                 'evidence', $3::text)::text
             FROM quarantine WHERE id = $1 AND status = 'release_uncertain'
               AND COALESCE(release_rescan_request_id, id) = $2 FOR UPDATE",
        )
        .bind(id)
        .bind(expected_attempt)
        .bind(evidence)
        .fetch_optional(&mut *transaction)
        .await?;
        let Some(detail) = detail else {
            return Ok(false);
        };

        let operation = if delivered {
            sqlx::query(
                "UPDATE quarantine SET status = 'released', released_by = $2, released_at = $3,
                        verdict_id = COALESCE(release_rescan_verdict_id, verdict_id)
                 WHERE id = $1",
            )
            .bind(id)
            .bind(operator)
            .bind(Utc::now().to_rfc3339())
            .execute(&mut *transaction)
            .await?;
            "reconcile_quarantine_delivered"
        } else {
            // Preserve the original creation date. Give this requeued original
            // its configured retention period even if it spent weeks on hold.
            sqlx::query(
                "UPDATE quarantine SET status = 'quarantined', released_at = NULL, released_by = NULL,
                    release_claimed_at = NULL, release_delivery_started_at = NULL,
                    reason = CASE WHEN delivery_custody AND reason = 'Downstream delivery acknowledgement missing. Confirm delivery before releasing this original.'
                                  THEN 'Downstream confirmed non-delivery. Review and release this original to retry delivery.' ELSE reason END,
                    release_rescan_request_id = NULL, release_rescan_verdict_id = NULL,
                    release_rescan_threat_level = NULL, release_rescan_content_sha256 = NULL,
                    release_rescan_completed_at = NULL, release_rescan_inspection_complete = NULL,
                    retention_renewed_at = NOW() WHERE id = $1",
            ).bind(id).execute(&mut *transaction).await?;
            "reconcile_quarantine_not_delivered"
        };
        sqlx::query(
            "INSERT INTO audit_logs (operator, operation, resource_type, resource_id, detail)
             VALUES ($1, $2, 'security', $3, $4)",
        )
        .bind(operator)
        .bind(operation)
        .bind(id)
        .bind(detail)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(true)
    }

    /// Finalize a previously claimed release after the downstream relay accepted the message.
    pub async fn quarantine_finalize_release(
        &self,
        id: &str,
        release_request_id: &str,
        released_by: &str,
    ) -> Result<bool> {
        let now = Utc::now().to_rfc3339();
        let result = sqlx::query(
            "UPDATE quarantine
             SET status = 'released', released_at = $1, released_by = $2,
                 verdict_id = release_rescan_verdict_id
             WHERE id = $3 AND release_rescan_request_id = $4
               AND status = 'releasing'
               AND release_delivery_started_at IS NOT NULL
               AND release_rescan_verdict_id IS NOT NULL
               AND release_rescan_completed_at IS NOT NULL
               AND release_rescan_inspection_complete = TRUE",
        )
        .bind(&now)
        .bind(released_by)
        .bind(id)
        .bind(release_request_id)
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected() > 0)
    }

    /// Return a claimed release back to the queue when downstream delivery failed.
    pub async fn quarantine_release_reset(
        &self,
        id: &str,
        release_request_id: &str,
    ) -> Result<bool> {
        self.reset_release(id, release_request_id, None).await
    }

    /// No DATA was sent. Keep custody and replace the RCPT evidence only if
    /// this operator still owns the exact delivery attempt.
    pub async fn quarantine_hold_release_recipients(
        &self,
        id: &str,
        release_request_id: &str,
        evidence: &str,
    ) -> Result<bool> {
        self.reset_release(id, release_request_id, Some(evidence))
            .await
    }

    async fn reset_release(
        &self,
        id: &str,
        release_request_id: &str,
        rcpt_evidence: Option<&str>,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE quarantine
             SET status = 'quarantined', released_at = NULL, released_by = NULL,
                 reason = CASE WHEN reason = recipient_hold_reason THEN COALESCE($3, reason) ELSE reason END,
                 recipient_hold_reason = COALESCE($3, recipient_hold_reason),
                 delivery_custody = delivery_custody OR $3::text IS NOT NULL,
                 release_rescan_request_id = NULL,
                 release_rescan_verdict_id = NULL,
                 release_rescan_threat_level = NULL,
                 release_rescan_content_sha256 = NULL,
                 release_rescan_completed_at = NULL,
                 release_rescan_inspection_complete = NULL,
                 release_claimed_at = NULL, release_delivery_started_at = NULL
             WHERE id = $1 AND release_rescan_request_id = $2
               AND status = 'releasing' AND ($3::text IS NULL OR release_delivery_started_at IS NOT NULL)",
        )
        .bind(id)
        .bind(release_request_id)
        .bind(rcpt_evidence)
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected() > 0)
    }

    /// Mark a claimed release as blocked by the mandatory pre-release rescan.
    pub async fn quarantine_mark_release_blocked(
        &self,
        id: &str,
        release_request_id: &str,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE quarantine
             SET status = 'release_blocked'
             WHERE id = $1 AND release_rescan_request_id = $2
               AND status = 'releasing'
               AND release_rescan_verdict_id IS NOT NULL",
        )
        .bind(id)
        .bind(release_request_id)
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected() > 0)
    }

    /// SEC: refuse to delete an entry whose release is in flight — removing it
    /// mid-relay would orphan the 'releasing' lock and break the release audit
    /// trail (F2). Returns an explicit error in that case; `Ok(false)` still
    /// means "entry not found".
    pub async fn quarantine_delete(&self, id: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM quarantine WHERE id = $1 AND status NOT IN ('releasing', 'release_uncertain') AND (NOT delivery_custody OR status = 'released')")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if result.rows_affected() > 0 {
            return Ok(true);
        }
        if self.quarantine_status(id).await?.is_some() {
            anyhow::bail!(
                "quarantine entry {id} has outstanding delivery custody and cannot be deleted"
            );
        }
        Ok(false)
    }

    /// Delete entries past their TTL (invoked by the engine's daily cleanup).
    ///
    /// `created_at` is stored as an RFC 3339 UTC string written by Rust
    /// (`Utc::now().to_rfc3339()`), so the cutoff comparison must cast to
    /// `timestamptz` — the previous TO_CHAR approach rendered the cutoff in
    /// the PG session timezone but tagged it "Z" and compared as text,
    /// deleting entries up to 8 hours early (container TZ=Asia/Shanghai).
    /// The relay phase and uncertain deliveries retain their original until
    /// their outcome has been resolved.
    pub async fn quarantine_cleanup_expired(&self) -> Result<u64> {
        let mut transaction = self.pool.begin().await?;
        let expired_before_delivery =
            Self::expire_unsent_releases(&mut transaction, None, None).await?;
        // A crashed API can leave a claim behind. Pre-delivery claims are
        // retryable. A claimed delivery and legacy claims without a phase
        // marker remain held for reconciliation, even if the scan was clean.
        sqlx::query(
            "WITH recovered AS (
               UPDATE quarantine
               SET status = CASE WHEN release_claimed_at IS NOT NULL AND release_delivery_started_at IS NULL
                                  THEN 'quarantined' ELSE 'release_uncertain' END
               WHERE status = 'releasing' AND
                     COALESCE(release_delivery_started_at, release_claimed_at,
                              release_rescan_completed_at::timestamptz, created_at::timestamptz)
                         <= NOW() - INTERVAL '5 minutes'
               RETURNING id, status, session_id, release_rescan_request_id,
                         release_rescan_verdict_id, release_rescan_content_sha256
             )
             INSERT INTO audit_logs (operator, operation, resource_type, resource_id, detail)
             SELECT 'system', CASE WHEN status = 'release_uncertain' THEN 'release_quarantine_uncertain'
                                   ELSE 'recover_quarantine_before_delivery' END,
                    'security', id, json_build_object('reason', 'expired release claim', 'state', status,
                         'attempt', COALESCE(release_rescan_request_id,id), 'session_id', session_id,
                         'verdict_id', release_rescan_verdict_id, 'sha256', release_rescan_content_sha256)::text
             FROM recovered",
        )
        .execute(&mut *transaction)
        .await?;
        let result = sqlx::query(QUARANTINE_CLEANUP_EXPIRED_SQL)
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await?;
        Ok(expired_before_delivery + result.rows_affected())
    }

    pub async fn quarantine_count(&self, status: Option<&str>) -> Result<i64> {
        #[derive(sqlx::FromRow)]
        struct CountRow {
            count: i64,
        }
        let row: CountRow = sqlx::query_as(
            "SELECT COUNT(*)::BIGINT as count FROM quarantine WHERE ($1::TEXT IS NULL OR status = $1 OR
                    ($1 = 'recipient_hold' AND recipient_hold_reason IS NOT NULL AND status <> 'released'))",
        )
        .bind(status)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.count)
    }
}

#[cfg(test)]
mod tests {
    use super::QUARANTINE_CLEANUP_EXPIRED_SQL;

    #[test]
    fn cleanup_expired_sql_compares_absolute_time_and_protects_releasing() {
        // C6 regression: TO_CHAR rendered the cutoff in the PG session
        // timezone but tagged it "Z", then compared as text — with the
        // container TZ=Asia/Shanghai that deleted entries up to 8 hours
        // early, and rows being released could vanish mid-relay.
        assert!(
            QUARANTINE_CLEANUP_EXPIRED_SQL.contains("created_at::timestamptz"),
            "cutoff must be compared in absolute time"
        );
        assert!(
            !QUARANTINE_CLEANUP_EXPIRED_SQL.contains("TO_CHAR"),
            "TO_CHAR text comparison reintroduces the timezone bug"
        );
        assert!(
            QUARANTINE_CLEANUP_EXPIRED_SQL
                .contains("status NOT IN ('releasing', 'release_uncertain')"),
            "an in-flight release must never be garbage-collected"
        );
    }
}
