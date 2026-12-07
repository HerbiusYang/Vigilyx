//! Database Maintenance Operations: cleanup, optimize, disk rotation

use anyhow::Result;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use uuid::Uuid;
use vigilyx_core::{ExternalLoginStats, HourlyLoginEntry, TrafficStats};

use crate::VigilDb;
use crate::security::alert::format_alert_timestamp;

const HTTP_TEMP_DIR: &str = "data/tmp/http";

/// Retention delete for security alerts. security_alerts has no other cleanup
/// path — every Low+ email writes a P3 row — so without this the table grows
/// unboundedly. The cutoff uses the canonical alert timestamp format because
/// the column is TEXT and compared lexicographically.
const CLEANUP_ALERTS_SQL: &str = "DELETE FROM security_alerts WHERE created_at < $1";

const SESSION_RETENTION_BATCH_SIZE: i64 = 200;
const SESSION_RETENTION_BATCH_SQL: &str = r#"
    WITH expired AS (
        SELECT s.id FROM sessions s WHERE s.started_at < $1
          AND NOT EXISTS (SELECT 1 FROM quarantine q WHERE q.session_id = s.id
              AND q.status <> 'released' AND (q.delivery_custody OR q.status IN ('releasing', 'release_uncertain')))
        ORDER BY s.started_at LIMIT $2 FOR UPDATE OF s SKIP LOCKED
    )
    DELETE FROM sessions s USING expired e WHERE s.id = e.id
"#;

/// Operational data removed by the Settings UI's "full cleanup" actions.
/// Persistent analyst policy and system configuration are intentionally absent;
/// deleting those belongs exclusively to `factory_reset`.
const OPERATIONAL_DATA_DROP_STATEMENTS: &[&str] = &[
    "DROP TABLE IF EXISTS security_module_results",
    "DROP TABLE IF EXISTS security_verdicts",
    "DROP TABLE IF EXISTS security_ioc",
    "DROP TABLE IF EXISTS security_feedback",
    "DROP TABLE IF EXISTS security_sender_baselines",
    "DROP TABLE IF EXISTS security_temporal_cusum",
    "DROP TABLE IF EXISTS security_temporal_ewma",
    "DROP TABLE IF EXISTS security_entity_risk",
    "DROP TABLE IF EXISTS security_alerts",
    "DROP TABLE IF EXISTS quarantine",
    "DROP TABLE IF EXISTS training_samples",
    "DROP TABLE IF EXISTS sessions",
    "DROP TABLE IF EXISTS data_security_incidents",
    "DROP TABLE IF EXISTS data_security_http_sessions",
    "DROP TABLE IF EXISTS data_security_email_reviews",
    "DROP TABLE IF EXISTS external_login_hourly_sources",
    "DROP TABLE IF EXISTS external_login_hourly",
    "DROP TABLE IF EXISTS stats_cache",
];

/// Global disk usage threshold (percentage)
static DISK_THRESHOLD: AtomicU8 = AtomicU8::new(90);

/// Whether to enable auto rotation
static AUTO_ROTATE_ENABLED: AtomicBool = AtomicBool::new(true);

impl VigilDb {
    /// :sessions, verdicts, IOC, whitelist, feedback, temporal state,
    /// quarantine, training samples, config (/pipeline/ /AI),
    /// audit logs, login history..
    pub async fn factory_reset(&self) -> Result<()> {
        // 1. DROP
        let drop_tables = [
            "DROP TABLE IF EXISTS security_module_results",
            "DROP TABLE IF EXISTS security_verdicts",
            "DROP TABLE IF EXISTS security_ioc",
            "DROP TABLE IF EXISTS security_whitelist",
            "DROP TABLE IF EXISTS security_feedback",
            "DROP TABLE IF EXISTS security_sender_baselines",
            "DROP TABLE IF EXISTS security_disposition_rules",
            "DROP TABLE IF EXISTS security_temporal_cusum",
            "DROP TABLE IF EXISTS security_temporal_ewma",
            "DROP TABLE IF EXISTS security_entity_risk",
            "DROP TABLE IF EXISTS security_alerts",
            "DROP TABLE IF EXISTS security_config",
            "DROP TABLE IF EXISTS security_yara_rules",
            "DROP TABLE IF EXISTS quarantine",
            "DROP TABLE IF EXISTS security_threat_scenes",
            "DROP TABLE IF EXISTS security_scene_rules",
            "DROP TABLE IF EXISTS training_samples",
            "DROP TABLE IF EXISTS sessions",
            "DROP TABLE IF EXISTS data_security_incidents",
            "DROP TABLE IF EXISTS data_security_http_sessions",
            "DROP TABLE IF EXISTS data_security_email_reviews",
            "DROP TABLE IF EXISTS external_login_hourly_sources",
            "DROP TABLE IF EXISTS external_login_hourly",
            "DROP TABLE IF EXISTS config_security_pipeline",
            "DROP TABLE IF EXISTS config_sniffer",
            "DROP TABLE IF EXISTS config_ai_service",
            "DROP TABLE IF EXISTS config_email_alert",
            "DROP TABLE IF EXISTS config_syslog",
            "DROP TABLE IF EXISTS config_time_policy",
            "DROP TABLE IF EXISTS config_deployment",
            "DROP TABLE IF EXISTS config_internal_domains",
            "DROP TABLE IF EXISTS auth_credentials",
            "DROP TABLE IF EXISTS stats_cache",
            "DROP TABLE IF EXISTS audit_logs",
            "DROP TABLE IF EXISTS login_history",
        ];
        for sql in drop_tables {
            sqlx::query(sql).execute(&self.pool).await?;
        }

        // 2. config (, pipeline,)
        sqlx::query("DELETE FROM config")
            .execute(&self.pool)
            .await?;

        self.init().await?;
        self.init_security_tables().await?;

        // 4. VACUUM
        sqlx::query("VACUUM").execute(&self.pool).await?;
        sqlx::query("ANALYZE").execute(&self.pool).await?;
        // SEC-M02: avoid blocking the async runtime with std::fs operations
        let _ = tokio::task::spawn_blocking(cleanup_all_http_temp_files).await;

        Ok(())
    }

    /// Full cleanup with table recreation and VACUUM/ANALYZE.
    /// Removes all captured sessions and derived security data.
    pub async fn clear_safe(&self) -> Result<()> {
        for &sql in OPERATIONAL_DATA_DROP_STATEMENTS {
            sqlx::query(sql).execute(&self.pool).await?;
        }

        self.init().await?;
        self.init_security_tables().await?;

        sqlx::query("VACUUM").execute(&self.pool).await?;
        sqlx::query("ANALYZE").execute(&self.pool).await?;
        let _ = tokio::task::spawn_blocking(cleanup_all_http_temp_files).await;

        Ok(())
    }

    /// Full cleanup with table recreation but without VACUUM.
    /// Faster than `clear_safe`, but disk space may be reclaimed later.
    pub async fn clear_quick(&self) -> Result<()> {
        for &sql in OPERATIONAL_DATA_DROP_STATEMENTS {
            sqlx::query(sql).execute(&self.pool).await?;
        }

        self.init().await?;
        self.init_security_tables().await?;
        let _ = tokio::task::spawn_blocking(cleanup_all_http_temp_files).await;

        Ok(())
    }

    /// Compatibility path for older clients.
    /// The previous implementation depended on legacy tables and could fail with
    /// a 500 when those tables were absent, so it now falls back to `clear_quick`.
    pub async fn clear_high_performance(&self) -> Result<()> {
        self.clear_quick().await
    }

    /// ClearData (, clear_safe)
    pub async fn clear_all(&self) -> Result<()> {
        self.clear_safe().await
    }

    /// GetStatistics
    pub async fn get_stats(&self) -> Result<TrafficStats> {
        // From stats_cache (O(1) COUNT(*))
        let stats: Option<(i64, i64, i64, i64, i64, i64, i64)> = sqlx::query_as(
            "SELECT total_sessions::BIGINT, active_sessions::BIGINT, total_bytes::BIGINT, total_packets::BIGINT, \
                    smtp_sessions::BIGINT, pop3_sessions::BIGINT, imap_sessions::BIGINT \
             FROM stats_cache WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await?;

        match stats {
            Some(s) => Ok(TrafficStats {
                total_sessions: s.0 as u64,
                active_sessions: s.1 as u64,
                total_packets: s.3 as u64,
                total_bytes: s.2 as u64,
                smtp_sessions: s.4 as u64,
                pop3_sessions: s.5 as u64,
                imap_sessions: s.6 as u64,
                packets_per_second: 0.0,
                bytes_per_second: 0.0,
            }),
            // stats_cache (First/)
            None => {
                let s: (i64, i64, i64, i64, i64, i64, i64) = sqlx::query_as(
                    r#"SELECT
                        COUNT(*), COALESCE(SUM(CASE WHEN status='Active' THEN 1 ELSE 0 END), 0)::BIGINT,
                        COALESCE(SUM(total_bytes),0)::BIGINT,
                        COALESCE(SUM(packet_count),0)::BIGINT,
                        COALESCE(SUM(CASE WHEN protocol IN ('SMTP','Smtp') THEN 1 ELSE 0 END), 0)::BIGINT,
                        COALESCE(SUM(CASE WHEN protocol IN ('POP3','Pop3') THEN 1 ELSE 0 END), 0)::BIGINT,
                        COALESCE(SUM(CASE WHEN protocol IN ('IMAP','Imap') THEN 1 ELSE 0 END), 0)::BIGINT
                    FROM sessions"#,
                )
                .fetch_one(&self.pool)
                .await?;
                Ok(TrafficStats {
                    total_sessions: s.0 as u64,
                    active_sessions: s.1 as u64,
                    total_packets: s.3 as u64,
                    total_bytes: s.2 as u64,
                    smtp_sessions: s.4 as u64,
                    pop3_sessions: s.5 as u64,
                    imap_sessions: s.6 as u64,
                    packets_per_second: 0.0,
                    bytes_per_second: 0.0,
                })
            }
        }
    }

    /// Get external-login statistics for the last 24 hours.
    ///
    /// Completed hours are read from the incremental hourly tables. Only the
    /// partial first and current hours are read from `sessions`, and all
    /// summary counters are calculated in the same statement. The old
    /// implementation scanned that bounded tail three times (hourly rows,
    /// success/failure, and unique IPs), which made the endpoint contend with
    /// the capture writer on large installations.
    pub async fn get_external_login_stats(&self) -> Result<ExternalLoginStats> {
        let now = chrono::Utc::now();
        let since = now - chrono::Duration::hours(24);

        #[derive(Debug, sqlx::FromRow)]
        struct ExternalLoginStatsRow {
            hour: Option<String>,
            protocol: Option<String>,
            row_count: Option<i64>,
            success_24h: i64,
            failed_24h: i64,
            unique_ips_24h: i64,
        }

        // The generic prepared plan overestimates the two boundary ranges on
        // large installations and can trigger PostgreSQL JIT compilation for
        // a small result set.  Keep JIT disabled only for this read transaction
        // so the connection-pool session setting is never leaked.
        let mut snapshot = self.pool.begin().await?;
        sqlx::query("SET LOCAL jit = off")
            .execute(&mut *snapshot)
            .await?;

        let rows: Vec<ExternalLoginStatsRow> = sqlx::query_as(
            r#"
            WITH boundary_ranges AS MATERIALIZED (
                SELECT
                    $1::timestamptz AS lower_bound,
                    date_trunc('hour', $1::timestamptz) + INTERVAL '1 hour' AS upper_bound
                UNION ALL
                SELECT
                    date_trunc('hour', $2::timestamptz) AS lower_bound,
                    $2::timestamptz AS upper_bound
            ), boundary_sessions AS MATERIALIZED (
                SELECT
                    date_trunc('hour', s.started_at_ts) AS hour_start,
                    CASE
                        WHEN s.protocol IN ('SMTP', 'Smtp') THEN 'SMTP'
                        WHEN s.protocol IN ('POP3', 'Pop3') THEN 'POP3'
                        WHEN s.protocol IN ('IMAP', 'Imap') THEN 'IMAP'
                        ELSE 'HTTP'
                    END AS protocol,
                    s.client_ip,
                    s.auth_info
                FROM sessions s
                INNER JOIN boundary_ranges b
                    ON s.started_at_ts > b.lower_bound
                   AND s.started_at_ts <= b.upper_bound
                  AND (
                      (s.protocol IN ('SMTP', 'Smtp') AND s.auth_info IS NOT NULL)
                      OR s.protocol IN ('POP3', 'Pop3')
                      OR s.protocol IN ('IMAP', 'Imap')
                      OR (s.protocol IN ('HTTP', 'Http') AND s.auth_info IS NOT NULL)
                  )

                UNION ALL

                -- Compatibility for rows written before started_at_ts was
                -- introduced. The immutable parser expression is indexed by
                -- the security migration, so old rows do not force a scan of
                -- the whole legacy TEXT timestamp range.
                SELECT
                    date_trunc('hour', vigilyx_text_timestamptz(s.started_at)) AS hour_start,
                    CASE
                        WHEN s.protocol IN ('SMTP', 'Smtp') THEN 'SMTP'
                        WHEN s.protocol IN ('POP3', 'Pop3') THEN 'POP3'
                        WHEN s.protocol IN ('IMAP', 'Imap') THEN 'IMAP'
                        ELSE 'HTTP'
                    END AS protocol,
                    s.client_ip,
                    s.auth_info
                FROM sessions s
                INNER JOIN boundary_ranges b
                    ON vigilyx_text_timestamptz(s.started_at) > b.lower_bound
                   AND vigilyx_text_timestamptz(s.started_at) <= b.upper_bound
                WHERE s.started_at_ts IS NULL
                  AND (
                      (s.protocol IN ('SMTP', 'Smtp') AND s.auth_info IS NOT NULL)
                      OR s.protocol IN ('POP3', 'Pop3')
                      OR s.protocol IN ('IMAP', 'Imap')
                      OR (s.protocol IN ('HTTP', 'Http') AND s.auth_info IS NOT NULL)
                  )
            ), combined AS MATERIALIZED (
                SELECT
                    hour_start,
                    protocol,
                    login_count AS row_count,
                    success_count,
                    failed_count
                FROM external_login_hourly
                WHERE hour_start > date_trunc('hour', $1::timestamptz)
                  AND hour_start < date_trunc('hour', $2::timestamptz)

                UNION ALL

                SELECT
                    hour_start,
                    protocol,
                    COUNT(*)::BIGINT AS row_count,
                    COUNT(*) FILTER (WHERE auth_info->>'auth_success' = 'true')::BIGINT,
                    COUNT(*) FILTER (WHERE auth_info->>'auth_success' = 'false')::BIGINT
                FROM boundary_sessions
                GROUP BY hour_start, protocol
            ), hourly AS MATERIALIZED (
                SELECT
                    hour_start,
                    protocol,
                    SUM(row_count)::BIGINT AS row_count,
                    SUM(success_count)::BIGINT AS success_count,
                    SUM(failed_count)::BIGINT AS failed_count
                FROM combined
                GROUP BY hour_start, protocol
            ), source_set AS MATERIALIZED (
                SELECT client_ip
                FROM external_login_hourly_sources
                WHERE hour_start > date_trunc('hour', $1::timestamptz)
                  AND hour_start < date_trunc('hour', $2::timestamptz)
                UNION
                SELECT client_ip FROM boundary_sessions
            ), summary AS (
                SELECT
                    COALESCE(SUM(success_count), 0)::BIGINT AS success_24h,
                    COALESCE(SUM(failed_count), 0)::BIGINT AS failed_24h,
                    (SELECT COUNT(*)::BIGINT FROM source_set) AS unique_ips_24h
                FROM hourly
            ), result_rows AS (
                SELECT
                    TO_CHAR(hour_start, 'YYYY-MM-DD"T"HH24:00:00"Z"') AS hour,
                    protocol,
                    row_count,
                    FALSE AS summary_row
                FROM hourly
                UNION ALL
                SELECT NULL, NULL, NULL, TRUE FROM summary
            )
            SELECT
                result_rows.hour,
                result_rows.protocol,
                result_rows.row_count,
                summary.success_24h,
                summary.failed_24h,
                summary.unique_ips_24h
            FROM result_rows
            CROSS JOIN summary
            ORDER BY result_rows.summary_row, result_rows.hour NULLS LAST, result_rows.protocol NULLS LAST
            "#,
        )
        .bind(since.to_rfc3339())
        .bind(now.to_rfc3339())
        .fetch_all(&mut *snapshot)
        .await?;
        snapshot.commit().await?;

        // Build items
        let mut hourly_map: std::collections::BTreeMap<String, HourlyLoginEntry> =
            std::collections::BTreeMap::new();

        let summary = rows.first();
        for row in &rows {
            let (Some(hour), Some(protocol), Some(cnt)) = (&row.hour, &row.protocol, row.row_count)
            else {
                continue;
            };
            let entry = hourly_map
                .entry(hour.clone())
                .or_insert_with(|| HourlyLoginEntry {
                    hour: hour.clone(),
                    ..HourlyLoginEntry::default()
                });
            let count = cnt as u64;
            match protocol.as_str() {
                "SMTP" | "Smtp" => entry.smtp = count,
                "POP3" | "Pop3" => entry.pop3 = count,
                "IMAP" | "Imap" => entry.imap = count,
                "HTTP" | "Http" => entry.http = count,
                _ => {}
            }
            entry.total = entry.smtp + entry.pop3 + entry.imap + entry.http;
        }

        let hourly: Vec<HourlyLoginEntry> = hourly_map.into_values().collect();

        let smtp_24h: u64 = hourly.iter().map(|h| h.smtp).sum();
        let pop3_24h: u64 = hourly.iter().map(|h| h.pop3).sum();
        let imap_24h: u64 = hourly.iter().map(|h| h.imap).sum();
        let http_24h: u64 = hourly.iter().map(|h| h.http).sum();
        let total_24h = smtp_24h + pop3_24h + imap_24h + http_24h;

        Ok(ExternalLoginStats {
            hourly,
            total_24h,
            smtp_24h,
            pop3_24h,
            imap_24h,
            http_24h,
            success_24h: summary.map_or(0, |row| row.success_24h.max(0) as u64),
            failed_24h: summary.map_or(0, |row| row.failed_24h.max(0) as u64),
            unique_ips_24h: summary.map_or(0, |row| row.unique_ips_24h.max(0) as u64),
        })
    }

    /// Delete Data(sessions + verdicts/module_results/data_security/feedback/alerts)
    ///
    /// (sessions_deleted, security_rows_deleted).
    /// Delete: (FK But) ->.
    pub async fn cleanup_old_data(&self, days: i64) -> Result<(u64, u64)> {
        let cutoff = chrono::Utc::now() - chrono::Duration::days(days);
        let cutoff_str = cutoff.to_rfc3339();
        let mut security_deleted: u64 = 0;

        // Keep the original decision and detector evidence while delivery is
        // outstanding. Delete both together when the verdict becomes eligible.
        let (mr, vd): (i64, i64) = sqlx::query_as(
            "WITH expired AS (
                 SELECT v.id FROM security_verdicts v WHERE v.created_at < $1
                   AND NOT EXISTS (SELECT 1 FROM quarantine q WHERE q.session_id = v.session_id
                       AND q.status <> 'released' AND (q.delivery_custody OR q.status IN ('releasing', 'release_uncertain')))
             ), modules AS (
                 DELETE FROM security_module_results m USING expired e WHERE m.verdict_id = e.id RETURNING 1
             ), verdicts AS (
                 DELETE FROM security_verdicts v USING expired e WHERE v.id = e.id RETURNING 1
             ) SELECT (SELECT count(*) FROM modules), (SELECT count(*) FROM verdicts)",
        )
        .bind(&cutoff_str)
        .fetch_one(&self.pool)
        .await?;
        security_deleted += (mr + vd) as u64;

        // 3. data_security_incidents
        let dsi = sqlx::query("DELETE FROM data_security_incidents WHERE created_at < $1")
            .bind(&cutoff_str)
            .execute(&self.pool)
            .await?
            .rows_affected();
        security_deleted += dsi;

        // 4. Delete old data_security_http_sessions + associated temp body files (CWE-459)
        // First collect IDs of sessions to be deleted, then clean up their temp files
        let doomed_ids: Vec<String> = sqlx::query_scalar(
            "SELECT id::text FROM data_security_http_sessions WHERE timestamp < $1",
        )
        .bind(&cutoff_str)
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();

        let dsh = sqlx::query("DELETE FROM data_security_http_sessions WHERE timestamp < $1")
            .bind(&cutoff_str)
            .execute(&self.pool)
            .await?
            .rows_affected();
        security_deleted += dsh;

        // SEC-M02: Clean up orphaned HTTP body temp files (spawn_blocking to avoid blocking async runtime)
        if !doomed_ids.is_empty() {
            let ids = doomed_ids.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let mut files_cleaned = 0u64;
                for id in &ids {
                    let Some(path) = http_temp_file_path_for_id(id) else {
                        tracing::warn!(
                            "Skipping invalid HTTP temp file id during retention cleanup"
                        );
                        continue;
                    };

                    if path.exists() {
                        if let Err(e) = std::fs::remove_file(&path) {
                            tracing::warn!(
                                path = %path.display(),
                                "Failed to remove HTTP temp file: {}",
                                e
                            );
                        } else {
                            files_cleaned += 1;
                        }
                    }
                }
                if files_cleaned > 0 {
                    tracing::info!(files_cleaned, "Cleaned up HTTP body temp files");
                }
            })
            .await;
        }

        // 5. security_feedback
        let fb = sqlx::query("DELETE FROM security_feedback WHERE created_at < $1")
            .bind(&cutoff_str)
            .execute(&self.pool)
            .await?
            .rows_affected();
        security_deleted += fb;

        // 6. security_alerts (P3 row per Low+ email — unbounded without this)
        let alert_cutoff = format_alert_timestamp(&cutoff);
        let al = sqlx::query(CLEANUP_ALERTS_SQL)
            .bind(&alert_cutoff)
            .execute(&self.pool)
            .await?
            .rows_affected();
        security_deleted += al;

        // Session row triggers update shared counters. A single historical
        // DELETE can hold those counters for hours and block every new insert.
        let sessions_deleted = self.cleanup_expired_sessions(&cutoff_str).await?;

        // The login dashboard only reads a 24-hour window. Keep one extra
        // day for boundary-hour diagnostics without letting the L3 tables
        // grow with the lifetime of the raw sessions table.
        let login_hourly_cutoff = (chrono::Utc::now() - chrono::Duration::hours(48)).to_rfc3339();
        let login_hourly_sources_deleted = sqlx::query(
            "DELETE FROM external_login_hourly_sources WHERE hour_start < $1::timestamptz",
        )
        .bind(&login_hourly_cutoff)
        .execute(&self.pool)
        .await?
        .rows_affected();
        let login_hourly_deleted =
            sqlx::query("DELETE FROM external_login_hourly WHERE hour_start < $1::timestamptz")
                .bind(&login_hourly_cutoff)
                .execute(&self.pool)
                .await?
                .rows_affected();

        tracing::info!(
            sessions = sessions_deleted,
            verdicts = vd,
            module_results = mr,
            ds_incidents = dsi,
            ds_http_sessions = dsh,
            feedback = fb,
            alerts = al,
            login_hourly = login_hourly_deleted,
            login_hourly_sources = login_hourly_sources_deleted,
            days = days,
            "Data保留清理完成"
        );

        Ok((sessions_deleted, security_deleted))
    }

    async fn cleanup_expired_sessions(&self, cutoff: &str) -> Result<u64> {
        let started = std::time::Instant::now();
        let mut deleted = 0;
        // Bound both each transaction and the entire daily maintenance pass.
        // Remaining expired rows are eligible again on the next pass.
        for _ in 0..100 {
            if started.elapsed() >= std::time::Duration::from_secs(30) {
                break;
            }
            let mut tx = self.pool.begin().await?;
            sqlx::query("SET LOCAL lock_timeout = '250ms'")
                .execute(&mut *tx)
                .await?;
            sqlx::query("SET LOCAL statement_timeout = '2s'")
                .execute(&mut *tx)
                .await?;
            let result = sqlx::query(SESSION_RETENTION_BATCH_SQL)
                .bind(cutoff)
                .bind(SESSION_RETENTION_BATCH_SIZE)
                .execute(&mut *tx)
                .await;
            let count = match result {
                Ok(result) => result.rows_affected(),
                Err(error) => {
                    let defer = error
                        .as_database_error()
                        .is_some_and(|e| matches!(e.code().as_deref(), Some("55P03" | "57014")));
                    tx.rollback().await?;
                    if defer {
                        tracing::warn!(
                            deleted,
                            "Session retention deferred after bounded database wait"
                        );
                        break;
                    }
                    return Err(error.into());
                }
            };
            tx.commit().await?;
            deleted += count;
            if count < SESSION_RETENTION_BATCH_SIZE as u64 {
                break;
            }
            // Give ingest transactions a chance to acquire the shared counters.
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        Ok(deleted)
    }

    /// (sender_baselines, temporal_cusum/ewma, entity_risk)
    ///
    /// New,.
    pub async fn cleanup_stale_temporal(&self, stale_days: i64) -> Result<u64> {
        let cutoff = chrono::Utc::now() - chrono::Duration::days(stale_days);
        let cutoff_str = cutoff.to_rfc3339();
        let mut total: u64 = 0;

        let r1 = sqlx::query("DELETE FROM security_sender_baselines WHERE updated_at < $1")
            .bind(&cutoff_str)
            .execute(&self.pool)
            .await?
            .rows_affected();
        total += r1;

        let r2 = sqlx::query("DELETE FROM security_temporal_cusum WHERE updated_at < $1")
            .bind(&cutoff_str)
            .execute(&self.pool)
            .await?
            .rows_affected();
        total += r2;

        let r3 = sqlx::query("DELETE FROM security_temporal_ewma WHERE updated_at < $1")
            .bind(&cutoff_str)
            .execute(&self.pool)
            .await?
            .rows_affected();
        total += r3;

        let r4 = sqlx::query("DELETE FROM security_entity_risk WHERE updated_at < $1")
            .bind(&cutoff_str)
            .execute(&self.pool)
            .await?
            .rows_affected();
        total += r4;

        if total > 0 {
            tracing::info!(
                sender_baselines = r1,
                cusum = r2,
                ewma = r3,
                entity_risk = r4,
                stale_days = stale_days,
                "时序状态清理完成"
            );
        }

        Ok(total)
    }

    /// Performance notesData
    pub async fn optimize(&self) -> Result<()> {
        // VACUUM/ANALYZE without an explicit table targets every relation in
        // the database (including catalogs) and requires table ownership.  A
        // long-lived application role must not own schema objects merely so it
        // can run maintenance. PostgreSQL autovacuum already performs both
        // operations with the required privileges after the cleanup deletes.
        tracing::info!("数据库优化已委托 PostgreSQL autovacuum");
        Ok(())
    }

    /// GetData
    ///
    /// (total_size, free_size).PostgreSQL freelist,
    /// free_size 0(VACUUM).
    pub async fn get_db_size(&self) -> Result<(u64, u64)> {
        let (total_size,): (i64,) = sqlx::query_as("SELECT pg_database_size(current_database())")
            .fetch_one(&self.pool)
            .await?;

        Ok((total_size as u64, 0))
    }

    /// Get
    ///
    /// PostgreSQL Mode Data.
    /// Such as PostgreSQL Data, District.
    pub fn get_disk_usage_percent(_db_url: &str) -> u8 {
        // PostgreSQL Mode: Data
        // PGDATA, DefaultRoad
        let pg_data_dir =
            std::env::var("PGDATA").unwrap_or_else(|_| "/var/lib/postgresql/data".to_string());
        let dir = std::path::Path::new(&pg_data_dir);

        #[cfg(unix)]
        {
            use std::ffi::CString;
            // PostgreSQL Data,Such as
            let check_dir = if dir.exists() {
                dir
            } else {
                std::path::Path::new("/")
            };
            if let Ok(c_path) = CString::new(check_dir.to_string_lossy().as_bytes()) {
                // SAFETY: c_path is a valid CString (null-terminated), stat is zero-initialized
                // which is valid for statvfs, and both outlive the libc::statvfs call.
                unsafe {
                    let mut stat: libc::statvfs = std::mem::zeroed();
                    if libc::statvfs(c_path.as_ptr(), &mut stat) == 0 {
                        // Field widths differ across Unix targets (Linux u64,
                        // macOS u32), so widen everything before multiplying.
                        let block_size = stat.f_frsize as u64;
                        let total = stat.f_blocks as u64 * block_size;
                        let free = stat.f_bfree as u64 * block_size;
                        let avail = stat.f_bavail as u64 * block_size;

                        if total > 0 {
                            let used = total.saturating_sub(free);
                            let denominator = used + avail;
                            if denominator > 0 {
                                return (used as f64 / denominator as f64 * 100.0).round() as u8;
                            }
                        }
                    }
                }
            }
        }

        let disks = sysinfo::Disks::new_with_refreshed_list();
        let mut best_match: Option<(usize, u8)> = None;

        for disk in disks.list() {
            let mount = disk.mount_point();
            if dir.starts_with(mount) {
                let mount_len = mount.as_os_str().len();
                let total = disk.total_space();
                let avail = disk.available_space();
                let usage = if total > 0 {
                    ((total - avail) as f64 / total as f64 * 100.0).round() as u8
                } else {
                    0
                };
                if best_match.is_none_or(|(len, _)| mount_len > len) {
                    best_match = Some((mount_len, usage));
                }
            }
        }

        best_match.map_or(0, |(_, usage)| usage)
    }

    /// Get Threshold
    pub fn get_rotate_threshold() -> u8 {
        DISK_THRESHOLD.load(Ordering::Relaxed)
    }

    /// Threshold
    pub fn set_rotate_threshold(percent: u8) {
        DISK_THRESHOLD.store(percent.clamp(50, 99), Ordering::Relaxed);
    }

    /// Get
    pub fn is_auto_rotate_enabled() -> bool {
        AUTO_ROTATE_ENABLED.load(Ordering::Relaxed)
    }

    pub fn set_auto_rotate_enabled(enabled: bool) {
        AUTO_ROTATE_ENABLED.store(enabled, Ordering::Relaxed);
    }

    pub async fn check_and_rotate_if_needed(&self, db_url: &str) -> Result<(bool, u64, u64)> {
        if !Self::is_auto_rotate_enabled() {
            return Ok((false, 0, 0));
        }

        let usage = Self::get_disk_usage_percent(db_url);
        let threshold = Self::get_rotate_threshold();

        if usage < threshold {
            return Ok((false, 0, 0));
        }

        tracing::warn!(
            "磁盘使用率 {}% 超过Threshold {}%，开始自动轮转清理最旧Data...",
            usage,
            threshold
        );

        let (total_count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM sessions")
            .fetch_one(&self.pool)
            .await?;

        if total_count == 0 {
            return Ok((false, 0, 0));
        }

        let delete_count = ((total_count as f64 * 0.10).ceil() as i64).max(1);

        let mut tx = self.pool.begin().await?;

        let oldest_ids: Vec<(String,)> =
            sqlx::query_as(
                "SELECT s.id FROM sessions s WHERE NOT EXISTS (
                     SELECT 1 FROM quarantine q WHERE q.session_id = s.id
                       AND q.status <> 'released' AND (q.delivery_custody OR q.status IN ('releasing', 'release_uncertain'))
                 ) ORDER BY s.started_at ASC LIMIT $1 FOR UPDATE OF s SKIP LOCKED",
            )
                .bind(delete_count)
                .fetch_all(&mut *tx)
                .await?;

        if oldest_ids.is_empty() {
            tx.commit().await?;
            return Ok((false, 0, 0));
        }

        let id_list: Vec<&str> = oldest_ids.iter().map(|(id,)| id.as_str()).collect();
        let placeholders: String = id_list
            .iter()
            .enumerate()
            .map(|(i, _)| format!("${}", i + 1))
            .collect::<Vec<_>>()
            .join(",");

        let sess_query = format!("DELETE FROM sessions WHERE id IN ({})", placeholders);
        // Only positional placeholders are dynamic here; all values are bound below.
        let mut q2 = sqlx::query(sqlx::AssertSqlSafe(sess_query.as_str()));
        for id in &id_list {
            q2 = q2.bind(*id);
        }
        let sessions_deleted = q2.execute(&mut *tx).await?.rows_affected();

        tx.commit().await?;

        tracing::info!(
            "自动轮转完成: 删除 {} Session (磁盘使用率: {}%)",
            sessions_deleted,
            usage
        );

        Ok((true, sessions_deleted, 0))
    }
}

fn http_temp_file_path_for_id(id: &str) -> Option<std::path::PathBuf> {
    let id = Uuid::parse_str(id).ok()?;
    Some(std::path::Path::new(HTTP_TEMP_DIR).join(format!("{id}.bin")))
}

fn cleanup_all_http_temp_files() {
    let dir = std::path::Path::new(HTTP_TEMP_DIR);
    if !dir.exists() {
        return;
    }

    let mut files_cleaned = 0u64;
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            tracing::warn!(
                dir = HTTP_TEMP_DIR,
                "Failed to read HTTP temp directory: {}",
                e
            );
            return;
        }
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Err(e) = std::fs::remove_file(&path) {
            tracing::warn!(path = %path.display(), "Failed to remove HTTP temp file: {}", e);
        } else {
            files_cleaned += 1;
        }
    }

    if files_cleaned > 0 {
        tracing::info!(files_cleaned, "Cleaned all HTTP body temp files");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn operational_cleanup_clears_analysis_data_but_preserves_policy() {
        let statements = OPERATIONAL_DATA_DROP_STATEMENTS.join("\n");

        for required in [
            "security_module_results",
            "security_verdicts",
            "security_feedback",
            "security_sender_baselines",
            "security_temporal_cusum",
            "security_temporal_ewma",
            "security_entity_risk",
            "security_alerts",
            "quarantine",
            "training_samples",
            "sessions",
            "data_security_incidents",
            "data_security_http_sessions",
            "stats_cache",
        ] {
            assert!(
                statements.contains(required),
                "missing cleanup table {required}"
            );
        }

        for preserved in [
            "security_whitelist",
            "security_disposition_rules",
            "security_config",
            "security_threat_scenes",
            "security_scene_rules",
            "security_yara_rules",
            "auth_credentials",
            "audit_logs",
            "login_history",
            "config_security_pipeline",
        ] {
            assert!(
                !statements.contains(preserved),
                "operational cleanup must preserve {preserved}"
            );
        }
    }

    #[test]
    fn http_temp_file_path_accepts_uuid_ids_only() {
        let id = "550e8400-e29b-41d4-a716-446655440000";

        assert_eq!(
            http_temp_file_path_for_id(id).as_deref(),
            Some(Path::new(
                "data/tmp/http/550e8400-e29b-41d4-a716-446655440000.bin"
            ))
        );
    }

    #[test]
    fn http_temp_file_path_rejects_path_traversal_ids() {
        for id in [
            "../550e8400-e29b-41d4-a716-446655440000",
            "550e8400-e29b-41d4-a716-446655440000/../../x",
            "550e8400-e29b-41d4-a716-446655440000.bin",
            "",
        ] {
            assert!(http_temp_file_path_for_id(id).is_none());
        }
    }

    #[test]
    fn cleanup_old_data_covers_security_alerts_retention() {
        // Regression (D1): cleanup_old_data deleted module_results, verdicts,
        // incidents, http_sessions, feedback and sessions but NOT
        // security_alerts — with one P3 row per Low+ email the alert table
        // grew unboundedly. The retention delete must exist and must filter
        // on the created_at cutoff parameter.
        assert!(CLEANUP_ALERTS_SQL.contains("security_alerts"));
        assert!(CLEANUP_ALERTS_SQL.contains("created_at < $1"));
    }
}
