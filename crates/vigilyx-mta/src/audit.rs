//! Durable receipts for SMTP dispositions. This queue never contains a mail body
//! and recovery has no relay or quarantine writer.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use tracing::error;
use uuid::Uuid;
use vigilyx_core::{DataSecurityIncident, EmailDataSecurityReview, EmailReviewAction};
use vigilyx_db::VigilDb;

const MAX_ENTRIES: usize = 4096;
const MAX_ENCRYPTED_REVIEW: usize = 256 * 1024;
const RECEIPT_SPACE: usize = 512;
const UNKNOWN: &str = "mta_delivery_unconfirmed";

#[derive(Serialize, Deserialize)]
pub(crate) struct AuditReview {
    pub review: EmailDataSecurityReview,
    pub incident: Option<DataSecurityIncident>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Outcome {
    pub action: EmailReviewAction,
    pub status: String,
    pub quarantine_id: Option<String>,
    at: DateTime<Utc>,
}

impl Outcome {
    pub fn new(action: EmailReviewAction, status: &str, quarantine_id: Option<String>) -> Self {
        Self {
            action,
            status: status.into(),
            quarantine_id,
            at: Utc::now(),
        }
    }
}

impl AuditReview {
    pub async fn persist(&self, db: &VigilDb) -> Result<()> {
        db.upsert_final_mta_email_review(&self.review).await?;
        if let Some(incident) = &self.incident {
            db.insert_data_security_incident(incident).await?;
        }
        Ok(())
    }

    pub fn finish(&mut self, outcome: &Outcome) {
        self.review.action = outcome.action;
        self.review.delivery_status = Some(outcome.status.clone());
        self.review.quarantine_id.clone_from(&outcome.quarantine_id);
        self.review.updated_at = outcome.at;
        if let Some(details) = self.incident.as_mut().and_then(|i| i.details.as_mut()) {
            details["action"] = outcome.action.to_string().into();
            details["delivery_status"] = outcome.status.clone().into();
        }
    }
}

pub struct AuditOutbox {
    db: SqlitePool,
    capacity: i64,
    // Admission adds the ID before any SQLite operation can become visible.
    // Cancellation releases it synchronously, without relying on wall time.
    active: Mutex<HashSet<Uuid>>,
    // Proven durable in PostgreSQL. Keep the on-disk receipt until a new
    // reservation replaces it atomically or an idle batch removes it.
    reusable: Mutex<HashSet<Uuid>>,
    _owner_lock: File,
}

pub(crate) struct AuditSlot<'a> {
    pub outbox: &'a AuditOutbox,
    pub id: Uuid,
}

impl Drop for AuditSlot<'_> {
    fn drop(&mut self) {
        self.outbox
            .active
            .lock()
            .expect("audit slot mutex poisoned")
            .remove(&self.id);
    }
}

impl AuditOutbox {
    pub async fn from_env() -> Result<Self> {
        let path = std::env::var_os("MTA_AUDIT_OUTBOX_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| "data/mta-final-audit.sqlite3".into());
        let capacity = match std::env::var("MTA_AUDIT_OUTBOX_CAPACITY") {
            Ok(s) => s.parse().context("invalid MTA_AUDIT_OUTBOX_CAPACITY")?,
            Err(std::env::VarError::NotPresent) => MAX_ENTRIES,
            Err(e) => return Err(e.into()),
        };
        Self::open(&path, capacity).await
    }

    async fn open(path: &Path, capacity: usize) -> Result<Self> {
        ensure!(
            (1..=MAX_ENTRIES).contains(&capacity),
            "audit outbox capacity must be 1..={MAX_ENTRIES}"
        );
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let mut options = OpenOptions::new();
        options.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(path)
            .with_context(|| format!("open audit outbox {}", path.display()))?;
        let path = path.canonicalize()?;
        let mut lock_path = path.as_os_str().to_owned();
        lock_path.push(".owner");
        let owner = options.open(lock_path)?;
        owner
            .try_lock()
            .context("cannot acquire exclusive MTA audit outbox ownership")?;
        let sqlite = SqliteConnectOptions::new()
            .filename(&path)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .pragma("fullfsync", "ON")
            .pragma("max_page_count", "65536");
        let db = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(sqlite)
            .await?;
        sqlx::query("CREATE TABLE IF NOT EXISTS audit_slots (
                    id TEXT PRIMARY KEY, prepared TEXT, outcome TEXT NOT NULL, next_try INTEGER NOT NULL, started_at TEXT
                 )").execute(&db).await?;
        let has_time: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pragma_table_info('audit_slots') WHERE name='started_at'",
        )
        .fetch_one(&db)
        .await?;
        if has_time == 0 {
            sqlx::query("ALTER TABLE audit_slots ADD COLUMN started_at TEXT")
                .execute(&db)
                .await?;
        }
        Ok(Self {
            db,
            capacity: capacity as i64,
            active: Mutex::default(),
            reusable: Mutex::default(),
            _owner_lock: owner,
        })
    }

    pub(crate) async fn reserve(
        &self,
        id: Uuid,
        started_at: DateTime<Utc>,
    ) -> Result<AuditSlot<'_>> {
        ensure!(
            self.active
                .lock()
                .expect("audit slot mutex poisoned")
                .insert(id),
            "duplicate active audit session"
        );
        let slot = AuditSlot { outbox: self, id };
        // A fixed-size area is allocated for the later, small, observed
        // disposition before SMTP makes an irreversible external change.
        // Take the single SQLite writer before looking at reusable IDs. A
        // concurrent cleanup cannot temporarily steal a capacity-one slot.
        let mut writer = self.db.acquire().await?;
        let blank = " ".repeat(RECEIPT_SPACE);
        let started_at = started_at.to_rfc3339();
        loop {
            let previous = self
                .reusable
                .lock()
                .expect("audit slot mutex poisoned")
                .iter()
                .next()
                .copied();
            let Some(old) = previous else { break };
            let replaced = sqlx::query("UPDATE audit_slots SET id=?, prepared=NULL, outcome=?, started_at=?, next_try=unixepoch()+2 WHERE id=?")
                .bind(id.to_string()).bind(&blank).bind(&started_at).bind(old.to_string()).execute(&mut *writer).await?;
            self.reusable
                .lock()
                .expect("audit slot mutex poisoned")
                .remove(&old);
            if replaced.rows_affected() == 1 {
                return Ok(slot);
            }
        }
        let result = sqlx::query(
            "INSERT INTO audit_slots (id, outcome, started_at, next_try)
            SELECT ?, ?, ?, unixepoch()+2 WHERE (SELECT count(*) FROM audit_slots) < ?",
        )
        .bind(id.to_string())
        .bind(blank)
        .bind(started_at)
        .bind(self.capacity)
        .execute(&mut *writer)
        .await?;
        ensure!(
            result.rows_affected() == 1,
            "MTA final audit outbox is full"
        );
        Ok(slot)
    }

    pub async fn run(self: Arc<Self>, db: Arc<VigilDb>) {
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            if let Err(error) = self.recover_batch(&db).await {
                error!(%error, "MTA audit outbox recovery failed");
            }
        }
    }

    async fn clear_reusable(&self) -> Result<()> {
        if self
            .reusable
            .lock()
            .expect("audit slot mutex poisoned")
            .is_empty()
        {
            return Ok(());
        }
        let mut tx = self.db.begin().await?;
        let ids: Vec<Uuid> = self
            .reusable
            .lock()
            .expect("audit slot mutex poisoned")
            .iter()
            .take(64)
            .copied()
            .collect();
        for id in &ids {
            sqlx::query("DELETE FROM audit_slots WHERE id=?")
                .bind(id.to_string())
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        let mut reusable = self.reusable.lock().expect("audit slot mutex poisoned");
        for id in ids {
            reusable.remove(&id);
        }
        Ok(())
    }

    async fn recover_batch(&self, pg: &VigilDb) -> Result<()> {
        self.clear_reusable().await?;
        let ids: Vec<String> = sqlx::query_scalar(
            "SELECT id FROM audit_slots WHERE next_try<=unixepoch()
            ORDER BY next_try, rowid LIMIT 16",
        )
        .fetch_all(&self.db)
        .await?;
        for key in ids {
            let id = Uuid::parse_str(&key)?;
            // Defer first, so a bad receipt or active connection cannot starve
            // entries behind it. The single worker does not hold SQLite while
            // it waits for PostgreSQL.
            sqlx::query("UPDATE audit_slots SET next_try=unixepoch()+15 WHERE id=?")
                .bind(&key)
                .execute(&self.db)
                .await?;
            if self
                .active
                .lock()
                .expect("audit slot mutex poisoned")
                .contains(&id)
            {
                continue;
            }
            // Read the receipt only after ruling out a live owner. A snapshot
            // from before the check could miss a concurrent final disposition.
            match tokio::time::timeout(Duration::from_secs(3), self.recover_one(pg, id)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => error!(%id, %error, "MTA final audit retry deferred"),
                Err(_) => error!(%id, "MTA final audit retry timed out"),
            }
        }
        Ok(())
    }

    async fn recover_one(&self, pg: &VigilDb, id: Uuid) -> Result<()> {
        let Some((prepared, outcome, started)) =
            sqlx::query_as::<_, (Option<String>, String, Option<String>)>(
                "SELECT prepared,outcome,started_at FROM audit_slots WHERE id=?",
            )
            .bind(id.to_string())
            .fetch_optional(&self.db)
            .await?
        else {
            return Ok(());
        };
        let mut report = if let Some(ciphertext) = prepared {
            ensure!(
                ciphertext.starts_with(vigilyx_core::CONFIG_SECRET_PREFIX),
                "unencrypted audit review"
            );
            let json = vigilyx_core::decrypt_config_secret(&ciphertext).map_err(|e| anyhow!(e))?;
            let report: AuditReview = serde_json::from_str(&json)?;
            ensure!(
                report.review.session_id == id && report.review.id == id,
                "audit session mismatch"
            );
            Some(report)
        } else {
            None
        };
        let started_at = started
            .as_deref()
            .map(str::parse::<DateTime<Utc>>)
            .transpose()?
            .or_else(|| report.as_ref().map(|r| r.review.created_at));
        if outcome.trim().is_empty() {
            // No acknowledgement survived. A prepared scan can establish its
            // verdict identifier, but not whether the receiving MTA accepted.
            // A successful direct PG write may already have finalized this row.
            let verdict = report.as_ref().and_then(|r| r.review.verdict_id);
            pg.finish_pending_mta_audit(id, EmailReviewAction::Audit, UNKNOWN, verdict, started_at)
                .await?;
        } else {
            let result: Outcome = serde_json::from_str(&outcome)?;
            if let Some(report) = report.as_mut() {
                report.finish(&result);
                report.persist(pg).await?;
            } else {
                // The initial PostgreSQL audit or local preparation failed.
                // No external action ran. The initial insert may have been
                // cancelled or may still be committing remotely.
                pg.finish_pending_mta_audit(id, result.action, &result.status, None, started_at)
                    .await?;
            }
        }
        self.remove(id).await
    }

    async fn remove(&self, id: Uuid) -> Result<()> {
        sqlx::query("DELETE FROM audit_slots WHERE id=?")
            .bind(id.to_string())
            .execute(&self.db)
            .await?;
        Ok(())
    }
}

impl AuditSlot<'_> {
    pub async fn prepare(&self, data: &AuditReview) -> Result<()> {
        let json = serde_json::to_string(data)?;
        let encrypted = vigilyx_core::encrypt_config_secret(&json).map_err(|e| anyhow!(e))?;
        ensure!(
            encrypted.len() <= MAX_ENCRYPTED_REVIEW,
            "MTA audit review exceeds durable storage limit"
        );
        let result =
            sqlx::query("UPDATE audit_slots SET prepared=? WHERE id=? AND prepared IS NULL")
                .bind(encrypted)
                .bind(self.id.to_string())
                .execute(&self.outbox.db)
                .await?;
        ensure!(result.rows_affected() == 1, "missing MTA audit reservation");
        Ok(())
    }

    pub async fn record(&self, result: &Outcome) -> Result<()> {
        let mut encoded = serde_json::to_string(result)?;
        ensure!(
            encoded.len() <= RECEIPT_SPACE,
            "MTA acknowledgement exceeds reserved size"
        );
        encoded.extend(std::iter::repeat_n(' ', RECEIPT_SPACE - encoded.len()));
        let result =
            sqlx::query("UPDATE audit_slots SET outcome=? WHERE id=? AND trim(outcome)=''")
                .bind(encoded)
                .bind(self.id.to_string())
                .execute(&self.outbox.db)
                .await?;
        ensure!(
            result.rows_affected() == 1,
            "missing or finalized MTA audit reservation"
        );
        Ok(())
    }

    /// Called only after the review and any incident were committed in PG.
    /// A crash before cleanup safely replays those same idempotent records.
    pub fn complete(&self) {
        let mut reusable = self
            .outbox
            .reusable
            .lock()
            .expect("audit slot mutex poisoned");
        if reusable.len() < self.outbox.capacity as usize {
            reusable.insert(self.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!("vigilyx-audit-{}", Uuid::new_v4())))
        }

        fn path(&self) -> PathBuf {
            self.0.join("journal.sqlite3")
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn capacity_is_reserved_atomically_and_disk_slots_survive_cancellation() {
        let dir = TestDir::new();
        let outbox = AuditOutbox::open(&dir.path(), 1).await.unwrap();
        let (left, right) = tokio::join!(
            outbox.reserve(Uuid::new_v4(), Utc::now()),
            outbox.reserve(Uuid::new_v4(), Utc::now())
        );
        assert_ne!(left.is_ok(), right.is_ok());
        let slot = left.or(right).unwrap();
        let id = slot.id;
        drop(slot);
        assert!(outbox.active.lock().unwrap().is_empty());
        assert!(outbox.reserve(Uuid::new_v4(), Utc::now()).await.is_err());
        outbox.remove(id).await.unwrap();
        assert!(outbox.reserve(Uuid::new_v4(), Utc::now()).await.is_ok());
        outbox.db.close().await;
    }

    #[tokio::test]
    async fn capacity_one_reuses_only_committed_slots_across_competing_cleanup() {
        let dir = TestDir::new();
        let outbox = AuditOutbox::open(&dir.path(), 1).await.unwrap();
        let original = Uuid::new_v4();
        let old = outbox.reserve(original, Utc::now()).await.unwrap();
        old.record(&Outcome::new(EmailReviewAction::Allow, "relayed", None))
            .await
            .unwrap();
        assert!(outbox.reserve(Uuid::new_v4(), Utc::now()).await.is_err());
        old.complete();

        // The old SMTP connection can still be writing its response while the
        // new one reserves a slot. Its guard must never release the new ID.
        let next_id = Uuid::new_v4();
        let next = outbox.reserve(next_id, Utc::now()).await.unwrap();
        drop(old);
        let active = outbox.active.lock().unwrap().clone();
        assert_eq!(active, HashSet::from([next_id]));
        let (stored, payload, outcome): (String, Option<String>, String) =
            sqlx::query_as("SELECT id,prepared,outcome FROM audit_slots")
                .fetch_one(&outbox.db)
                .await
                .unwrap();
        assert_eq!(stored, next_id.to_string());
        assert!(payload.is_none() && outcome.trim().is_empty());
        next.complete();
        drop(next);

        for _ in 0..16 {
            let next_id = Uuid::new_v4();
            let (cleanup, new) =
                tokio::join!(outbox.clear_reusable(), outbox.reserve(next_id, Utc::now()));
            cleanup.unwrap();
            let new = new.unwrap();
            let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM audit_slots")
                .fetch_all(&outbox.db)
                .await
                .unwrap();
            assert_eq!(ids, vec![next_id.to_string()]);
            new.complete();
        }
        outbox.clear_reusable().await.unwrap();
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_slots")
            .fetch_one(&outbox.db)
            .await
            .unwrap();
        assert_eq!(count, 0);
        outbox.db.close().await;
    }

    #[tokio::test]
    async fn restart_distinguishes_recorded_disposition_from_missing_acknowledgement() {
        let dir = TestDir::new();
        let path = dir.path();
        let outbox = AuditOutbox::open(&path, 2).await.unwrap();
        assert!(AuditOutbox::open(&path, 2).await.is_err());
        let stored = Uuid::new_v4();
        let unresolved = Uuid::new_v4();
        let quarantine_id = Uuid::new_v4().to_string();
        {
            let slot = outbox.reserve(stored, Utc::now()).await.unwrap();
            let outcome = Outcome::new(
                EmailReviewAction::Quarantine,
                "engine_quarantined",
                Some(quarantine_id.clone()),
            );
            slot.record(&outcome).await.unwrap();
            let different = Outcome::new(EmailReviewAction::Allow, "relayed", None);
            assert!(slot.record(&different).await.is_err());
            drop(outbox.reserve(unresolved, Utc::now()).await.unwrap());
            slot.complete();
        }
        outbox.db.close().await;
        drop(outbox);
        let reopened = AuditOutbox::open(&path, 2).await.unwrap();
        let read = |id: Uuid| {
            sqlx::query_scalar::<_, String>("SELECT outcome FROM audit_slots WHERE id=?")
                .bind(id.to_string())
                .fetch_one(&reopened.db)
        };
        let known: Outcome = serde_json::from_str(&read(stored).await.unwrap()).unwrap();
        assert_eq!(known.action, EmailReviewAction::Quarantine);
        assert_eq!(known.status, "engine_quarantined");
        assert_eq!(known.quarantine_id, Some(quarantine_id));
        assert!(read(unresolved).await.unwrap().trim().is_empty());
        assert!(reopened.active.lock().unwrap().is_empty());
        reopened.db.close().await;
    }
}
