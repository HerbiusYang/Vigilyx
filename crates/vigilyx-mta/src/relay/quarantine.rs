use tracing::{error, info};
use uuid::Uuid;
use vigilyx_db::VigilDb;
use vigilyx_db::security::quarantine::QuarantineStoreRequest;

#[allow(clippy::too_many_arguments)]
pub async fn store_quarantine(
    db: &VigilDb,
    session_id: &Uuid,
    mail_from: Option<&str>,
    rcpt_to: &[String],
    subject: Option<&str>,
    raw_eml: &[u8],
    threat_level: &str,
    direction: &str,
    reason: &str,
    client_ip: Option<&str>,
) -> bool {
    store_quarantine_id(
        db,
        session_id,
        None,
        mail_from,
        rcpt_to,
        subject,
        raw_eml,
        threat_level,
        direction,
        reason,
        client_ip,
    )
    .await
    .is_some()
}

#[allow(clippy::too_many_arguments)]
pub async fn store_quarantine_id(
    db: &VigilDb,
    session_id: &Uuid,
    verdict_id: Option<&Uuid>,
    mail_from: Option<&str>,
    rcpt_to: &[String],
    subject: Option<&str>,
    raw_eml: &[u8],
    threat_level: &str,
    direction: &str,
    reason: &str,
    client_ip: Option<&str>,
) -> Option<String> {
    let req = QuarantineStoreRequest {
        session_id,
        verdict_id,
        mail_from,
        rcpt_to,
        subject,
        raw_eml,
        threat_level,
        direction,
        reason: Some(reason),
        client_ip,
    };

    match db.quarantine_store(&req).await {
        Ok(id) => {
            info!(
                quarantine_id = %id,
                session_id = %session_id,
                threat_level,
                "Email quarantined"
            );
            Some(id)
        }
        Err(e) => {
            error!(
                session_id = %session_id,
                error = %e,
                "Failed to quarantine email"
            );
            None
        }
    }
}
