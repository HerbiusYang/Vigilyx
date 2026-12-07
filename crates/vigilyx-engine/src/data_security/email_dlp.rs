//! Shared email DLP scanning for passive mirror and MTA proxy paths.
//!
//! Transport-specific code decides whether a message is outbound and what to
//! do with a hit. This module owns only content collection and scan coverage so
//! both paths cannot silently drift apart.

use std::ops::Deref;

use vigilyx_core::EmailSession;

use super::dlp::{DLP_MAX_TOTAL_SCAN_LEN, DlpScanResult, scan_text};
use crate::modules::attach_content::extract_attachment_text_for_policy;

/// Result of inspecting the text and retained attachment content of an email.
#[derive(Debug, Default)]
pub struct EmailDlpInspection {
    pub result: DlpScanResult,
    pub complete: bool,
    pub attachments_scanned: usize,
}

impl Deref for EmailDlpInspection {
    type Target = DlpScanResult;

    fn deref(&self) -> &Self::Target {
        &self.result
    }
}

/// Scan subject, plain text, HTML, and extractable attachment text.
pub fn scan_email(session: &EmailSession) -> EmailDlpInspection {
    scan_email_with_limit(session, DLP_MAX_TOTAL_SCAN_LEN)
}

fn scan_email_with_limit(session: &EmailSession, byte_limit: usize) -> EmailDlpInspection {
    let attachment_text = extract_attachment_text_for_policy(&session.content.attachments);
    let parts = [
        session.subject.as_deref(),
        session.content.body_text.as_deref(),
        session.content.body_html.as_deref(),
    ]
    .into_iter()
    .flatten()
    .flat_map(|value| [value, "\n"])
    .chain(std::iter::once(attachment_text.text.as_str()));
    let total = parts
        .clone()
        .map(str::len)
        .fold(0usize, usize::saturating_add);
    let mut text = String::with_capacity(total.min(byte_limit));
    for part in parts {
        let end = part.floor_char_boundary(byte_limit - text.len());
        text.push_str(&part[..end]);
        if end < part.len() {
            break;
        }
    }

    let mut result = scan_text(&text);
    if text.len() < total {
        tracing::warn!(session_id = %session.id, total, byte_limit, "Email DLP text exceeded scan limit");
        result.truncated = true;
    }
    EmailDlpInspection {
        complete: attachment_text.complete && !session.content.truncated && !result.truncated,
        result,
        attachments_scanned: attachment_text.scanned_count,
    }
}

pub fn truncate_to_char_boundary(text: &mut String, max_size: usize) {
    if text.len() <= max_size {
        return;
    }

    let mut end = max_size;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
}

#[cfg(test)]
mod tests {
    use super::*;
    use vigilyx_core::{EmailContent, Protocol, SessionStatus};

    fn session_with_body(body: &str) -> EmailSession {
        let mut content = EmailContent::new();
        content.body_text = Some(body.to_string());
        content.is_complete = true;
        EmailSession {
            id: uuid::Uuid::new_v4(),
            protocol: Protocol::Smtp,
            client_ip: "10.0.0.2".to_string(),
            client_port: 12345,
            server_ip: "10.0.0.1".to_string(),
            server_port: 25,
            started_at: chrono::Utc::now(),
            ended_at: Some(chrono::Utc::now()),
            status: SessionStatus::Completed,
            packet_count: 1,
            total_bytes: body.len(),
            mail_from: Some("alice@example.com".to_string()),
            rcpt_to: vec!["outside@example.net".to_string()],
            subject: Some("review".to_string()),
            content,
            email_count: 1,
            error_reason: None,
            message_id: None,
            auth_info: None,
            threat_level: None,
            threat_type: None,
            source: vigilyx_core::SessionSource::Sniffer,
            transport_tls: None,
            smtp_helo: None,
            release_rescan: None,
        }
    }

    #[test]
    fn incomplete_parser_content_never_reports_complete() {
        // Visa's documented non-production test PAN; it cannot authorize a payment.
        let mut session = session_with_body("test PAN 4111111111111111");
        session.content.truncated = true;
        let inspection = scan_email(&session);
        assert!(!inspection.complete);
    }

    #[test]
    fn projection_budget_preserves_field_order_and_marks_partial_coverage() {
        let mut session = session_with_body("QA contact qa@example.invalid");
        session.subject = Some("会议".into());
        session.content.body_html = Some("附录".into());
        let full = "会议\nQA contact qa@example.invalid\n附录\n";
        for limit in 0..=full.len() + 1 {
            let result = scan_email_with_limit(&session, limit);
            let reference = scan_text(&full[..full.floor_char_boundary(limit)]);
            assert_eq!(result.result.details, reference.details);
            assert_eq!(result.result.matches, reference.matches);
            assert_eq!(result.result.truncated, limit < full.len());
            assert_eq!(result.complete, limit >= full.len());
        }
    }
}
