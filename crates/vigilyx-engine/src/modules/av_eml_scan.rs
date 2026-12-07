//! EML antivirus scan module - scans the complete reconstructed EML using ClamAV.
//!
//! Reconstructs an RFC 2822 EML byte stream (headers + body + attachments) from
//! `EmailSession` and sends it to ClamAV via the INSTREAM protocol.
//!
//! - If ClamAV is unavailable or times out, returns `scan_incomplete` with a low
//!   suspicion score (BPA b=0.08) — NOT `not_applicable` / safe (CWE-636 fix).
//! - Attachments >10MB without `content_base64` are omitted from the EML stream.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use chrono::Utc;
use tracing::warn;

use crate::context::SecurityContext;
use crate::error::EngineError;
use crate::external::clamav::{ClamAvClient, ClamAvError, ScanResult};
use crate::module::{Evidence, ModuleMetadata, ModuleResult, Pillar, SecurityModule, ThreatLevel};

const MAX_EML_SCAN_BYTES: usize = 50 * 1024 * 1024;

pub struct AvEmlScanModule {
    meta: ModuleMetadata,
    client: Arc<ClamAvClient>,
}

impl AvEmlScanModule {
    pub fn new(client: Arc<ClamAvClient>) -> Self {
        Self {
            meta: ModuleMetadata {
                id: "av_eml_scan".to_string(),
                name: "Email virus scan".to_string(),
                description: "Scan complete EML for virus signatures using ClamAV".to_string(),
                pillar: Pillar::Attachment,
                depends_on: vec![],
                timeout_ms: 30_000,
                is_remote: true,
                supports_ai: false,
                cpu_bound: false,
                inline_priority: None,
            },
            client,
        }
    }
}

#[async_trait]
impl SecurityModule for AvEmlScanModule {
    fn metadata(&self) -> &ModuleMetadata {
        &self.meta
    }

    async fn analyze(&self, ctx: &SecurityContext) -> Result<ModuleResult, EngineError> {
        let start = Instant::now();

        // Delivery and release checks use the exact MIME. Historical passive
        // sessions may only have parsed fields available for reconstruction.
        let raw_eml = ctx.raw_eml();
        let estimated_size = raw_eml.map_or_else(
            || ctx.session.estimated_reconstructed_eml_size(),
            <[u8]>::len,
        );
        let eml_bytes = match raw_eml {
            Some(raw) => (raw.len() <= MAX_EML_SCAN_BYTES).then_some(Cow::Borrowed(raw)),
            None => ctx
                .session
                .reconstruct_eml_limited(MAX_EML_SCAN_BYTES)
                .map(Cow::Owned),
        };
        let Some(eml_bytes) = eml_bytes else {
            let duration_ms = start.elapsed().as_millis() as u64;
            warn!(
                module = "av_eml_scan",
                session_id = %ctx.session.id,
                estimated_size,
                max_size = MAX_EML_SCAN_BYTES,
                "EML virus scan skipped because message exceeds size limit"
            );
            return Ok(ModuleResult {
                module_id: self.meta.id.clone(),
                module_name: self.meta.name.clone(),
                pillar: self.meta.pillar,
                threat_level: ThreatLevel::Low,
                confidence: 0.10,
                categories: vec!["scan_skipped_size_limit".to_string()],
                summary: format!(
                    "Antivirus EML scan skipped because message exceeds {} bytes",
                    MAX_EML_SCAN_BYTES
                ),
                evidence: vec![Evidence {
                    description: format!(
                        "EML size estimated at {} bytes, above scan limit {} bytes",
                        estimated_size, MAX_EML_SCAN_BYTES
                    ),
                    location: Some("eml:full".to_string()),
                    snippet: None,
                }],
                details: serde_json::json!({
                    "scan_status": "skipped",
                    "reason": "size_limit",
                    "estimated_eml_size": estimated_size,
                    "max_eml_scan_bytes": MAX_EML_SCAN_BYTES,
                }),
                duration_ms,
                analyzed_at: Utc::now(),
                bpa: Some(vigilyx_core::security::Bpa::new(0.08, 0.0, 0.92)),
                engine_id: None,
            });
        };
        if eml_bytes.is_empty() {
            let duration_ms = start.elapsed().as_millis() as u64;
            return Ok(ModuleResult::not_applicable(
                &self.meta.id,
                &self.meta.name,
                self.meta.pillar,
                "Email content empty, cannot reconstruct EML",
                duration_ms,
            ));
        }

        let eml_size = eml_bytes.len();

        // Scan via ClamAV
        match self.client.scan_bytes(&eml_bytes).await {
            Ok(ScanResult::Clean) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                Ok(ModuleResult::safe_analyzed(
                    &self.meta.id,
                    &self.meta.name,
                    self.meta.pillar,
                    &format!("EML virus scan passed ({} bytes)", eml_size),
                    duration_ms,
                ))
            }
            Ok(ScanResult::Infected { virus_name }) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                Ok(ModuleResult {
                    module_id: self.meta.id.clone(),
                    module_name: self.meta.name.clone(),
                    pillar: self.meta.pillar,
                    threat_level: ThreatLevel::Critical,
                    confidence: 0.99,
                    categories: vec!["virus_detected".to_string()],
                    summary: format!("Virus detected: {}", virus_name),
                    evidence: vec![Evidence {
                        description: format!(
                            "ClamAV detected virus signature in complete EML ({} bytes): {}",
                            eml_size, virus_name
                        ),
                        location: Some("eml:full".to_string()),
                        snippet: None,
                    }],
                    details: serde_json::json!({
                        "virus_name": virus_name,
                        "eml_size": eml_size,
                        "scan_type": "eml_full",
                    }),
                    duration_ms,
                    analyzed_at: Utc::now(),
                    bpa: None,
                    engine_id: None,
                })
            }
            Err(e) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                let err_msg = format!("{}", e);
                // F02 fix: Return scan_incomplete with non-zero suspicion instead
                // of not_applicable (vacuous BPA). ClamAV failure must not be
                // silently treated as "safe".
                warn!(
                    module = "av_eml_scan",
                    error = %err_msg,
                    eml_size,
                    "ClamAV unavailable — EML virus scan could not be completed, marking as incomplete"
                );
                let reason = match e {
                    ClamAvError::Timeout => "clamav_timeout",
                    _ => "clamav_unavailable",
                };
                Ok(ModuleResult {
                    module_id: self.meta.id.clone(),
                    module_name: self.meta.name.clone(),
                    pillar: self.meta.pillar,
                    threat_level: ThreatLevel::Low,
                    confidence: 0.10,
                    categories: vec!["scan_incomplete".to_string()],
                    summary: format!(
                        "Antivirus scan could not be completed — ClamAV {} (EML {} bytes)",
                        if reason == "clamav_timeout" {
                            "timed out"
                        } else {
                            "unavailable"
                        },
                        eml_size
                    ),
                    evidence: vec![Evidence {
                        description: format!(
                            "ClamAV EML scan failed: {} (EML {} bytes)",
                            err_msg, eml_size
                        ),
                        location: Some("eml:full".to_string()),
                        snippet: None,
                    }],
                    details: serde_json::json!({
                        "scan_status": "incomplete",
                        "reason": reason,
                        "eml_size": eml_size,
                    }),
                    duration_ms,
                    analyzed_at: Utc::now(),
                    bpa: Some(vigilyx_core::security::Bpa::new(0.08, 0.0, 0.92)),
                    engine_id: None,
                })
            }
        }
    }
}

// Tests

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{AvEmlScanModule, MAX_EML_SCAN_BYTES};
    use crate::context::SecurityContext;
    use crate::external::clamav::ClamAvClient;
    use crate::module::{SecurityModule, ThreatLevel};
    use vigilyx_core::models::{EmailAttachment, EmailContent, EmailSession, Protocol};

    fn make_session(body: Option<&str>, attachments: Vec<EmailAttachment>) -> EmailSession {
        let mut session = EmailSession::new(
            Protocol::Smtp,
            "10.0.0.1".to_string(),
            12345,
            "10.0.0.2".to_string(),
            25,
        );
        session.content = EmailContent {
            headers: vec![
                ("From".to_string(), "test@example.com".to_string()),
                ("To".to_string(), "user@company.com".to_string()),
                ("Subject".to_string(), "Test email".to_string()),
            ],
            body_text: body.map(|s| s.to_string()),
            body_html: None,
            attachments,
            links: vec![],
            raw_size: 1024,
            is_complete: true,
            raw_mime: None,
            is_encrypted: false,
            truncated: false,
            dropped_attachments: 0,
            smime_parts: Default::default(),
            decoded_body_truncated: false,
            links_truncated: false,
            link_index: std::collections::HashSet::new(),
            smtp_dialog: vec![],
        };
        session
    }

    #[test]
    fn test_reconstruct_eml_headers_and_body() {
        let session = make_session(Some("Hello world"), vec![]);
        let eml = session.reconstruct_eml();
        let eml_str = String::from_utf8_lossy(&eml);

        assert!(eml_str.contains("From: test@example.com\r\n"));
        assert!(eml_str.contains("Subject: Test email\r\n"));
        assert!(eml_str.contains("\r\n\r\n")); // header-body separator
        assert!(eml_str.contains("Hello world"));
    }

    #[test]
    fn test_reconstruct_eml_with_attachment() {
        let att = EmailAttachment {
            filename: "test.txt".to_string(),
            content_type: "text/plain".to_string(),
            size: 5,
            hash: "abc123".to_string(),
            content_base64: Some("SGVsbG8=".to_string()), // "Hello"
        };
        let session = make_session(Some("body"), vec![att]);
        let eml = session.reconstruct_eml();

        // Should contain the decoded attachment bytes
        let eml_str = String::from_utf8_lossy(&eml);
        assert!(eml_str.contains("Hello"));
    }

    #[test]
    fn test_reconstruct_eml_skips_missing_base64() {
        let att = EmailAttachment {
            filename: "big.zip".to_string(),
            content_type: "application/zip".to_string(),
            size: 20_000_000,
            hash: "def456".to_string(),
            content_base64: None, // >10MB, no base64
        };
        let session = make_session(Some("body"), vec![att]);
        let eml = session.reconstruct_eml();

        // Should still produce valid output, just without the attachment binary
        let eml_str = String::from_utf8_lossy(&eml);
        assert!(eml_str.contains("body"));
    }

    #[test]
    fn test_reconstruct_eml_empty_content() {
        let mut session = EmailSession::new(
            Protocol::Smtp,
            "10.0.0.1".to_string(),
            12345,
            "10.0.0.2".to_string(),
            25,
        );
        session.content.headers.clear();
        let eml = session.reconstruct_eml();

        // Just the blank line separator
        assert_eq!(eml, b"\r\n");
    }

    #[tokio::test]
    async fn oversized_reconstructed_eml_is_skipped_before_clamav() {
        let mut session = make_session(Some("body"), vec![]);
        session.content.raw_size = MAX_EML_SCAN_BYTES + 1;
        let ctx = SecurityContext::new(Arc::new(session));
        let module = AvEmlScanModule::new(Arc::new(ClamAvClient::new("127.0.0.1".to_string(), 1)));

        let result = module.analyze(&ctx).await.expect("module result");

        assert_eq!(result.threat_level, ThreatLevel::Low);
        assert!(
            result
                .categories
                .contains(&"scan_skipped_size_limit".to_string())
        );
        assert_eq!(result.details["reason"], "size_limit");
    }
}
