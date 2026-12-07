//! emailSandboxDynamicAnalyzeModule - emailAttachment CAPEv2 Sandbox lineline Analyze

//! Stream:
//! 1. ExtractemailMediumofHighRiskAttachment(Executable file, DocumentationClassAttachment)
//! 2. According to SHA256 Deduplicate(alreadyAnalyzeof ConnectGetcache)
//! 3. CAPEv2 REST API lineDynamicAnalyze
//! 4. waitWaitAnalyzecomplete
//! 5. Parse:ExtractMalicious, line Sign, Malicious, Network IOC
//! 6. Result D-S verdict

//! - Sandbox Return `not_applicable`(downgradelevel)
//! - email Analyze 3 Attachment(AvoidSandbox)
//! - hops>25MB ofAttachment(Sandbox sourcelimit)
//! - AnalyzeHighRiskFileType(EXE/DLL/DOC/XLS/PDF/ZIP/RAR/JS/VBS/HTA/PS1)

use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use chrono::Utc;
use sha2::{Digest, Sha256};
use tracing::{debug, info, warn};
use vigilyx_core::models::decode_base64_bytes_limited;

use crate::context::SecurityContext;
use crate::error::EngineError;
use crate::external::sandbox::SandboxClient;
use crate::module::{Evidence, ModuleMetadata, ModuleResult, Pillar, SecurityModule, ThreatLevel};

/// email AnalyzeofAttachment
const MAX_ATTACHMENTS_PER_EMAIL: usize = 3;

/// Attachmentsize (25 MB)
const MAX_ATTACHMENT_SIZE: usize = 25 * 1024 * 1024;

/// Need/RequireSandboxAnalyzeofHighRiskFileextension
const SANDBOX_EXTENSIONS: &[&str] = &[
    // Executeline
    "exe", "dll", "scr", "com", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta", "msi",
    "msp", // Documentation(Contains)
    "doc", "docx", "docm", "xls", "xlsx", "xlsm", "xlsb", "ppt", "pptx", "pptm", "rtf", "odt",
    "ods", // PDF
    "pdf", // Compresspacket
    "zip", "rar", "7z", "gz", "tar", "iso", "img", "lnk", "url", "iqy", "slk",
];

pub struct SandboxScanModule {
    meta: ModuleMetadata,
    client: Arc<SandboxClient>,
}

impl SandboxScanModule {
    pub fn new(client: Arc<SandboxClient>) -> Self {
        Self {
            meta: ModuleMetadata {
                id: "sandbox_scan".to_string(),
                name: "SandboxDynamicAnalyze".to_string(),
                description: "将HighRiskAttachment提交至 CAPEv2 Sandbox进lineline Analyze（DynamicdetectMalicious软件、C2 communication、data窃Getwait）".to_string(),
                pillar: Pillar::Attachment,
                depends_on: vec![],
                timeout_ms: 360_000, // 6 minute(ContainsSandboxAnalyzetimestamp)
                is_remote: true,
                supports_ai: false,
                cpu_bound: false,
                inline_priority: None,
            },
            client,
        }
    }
}

/// CheckFileextensionwhetherNeed/RequireSandboxAnalyze
fn needs_sandbox(filename: &str) -> bool {
    let ext = filename.rsplit('.').next().unwrap_or("").to_lowercase();
    SANDBOX_EXTENSIONS.contains(&ext.as_str())
}

/// dataof SHA256 Hash
fn compute_sha256(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    // sha2 0.11 output no longer implements LowerHex; encode explicitly.
    hex::encode(hasher.finalize())
}

/// CAPEv2 score (0-10) Mapping ThreatLevel
fn score_to_threat_level(score: f64) -> ThreatLevel {
    if score >= 8.0 {
        ThreatLevel::Critical
    } else if score >= 6.0 {
        ThreatLevel::High
    } else if score >= 4.0 {
        ThreatLevel::Medium
    } else if score >= 2.0 {
        ThreatLevel::Low
    } else {
        ThreatLevel::Safe
    }
}

#[async_trait]
impl SecurityModule for SandboxScanModule {
    fn metadata(&self) -> &ModuleMetadata {
        &self.meta
    }

    async fn analyze(&self, ctx: &SecurityContext) -> Result<ModuleResult, EngineError> {
        let start = Instant::now();
        let attachments = &ctx.session.content.attachments;

        let eligible = || {
            attachments
                .iter()
                .filter(|attachment| needs_sandbox(&attachment.filename))
        };
        let eligible_count = eligible().count();
        if eligible_count == 0 {
            return Ok(ModuleResult::not_applicable(
                &self.meta.id,
                &self.meta.name,
                self.meta.pillar,
                "No attachments of a type covered by the sandbox",
                start.elapsed().as_millis() as u64,
            ));
        }

        let mut max_score: f64 = 0.0;
        let mut all_evidence = Vec::new();
        let mut all_categories = Vec::new();
        let mut all_reports = Vec::new();
        let mut attempted_count = 0;
        let mut failed_count = 0;

        for att in eligible() {
            if attempted_count == MAX_ATTACHMENTS_PER_EMAIL {
                break;
            }
            let filename = &att.filename;
            if att.size > MAX_ATTACHMENT_SIZE {
                continue;
            }
            let data = att
                .content_base64
                .as_deref()
                .and_then(|content| decode_base64_bytes_limited(content, MAX_ATTACHMENT_SIZE));
            let Some(data) = data.filter(|data| !data.is_empty()) else {
                debug!(
                    filename,
                    "Sandbox attachment bytes are missing or cannot be decoded"
                );
                continue;
            };
            attempted_count += 1;

            let sha256 = compute_sha256(&data);
            info!(filename, sha256 = %sha256, size = data.len(), "Sandbox: 提交AttachmentAnalyze");

            match self.client.analyze_file(filename, data, &sha256).await {
                Ok(report) => {
                    let threat = score_to_threat_level(report.score);

                    if report.score > max_score {
                        max_score = report.score;
                    }

                    // According to
                    all_evidence.push(Evidence {
                        description: format!(
                            "SandboxAnalyze {}: score={:.1}/10, Sign={}, 家族={}, IOC={}",
                            filename,
                            report.score,
                            report.signatures.len(),
                            report.malfamily.as_deref().unwrap_or("unknown"),
                            report.network_iocs.len(),
                        ),
                        location: Some(format!("attachment:{}", filename)),
                        snippet: if !report.signatures.is_empty() {
                            Some(
                                report
                                    .signatures
                                    .iter()
                                    .take(3)
                                    .map(|s| format!("[sev:{}] {}", s.severity, s.name))
                                    .collect::<Vec<_>>()
                                    .join("; "),
                            )
                        } else {
                            None
                        },
                    });

                    // Classification
                    if threat >= ThreatLevel::Medium {
                        all_categories.push("sandbox_malicious".to_string());
                    }
                    if report.malfamily.is_some() {
                        all_categories.push("sandbox_malware_family".to_string());
                    }
                    if !report.network_iocs.is_empty() {
                        all_categories.push("sandbox_c2_detected".to_string());
                    }
                    if report.payload_count > 0 {
                        all_categories.push("sandbox_payload_extracted".to_string());
                    }

                    all_reports.push(report);
                }
                Err(e) => {
                    failed_count += 1;
                    warn!(filename, error = %e, "SandboxAnalyzeFailed");
                    all_evidence.push(Evidence {
                        description: format!("SandboxAnalyze {} Failed: {}", filename, e),
                        location: Some(format!("attachment:{}", filename)),
                        snippet: None,
                    });
                }
            }
        }

        let duration_ms = start.elapsed().as_millis() as u64;
        let reports_count = all_reports.len();
        let incomplete = reports_count < eligible_count;
        if incomplete {
            all_categories.push("scan_incomplete".into());
            warn!(
                eligible_count,
                reports_count, failed_count, "Sandbox did not analyze every eligible attachment"
            );
        }
        all_categories.sort();
        all_categories.dedup();

        let threat_level = score_to_threat_level(max_score);
        let confidence = if max_score >= 8.0 {
            0.95
        } else if max_score >= 6.0 {
            0.85
        } else if max_score >= 4.0 {
            0.75
        } else if incomplete && threat_level == ThreatLevel::Safe {
            // Missing reports are neither safe nor malicious evidence.
            0.0
        } else {
            0.60
        };
        let summary = format!(
            "Sandbox analyzed {reports_count}/{eligible_count} eligible attachments; highest score {max_score:.1}/10"
        );
        if !incomplete && threat_level == ThreatLevel::Safe {
            return Ok(ModuleResult::safe_analyzed(
                &self.meta.id,
                &self.meta.name,
                self.meta.pillar,
                &summary,
                duration_ms,
            ));
        }

        let bpa = if incomplete && threat_level == ThreatLevel::Safe {
            crate::bpa::Bpa::new(0.0, 0.0, 1.0)
        } else {
            crate::bpa::Bpa::from_score_confidence(max_score / 10.0, confidence)
        };
        Ok(ModuleResult {
            module_id: self.meta.id.clone(),
            module_name: self.meta.name.clone(),
            pillar: self.meta.pillar,
            threat_level,
            confidence,
            categories: all_categories,
            summary,
            evidence: all_evidence,
            details: serde_json::json!({
                "scan_status": if incomplete { "incomplete" } else { "complete" },
                "reason": if failed_count > 0 { Some("sandbox_unavailable") } else { None },
                "reports": all_reports,
                "max_score": max_score,
                "attachments_analyzed": reports_count,
                "candidates_count": eligible_count,
                "reports_count": reports_count,
                "attachments_skipped": eligible_count - attempted_count,
                "attachments_failed": failed_count,
            }),
            duration_ms,
            analyzed_at: Utc::now(),
            bpa: Some(bpa),
            engine_id: Some("content_analysis".to_string()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use tokio::time::{Duration, timeout};
    use vigilyx_core::models::{EmailAttachment, EmailSession, Protocol};

    fn attachment(filename: &str, size: usize, encoded: Option<&str>) -> EmailAttachment {
        EmailAttachment {
            filename: filename.into(),
            content_type: "application/octet-stream".into(),
            size,
            hash: String::new(),
            content_base64: encoded.map(str::to_string),
        }
    }

    fn context(attachments: Vec<EmailAttachment>) -> SecurityContext {
        let mut session = EmailSession::new(
            Protocol::Smtp,
            "127.0.0.1".into(),
            42_000,
            "127.0.0.1".into(),
            25,
        );
        session.content.attachments = attachments;
        SecurityContext::new(Arc::new(session))
    }

    #[tokio::test]
    async fn missing_oversize_and_invalid_attachment_bytes_leave_coverage_incomplete() {
        let scanner =
            SandboxScanModule::new(Arc::new(SandboxClient::new("http://127.0.0.1:0", None)));
        let ctx = context(vec![
            attachment("missing.pdf", 5, None),
            attachment("large.pdf", MAX_ATTACHMENT_SIZE + 1, Some("aGVsbG8=")),
            attachment("broken.pdf", 5, Some("not base64!")),
            attachment("ignored.txt", 5, None),
        ]);
        let result = scanner.analyze(&ctx).await.unwrap();
        assert_eq!(result.threat_level, ThreatLevel::Safe);
        assert_eq!(result.confidence, 0.0);
        assert!(
            result
                .categories
                .iter()
                .any(|category| category == "scan_incomplete")
        );
        assert_eq!(result.details["candidates_count"], 3);
        assert_eq!(result.details["attachments_skipped"], 3);
        assert_eq!(result.details["reports_count"], 0);
    }

    #[tokio::test]
    async fn partial_sandbox_reports_preserve_threat_evidence_and_mark_missing_coverage() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let good = compute_sha256(b"hello");
        let responding = tokio::spawn(async move {
            for _ in 0..6 {
                let (socket, _) = server.accept().await.unwrap();
                let mut stream = BufReader::new(socket);
                let mut request_line = String::new();
                stream.read_line(&mut request_line).await.unwrap();
                let path = request_line.split_whitespace().nth(1).unwrap();
                let (status, body) = if path == "/apiv2/tasks/report/42/" {
                    ("200 OK", r#"{"info":{"score":9.0}}"#)
                } else if path.contains("/tasks/search/") && path.contains(&good) {
                    ("200 OK", r#"{"data":[{"id":42}]}"#)
                } else if path.contains("/tasks/search/") {
                    ("404 Not Found", "{}")
                } else if path == "/apiv2/tasks/create/file/" {
                    ("503 Service Unavailable", "{}")
                } else {
                    panic!("unexpected test CAPE request: {request_line}");
                };
                loop {
                    let mut header = String::new();
                    stream.read_line(&mut header).await.unwrap();
                    if header.is_empty() || header == "\r\n" {
                        break;
                    }
                }
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.get_mut().write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let scanner = SandboxScanModule::new(Arc::new(SandboxClient::new(
            &format!("http://{address}"),
            None,
        )));
        let ctx = context(vec![
            attachment("supported1.pdf", 5, Some("aGVsbG8=")),
            attachment("supported2.pdf", 5, Some("d29ybGQ=")),
            attachment("supported3.pdf", 5, Some("aGVsbG8=")),
            attachment("over-cap.pdf", 5, Some("aGVsbG8=")),
        ]);
        let result = timeout(Duration::from_secs(5), scanner.analyze(&ctx))
            .await
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(5), responding)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.threat_level, ThreatLevel::Critical);
        assert!(
            result
                .categories
                .iter()
                .any(|category| category == "sandbox_malicious")
        );
        assert!(
            result
                .categories
                .iter()
                .any(|category| category == "scan_incomplete")
        );
        assert_eq!(result.details["candidates_count"], 4);
        assert_eq!(result.details["reports_count"], 2);
        assert_eq!(result.details["attachments_skipped"], 1);
        assert_eq!(result.details["attachments_failed"], 1);
    }

    #[test]
    fn test_needs_sandbox() {
        assert!(needs_sandbox("report.docx"));
        assert!(needs_sandbox("invoice.pdf"));
        assert!(needs_sandbox("setup.exe"));
        assert!(needs_sandbox("archive.zip"));
        assert!(needs_sandbox("MACRO.XLSM"));
        assert!(!needs_sandbox("image.png"));
        assert!(!needs_sandbox("photo.jpg"));
        assert!(!needs_sandbox("readme.txt"));
        assert!(!needs_sandbox("style.css"));
    }

    #[test]
    fn test_score_to_threat_level() {
        assert_eq!(score_to_threat_level(9.0), ThreatLevel::Critical);
        assert_eq!(score_to_threat_level(7.0), ThreatLevel::High);
        assert_eq!(score_to_threat_level(5.0), ThreatLevel::Medium);
        assert_eq!(score_to_threat_level(3.0), ThreatLevel::Low);
        assert_eq!(score_to_threat_level(1.0), ThreatLevel::Safe);
        assert_eq!(score_to_threat_level(0.0), ThreatLevel::Safe);
    }

    #[test]
    fn test_compute_sha256() {
        let hash = compute_sha256(b"hello world");
        assert_eq!(
            hash,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
    }
}
