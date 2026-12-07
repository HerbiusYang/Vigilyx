//! Generic sender-domain impersonation detection.
//!
//! This module is deliberately separate from `domain_verify` and
//! `link_reputation`. Domain verification evaluates authentication/alignment,
//! while link reputation evaluates URL hosts and external intelligence. This
//! module evaluates the lexical relationship between a sender domain and
//! audited brand domain anchors.

use std::collections::HashSet;
use std::time::Instant;

use async_trait::async_trait;
use chrono::Utc;
use serde::Deserialize;

use crate::context::SecurityContext;
use crate::error::EngineError;
use crate::module::{Evidence, ModuleMetadata, ModuleResult, Pillar, SecurityModule, ThreatLevel};
use crate::module_data::{ModuleDataRegistry, module_data};
use crate::modules::common::{extract_domain_from_email, organizational_domain_in};

const MODULE_ID: &str = "domain_impersonation";
const RESULT_CATEGORY: &str = "domain_impersonation";

#[derive(Debug, Clone, Deserialize)]
struct DomainImpersonationProfile {
    brand: String,
    #[serde(default)]
    display_name: String,
    legitimate_domains: Vec<String>,
    #[serde(default)]
    trusted_subdomain_labels: Vec<String>,
}

#[derive(Debug)]
struct SpoofMatch {
    brand: String,
    display_name: String,
    legitimate_domain: String,
    match_kind: &'static str,
    suspicious_label: Option<String>,
    similarity: f64,
    evidence: Vec<String>,
    score: f64,
}

#[derive(Debug, Clone)]
struct BrandAnchor {
    domain: String,
    label: Vec<char>,
    label_bytes: usize,
}

#[derive(Debug, Clone)]
struct BrandProfile {
    brand: String,
    normalized_brand: String,
    display_name: String,
    anchors: Vec<BrandAnchor>,
    trusted_subdomain_labels: Vec<String>,
}

/// Built with the suffix rules from the same published registry snapshot.
#[derive(Debug, Clone, Default)]
pub(crate) struct DomainImpersonationTargets {
    official_domains: HashSet<String>,
    profiles: Vec<BrandProfile>,
}

impl DomainImpersonationTargets {
    pub(crate) fn from_registry(registry: &ModuleDataRegistry) -> Self {
        let profiles = registry
            .get_structured("domain_impersonation_targets_v1")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|item| DomainImpersonationProfile::deserialize(item).ok());
        Self::from_profiles(registry, profiles)
    }

    fn from_profiles(
        registry: &ModuleDataRegistry,
        profiles: impl IntoIterator<Item = DomainImpersonationProfile>,
    ) -> Self {
        let mut targets = Self::default();
        for profile in profiles {
            let anchors = profile
                .legitimate_domains
                .into_iter()
                .map(|value| {
                    let domain = normalized_domain(&value);
                    let registered =
                        organizational_domain_in(&domain, registry).unwrap_or_default();
                    let label = registered.split('.').next().unwrap_or_default();
                    targets.official_domains.insert(domain.clone());
                    BrandAnchor {
                        domain,
                        label: label.chars().collect(),
                        label_bytes: label.len(),
                    }
                })
                .collect();
            targets.profiles.push(BrandProfile {
                normalized_brand: normalized_domain(&profile.brand),
                brand: profile.brand,
                display_name: profile.display_name,
                trusted_subdomain_labels: profile.trusted_subdomain_labels,
                anchors,
            });
        }
        targets
    }
}

pub struct DomainImpersonationModule {
    meta: ModuleMetadata,
    #[cfg(test)]
    profiles: Option<DomainImpersonationTargets>,
}

impl Default for DomainImpersonationModule {
    fn default() -> Self {
        Self::new()
    }
}

impl DomainImpersonationModule {
    pub fn new() -> Self {
        Self {
            meta: ModuleMetadata {
                id: MODULE_ID.to_string(),
                name: "Domain Impersonation".to_string(),
                description:
                    "Detects random or lookalike sender domains associated with configured brands"
                        .to_string(),
                pillar: Pillar::Package,
                depends_on: vec![],
                timeout_ms: 1000,
                is_remote: false,
                supports_ai: false,
                cpu_bound: true,
                inline_priority: Some(25),
            },
            #[cfg(test)]
            profiles: None,
        }
    }

    #[cfg(test)]
    fn with_profiles(profiles: Vec<DomainImpersonationProfile>) -> Self {
        let mut module = Self::new();
        module.profiles = Some(DomainImpersonationTargets::from_profiles(
            &module_data(),
            profiles,
        ));
        module
    }
}

fn normalized_domain(value: &str) -> String {
    value.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn common_prefix_similarity(left: &str, right: &str) -> f64 {
    let left = left.as_bytes();
    let right = right.as_bytes();
    let prefix = left
        .iter()
        .zip(right.iter())
        .take_while(|(a, b)| a == b)
        .count();
    let max_len = left.len().max(right.len());
    if max_len == 0 {
        1.0
    } else {
        prefix as f64 / max_len as f64
    }
}

fn edit_similarity(left: &[char], right: &[char], row: &mut Vec<usize>) -> f64 {
    let length = left.len().max(right.len());
    if length == 0 {
        return 1.0;
    }
    row.clear();
    row.extend(0..=right.len());
    for (i, a) in left.iter().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, b) in right.iter().enumerate() {
            let above = row[j + 1];
            row[j + 1] = if a == b {
                diagonal
            } else {
                1 + diagonal.min(above).min(row[j])
            };
            diagonal = above;
        }
    }
    1.0 - row[right.len()] as f64 / length as f64
}

fn is_known_enterprise_subdomain_token(token: &str) -> bool {
    let trimmed = token.trim_end_matches(|c: char| c.is_ascii_digit());
    let candidate = if trimmed.is_empty() { token } else { trimmed };
    matches!(
        candidate,
        "accountprotection"
            | "product"
            | "support"
            | "mail"
            | "smtp"
            | "mx"
            | "edm"
            | "notice"
            | "notify"
            | "bounce"
            | "mailing"
            | "service"
            | "services"
            | "rep"
            | "alert"
            | "alerts"
            | "billing"
            | "report"
            | "reports"
            | "security"
            | "info"
            | "news"
            | "newsletter"
            | "cloud"
            | "portal"
            | "relay"
            | "msg"
            | "sender"
            | "noreply"
            | "login"
            | "account"
            | "accounts"
            | "auth"
            | "sso"
            | "ebank"
            | "bank"
            | "life"
            | "message"
            | "partner"
            | "partners"
            | "developer"
            | "developers"
            | "docs"
            | "status"
            | "help"
            | "my"
            | "site"
            | "em"
            | "e"
            | "m"
            | "s"
            | "t"
            | "qb"
            | "tg"
            | "qy"
            | "wx"
            | "www"
            | "api"
            | "out"
            | "outbound"
            | "inbound"
            | "dm"
            | "cn"
            | "us"
            | "eu"
    )
}

fn suspicious_subdomain_score(label: &str, trusted: &[String]) -> Option<(f64, Vec<String>)> {
    let lower = label.to_ascii_lowercase();
    let trimmed_digits = lower.trim_end_matches(|c: char| c.is_ascii_digit());
    if lower.is_empty()
        || trusted.iter().any(|trusted| {
            trusted.eq_ignore_ascii_case(&lower)
                || (!trimmed_digits.is_empty() && trusted.eq_ignore_ascii_case(trimmed_digits))
        })
        || is_known_enterprise_subdomain_token(&lower)
        || crate::modules::identity_anomaly::is_human_readable_domain_label(&lower)
    {
        return None;
    }

    // Compound hyphenated labels built entirely from readable/enterprise tokens
    // (e.g. `product-support`, `no-reply`, `mail-out`, `dm-cn`) are benign.
    if lower.contains('-') {
        let parts: Vec<&str> = lower.split('-').filter(|p| !p.is_empty()).collect();
        if !parts.is_empty()
            && parts.iter().all(|part| {
                is_known_enterprise_subdomain_token(part)
                    || trusted.iter().any(|t| t.eq_ignore_ascii_case(part))
                    || crate::modules::identity_anomaly::is_human_readable_domain_label(part)
            })
        {
            return None;
        }
    }

    let mut score: f64 = 0.0;
    let mut evidence = vec!["unrecognized_subdomain_label".to_string()];
    if lower.len() >= 5 {
        score += 0.30;
    }
    let alphabetic = lower.chars().filter(|c| c.is_ascii_alphabetic()).count();
    let consonants = lower
        .chars()
        .filter(|c| c.is_ascii_alphabetic() && !"aeiou".contains(*c))
        .count();
    if alphabetic >= 4 && consonants as f64 / alphabetic as f64 >= 0.60 {
        score += 0.30;
        evidence.push("random_like_consonant_pattern".to_string());
    }
    if lower.chars().any(|c| c.is_ascii_digit()) {
        score += 0.15;
        evidence.push("unusual_numeric_subdomain".to_string());
    }
    if lower.contains('-') || lower.contains('_') {
        score += 0.10;
        evidence.push("compound_subdomain_label".to_string());
    }

    (score >= 0.55).then_some((score.min(1.0), evidence))
}

fn match_domain(
    domain: &str,
    targets: &DomainImpersonationTargets,
    registry: &ModuleDataRegistry,
) -> Option<SpoofMatch> {
    let domain = normalized_domain(domain);
    if targets.official_domains.contains(&domain) {
        return None;
    }
    let registered = organizational_domain_in(&domain, registry).unwrap_or_default();
    let registered_label = registered.split('.').next().unwrap_or_default();

    // If the sender's organizational domain is itself a configured official
    // brand anchor (e.g. `mail.alipay.com` under `alipay.com`, or
    // `service.pingan.com` under `pingan.com`), evaluate ONLY subdomain
    // anomalies against the matching official anchor(s) and return immediately.
    // Never fall through to sibling anchors (e.g. `alibaba.com` or `pingan.com.cn`)
    // where the clean official subdomain would falsely trigger lookalike matching.
    if targets.official_domains.contains(&registered) {
        return targets
            .profiles
            .iter()
            .filter_map(|profile| {
                let brand = profile.normalized_brand.as_str();
                profile.anchors.iter().find_map(|anchor| {
                    let prefix = domain
                        .strip_suffix(&anchor.domain)
                        .and_then(|s| s.strip_suffix('.'))?;
                    let labels = prefix.split('.').filter(|label| !label.is_empty());
                    let mut best: Option<(String, f64, Vec<String>)> = None;
                    for label in labels {
                        if let Some((score, mut evidence)) =
                            suspicious_subdomain_score(label, &profile.trusted_subdomain_labels)
                        {
                            evidence.push("official_brand_domain_anchor".to_string());
                            if best.as_ref().is_none_or(|(_, current, _)| score > *current) {
                                best = Some((label.to_string(), score, evidence));
                            }
                        }
                    }
                    let (label, score, evidence) = best?;
                    Some(SpoofMatch {
                        brand: profile.brand.clone(),
                        display_name: profile.display_name.clone(),
                        legitimate_domain: anchor.domain.clone(),
                        match_kind: "official_subdomain_anomaly",
                        suspicious_label: Some(label),
                        similarity: common_prefix_similarity(brand, registered_label),
                        evidence,
                        score: (0.52 + score * 0.25).min(0.80),
                    })
                })
            })
            .max_by(|left, right| left.score.total_cmp(&right.score));
    }

    let registered_chars: Vec<char> = registered_label.chars().collect();
    let mut row = Vec::new();
    targets
        .profiles
        .iter()
        .filter_map(|profile| {
            let brand = profile.normalized_brand.as_str();
            profile.anchors.iter().find_map(|anchor| {
                if let Some(prefix) = domain
                    .strip_suffix(&anchor.domain)
                    .and_then(|s| s.strip_suffix('.'))
                {
                    let labels = prefix.split('.').filter(|label| !label.is_empty());
                    let mut best: Option<(String, f64, Vec<String>)> = None;
                    for label in labels {
                        if let Some((score, mut evidence)) =
                            suspicious_subdomain_score(label, &profile.trusted_subdomain_labels)
                        {
                            evidence.push("official_brand_domain_anchor".to_string());
                            if best.as_ref().is_none_or(|(_, current, _)| score > *current) {
                                best = Some((label.to_string(), score, evidence));
                            }
                        }
                    }
                    let (label, score, evidence) = best?;
                    return Some(SpoofMatch {
                        brand: profile.brand.clone(),
                        display_name: profile.display_name.clone(),
                        legitimate_domain: anchor.domain.clone(),
                        match_kind: "official_subdomain_anomaly",
                        suspicious_label: Some(label),
                        similarity: common_prefix_similarity(brand, registered_label),
                        evidence,
                        score: (0.52 + score * 0.25).min(0.80),
                    });
                }

                if registered == anchor.domain || brand.len() < 5 || registered_label.len() < 5 {
                    return None;
                }
                // Only flag when the untrusted domain embeds the protected brand
                // token (e.g. `microsoft-login.example`), never the reverse where
                // a short unrelated domain happens to be a substring of a long brand.
                let brand_token_match = registered_label.contains(brand);
                if !brand_token_match && anchor.label_bytes < 5 {
                    return None;
                }
                let similarity = edit_similarity(&registered_chars, &anchor.label, &mut row);
                let similarity_match = anchor.label_bytes >= 5 && similarity >= 0.72;
                if brand_token_match || similarity_match {
                    let mut evidence = vec!["lookalike_registered_domain".to_string()];
                    if brand_token_match {
                        evidence.push("brand_token_in_untrusted_domain".to_string());
                    } else {
                        evidence.push("high_registered_label_similarity".to_string());
                    }
                    Some(SpoofMatch {
                        brand: profile.brand.clone(),
                        display_name: profile.display_name.clone(),
                        legitimate_domain: anchor.domain.clone(),
                        match_kind: "lookalike_registered_domain",
                        suspicious_label: None,
                        similarity,
                        evidence,
                        score: 0.64,
                    })
                } else {
                    None
                }
            })
        })
        .max_by(|left, right| left.score.total_cmp(&right.score))
}

#[async_trait]
impl SecurityModule for DomainImpersonationModule {
    fn metadata(&self) -> &ModuleMetadata {
        &self.meta
    }

    async fn analyze(&self, ctx: &SecurityContext) -> Result<ModuleResult, EngineError> {
        let start = Instant::now();
        let Some(sender_domain) = ctx
            .session
            .mail_from
            .as_deref()
            .and_then(extract_domain_from_email)
        else {
            return Ok(ModuleResult::not_applicable(
                MODULE_ID,
                &self.meta.name,
                self.meta.pillar,
                "No sender domain available for domain impersonation analysis",
                start.elapsed().as_millis() as u64,
            ));
        };

        let registry = module_data();
        let targets = &registry.impersonation_targets;
        #[cfg(test)]
        let targets = self.profiles.as_ref().unwrap_or(targets);
        let Some(found) = match_domain(&sender_domain, targets, &registry) else {
            let mut result = ModuleResult::safe_analyzed(
                MODULE_ID,
                &self.meta.name,
                self.meta.pillar,
                "Sender domain did not match a brand lookalike pattern",
                start.elapsed().as_millis() as u64,
            );
            result.details = serde_json::json!({
                "sender_domain": sender_domain,
                "match": null,
            });
            return Ok(result);
        };

        let profile_name = if found.display_name.is_empty() {
            found.brand.clone()
        } else {
            found.display_name.clone()
        };
        let match_description = format!(
            "Brand-domain impersonation: sender domain {} resembles {} via {} (anchor {}, similarity {:.0}%)",
            sender_domain,
            profile_name,
            found.match_kind,
            found.legitimate_domain,
            found.similarity * 100.0
        );
        Ok(ModuleResult {
            module_id: self.meta.id.clone(),
            module_name: self.meta.name.clone(),
            pillar: self.meta.pillar,
            threat_level: ThreatLevel::from_score(found.score),
            confidence: 0.86,
            categories: vec![RESULT_CATEGORY.to_string()],
            summary: match_description.clone(),
            evidence: vec![Evidence {
                description: match_description,
                location: Some("MAIL FROM domain".to_string()),
                snippet: Some(sender_domain.clone()),
            }],
            details: serde_json::json!({
                "score": found.score,
                "sender_domain": sender_domain,
                "brand": found.brand,
                "brand_display_name": profile_name,
                "matched_legitimate_domain": found.legitimate_domain,
                "match_kind": found.match_kind,
                "suspicious_subdomain_label": found.suspicious_label,
                "similarity": found.similarity,
                "evidence": found.evidence,
            }),
            duration_ms: start.elapsed().as_millis() as u64,
            analyzed_at: Utc::now(),
            bpa: None,
            engine_id: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use vigilyx_core::models::{EmailContent, EmailSession, Protocol};

    fn load_profiles() -> Vec<DomainImpersonationProfile> {
        module_data()
            .get_structured("domain_impersonation_targets_v1")
            .and_then(serde_json::Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| serde_json::from_value(item.clone()).ok())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn find_spoof(domain: &str, profiles: Vec<DomainImpersonationProfile>) -> Option<SpoofMatch> {
        let registry = module_data();
        match_domain(
            domain,
            &DomainImpersonationTargets::from_profiles(&registry, profiles),
            &registry,
        )
    }

    fn context(mail_from: &str) -> SecurityContext {
        let mut session = EmailSession::new(
            Protocol::Smtp,
            "10.0.0.10".to_string(),
            34567,
            "10.0.0.20".to_string(),
            25,
        );
        session.mail_from = Some(mail_from.to_string());
        session.content = EmailContent {
            headers: vec![],
            body_text: Some("Synthetic message".to_string()),
            body_html: None,
            attachments: vec![],
            links: vec![],
            raw_size: 32,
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
        SecurityContext::new(Arc::new(session))
    }

    fn test_profiles() -> Vec<DomainImpersonationProfile> {
        vec![DomainImpersonationProfile {
            brand: "example".to_string(),
            display_name: "Example Test Brand".to_string(),
            legitimate_domains: vec!["example.test".to_string()],
            trusted_subdomain_labels: vec!["mail".to_string(), "www".to_string()],
        }]
    }

    #[test]
    fn compiled_anchors_use_their_own_suffix_snapshot_and_keep_tie_order() {
        let seed = serde_json::json!({"lists": {
            "compound_tlds": {"items": ["office.invalid"]},
            "domain_impersonation_targets_v1": {"items": [
                {"brand": "Northwind", "legitimate_domains": ["northwind.office.invalid"]},
                {"brand": "Northwind", "display_name": "second", "legitimate_domains": ["NORTHWIND.OFFICE.INVALID."]}
            ]}
        }});
        let old =
            ModuleDataRegistry::from_seed_and_overrides(&seed.to_string(), &Default::default())
                .unwrap();
        let mut updated = old.clone();
        updated.replace_list_for_test("compound_tlds", vec![]);
        let result = match_domain("northwond.lab.invalid", &old.impersonation_targets, &old);
        assert!(result.is_none()); // lab.invalid is the organizational domain.
        let check = |registry: &ModuleDataRegistry| {
            match_domain(
                "northwond.invalid",
                &registry.impersonation_targets,
                registry,
            )
        };
        assert!(check(&updated).is_none());
        let found = check(&old).unwrap();
        assert_eq!(found.display_name, "second");
        assert_eq!(found.legitimate_domain, "northwind.office.invalid");
        assert_eq!(found.similarity, 1.0 - 1.0 / 9.0);
        assert_eq!(
            found.evidence,
            [
                "lookalike_registered_domain",
                "high_registered_label_similarity"
            ]
        );
    }

    #[test]
    fn random_subdomain_label_is_flagged() {
        let found = find_spoof("puimn.example.test", test_profiles())
            .expect("random subdomain under example.test must be detected");
        assert_eq!(found.brand, "example");
        assert_eq!(found.legitimate_domain, "example.test");
        assert_eq!(found.match_kind, "official_subdomain_anomaly");
        assert_eq!(found.suspicious_label.as_deref(), Some("puimn"));
        assert!(found.score >= 0.52);
    }

    #[test]
    fn exact_official_domain_is_not_flagged() {
        assert!(find_spoof("example.test", test_profiles()).is_none());
    }

    #[test]
    fn known_126_com_domain_is_not_flagged_as_126_net_lookalike() {
        let profiles = load_profiles();
        assert!(profiles.iter().any(|profile| {
            profile.brand == "126"
                && profile
                    .legitimate_domains
                    .iter()
                    .any(|domain| domain == "126.com")
        }));
        assert!(find_spoof("126.com", profiles).is_none());
    }

    #[test]
    fn official_foxmail_domain_is_not_flagged_by_generic_mail_anchor() {
        let profiles = load_profiles();
        assert!(find_spoof("foxmail.com", profiles).is_none());
    }

    #[test]
    fn generic_mail_substring_does_not_flag_unrelated_domain() {
        let profiles = vec![DomainImpersonationProfile {
            brand: "mail".to_string(),
            display_name: "Generic mail".to_string(),
            legitimate_domains: vec!["mail.corp".to_string()],
            trusted_subdomain_labels: vec![],
        }];
        assert!(find_spoof("foxmail.com", profiles).is_none());
    }

    #[test]
    fn generic_short_brand_typo_does_not_flag_unrelated_domain() {
        let profiles = vec![DomainImpersonationProfile {
            brand: "mail".to_string(),
            display_name: "Generic mail".to_string(),
            legitimate_domains: vec!["mail.ru".to_string()],
            trusted_subdomain_labels: vec![],
        }];
        assert!(find_spoof("maik.com", profiles).is_none());
    }

    #[test]
    fn short_unrelated_registered_label_does_not_match_long_brand() {
        let profiles = vec![DomainImpersonationProfile {
            brand: "google".to_string(),
            display_name: "Google".to_string(),
            legitimate_domains: vec!["google.com".to_string()],
            trusted_subdomain_labels: vec![],
        }];
        assert!(find_spoof("go.com", profiles).is_none());
    }

    #[test]
    fn domain_impersonation_regression_matrix_preserves_official_domains_and_typo_neighbors() {
        let profiles = load_profiles();
        for domain in [
            "126.com",
            "126.net",
            "FOXMAIL.COM.",
            "mail.ru",
            "mail.bg",
            "unrelated.invalid",
        ] {
            assert!(
                find_spoof(domain, profiles.clone()).is_none(),
                "official or unrelated domain was flagged: {domain}"
            );
        }

        let typo = find_spoof("cmbch1na.com", profiles)
            .expect("a one-character brand typo should remain detectable");
        assert_eq!(typo.match_kind, "lookalike_registered_domain");
        assert!(typo.similarity >= 0.72);
    }

    #[test]
    fn trusted_subdomain_labels_are_not_treated_as_impersonation() {
        let profiles = test_profiles();
        assert!(find_spoof("mail.example.test", profiles.clone()).is_none());
        assert!(find_spoof("www.example.test", profiles.clone()).is_none());
        assert!(find_spoof("service.example.test", profiles).is_none());
    }

    #[tokio::test]
    async fn module_exposes_brand_anchor_and_evidence() {
        let result = DomainImpersonationModule::with_profiles(test_profiles())
            .analyze(&context("wdcwlps@puimn.example.test"))
            .await
            .expect("analysis should succeed");
        assert_eq!(result.categories, vec![RESULT_CATEGORY]);
        assert_eq!(result.details["brand"], "example");
        assert_eq!(result.details["matched_legitimate_domain"], "example.test");
        assert!(result.details["similarity"].as_f64().unwrap_or_default() >= 0.0);
        assert!(result.details["evidence"].as_array().is_some());
    }

    #[test]
    fn test_clean_official_subdomain_does_not_fall_through_to_sibling_anchor() {
        let profiles = vec![DomainImpersonationProfile {
            brand: "acmebank".to_string(),
            display_name: "Acme Bank".to_string(),
            legitimate_domains: vec!["acmebank.example".to_string(), "acmebank.test".to_string()],
            trusted_subdomain_labels: vec!["service".to_string(), "mail".to_string()],
        }];
        assert!(
            find_spoof("service.acmebank.example", profiles.clone()).is_none(),
            "clean official subdomain must not match sibling anchor"
        );
        assert!(
            find_spoof("mail02.acmebank.example", profiles.clone()).is_none(),
            "numbered enterprise mail subdomain must not match sibling anchor"
        );
        assert!(
            find_spoof("product-support.acmebank.example", profiles.clone()).is_none(),
            "hyphenated enterprise subdomain must not match sibling anchor"
        );
        assert!(
            find_spoof("accountprotection.microsoft.com", load_profiles()).is_none(),
            "accountprotection.microsoft.com must not be flagged"
        );
        assert!(
            find_spoof("hotmail.com", load_profiles()).is_none(),
            "hotmail.com must not be flagged"
        );
        // True lookalike on an untrusted domain must still fire.
        let spoof = find_spoof("acmebank-login.invalid", profiles)
            .expect("lookalike domain embedding brand must still fire");
        assert_eq!(spoof.match_kind, "lookalike_registered_domain");
    }

    #[test]
    fn test_bundled_seed_contains_no_public_suffixes_or_code_identifiers() {
        let profiles = load_profiles();
        assert!(
            profiles.len() >= 75,
            "curated brand profiles must remain loaded"
        );
        let forbidden_public_suffixes = [
            "org.cn", "gov.cn", "edu.cn", "net.cn", "com.cn", "co.uk", "co.jp", "gov.uk",
        ];
        let forbidden_code_tlds = [
            "length",
            "chars",
            "extend",
            "split",
            "foreach",
            "set",
            "delete",
            "desk",
            "ok",
            "cleartimeout",
            "defaultdict",
            "throughput",
            "diagnostics",
        ];
        for profile in &profiles {
            for dom in &profile.legitimate_domains {
                let lower = dom.to_ascii_lowercase();
                assert!(
                    !forbidden_public_suffixes.contains(&lower.as_str()),
                    "seed must not contain public suffix {dom}"
                );
                let tld = lower.rsplit('.').next().unwrap_or("");
                assert!(
                    !forbidden_code_tlds.contains(&tld),
                    "seed must not contain code-scraped domain {dom}"
                );
            }
        }
    }
}
