//! Security engine shared type definitions

//! These types are defined in vigilyx-core to allow both vigilyx-db and
//! vigilyx-engine to use them without circular dependencies.

//! - Type
//! - (Engine,) vigilyx-engine

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub mod ds_learning;
pub mod ioc_shadow;
pub mod relational;
pub mod semantic;

pub use ds_learning::{
    DsCalibration, DsLearningDiagnostics, DsLearningEvidence, DsModelParameters, DsSourceParameters,
};

pub use semantic::{
    SemanticActionDestination, SemanticActorRole, SemanticClaim, SemanticCoverageStatus,
    SemanticLinkContentStatus, SemanticLinkExtractionSource, SemanticLinkObservation,
    SemanticLinkOwnershipStatus, SemanticLinkTransportStatus, SemanticMessageContext,
    SemanticPolarity, SemanticQuoteStatus, SemanticScenarioFinding, SemanticScenarioId,
    SemanticScenarioResolution, SemanticSourcePart, SemanticSpan, SemanticSpeechAct,
    SemanticTargetRole,
};

// Pillar - Securityanalyze

/// Security analysis pillar
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Pillar {
    Content,
    Attachment,
    Package,
    Link,
    Semantic,
}

/// Total number of pillars.
pub const PILLAR_COUNT: usize = 5;

/// All pillar variants in declaration order.
pub const ALL_PILLARS: [Pillar; PILLAR_COUNT] = [
    Pillar::Content,
    Pillar::Attachment,
    Pillar::Package,
    Pillar::Link,
    Pillar::Semantic,
];

impl Pillar {
    /// Convert to array index (0-4).
    #[inline(always)]
    pub const fn as_index(self) -> usize {
        self as usize
    }
}

impl std::fmt::Display for Pillar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Pillar::Content => write!(f, "content"),
            Pillar::Attachment => write!(f, "attachment"),
            Pillar::Package => write!(f, "package"),
            Pillar::Link => write!(f, "link"),
            Pillar::Semantic => write!(f, "semantic"),
        }
    }
}

// ============================================================================
// ThreatLevel - Threat level
// ============================================================================

/// Threat severity level
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThreatLevel {
    Safe,
    Low,
    Medium,
    High,
    Critical,
}

impl ThreatLevel {
    pub fn as_numeric(&self) -> f64 {
        match self {
            ThreatLevel::Safe => 0.0,
            ThreatLevel::Low => 0.25,
            ThreatLevel::Medium => 0.50,
            ThreatLevel::High => 0.75,
            ThreatLevel::Critical => 1.0,
        }
    }

    pub fn from_score(score: f64) -> Self {
        if score >= 0.85 {
            ThreatLevel::Critical
        } else if score >= 0.65 {
            ThreatLevel::High
        } else if score >= 0.40 {
            ThreatLevel::Medium
        } else if score >= 0.15 {
            ThreatLevel::Low
        } else {
            ThreatLevel::Safe
        }
    }
}

impl std::fmt::Display for ThreatLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ThreatLevel::Safe => write!(f, "safe"),
            ThreatLevel::Low => write!(f, "low"),
            ThreatLevel::Medium => write!(f, "medium"),
            ThreatLevel::High => write!(f, "high"),
            ThreatLevel::Critical => write!(f, "critical"),
        }
    }
}

// ============================================================================
// ThreatType - Primary malicious-email classification
// ============================================================================

/// Primary threat family for an email verdict.
///
/// Detection `categories` remain the detailed module evidence; this field is
/// the single operator-facing malicious classification.  The final verdict
/// may expose it only at Medium or above, so a Safe/Low observation cannot be
/// presented as an established phishing, BEC, malware, or enumeration
/// classification.
///
/// Spam, bulk mail, marketing, and nonsensical content are deliberately not
/// threat types.  They may remain raw detector categories, but do not receive
/// a malicious-email classification by themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatType {
    Phishing,
    BecFraud,
    MalwareDelivery,
    MailboxEnumeration,
    SocialEngineering,
    InjectionAbuse,
    MaliciousOther,
}

impl ThreatType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Phishing => "phishing",
            Self::BecFraud => "bec_fraud",
            Self::MalwareDelivery => "malware_delivery",
            Self::MailboxEnumeration => "mailbox_enumeration",
            Self::SocialEngineering => "social_engineering",
            Self::InjectionAbuse => "injection_abuse",
            Self::MaliciousOther => "malicious_other",
        }
    }
}

impl std::fmt::Display for ThreatType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Derive one primary threat type from normalized detector categories.
///
/// The function deliberately ignores anomaly/coverage-only categories such as
/// `random_domain` and `inspection_incomplete`, and it never maps spam-like
/// labels to a threat type.  The first matching family in this ordered list
/// wins, making the result stable when a message carries multiple findings.
pub fn classify_threat_type(categories: &[String]) -> Option<ThreatType> {
    const FAMILY_RULES: &[(ThreatType, &[&str])] = &[
        (
            ThreatType::MalwareDelivery,
            &[
                "malware",
                "virus_detected",
                "malware_hash",
                "sandbox_malicious",
                "sandbox_c2_detected",
                "verified_executable_payload",
                "verified_payload_anchor",
                "verified_yara_signature",
                "executable_disguise",
                "malicious_document",
                "webshell",
            ],
        ),
        (
            ThreatType::BecFraud,
            &[
                "bec",
                "payment_change",
                "wire_transfer",
                "invoice_fraud",
                "giftcard",
                "executive_impersonation",
                "ceo_impersonation",
            ],
        ),
        (
            ThreatType::MailboxEnumeration,
            &["mailbox_enumeration_probe"],
        ),
        (
            ThreatType::Phishing,
            &[
                "phishing",
                "phishing_subject",
                "nlp_phishing",
                "attachment_phishing",
                "credential_link_lure",
                "attachment_credential_form",
                "high_risk_credential_target",
                "targeted_credential_phishing",
                "account_security_phishing",
                "qr_targeted_phishing",
                "qr_targeted",
                "qr_lure",
                "device_code_phishing",
                "callback_phishing",
                "brand_impersonation",
                "brand_spoof_reply_to",
                "protected_domain_spoof",
                "envelope_spoofing",
                "display_name_spoof",
                "www_impersonation",
                "domain_impersonation",
                "domain_impersonation_brand_typosquatting",
                "gateway_unwrapped_risky_target",
                "double_encoded_payload",
                "url_typo",
                "aitm",
                "credential_theft",
            ],
        ),
        (
            ThreatType::SocialEngineering,
            &[
                "social_engineering",
                "social_engineering_lure",
                "nlp_scam",
                "rmm",
                "remote_management",
                "romance_scam",
                "investment_scam",
                "sexual_inducement",
                "sexual_extortion",
                "sextortion",
                "subsidy_fraud",
                "crypto_wallet",
                "urgency_financial_combo",
                "obfuscated_domain_lure",
                "extortion_threat",
                "extortion",
                "scam",
            ],
        ),
        (
            ThreatType::InjectionAbuse,
            &[
                "prompt_injection",
                "header_injection",
                "html_injection",
                "xss",
                "protocol_injection",
            ],
        ),
        (ThreatType::MaliciousOther, &["malicious", "other_threat"]),
    ];

    for (threat_type, needles) in FAMILY_RULES {
        if categories.iter().any(|category| {
            let normalized = category.to_ascii_lowercase();
            needles.iter().any(|needle| {
                normalized == *needle
                    || normalized
                        .strip_prefix(needle)
                        .is_some_and(|suffix| suffix.starts_with('_'))
            })
        }) {
            return Some(*threat_type);
        }
    }
    None
}

/// Derive the public malicious classification while enforcing the final
/// result contract: malicious families require an actionable Medium-or-higher
/// threat verdict. Category-only callers can still use [`classify_threat_type`]
/// while evidence is being normalized.
pub fn classify_verdict_threat_type(
    threat_level: ThreatLevel,
    categories: &[String],
) -> Option<ThreatType> {
    (threat_level >= ThreatLevel::Medium)
        .then(|| classify_threat_type(categories))
        .flatten()
}

// ============================================================================
// EmailClassification - non-exclusive operator classification axis
// ============================================================================

/// Operator-facing mail classification, kept separate from malicious threat
/// family and severity.  In particular, spam is a classification outcome and
/// is not a malicious threat type by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailClassification {
    Undetermined,
    Spam,
    Business,
    Transactional,
    Marketing,
    Scam,
    Phishing,
    Impersonation,
    SocialEngineering,
    Bec,
    Malware,
}

impl EmailClassification {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Undetermined => "undetermined",
            Self::Spam => "spam",
            Self::Business => "business",
            Self::Transactional => "transactional",
            Self::Marketing => "marketing",
            Self::Scam => "scam",
            Self::Phishing => "phishing",
            Self::Impersonation => "impersonation",
            Self::SocialEngineering => "social_engineering",
            Self::Bec => "bec",
            Self::Malware => "malware",
        }
    }
}

impl std::fmt::Display for EmailClassification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Derive the operator classification from detailed detector categories.
/// Classification is intentionally independent of the Medium/Low boundary:
/// a Low `spam` or `transactional` observation is still classified correctly,
/// while `ThreatType` remains restricted to actionable malicious families.
pub fn classify_email_classification(categories: &[String]) -> EmailClassification {
    const HAS: &[&str] = &[
        "malware",
        "virus_detected",
        "malware_hash",
        "sandbox_malicious",
        "sandbox_c2_detected",
        "verified_executable_payload",
        "verified_payload_anchor",
        "verified_yara_signature",
        "malicious_document",
        "dangerous_document_lure",
        "dangerous_container_lure",
        "clickfix_lure",
        "html_smuggling",
    ];
    if categories
        .iter()
        .any(|category| category_matches(category, HAS))
    {
        return EmailClassification::Malware;
    }

    if categories.iter().any(|category| {
        category_matches(
            category,
            &[
                "phishing",
                "phishing_subject",
                "nlp_phishing",
                "attachment_phishing",
                "credential_link_lure",
                "attachment_credential_form",
                "credential_exfiltration_form",
                "high_risk_credential_target",
                "targeted_credential_phishing",
                "account_security_phishing",
                "qr_targeted_phishing",
                "qr_targeted",
                "qr_lure",
                "device_code_phishing",
                "credential_theft",
                "qr_text_lure",
                "ics_url_credential_lure",
                "attachment_contact_redirect",
                "image_alt_phishing",
                "pii_collection_lure",
                "external_action_link_lure",
                "credential_exfiltration_lure",
                "base_href_action_lure",
                "targeted_recruitment_lure",
                "sandbox_url_malicious",
            ],
        )
    }) {
        return EmailClassification::Phishing;
    }

    if categories.iter().any(|category| {
        category_matches(
            category,
            &[
                "bec",
                "bec_no_ioc_social",
                "payment_change",
                "wire_transfer",
                "invoice_fraud",
                "giftcard",
                "executive_impersonation",
                "ceo_impersonation",
                "bec_external_compound",
            ],
        )
    }) {
        return EmailClassification::Bec;
    }

    if categories.iter().any(|category| {
        category_matches(
            category,
            &[
                "impersonation",
                "brand_impersonation",
                "brand_spoof_reply_to",
                "protected_domain_spoof",
                "display_name_spoof",
                "domain_impersonation",
                "domain_impersonation_brand_typosquatting",
                "envelope_spoofing",
            ],
        )
    }) {
        return EmailClassification::Impersonation;
    }

    if categories.iter().any(|category| {
        category_matches(
            category,
            &[
                "scam",
                "subsidy_fraud",
                "investment_scam",
                "romance_scam",
                "sextortion",
                "extortion",
                "crypto_wallet",
            ],
        )
    }) {
        return EmailClassification::Scam;
    }

    if categories.iter().any(|category| {
        category_matches(
            category,
            &[
                "social_engineering",
                "social_engineering_lure",
                "nlp_scam",
                "adult_content_lure",
                "obfuscated_domain_lure",
                "social_trust_lure",
            ],
        )
    }) {
        return EmailClassification::SocialEngineering;
    }

    if categories.iter().any(|category| {
        category_matches(
            category,
            &[
                "spam",
                "gateway_spam_classified",
                "nlp_spam",
                "nonsensical_spam",
                "invoice_spam",
                "spam_cannon",
            ],
        )
    }) {
        return EmailClassification::Spam;
    }

    if categories.iter().any(|category| {
        category_matches(
            category,
            &[
                "transactional_notice",
                "delivery_report",
                "password_reset_notice",
            ],
        )
    }) {
        return EmailClassification::Transactional;
    }

    if categories
        .iter()
        .any(|category| category_matches(category, &["marketing", "preference_link", "campaign"]))
    {
        return EmailClassification::Marketing;
    }

    if categories
        .iter()
        .any(|category| category_matches(category, &["business"]))
    {
        return EmailClassification::Business;
    }

    EmailClassification::Undetermined
}

fn category_matches(category: &str, needles: &[&str]) -> bool {
    let normalized = category.to_ascii_lowercase();
    needles.iter().any(|needle| {
        normalized == *needle
            || normalized
                .strip_prefix(needle)
                .is_some_and(|suffix| suffix.starts_with('_'))
    })
}

// BPA - Dempster-Shafer Basic Probability Assignment

/// BPA four-tuple: mass function over {Threat, Normal,, }.
///
/// Invariant: `b + d + u + epsilon 1.0` (within f64 tolerance).
/// - `b` (belief) = m({Threat}) - evidence for malicious
/// - `d` (disbelief) = m({Normal}) - evidence for benign
/// - `u` (uncertainty) = m() - uncommitted mass
/// - `epsilon` = m() - open-world leakage (TBM)
///
/// When `epsilon = 0.0` (default), this is equivalent to closed-world D-S.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[repr(C)]
pub struct Bpa {
    pub b: f64,
    pub d: f64,
    pub u: f64,
    /// Open-world leakage rate (TBM): m().
    /// Default 0.0 = closed-world (backward compatible).
    #[serde(default)]
    pub epsilon: f64,
}

impl Bpa {
    /// Create a closed-world BPA (epsilon = 0), normalizing to ensure sum = 1.0.
    #[inline]
    pub fn new(b: f64, d: f64, u: f64) -> Self {
        let b = b.max(0.0);
        let d = d.max(0.0);
        let u = u.max(0.0);
        let sum = b + d + u;
        if sum < 1e-15 {
            return Self::vacuous();
        }
        let inv = 1.0 / sum;
        Self {
            b: b * inv,
            d: d * inv,
            u: u * inv,
            epsilon: 0.0,
        }
    }

    /// Create a TBM open-world BPA with epsilon (m()).
    /// Normalizes so that b + d + u + epsilon = 1.0.
    #[inline]
    pub fn new_tbm(b: f64, d: f64, u: f64, epsilon: f64) -> Self {
        let b = b.max(0.0);
        let d = d.max(0.0);
        let u = u.max(0.0);
        let epsilon = epsilon.max(0.0);
        let sum = b + d + u + epsilon;
        if sum < 1e-15 {
            return Self::vacuous();
        }
        let inv = 1.0 / sum;
        Self {
            b: b * inv,
            d: d * inv,
            u: u * inv,
            epsilon: epsilon * inv,
        }
    }

    /// Vacuous BPA: total uncertainty, zero information.
    #[inline(always)]
    pub const fn vacuous() -> Self {
        Self {
            b: 0.0,
            d: 0.0,
            u: 1.0,
            epsilon: 0.0,
        }
    }

    /// Fully certain malicious.
    #[inline(always)]
    pub const fn certain_threat() -> Self {
        Self {
            b: 1.0,
            d: 0.0,
            u: 0.0,
            epsilon: 0.0,
        }
    }

    /// Fully certain benign.
    #[inline(always)]
    pub const fn certain_benign() -> Self {
        Self {
            b: 0.0,
            d: 1.0,
            u: 0.0,
            epsilon: 0.0,
        }
    }

    /// Weak safe signal for modules that analyzed content and found nothing.
    ///
    /// BPA = {b=0, d=0.15, u=0.85}: "I looked and found nothing bad, but I'm
    /// 85% uncertain." Crucially, this is **not** an absorbing element in
    /// Dempster combination - threat signals from other modules pass through
    /// because u> 0.
    #[inline(always)]
    pub const fn safe_analyzed() -> Self {
        Self {
            b: 0.0,
            d: 0.15,
            u: 0.85,
            epsilon: 0.0,
        }
    }

    /// Convert legacy (score, confidence) pair to BPA (closed-world).
    #[inline]
    pub fn from_score_confidence(score: f64, confidence: f64) -> Self {
        let s = score.clamp(0.0, 1.0);
        let c = confidence.clamp(0.0, 1.0);
        Self {
            b: s * c,
            d: (1.0 - s) * c,
            u: 1.0 - c,
            epsilon: 0.0,
        }
    }

    /// Risk score: `b + u` where controls uncertainty -> threat conversion.
    /// Note: contributes through the Novelty signal, not directly in risk.
    #[inline(always)]
    pub fn risk_score(self, eta: f64) -> f64 {
        self.b + eta * self.u
    }

    /// Pignistic probability (closed-world): `b + u/2`.
    #[inline(always)]
    pub fn pignistic_threat(self) -> f64 {
        self.b + self.u * 0.5
    }

    /// TBM Pignistic probability: `b/(1-) + u/(2 (1-))`.
    /// When -> 1.0, returns 0.5 as fallback.
    #[inline]
    pub fn pignistic_tbm(self) -> f64 {
        let denom = 1.0 - self.epsilon;
        if denom < 1e-12 {
            return 0.5;
        }
        self.b / denom + self.u / (2.0 * denom)
    }

    /// Check BPA validity (sum 1.0, non-negative components).
    #[inline]
    pub fn is_valid(self) -> bool {
        self.b >= 0.0
            && self.d >= 0.0
            && self.u >= 0.0
            && self.epsilon >= 0.0
            && (self.b + self.d + self.u + self.epsilon - 1.0).abs() < 1e-6
    }

    /// Whether this BPA carries no information (vacuous).
    #[inline(always)]
    pub fn is_vacuous(self) -> bool {
        self.u > 1.0 - 1e-9
    }

    /// Discount this BPA by factor `alpha` in the range `\[0, 1\]`.
    /// Moves committed mass (b, d) into uncertainty; preserves epsilon.
    #[inline]
    pub fn discount(self, alpha: f64) -> Self {
        let a = alpha.clamp(0.0, 1.0);
        let b = self.b * a;
        let d = self.d * a;
        Self {
            b,
            d,
            u: 1.0 - b - d - self.epsilon,
            epsilon: self.epsilon,
        }
    }
}

impl Default for Bpa {
    #[inline(always)]
    fn default() -> Self {
        Self::vacuous()
    }
}

// Dempster Combination Rule

/// Result of combining two BPAs via Dempster's rule.
#[derive(Debug, Clone, Copy)]
pub struct DempsterResult {
    pub combined: Bpa,
    pub conflict: f64,
}

/// Standard Dempster combination rule for two BPAs on = {Threat, Normal}.
/// This is the closed-world version: conflict is normalized away via 1/(1-K).
/// Ignores epsilon (treats input as closed-world even if epsilon> 0).
#[inline]
pub fn dempster_combine(m1: Bpa, m2: Bpa) -> DempsterResult {
    let k = m1.b * m2.d + m1.d * m2.b;

    if k >= 1.0 - 1e-12 {
        return DempsterResult {
            combined: Bpa::vacuous(),
            conflict: 1.0,
        };
    }

    let inv_k = 1.0 / (1.0 - k);
    let b = (m1.b * m2.b + m1.b * m2.u + m1.u * m2.b) * inv_k;
    let d = (m1.d * m2.d + m1.d * m2.u + m1.u * m2.d) * inv_k;
    let u = (m1.u * m2.u) * inv_k;

    DempsterResult {
        combined: Bpa {
            b,
            d,
            u,
            epsilon: 0.0,
        },
        conflict: k,
    }
}

/// Combine N BPAs sequentially via Dempster's rule.
#[inline]
pub fn dempster_combine_n(bpas: &[Bpa]) -> DempsterResult {
    match bpas.len() {
        0 => DempsterResult {
            combined: Bpa::vacuous(),
            conflict: 0.0,
        },
        1 => DempsterResult {
            combined: bpas[0],
            conflict: 0.0,
        },
        _ => {
            let mut acc = bpas[0];
            let mut total_k = 0.0_f64;
            for &bpa in &bpas[1..] {
                let r = dempster_combine(acc, bpa);
                total_k = 1.0 - (1.0 - total_k) * (1.0 - r.conflict);
                acc = r.combined;
            }
            DempsterResult {
                combined: acc,
                conflict: total_k,
            }
        }
    }
}

// Evidence -

/// Evidence supporting a finding
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
}

// ModuleResult - Moduledetect

/// Result from a single security module
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleResult {
    pub module_id: String,
    pub module_name: String,
    pub pillar: Pillar,
    pub threat_level: ThreatLevel,
    pub confidence: f64,
    pub categories: Vec<String>,
    pub summary: String,
    pub evidence: Vec<Evidence>,
    pub details: serde_json::Value,
    pub duration_ms: u64,
    pub analyzed_at: DateTime<Utc>,
    /// D-S BPA triple. `None` for legacy modules (auto-converted in fusion layer).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bpa: Option<Bpa>,
    /// Parent engine ID (A-H). `None` for legacy modules (auto-mapped via engine_map).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine_id: Option<String>,
}

impl ModuleResult {
    /// Create a safe result for a module that actually analyzed content and
    /// found nothing suspicious.
    ///
    /// Produces `Bpa::safe_analyzed()` = {b=0, d=0.15, u=0.85}.
    /// This is NOT an absorbing element in Dempster combination.
    pub fn safe_analyzed(
        module_id: &str,
        module_name: &str,
        pillar: Pillar,
        summary: &str,
        duration_ms: u64,
    ) -> Self {
        Self {
            module_id: module_id.to_string(),
            module_name: module_name.to_string(),
            pillar,
            threat_level: ThreatLevel::Safe,
            confidence: 0.85,
            categories: vec![],
            summary: summary.to_string(),
            evidence: vec![],
            details: serde_json::Value::Null,
            duration_ms,
            analyzed_at: Utc::now(),
            bpa: Some(Bpa::safe_analyzed()),
            engine_id: None,
        }
    }

    /// Create a safe result for a module that had nothing to analyze
    /// (e.g., no attachments for attach_scan, no links for link_scan).
    ///
    /// Produces `Bpa::vacuous()` = {b=0, d=0, u=1.0} - the identity element
    /// in Dempster combination, contributing zero information to the fusion.
    pub fn not_applicable(
        module_id: &str,
        module_name: &str,
        pillar: Pillar,
        summary: &str,
        duration_ms: u64,
    ) -> Self {
        Self {
            module_id: module_id.to_string(),
            module_name: module_name.to_string(),
            pillar,
            threat_level: ThreatLevel::Safe,
            confidence: 0.0,
            categories: vec![],
            summary: summary.to_string(),
            evidence: vec![],
            details: serde_json::Value::Null,
            duration_ms,
            analyzed_at: Utc::now(),
            bpa: Some(Bpa::vacuous()),
            engine_id: None,
        }
    }

    /// Remove a safe module's false certainty when the message had an
    /// inspection-coverage gap. Threat-bearing results keep their evidence;
    /// safe results become vacuous so they cannot dilute an independent threat
    /// signal during fusion.
    pub fn mark_inspection_incomplete(&mut self, reason: &str) {
        if !self
            .categories
            .iter()
            .any(|category| category == "inspection_coverage_incomplete")
        {
            self.categories
                .push("inspection_coverage_incomplete".to_string());
        }
        if self.threat_level == ThreatLevel::Safe {
            self.confidence = self.confidence.min(0.50);
            self.bpa = Some(Bpa::vacuous());
            self.summary =
                format!("Inspection incomplete ({reason}); module result is not a safety claim");
        } else {
            self.summary = format!(
                "Inspection incomplete ({reason}); threat evidence retained. {}",
                self.summary
            );
        }
    }

    /// Create a safe (no threat) result.
    #[deprecated(note = "use safe_analyzed() or not_applicable() instead")]
    pub fn safe(
        module_id: &str,
        module_name: &str,
        pillar: Pillar,
        summary: &str,
        duration_ms: u64,
    ) -> Self {
        Self {
            module_id: module_id.to_string(),
            module_name: module_name.to_string(),
            pillar,
            threat_level: ThreatLevel::Safe,
            confidence: 1.0,
            categories: vec![],
            summary: summary.to_string(),
            evidence: vec![],
            details: serde_json::Value::Null,
            duration_ms,
            analyzed_at: Utc::now(),
            bpa: None,
            engine_id: None,
        }
    }

    /// Extract continuous raw score from details.score or fallback to threat_level numeric.
    #[inline]
    pub fn raw_score(&self) -> f64 {
        self.details
            .get("score")
            .and_then(|v| v.as_f64())
            .unwrap_or_else(|| self.threat_level.as_numeric())
    }

    /// Get or compute BPA triple. If `bpa` is None, auto-converts from (score, confidence).
    #[inline]
    pub fn effective_bpa(&self) -> Bpa {
        self.bpa
            .unwrap_or_else(|| Bpa::from_score_confidence(self.raw_score(), self.confidence))
    }
}

// SecurityVerdict - Security

/// Strategy-specific diagnostic BPA summary for the verdict output.
///
/// Depending on the aggregation strategy, `engine_id` can identify a legacy
/// A-H engine or a default-path evidence cluster. These summaries are not
/// necessarily the individual evidence units consumed by fusion.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineBpaDetail {
    pub engine_id: String,
    pub engine_name: String,
    pub bpa: Bpa,
    pub modules: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_factors: Vec<String>,
}

/// Post-fusion safety circuit breaker activation record.
///
/// Records a post-fusion risk floor activation. The triggering ID and score
/// semantics depend on the selected aggregation strategy: legacy Murphy stores
/// a module and BPA belief, while clustered_ds_v2 stores an eligible source's
/// evidence cluster and normalized source score.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CircuitBreakerInfo {
    /// The module or evidence-cluster label that triggered the breaker.
    pub trigger_module_id: String,
    /// The triggering module belief or normalized source score.
    pub trigger_belief: f64,
    /// The computed floor value: `trigger_belief * alert_floor_factor`.
    pub floor_value: f64,
    /// The original `risk_single` before floor application.
    pub original_risk: f64,
}

/// Multi-signal convergence breaker activation record.
///
/// Records a qualified clustered_ds_v2 convergence floor. The serialized
/// compatibility fields retain their historical modules_* names:
/// modules_flagged counts distinct runtime causal keys, while flagged_modules
/// contains the participating evidence-cluster labels. Qualification also
/// requires at least two distinct clusters and an eligible native source.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConvergenceBreakerInfo {
    /// Number of distinct runtime causal keys (serialized under a legacy name).
    pub modules_flagged: u32,
    /// The applied floor value.
    pub floor_value: f64,
    /// The original `risk_single` before floor application.
    pub original_risk: f64,
    /// Evidence-cluster labels (serialized under a legacy name).
    pub flagged_modules: Vec<String>,
}

/// Epistemic interpretation independent of policy risk and threat severity.
///
/// Unknown evidence and positively supported normal evidence remain distinct,
/// including when an explicit review policy raises the final risk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EpistemicState {
    Unknown,
    ThreatSupported,
    NormalSupported,
    Conflicted,
}

/// One declarative risk interval activated by a versioned fusion model.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RiskConstraintTrace {
    pub id: String,
    pub lower: f64,
    pub upper: f64,
    /// Stable causal evidence keys that satisfied the guard.
    pub basis: Vec<String>,
}

/// Diagnostics for an impossible intersection of active risk intervals.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RiskConstraintConflict {
    pub effective_lower: f64,
    pub effective_upper: f64,
    pub constraint_ids: Vec<String>,
}

/// Evidence and constraints from a versioned fusion model.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FusionModelResult {
    pub model: String,
    pub model_version: u32,
    pub fused_bpa: Bpa,
    pub k_conflict: f64,
    pub risk_base: f64,
    pub risk_constrained: f64,
    pub epistemic_state: EpistemicState,
    pub source_details: Vec<EngineBpaDetail>,
    pub active_constraints: Vec<RiskConstraintTrace>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constraint_conflict: Option<RiskConstraintConflict>,
    pub artifact_count: u32,
    pub fallback_artifact_count: u32,
    /// Exact admitted inputs before learned mapping, deduplication and policy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub learning_evidence: Vec<DsLearningEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learning_model: Option<DsLearningDiagnostics>,
    /// Exact retained input bytes used at analysis time, never reconstructed later.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_content_sha256: Option<String>,
}

/// Historical shadow records retain the same wire format.
pub type ShadowFusionResult = FusionModelResult;

/// Full D-S fusion diagnostics attached to the verdict.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FusionDetails {
    pub fused_bpa: Bpa,
    pub k_conflict: f64,
    pub risk_single: f64,
    pub eta: f64,
    /// Strategy-specific diagnostics; clustered_ds_v2 entries describe the
    /// cluster BPA values combined once after causal-artifact deduplication.
    pub engine_details: Vec<EngineBpaDetail>,
    pub credibility_weights: HashMap<String, f64>,
    /// v5.0 TBM: Novelty = 1 - (1-). None for closed-world paths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub novelty: Option<f64>,
    /// v5.0 TBM: Cross-layer conflict between tech and blind-spot layers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k_cross: Option<f64>,
    /// v5.0 TBM: Pignistic probability BetP(Threat).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub betp: Option<f64>,
    /// Fusion method used: "clustered_ds_v2" | "tbm_v5" | "noisy_or" | "weighted_max".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fusion_method: Option<String>,
    /// Post-fusion safety circuit breaker: activated when D-S fusion suppresses
    /// a strong minority signal. None = no activation needed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub circuit_breaker: Option<CircuitBreakerInfo>,
    /// Multi-signal convergence breaker: activated when 3+ modules flag threats
    /// but D-S fusion dilutes them all. None = no activation needed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub convergence_breaker: Option<ConvergenceBreakerInfo>,
    /// Experimental models evaluated from the same immutable module results.
    /// These values never participate in the authoritative verdict.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shadow_results: Vec<ShadowFusionResult>,
    /// Model whose constrained risk supplies the authoritative verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_result: Option<FusionModelResult>,
    /// Non-additive relational V2 assessment. This is shadow-only: it never
    /// changes the authoritative threat, classification, or disposition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relational_shadow: Option<relational::RelationalAssessment>,
}

/// Inspection coverage is independent of malicious belief and delivery policy.
/// Unknown preserves the meaning of verdicts written before this field existed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InspectionCoverage {
    #[default]
    Unknown,
    Complete,
    Limited,
}

impl InspectionCoverage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Complete => "complete",
            Self::Limited => "limited",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "complete" => Self::Complete,
            "limited" => Self::Limited,
            _ => Self::Unknown,
        }
    }
}

/// Aggregated security verdict for an email session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityVerdict {
    #[serde(default)]
    pub inspection_coverage: InspectionCoverage,
    #[serde(default)]
    pub coverage_reasons: Vec<String>,
    pub id: Uuid,
    pub session_id: Uuid,
    pub threat_level: ThreatLevel,
    /// Primary malicious-email family. None means no actionable threat family
    /// was established; malicious families require Medium-or-higher severity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threat_type: Option<ThreatType>,
    /// Separate business/mail classification. This must not be inferred from
    /// `threat_type`: spam and transactional notices are not malicious types.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<EmailClassification>,
    pub confidence: f64,
    pub categories: Vec<String>,
    pub summary: String,
    pub pillar_scores: HashMap<String, f64>,
    pub modules_run: u32,
    pub modules_flagged: u32,
    pub total_duration_ms: u64,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fusion_details: Option<FusionDetails>,
}

impl SecurityVerdict {
    /// Legacy category markers remain readable during rolling upgrades.
    pub fn has_incomplete_inspection(&self) -> bool {
        self.inspection_coverage == InspectionCoverage::Limited
            || self.categories.iter().any(|category| {
                matches!(
                    category.as_str(),
                    "inspection_incomplete"
                        | "inspection_coverage_incomplete"
                        | "inspection_execution_incomplete"
                        | "inspection_quarantine_required"
                )
            })
    }
}

// AlertLevel / AlertRecord - Alert Level record

/// P0-P3 alert severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AlertLevel {
    P3 = 3,
    P2 = 2,
    P1 = 1,
    P0 = 0,
}

impl AlertLevel {
    #[inline]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::P0 => "P0",
            Self::P1 => "P1",
            Self::P2 => "P2",
            Self::P3 => "P3",
        }
    }

    #[inline]
    pub fn parse(s: &str) -> Self {
        match s {
            "P0" => Self::P0,
            "P1" => Self::P1,
            "P2" => Self::P2,
            _ => Self::P3,
        }
    }
}

/// Persistent alert record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRecord {
    pub id: Uuid,
    pub verdict_id: Uuid,
    pub session_id: Uuid,
    pub alert_level: AlertLevel,
    pub expected_loss: f64,
    pub return_period: f64,
    pub cvar: f64,
    pub risk_final: f64,
    pub k_conflict: f64,
    pub cusum_alarm: bool,
    pub rationale: String,
    pub acknowledged: bool,
    pub acknowledged_by: Option<String>,
    pub acknowledged_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

// ============================================================================
// Temporal state types - CUSUM / EWMA / EntityRisk
// ============================================================================

/// CUSUM change-point detection state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CusumState {
    pub entity_key: String,
    pub s_pos: f64,
    pub s_neg: f64,
    pub mu_0: f64,
    pub sample_count: u64,
    pub alarm_active: bool,
    pub running_sum: f64,
    pub running_sq_sum: f64,
}

impl CusumState {
    /// Create a new CUSUM tracker for an entity.
    #[inline]
    pub fn new(entity_key: String) -> Self {
        Self {
            entity_key,
            s_pos: 0.0,
            s_neg: 0.0,
            mu_0: 0.0,
            sample_count: 0,
            alarm_active: false,
            running_sum: 0.0,
            running_sq_sum: 0.0,
        }
    }

    /// Reset CUSUM statistics (e.g., after acknowledged alarm).
    pub fn reset(&mut self) {
        self.s_pos = 0.0;
        self.s_neg = 0.0;
        self.alarm_active = false;
    }
}

/// Dual EWMA drift detection state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DualEwmaState {
    pub entity_key: String,
    pub fast_value: f64,
    pub slow_value: f64,
    pub initialized: bool,
    pub observation_count: u64,
}

impl DualEwmaState {
    /// Create a new dual EWMA tracker.
    #[inline]
    pub fn new(entity_key: String) -> Self {
        Self {
            entity_key,
            fast_value: 0.0,
            slow_value: 0.0,
            initialized: false,
            observation_count: 0,
        }
    }
}

/// Entity risk accumulation state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntityRiskState {
    pub entity_key: String,
    pub risk_value: f64,
    pub alpha: f64,
    pub email_count: u64,
}

impl EntityRiskState {
    /// Create a new entity risk tracker.
    #[inline]
    pub fn new(entity_key: String, alpha: f64) -> Self {
        Self {
            entity_key,
            risk_value: 0.0,
            alpha: alpha.clamp(0.0, 1.0),
            email_count: 0,
        }
    }

    /// Create with default alpha (0.92).
    #[inline]
    pub fn with_defaults(entity_key: String) -> Self {
        Self::new(entity_key, 0.92)
    }
}

// ============================================================================
// SecurityStats - SecurityStatistics
// ============================================================================

/// A pass-through/blocked comparison for one automatically discovered
/// delivery node in the passive SMTP mirror path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliveryNodeComparisonStats {
    /// Stable display index for the discovered node list.  The actual node
    /// identity is carried in `server_ips`; this must not be interpreted as a
    /// hop number because capture can begin after an upstream gateway.
    pub node_index: u32,
    /// Destination IPs observed at this node across retained delivery history.  The
    /// mirror has no trustworthy vendor name in the packet stream, so IPs are
    /// retained as the auditable identity instead of guessing a product name.
    #[serde(default)]
    pub server_ips: Vec<String>,
    /// Settled messages entering this node with a usable Vigilyx verdict and
    /// a classified action: an observed downstream hop, a post-message SMTP
    /// security-policy rejection, or path termination when terminal policy is
    /// configured. Without terminal policy, a missing next hop is excluded.
    pub comparable_total: u64,
    /// Messages classified as blocked by the node policy: either a completed
    /// DATA/BDAT transaction rejected by SMTP 550-554 with an RFC 3463 5.7.x
    /// status, or a settled non-terminal node with no observed next hop when
    /// terminal-mail-server policy is configured. The detail API distinguishes
    /// these as `explicit_rejection` and `path_termination`.
    pub vendor_blocked_total: u64,
    /// Messages for which a downstream hop was observed. This means the node
    /// continued the message, not that a vendor verdict API was consulted.
    pub vendor_passed_total: u64,
    /// Messages whose observed next hop is a configured terminal mail server.
    /// This is confirmed terminal delivery, not merely an intermediate
    /// forwarding observation.
    #[serde(default)]
    pub terminal_delivered_total: u64,
    /// Messages with neither a configured terminal policy nor explicit
    /// rejection nor an observed downstream hop after settlement. These remain
    /// an observation gap and are excluded from the comparison denominator.
    #[serde(default)]
    pub vendor_unconfirmed_total: u64,
    /// Messages this node observed for which Vigilyx classified the first hop
    /// as Low or higher, regardless of whether the vendor action is known.
    #[serde(default)]
    pub vigilyx_risky_total: u64,
    /// Node was classified as blocked (explicit rejection or path termination)
    /// and Vigilyx classified the message as Low or higher.
    pub both_threat_total: u64,
    /// Node continued the message and Vigilyx classified it as Low or higher.
    pub vigilyx_only_threat_total: u64,
    /// Node was classified as blocked (explicit rejection or path termination)
    /// and Vigilyx classified the message as Safe.
    pub vendor_only_threat_total: u64,
    /// `both_threat_total / vendor_blocked_total`.
    pub both_threat_rate: f64,
    /// `vigilyx_only_threat_total / vendor_passed_total`.
    pub vigilyx_only_threat_rate: f64,
    /// `vendor_only_threat_total / vendor_blocked_total`.
    pub vendor_only_threat_rate: f64,
    /// Unconfirmed action divided by all settled observations for this node.
    #[serde(default)]
    pub vendor_unconfirmed_rate: f64,
}

/// One mail/hop behind a clickable delivery-risk counter. The item contains
/// only list metadata; message bodies and attachment payloads are never part
/// of this response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliveryRiskDetailItem {
    pub chain_id: String,
    pub session_id: String,
    pub hop_index: u32,
    pub server_ip: String,
    pub observed_at: String,
    pub threat_level: Option<String>,
    pub action_evidence: String,
    pub message_id: Option<String>,
    pub mail_from: Option<String>,
    #[serde(default)]
    pub rcpt_to: Vec<String>,
    pub subject: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityStats {
    /// Historical total: one current verdict per qualifying email session.
    pub total_scanned: u64,
    /// Historical distribution, keyed by `safe` / `low` / `medium` / `high` / `critical`.
    pub level_counts: HashMap<String, u64>,
    /// High + critical qualifying email verdicts produced in the most recent 24 hours.
    pub high_threats_24h: u64,
    /// Current IOC library inventory. This is deliberately not an IOC-hit count.
    pub ioc_count: u64,
    /// Distribution for the most recent 24-hour window. Optional for wire compatibility
    /// with older API instances during a rolling deployment.
    #[serde(default)]
    pub level_counts_24h: HashMap<String, u64>,
    #[serde(default)]
    pub analyzed_24h: u64,
    #[serde(default)]
    pub analyzed_previous_24h: u64,
    #[serde(default)]
    pub high_threats_previous_24h: u64,
    /// Alert records created in the most recent 24 hours; acknowledgement state is not
    /// part of this metric.
    #[serde(default)]
    pub alerts_24h: u64,
    /// Messages persisted in the MTA quarantine in the most recent 24 hours. Mirror
    /// mode naturally reports zero because it cannot intercept mail.
    #[serde(default)]
    pub quarantined_24h: u64,
    /// All retained inbound chains correlated with a stable Message-ID/content key.
    #[serde(default)]
    pub first_hop_emails_total: u64,
    /// All retained first-hop Low/Medium/High/Critical message chains.
    #[serde(default)]
    pub first_hop_dangerous_total: u64,
    /// All retained downstream hops that reused the first-hop verdict.
    #[serde(default)]
    pub downstream_reused_hops_total: u64,
    /// Distinct dangerous chains that were observed again downstream.
    #[serde(default)]
    pub dangerous_forwarded_total: u64,
    /// Dangerous downstream chains divided by first-hop dangerous chains.
    #[serde(default)]
    pub dangerous_forwarded_rate: f64,
    /// Automatically discovered security-node comparisons across all retained
    /// history. Empty means no settled, comparable delivery nodes.
    #[serde(default)]
    pub delivery_node_comparisons: Vec<DeliveryNodeComparisonStats>,
    /// Terminal mail-server IPs taken from the capture inbound-destination
    /// configuration. They are shown as delivery endpoints, never vendors.
    #[serde(default)]
    pub terminal_mail_servers: Vec<String>,
    /// PostgreSQL transaction time bounding the complete historical delivery
    /// snapshot. Detail requests use the same upper bound without a start date.
    #[serde(default)]
    pub delivery_stats_as_of: String,
    /// Required payload marker so old 24-hour cache entries are rejected.
    pub delivery_stats_scope: String,
}

// ============================================================================
// IocEntry - IOC items
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IocEntry {
    pub id: Uuid,
    pub indicator: String,
    pub ioc_type: String,
    pub source: String,
    pub verdict: String,
    pub confidence: f64,
    /// AttackType: phishing, spoofing, malware, bec, spam, unknown
    #[serde(default)]
    pub attack_type: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub hit_count: u64,
    pub context: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl IocEntry {
    /// FromSecurity Create IOC
    pub fn auto_from_indicator(
        indicator: String,
        ioc_type: String,
        confidence: f64,
        context: String,
    ) -> Self {
        Self::auto_from_indicator_with_attack(
            indicator,
            ioc_type,
            confidence,
            context,
            String::new(),
        )
    }

    /// FromSecurity Create IOC (AttackType)
    pub fn auto_from_indicator_with_attack(
        indicator: String,
        ioc_type: String,
        confidence: f64,
        context: String,
        attack_type: String,
    ) -> Self {
        Self::auto_from_indicator_full(
            indicator,
            ioc_type,
            confidence,
            context,
            attack_type,
            "malicious".to_string(),
        )
    }

    /// FromSecurity Create IOC (AttackType + verdict)
    pub fn auto_from_indicator_full(
        indicator: String,
        ioc_type: String,
        confidence: f64,
        context: String,
        attack_type: String,
        verdict: String,
    ) -> Self {
        let now = Utc::now();
        let expires = now + chrono::Duration::days(30);
        Self {
            id: Uuid::new_v4(),
            indicator,
            ioc_type,
            source: "auto".to_string(),
            verdict,
            confidence,
            attack_type,
            first_seen: now,
            last_seen: now,
            hit_count: 1,
            context: Some(context),
            expires_at: Some(expires),
            created_at: now,
            updated_at: now,
        }
    }

    /// Create a short-lived suspicious reference from a low-to-high verdict.
    ///
    /// This is deliberately distinct from the Critical-only automatic IOC
    /// path: a reference can inform the next message, but must not be treated
    /// as a confirmed malicious IOC or an allowlist entry.
    pub fn auto_reference_from_indicator(
        indicator: String,
        ioc_type: String,
        confidence: f64,
        context: String,
        attack_type: String,
    ) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            indicator,
            ioc_type,
            source: "auto_reference".to_string(),
            verdict: "suspicious".to_string(),
            confidence,
            attack_type,
            first_seen: now,
            last_seen: now,
            hit_count: 1,
            context: Some(context),
            expires_at: Some(now + chrono::Duration::hours(24)),
            created_at: now,
            updated_at: now,
        }
    }
}

// ============================================================================
// WhitelistEntry - items
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhitelistEntry {
    pub id: Uuid,
    pub entry_type: String,
    pub value: String,
    pub description: Option<String>,
    pub created_at: DateTime<Utc>,
    pub created_by: String,
}

// ============================================================================
// TrainingSample - NLP (5Classification)
// ============================================================================

/// 5Classification
pub const TRAINING_NUM_LABELS: usize = 5;

/// 5Classification :
pub const LABEL_LEGITIMATE: i32 = 0;
/// 5Classification : Phishing
pub const LABEL_PHISHING: i32 = 1;
/// 5Classification :
pub const LABEL_SPOOFING: i32 = 2;
/// 5Classification :
pub const LABEL_SOCIAL_ENGINEERING: i32 = 3;
/// 5Classification : threat
pub const LABEL_OTHER_THREAT: i32 = 4;

/// name
pub const LABEL_NAMES: [&str; TRAINING_NUM_LABELS] = [
    "legitimate",
    "phishing",
    "spoofing",
    "social_engineering",
    "other_threat",
];

/// Type
pub fn feedback_type_to_label(feedback_type: &str) -> Option<(i32, &'static str)> {
    match feedback_type {
        "legitimate" => Some((LABEL_LEGITIMATE, "legitimate")),
        "phishing" => Some((LABEL_PHISHING, "phishing")),
        "spoofing" => Some((LABEL_SPOOFING, "spoofing")),
        "social_engineering" => Some((LABEL_SOCIAL_ENGINEERING, "social_engineering")),
        "other_threat" => Some((LABEL_OTHER_THREAT, "other_threat")),
        _ => None,
    }
}

/// NLP Model fine-tuning
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrainingSample {
    pub id: Uuid,
    pub session_id: Uuid,
    /// 5Classification (0-4)
    pub label: i32,
    /// : legitimate / phishing / spoofing / social_engineering / other_threat
    pub label_name: String,
    pub subject: Option<String>,
    pub body_text: Option<String>,
    pub body_html: Option<String>,
    pub mail_from: Option<String>,
    pub rcpt_to: Vec<String>,
    pub analyst_comment: Option<String>,
    pub original_threat_level: String,
    pub verdict_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    /// Provenance of the label: analyst feedback or an existing engine verdict.
    /// Empty values remain valid when deserializing exports from older releases.
    #[serde(default)]
    pub label_source: String,
    /// Original engine threat family when the label was derived automatically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_threat_type: Option<String>,
}

// FeedbackEntry - items

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedbackEntry {
    pub id: Uuid,
    pub session_id: Uuid,
    pub verdict_id: Option<Uuid>,
    /// Platform username that submitted the feedback. Used for audit,
    /// per-user throttling, and idempotency enforcement.
    pub submitted_by: String,
    pub feedback_type: String,
    pub module_id: Option<String>,
    pub original_threat_level: String,
    pub user_comment: Option<String>,
    pub status: String,
    pub created_at: DateTime<Utc>,
    /// Explicit analyst severity, independent of the classification label.
    /// Legacy feedback intentionally has no inferred severity.
    #[serde(default)]
    pub corrected_threat_level: Option<String>,
    /// Immutable, content-free evidence captured for this exact verdict.
    #[serde(default)]
    pub evidence_snapshot: serde_json::Value,
    #[serde(default)]
    pub snapshot_sha256: Option<String>,
    #[serde(default)]
    pub learning_status: String,
    #[serde(default)]
    pub learning_reason: Option<String>,
}

// FeedbackStat - Statistics

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedbackStat {
    pub module_id: String,
    pub total_feedback: u64,
    pub false_positives: u64,
}

// Tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bpa_normalization() {
        let bpa = Bpa::new(2.0, 3.0, 5.0);
        assert!((bpa.b - 0.2).abs() < 1e-10);
        assert!((bpa.d - 0.3).abs() < 1e-10);
        assert!((bpa.u - 0.5).abs() < 1e-10);
        assert!(bpa.is_valid());
    }

    #[test]
    fn test_bpa_zero_input() {
        let bpa = Bpa::new(0.0, 0.0, 0.0);
        assert!(bpa.is_vacuous());
    }

    #[test]
    fn test_from_score_confidence() {
        let bpa = Bpa::from_score_confidence(0.8, 1.0);
        assert!((bpa.b - 0.8).abs() < 1e-10);
        assert!((bpa.d - 0.2).abs() < 1e-10);
        assert!((bpa.u).abs() < 1e-10);
    }

    #[test]
    fn test_dempster_combine_vacuous() {
        let m1 = Bpa {
            b: 0.6,
            d: 0.3,
            u: 0.1,
            epsilon: 0.0,
        };
        let r = dempster_combine(m1, Bpa::vacuous());
        assert!((r.combined.b - m1.b).abs() < 1e-10);
        assert!((r.combined.d - m1.d).abs() < 1e-10);
    }

    #[test]
    fn test_threat_level_ordering() {
        assert!(ThreatLevel::Safe < ThreatLevel::Low);
        assert!(ThreatLevel::Low < ThreatLevel::Medium);
        assert!(ThreatLevel::Medium < ThreatLevel::High);
        assert!(ThreatLevel::High < ThreatLevel::Critical);
    }

    #[test]
    fn threat_type_classification_is_separate_from_risk_categories() {
        let phishing = vec![
            "credential_link_lure".to_string(),
            "random_domain".to_string(),
        ];
        assert_eq!(classify_threat_type(&phishing), Some(ThreatType::Phishing));

        let anomaly_only = vec![
            "random_domain".to_string(),
            "inspection_incomplete".to_string(),
            "nonsensical_spam".to_string(),
        ];
        assert_eq!(classify_threat_type(&anomaly_only), None);
    }

    #[test]
    fn explicit_spam_categories_are_mail_classification_not_malicious_threat() {
        let categories = vec!["gateway_spam_classified".to_string()];

        assert_eq!(
            classify_email_classification(&categories),
            EmailClassification::Spam
        );
        assert_eq!(classify_threat_type(&categories), None);
    }

    #[test]
    fn mailbox_enumeration_category_maps_to_probe_type() {
        let categories = vec![
            "mailbox_enumeration_probe".to_string(),
            "random_domain".to_string(),
        ];

        assert_eq!(
            classify_threat_type(&categories),
            Some(ThreatType::MailboxEnumeration)
        );
        assert_eq!(
            classify_verdict_threat_type(ThreatLevel::Medium, &categories),
            Some(ThreatType::MailboxEnumeration)
        );
    }

    #[test]
    fn public_threat_type_requires_medium_or_higher_verdict() {
        let categories = vec!["credential_link_lure".to_string()];

        assert_eq!(
            classify_verdict_threat_type(ThreatLevel::Safe, &categories),
            None
        );
        assert_eq!(
            classify_verdict_threat_type(ThreatLevel::Low, &categories),
            None
        );
        assert_eq!(
            classify_verdict_threat_type(ThreatLevel::Medium, &categories),
            Some(ThreatType::Phishing)
        );
    }

    #[test]
    fn threat_type_priority_prefers_malware_over_other_findings() {
        let categories = vec![
            "phishing".to_string(),
            "verified_executable_payload".to_string(),
        ];
        assert_eq!(
            classify_threat_type(&categories),
            Some(ThreatType::MalwareDelivery)
        );
    }

    #[test]
    fn declared_executable_observations_do_not_claim_malware_delivery() {
        let observations = vec![
            "dangerous_extension".to_string(),
            "executable_attachment".to_string(),
        ];
        assert_eq!(classify_threat_type(&observations), None);

        assert_eq!(
            classify_threat_type(&["verified_executable_payload".to_string()]),
            Some(ThreatType::MalwareDelivery)
        );
        assert_eq!(
            classify_threat_type(&["executable_disguise".to_string()]),
            Some(ThreatType::MalwareDelivery)
        );
    }

    #[test]
    fn sextortion_category_maps_to_social_engineering() {
        assert_eq!(
            classify_threat_type(&["sextortion".to_string()]),
            Some(ThreatType::SocialEngineering)
        );
    }

    #[test]
    fn subsidy_fraud_category_maps_to_social_engineering() {
        assert_eq!(
            classify_threat_type(&["subsidy_fraud".to_string()]),
            Some(ThreatType::SocialEngineering)
        );
    }

    #[test]
    fn dlp_categories_do_not_create_email_threat_type() {
        for category in ["data_leak", "dlp", "sensitive_data_exfiltration"] {
            assert_eq!(
                classify_threat_type(&[category.to_string()]),
                None,
                "DLP category must remain on the data-security axis: {category}"
            );
        }
    }

    #[test]
    fn actionable_legacy_aliases_map_to_primary_families() {
        for category in [
            "crypto_wallet",
            "urgency_financial_combo",
            "obfuscated_domain_lure",
            "extortion_threat",
        ] {
            assert_eq!(
                classify_threat_type(&[category.to_string()]),
                Some(ThreatType::SocialEngineering),
                "missing social-engineering mapping for {category}"
            );
        }
        for category in [
            "www_impersonation",
            "domain_impersonation",
            "domain_impersonation_brand_typosquatting",
            "gateway_unwrapped_risky_target",
            "double_encoded_payload",
        ] {
            assert_eq!(
                classify_threat_type(&[category.to_string()]),
                Some(ThreatType::Phishing),
                "missing phishing mapping for {category}"
            );
        }
    }

    #[test]
    fn test_alert_level_ordering() {
        assert!(AlertLevel::P0 < AlertLevel::P1);
        assert!(AlertLevel::P1 < AlertLevel::P2);
        assert!(AlertLevel::P2 < AlertLevel::P3);
    }

    #[test]
    fn test_bpa_safe_analyzed_is_not_absorbing() {
        let safe = Bpa::safe_analyzed();
        assert!(safe.is_valid());
        assert!(!safe.is_vacuous());
        // Must have positive uncertainty - NOT an absorbing element
        assert!(safe.u > 0.5, "safe_analyzed must retain high uncertainty");
        assert!(
            (safe.b).abs() < 1e-10,
            "safe_analyzed must have zero belief"
        );
        assert!(safe.d > 0.0, "safe_analyzed must have some disbelief");
    }

    #[test]
    fn test_safe_analyzed_does_not_absorb_threat() {
        // This is the critical test: a threat BPA combined with safe_analyzed
        // must NOT zero out the threat signal.
        let threat = Bpa {
            b: 0.6,
            d: 0.1,
            u: 0.3,
            epsilon: 0.0,
        };
        let safe = Bpa::safe_analyzed();

        let result = dempster_combine(threat, safe);
        // The combined belief must remain significantly positive
        assert!(
            result.combined.b > 0.1,
            "threat signal must survive combination with safe_analyzed, got b={}",
            result.combined.b
        );
    }

    #[test]
    fn test_old_safe_was_absorbing_element() {
        // Verify the old behavior: from_score_confidence(0.0, 1.0) = certain_benign
        // IS an absorbing element - combining with it zeroes all threat.
        let old_safe = Bpa::from_score_confidence(0.0, 1.0);
        assert!((old_safe.d - 1.0).abs() < 1e-10);
        assert!((old_safe.u).abs() < 1e-10);

        let threat = Bpa {
            b: 0.6,
            d: 0.1,
            u: 0.3,
            epsilon: 0.0,
        };
        let result = dempster_combine(threat, old_safe);
        // Old behavior: threat completely absorbed -> b 0
        assert!(
            result.combined.b < 0.01,
            "old safe BPA should absorb threat (demonstrating the bug)"
        );
    }

    #[test]
    fn test_vacuous_is_identity_in_combination() {
        let threat = Bpa {
            b: 0.5,
            d: 0.2,
            u: 0.3,
            epsilon: 0.0,
        };
        let result = dempster_combine(threat, Bpa::vacuous());
        assert!((result.combined.b - threat.b).abs() < 1e-10);
        assert!((result.combined.d - threat.d).abs() < 1e-10);
        assert!((result.combined.u - threat.u).abs() < 1e-10);
    }

    #[test]
    fn test_module_result_safe_analyzed_has_explicit_bpa() {
        let r = ModuleResult::safe_analyzed("test", "Test", Pillar::Content, "ok", 10);
        assert!(r.bpa.is_some(), "safe_analyzed must set explicit BPA");
        let bpa = r.effective_bpa();
        assert!(!bpa.is_vacuous());
        assert!(bpa.u > 0.5);
    }

    #[test]
    fn test_module_result_not_applicable_has_vacuous_bpa() {
        let r = ModuleResult::not_applicable("test", "Test", Pillar::Content, "N/A", 0);
        assert!(r.bpa.is_some(), "not_applicable must set explicit BPA");
        let bpa = r.effective_bpa();
        assert!(bpa.is_vacuous(), "not_applicable must produce vacuous BPA");
    }

    #[test]
    fn incomplete_inspection_removes_safe_certainty_but_keeps_threat_evidence() {
        let mut safe = ModuleResult::safe_analyzed(
            "content_scan",
            "Content scan",
            Pillar::Content,
            "no suspicious content",
            1,
        );
        safe.mark_inspection_incomplete("body was not retained");
        assert!(safe.effective_bpa().is_vacuous());
        assert!(safe.confidence <= 0.50);
        assert!(
            safe.categories
                .iter()
                .any(|c| c == "inspection_coverage_incomplete")
        );
        assert!(safe.summary.contains("not a safety claim"));

        let mut threat = ModuleResult::safe_analyzed(
            "identity_anomaly",
            "Identity anomaly",
            Pillar::Package,
            "random sender domain",
            1,
        );
        threat.threat_level = ThreatLevel::Low;
        threat.bpa = Some(Bpa::from_score_confidence(0.25, 0.70));
        let original_confidence = threat.confidence;
        let original_bpa = threat.effective_bpa();
        threat.mark_inspection_incomplete("body was not retained");
        assert!(threat.effective_bpa().b > 0.0);
        assert_eq!(threat.confidence, original_confidence);
        assert_eq!(threat.effective_bpa(), original_bpa);
        assert!(threat.summary.contains("threat evidence retained"));

        // Legacy native modules derive their BPA from confidence at fusion
        // time; preserving only an explicit BPA would still weaken these.
        threat.threat_level = ThreatLevel::High;
        threat.details = serde_json::json!({ "score": 0.90 });
        threat.bpa = None;
        let native_bpa = threat.effective_bpa();
        threat.mark_inspection_incomplete("unrelated MIME bytes were omitted");
        assert_eq!(threat.confidence, original_confidence);
        assert_eq!(threat.effective_bpa(), native_bpa);
    }

    #[test]
    fn test_feedback_type_to_label_valid_types() {
        assert_eq!(
            feedback_type_to_label("legitimate"),
            Some((0, "legitimate"))
        );
        assert_eq!(feedback_type_to_label("phishing"), Some((1, "phishing")));
        assert_eq!(feedback_type_to_label("spoofing"), Some((2, "spoofing")));
        assert_eq!(
            feedback_type_to_label("social_engineering"),
            Some((3, "social_engineering"))
        );
        assert_eq!(
            feedback_type_to_label("other_threat"),
            Some((4, "other_threat"))
        );
    }

    #[test]
    fn test_feedback_type_to_label_invalid_returns_none() {
        assert_eq!(feedback_type_to_label("unknown"), None);
        assert_eq!(feedback_type_to_label("false_positive"), None);
        assert_eq!(feedback_type_to_label(""), None);
    }

    #[test]
    fn test_label_names_consistency() {
        for (i, name) in LABEL_NAMES.iter().enumerate() {
            let result = feedback_type_to_label(name);
            assert!(
                result.is_some(),
                "LABEL_NAMES[{}] = '{}' should be valid",
                i,
                name
            );
            let (label, label_name) = result.unwrap();
            assert_eq!(label, i as i32);
            assert_eq!(label_name, *name);
        }
    }

    #[test]
    fn legacy_verdict_does_not_claim_complete_inspection() {
        let raw = serde_json::json!({
            "id": Uuid::new_v4(), "session_id": Uuid::new_v4(),
            "threat_level": "safe", "confidence": 1.0,
            "categories": [], "summary": "legacy result", "pillar_scores": {},
            "modules_run": 1, "modules_flagged": 0, "total_duration_ms": 1,
            "created_at": Utc::now()
        });
        let verdict: SecurityVerdict = serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(verdict.inspection_coverage, InspectionCoverage::Unknown);
        assert!(!verdict.has_incomplete_inspection());
        let mut incomplete = raw;
        incomplete["categories"] = serde_json::json!(["inspection_coverage_incomplete"]);
        let verdict: SecurityVerdict = serde_json::from_value(incomplete).unwrap();
        assert_eq!(verdict.inspection_coverage, InspectionCoverage::Unknown);
        assert!(verdict.has_incomplete_inspection());
        assert_eq!(verdict.threat_level, ThreatLevel::Safe);
    }

    #[test]
    fn test_training_sample_serde_roundtrip() {
        let sample = TrainingSample {
            id: Uuid::new_v4(),
            session_id: Uuid::new_v4(),
            label: LABEL_PHISHING,
            label_name: "phishing".to_string(),
            subject: Some("Urgent: verify your account".to_string()),
            body_text: Some("Click here to verify".to_string()),
            body_html: None,
            mail_from: Some("attacker@evil.com".to_string()),
            rcpt_to: vec!["victim@company.com".to_string()],
            analyst_comment: Some("Clear phishing attempt".to_string()),
            original_threat_level: "high".to_string(),
            verdict_id: Some(Uuid::new_v4()),
            created_at: Utc::now(),
            label_source: "analyst_feedback".to_string(),
            source_threat_type: None,
        };
        let json = serde_json::to_string(&sample).expect("serialize");
        let deser: TrainingSample = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(deser.id, sample.id);
        assert_eq!(deser.label, LABEL_PHISHING);
        assert_eq!(deser.label_name, "phishing");
        assert_eq!(deser.rcpt_to, vec!["victim@company.com"]);
    }
}

// MTA Proxy - Inline Verdict Types

/// MTA
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "action")]
pub enum VerdictDisposition {
    /// - MTA
    Accept,
    /// - SMTP 550
    Reject {
        /// (SMTP)
        reason: String,
    },

    Quarantine,
    /// - / 451, fail-open
    Tempfail,
}

impl VerdictDisposition {
    /// Decide delivery last; omitted inspection does not manufacture threat.
    pub fn from_threat_and_coverage(
        level: ThreatLevel,
        inspection_incomplete: bool,
        quarantine_threshold: ThreatLevel,
        reject_threshold: ThreatLevel,
    ) -> Self {
        let disposition = Self::from_threat_level(level, quarantine_threshold, reject_threshold);
        if inspection_incomplete && matches!(disposition, Self::Accept) {
            Self::Quarantine
        } else {
            disposition
        }
    }

    pub fn from_threat_level(
        level: ThreatLevel,
        quarantine_threshold: ThreatLevel,
        reject_threshold: ThreatLevel,
    ) -> Self {
        if level >= reject_threshold {
            VerdictDisposition::Reject {
                reason: format!("Message rejected: {} threat detected", level),
            }
        } else if level >= quarantine_threshold {
            VerdictDisposition::Quarantine
        } else {
            VerdictDisposition::Accept
        }
    }

    /// SMTP
    pub fn smtp_code(&self) -> u16 {
        match self {
            VerdictDisposition::Accept => 250,
            VerdictDisposition::Reject { .. } => 550,
            VerdictDisposition::Quarantine => 250,
            VerdictDisposition::Tempfail => 451,
        }
    }

    /// SMTP
    pub fn smtp_message(&self) -> String {
        match self {
            VerdictDisposition::Accept => "2.0.0 OK".to_string(),
            VerdictDisposition::Reject { reason } => format!("5.7.1 {reason}"),
            VerdictDisposition::Quarantine => "2.0.0 OK".to_string(),
            VerdictDisposition::Tempfail => "4.7.1 Temporary failure".to_string(),
        }
    }
}

impl std::fmt::Display for VerdictDisposition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerdictDisposition::Accept => write!(f, "accept"),
            VerdictDisposition::Reject { reason } => write!(f, "reject: {reason}"),
            VerdictDisposition::Quarantine => write!(f, "quarantine"),
            VerdictDisposition::Tempfail => write!(f, "tempfail"),
        }
    }
}

/// MTA inline verdict (MTA)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InlineVerdictResponse {
    /// Comment retained in English.
    pub disposition: VerdictDisposition,
    /// Comment retained in English.
    pub threat_level: ThreatLevel,
    /// Comment retained in English.
    pub confidence: f64,
    /// Summary
    pub summary: String,
    /// Session ID
    pub session_id: Uuid,
    /// ID of the verdict stored before the SMTP decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict_id: Option<Uuid>,
    /// Comment retained in English.
    pub modules_run: u32,
    /// Comment retained in English.
    pub modules_flagged: u32,
    /// ()
    pub duration_ms: u64,
}

// ============================================================================
// ThreatScene - email threat scenes (bulk mail / bounce harvest)
// ============================================================================

/// Threat scene type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatSceneType {
    /// Bulk mailing: an external domain sends messages to multiple internal recipients within the time window.
    BulkMailing,
    /// Bounce harvest: a surge of bounce messages suggests directory harvesting against internal addresses.
    BounceHarvest,
    /// Internal domain impersonation: an external sender uses a domain that resembles an internal domain.
    InternalDomainImpersonation,
}

impl std::fmt::Display for ThreatSceneType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BulkMailing => write!(f, "bulk_mailing"),
            Self::BounceHarvest => write!(f, "bounce_harvest"),
            Self::InternalDomainImpersonation => write!(f, "internal_domain_impersonation"),
        }
    }
}

impl ThreatSceneType {
    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s {
            "bulk_mailing" => Some(Self::BulkMailing),
            "bounce_harvest" => Some(Self::BounceHarvest),
            "internal_domain_impersonation" => Some(Self::InternalDomainImpersonation),
            _ => None,
        }
    }
}

/// Threat scene status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatSceneStatus {
    Active,
    Acknowledged,
    AutoBlocked,
    Resolved,
}

impl std::fmt::Display for ThreatSceneStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Active => write!(f, "active"),
            Self::Acknowledged => write!(f, "acknowledged"),
            Self::AutoBlocked => write!(f, "auto_blocked"),
            Self::Resolved => write!(f, "resolved"),
        }
    }
}

impl ThreatSceneStatus {
    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s {
            "active" => Some(Self::Active),
            "acknowledged" => Some(Self::Acknowledged),
            "auto_blocked" => Some(Self::AutoBlocked),
            "resolved" => Some(Self::Resolved),
            _ => None,
        }
    }
}

/// Threat scene event record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatScene {
    pub id: Uuid,
    pub scene_type: ThreatSceneType,
    pub actor: String,
    pub actor_type: String,
    pub target_domain: Option<String>,
    pub time_window_start: DateTime<Utc>,
    pub time_window_end: DateTime<Utc>,
    pub email_count: i32,
    pub unique_recipients: i32,
    pub bounce_count: i32,
    pub sample_subjects: Vec<String>,
    pub sample_recipients: Vec<String>,
    pub threat_level: ThreatLevel,
    pub status: ThreatSceneStatus,
    pub auto_blocked: bool,
    pub ioc_id: Option<String>,
    pub details: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Threat-scene detection rule configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatSceneRule {
    pub scene_type: ThreatSceneType,
    pub enabled: bool,
    pub config: serde_json::Value,
    pub updated_at: DateTime<Utc>,
}

/// Threat-scene statistics summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatSceneStats {
    pub bulk_mailing: SceneTypeStats,
    pub bounce_harvest: SceneTypeStats,
    pub internal_domain_impersonation: SceneTypeStats,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SceneTypeStats {
    pub active: i64,
    pub acknowledged: i64,
    pub auto_blocked: i64,
    pub resolved: i64,
    pub total_24h: i64,
}

/// Bulk-mailing detection configuration (deserialized from JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulkMailingConfig {
    #[serde(default = "default_24")]
    pub time_window_hours: i64,
    #[serde(default = "default_5")]
    pub min_emails: i64,
    #[serde(default = "default_3")]
    pub min_unique_internal_recipients: i64,
    #[serde(default = "default_true")]
    pub exclude_internal_senders: bool,
    #[serde(default)]
    pub auto_block_enabled: bool,
    #[serde(default = "default_10")]
    pub auto_block_recipient_threshold: i64,
    #[serde(default = "default_48")]
    pub auto_block_duration_hours: i64,
    #[serde(default)]
    pub exclude_domains: Vec<String>,
}

impl Default for BulkMailingConfig {
    fn default() -> Self {
        Self {
            time_window_hours: 24,
            min_emails: 5,
            min_unique_internal_recipients: 3,
            exclude_internal_senders: true,
            auto_block_enabled: false,
            auto_block_recipient_threshold: 10,
            auto_block_duration_hours: 48,
            exclude_domains: Vec::new(),
        }
    }
}

impl BulkMailingConfig {
    /// Validate operator-supplied scene settings before they reach the
    /// background detector.  The upper bounds keep a malformed rule from
    /// turning a periodic scan into an unbounded historical query.
    pub fn validate(&self) -> Result<(), String> {
        validate_scene_window(self.time_window_hours)?;
        validate_positive_threshold("min_emails", self.min_emails, 1_000_000)?;
        validate_positive_threshold(
            "min_unique_internal_recipients",
            self.min_unique_internal_recipients,
            1_000_000,
        )?;
        validate_positive_threshold(
            "auto_block_recipient_threshold",
            self.auto_block_recipient_threshold,
            1_000_000,
        )?;
        validate_scene_duration(self.auto_block_duration_hours)?;
        Ok(())
    }
}

/// Bounce-harvest detection configuration (deserialized from JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BounceHarvestConfig {
    #[serde(default = "default_24")]
    pub time_window_hours: i64,
    #[serde(default = "default_10")]
    pub min_bounces: i64,
    #[serde(default = "default_5")]
    pub min_unique_targets: i64,
    /// Optional low-volume reported-pattern observation; never auto-blocks.
    #[serde(default)]
    pub sparse_report_enabled: bool,
    #[serde(default)]
    pub auto_block_enabled: bool,
    #[serde(default = "default_20")]
    pub auto_block_bounce_threshold: i64,
    #[serde(default = "default_72")]
    pub auto_block_duration_hours: i64,
}

impl Default for BounceHarvestConfig {
    fn default() -> Self {
        Self {
            time_window_hours: 24,
            min_bounces: 10,
            min_unique_targets: 5,
            sparse_report_enabled: false,
            auto_block_enabled: false,
            auto_block_bounce_threshold: 20,
            auto_block_duration_hours: 72,
        }
    }
}

impl BounceHarvestConfig {
    pub fn validate(&self) -> Result<(), String> {
        validate_scene_window(self.time_window_hours)?;
        validate_positive_threshold("min_bounces", self.min_bounces, 1_000_000)?;
        validate_positive_threshold("min_unique_targets", self.min_unique_targets, 1_000_000)?;
        validate_positive_threshold(
            "auto_block_bounce_threshold",
            self.auto_block_bounce_threshold,
            1_000_000,
        )?;
        validate_scene_duration(self.auto_block_duration_hours)?;
        Ok(())
    }
}

/// Internal-domain-impersonation detection configuration (deserialized from JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalDomainImpersonationConfig {
    /// Detection time window in hours.
    #[serde(default = "default_24")]
    pub time_window_hours: i64,
    /// Minimum email count required to trigger the scene.
    #[serde(default = "default_3")]
    pub min_emails: i64,
    /// Whether automatic blocking is enabled.
    #[serde(default)]
    pub auto_block_enabled: bool,
    /// Automatic block duration in hours.
    #[serde(default = "default_48")]
    pub auto_block_duration_hours: i64,
    /// Minimum email threshold required before automatic blocking is allowed.
    #[serde(default = "default_10")]
    pub auto_block_min_emails: i64,
    /// Domains excluded from impersonation detection.
    #[serde(default)]
    pub exclude_domains: Vec<String>,
}

impl Default for InternalDomainImpersonationConfig {
    fn default() -> Self {
        Self {
            time_window_hours: 24,
            min_emails: 3,
            auto_block_enabled: false,
            auto_block_duration_hours: 48,
            auto_block_min_emails: 10,
            exclude_domains: Vec::new(),
        }
    }
}

impl InternalDomainImpersonationConfig {
    pub fn validate(&self) -> Result<(), String> {
        validate_scene_window(self.time_window_hours)?;
        validate_positive_threshold("min_emails", self.min_emails, 1_000_000)?;
        validate_scene_duration(self.auto_block_duration_hours)?;
        validate_positive_threshold(
            "auto_block_min_emails",
            self.auto_block_min_emails,
            1_000_000,
        )?;
        Ok(())
    }
}

fn validate_scene_window(hours: i64) -> Result<(), String> {
    if !(1..=24 * 30).contains(&hours) {
        return Err(format!(
            "time_window_hours must be between 1 and 720, got {hours}"
        ));
    }
    Ok(())
}

fn validate_scene_duration(hours: i64) -> Result<(), String> {
    if !(1..=24 * 365).contains(&hours) {
        return Err(format!(
            "auto_block_duration_hours must be between 1 and 8760, got {hours}"
        ));
    }
    Ok(())
}

fn validate_positive_threshold(name: &str, value: i64, max: i64) -> Result<(), String> {
    if !(1..=max).contains(&value) {
        return Err(format!("{name} must be between 1 and {max}, got {value}"));
    }
    Ok(())
}

fn default_true() -> bool {
    true
}
fn default_3() -> i64 {
    3
}
fn default_5() -> i64 {
    5
}
fn default_10() -> i64 {
    10
}
fn default_20() -> i64 {
    20
}
fn default_24() -> i64 {
    24
}
fn default_48() -> i64 {
    48
}
fn default_72() -> i64 {
    72
}

#[cfg(test)]
mod threat_scene_config_tests {
    use super::{BounceHarvestConfig, BulkMailingConfig, InternalDomainImpersonationConfig};

    #[test]
    fn default_scene_configs_are_valid() {
        assert!(BulkMailingConfig::default().validate().is_ok());
        assert!(BounceHarvestConfig::default().validate().is_ok());
        assert!(
            InternalDomainImpersonationConfig::default()
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn scene_configs_reject_zero_thresholds() {
        let bulk = BulkMailingConfig {
            min_emails: 0,
            ..Default::default()
        };
        assert!(bulk.validate().is_err());

        let bounce = BounceHarvestConfig {
            auto_block_bounce_threshold: 0,
            ..Default::default()
        };
        assert!(bounce.validate().is_err());

        let impersonation = InternalDomainImpersonationConfig {
            auto_block_min_emails: 0,
            ..Default::default()
        };
        assert!(impersonation.validate().is_err());
    }

    #[test]
    fn scene_configs_reject_unbounded_windows_and_durations() {
        let bulk = BulkMailingConfig {
            time_window_hours: 0,
            ..Default::default()
        };
        assert!(bulk.validate().is_err());

        let bounce = BounceHarvestConfig {
            auto_block_duration_hours: 24 * 365 + 1,
            ..Default::default()
        };
        assert!(bounce.validate().is_err());
    }
}
