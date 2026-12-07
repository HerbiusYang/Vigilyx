//! Landing-page fetch and analysis module.
//!
//! Follows a small number of candidate URLs to detect:
//! - device-code phishing landing pages
//! - CAPTCHA / auth-barrier gated credential harvesters
//! - QR-to-login chains that only become obvious after redirection

use std::time::Instant;

use async_trait::async_trait;
use chrono::Utc;
use futures::future::join_all;
use vigilyx_core::models::EmailLinkExtractionSource;

use super::common::{
    extract_domain_from_url, is_probable_cloud_asset_url, is_probable_opaque_mail_callback_url,
};
use crate::context::SecurityContext;
use crate::error::EngineError;
use crate::external::fetcher::{FetchConfig, FetchResult, UrlFetcher};
use crate::module::{Evidence, ModuleMetadata, ModuleResult, Pillar, SecurityModule, ThreatLevel};
use crate::modules::content_scan::{EffectiveKeywordLists, normalize_text};

const MAX_CANDIDATE_URLS: usize = 2;
const AUTH_BARRIER_TERMS: &[&str] = &[
    "captcha",
    "turnstile",
    "cloudflare",
    "verify you are human",
    "prove you are human",
    "human verification",
    "security check",
    "checking your browser",
    "one more step",
];
const DEVICE_CODE_PAGE_TERMS: &[&str] = &[
    "microsoft.com/devicelogin",
    "device code",
    "device login",
    "enter code",
    "enter the code",
    "code provided to you",
];
const OAUTH_URL_TERMS: &[&str] = &[
    "oauth2",
    "/authorize",
    "client_id=",
    "redirect_uri=",
    "response_type=",
    "prompt=consent",
    "scope=",
    "offline_access",
];
const OFFICIAL_LOGIN_SUFFIXES: &[&str] = &[
    "microsoft.com",
    "microsoftonline.com",
    "office.com",
    "office365.com",
    "live.com",
    "okta.com",
    "google.com",
];

pub struct LandingPageScanModule {
    meta: ModuleMetadata,
    phishing_keywords: Vec<String>,
}

impl Default for LandingPageScanModule {
    fn default() -> Self {
        Self::new()
    }
}

impl LandingPageScanModule {
    pub fn new() -> Self {
        Self::new_with_keyword_lists(EffectiveKeywordLists::default())
    }

    pub fn new_with_keyword_lists(effective: EffectiveKeywordLists) -> Self {
        let mut phishing_keywords = effective.phishing_keywords;
        for keyword in effective.weak_phishing_keywords {
            if !phishing_keywords.contains(&keyword) {
                phishing_keywords.push(keyword);
            }
        }
        Self {
            meta: ModuleMetadata {
                id: "landing_page_scan".to_string(),
                name: "Landing Page Scan".to_string(),
                description: "Fetch and analyze suspicious landing pages for device-code and CAPTCHA-gated phishing"
                    .to_string(),
                pillar: Pillar::Link,
                depends_on: vec!["link_scan".to_string(), "link_content".to_string()],
                timeout_ms: 12_000,
                is_remote: true,
                supports_ai: false,
                cpu_bound: false,
                inline_priority: None,
            },
            phishing_keywords,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct LureSignals {
    keyword_context: bool,
}

#[derive(Default)]
struct PageAssessment {
    score: f64,
    categories: Vec<String>,
    evidence: Vec<Evidence>,
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn domain_matches_suffix(domain: &str, suffixes: &[&str]) -> bool {
    suffixes
        .iter()
        .any(|suffix| domain == *suffix || domain.ends_with(&format!(".{}", suffix)))
}

fn build_email_context(ctx: &SecurityContext) -> String {
    let mut context = String::new();
    if let Some(subject) = ctx.session.subject.as_deref() {
        context.push_str(subject);
        context.push(' ');
    }
    if let Some(body) = ctx.session.content.body_text.as_deref() {
        context.push_str(body);
        context.push(' ');
    }
    if let Some(body_html) = ctx.session.content.body_html.as_deref() {
        context.push_str(body_html);
        context.push(' ');
    }
    for link in &ctx.session.content.links {
        if let Some(text) = link.text.as_deref() {
            context.push_str(text);
            context.push(' ');
        }
    }
    for attachment in &ctx.session.content.attachments {
        context.push_str(&attachment.filename);
        context.push(' ');
    }
    context.to_lowercase()
}

fn derive_lure_signals_from_text(text: &str, keywords: &[String]) -> LureSignals {
    let normalized = normalize_text(text);
    LureSignals {
        keyword_context: keywords.iter().any(|keyword| normalized.contains(keyword)),
    }
}

fn derive_lure_signals(ctx: &SecurityContext, keywords: &[String]) -> LureSignals {
    derive_lure_signals_from_text(&build_email_context(ctx), keywords)
}

fn unwrap_candidate_url(url: &str) -> Option<String> {
    let effective = crate::modules::link_scan::unwrap_mail_security_gateway_target(url)
        .unwrap_or_else(|| url.to_string());
    if effective.starts_with("http://") || effective.starts_with("https://") {
        Some(effective)
    } else {
        None
    }
}

fn candidate_priority(url: &str, signals: &LureSignals) -> u8 {
    let lower = url.to_lowercase();
    let mut score = 0u8;
    if contains_any(&lower, DEVICE_CODE_PAGE_TERMS) {
        score += 5;
    }
    if contains_any(&lower, OAUTH_URL_TERMS) {
        score += 3;
    }
    if contains_any(&lower, AUTH_BARRIER_TERMS) {
        score += 4;
    }
    if signals.keyword_context {
        score += 1;
    }
    score
}

fn collect_candidate_urls(ctx: &SecurityContext, signals: &LureSignals) -> Vec<String> {
    let mut ranked = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let links = ctx.analysis_links();

    for link in &links {
        let Some(url) = unwrap_candidate_url(&link.url) else {
            continue;
        };
        if is_probable_cloud_asset_url(&url)
            || is_probable_opaque_mail_callback_url(&url)
            || !seen.insert(url.clone())
        {
            continue;
        }
        let priority = candidate_priority(&url, signals);
        if priority == 0 && !signals.keyword_context {
            continue;
        }
        ranked.push((priority, url));
    }

    ranked.sort_by(|(left_score, _), (right_score, _)| right_score.cmp(left_score));
    ranked
        .into_iter()
        .take(MAX_CANDIDATE_URLS + 1)
        .map(|(_, url)| url)
        .collect()
}

fn candidate_link_provenance(
    ctx: &SecurityContext,
    candidate_url: &str,
) -> (String, EmailLinkExtractionSource) {
    ctx.analysis_link_observations()
        .into_iter()
        .find_map(|observation| {
            (unwrap_candidate_url(&observation.link.url).as_deref() == Some(candidate_url))
                .then_some((observation.link.url, observation.extraction_source))
        })
        .unwrap_or_else(|| {
            (
                candidate_url.to_string(),
                EmailLinkExtractionSource::Unknown,
            )
        })
}

fn fetch_transport_status(error: &str) -> &'static str {
    let lower = error.to_ascii_lowercase();
    if ["blocked", "private", "loopback", "reserved", "ssrf"]
        .iter()
        .any(|marker| lower.contains(marker))
    {
        "blocked"
    } else {
        "failed"
    }
}

fn link_source_part(source: EmailLinkExtractionSource) -> &'static str {
    match source {
        EmailLinkExtractionSource::HtmlHref | EmailLinkExtractionSource::HtmlText => "html",
        EmailLinkExtractionSource::PlainText => "plain_text",
        EmailLinkExtractionSource::Qr => "qr",
        EmailLinkExtractionSource::Attachment => "attachment",
        EmailLinkExtractionSource::Unknown => "unknown",
    }
}

fn attach_landing_page_coverage(
    result: &mut ModuleResult,
    score: f64,
    attempted_pages: usize,
    fetched_pages: usize,
    candidate_urls: &[String],
    link_observations: Vec<serde_json::Value>,
    fetch_errors: Vec<String>,
) {
    let failed_pages = fetch_errors.len();
    result.details = serde_json::json!({
        "score": score,
        "attempted_pages": attempted_pages,
        "fetched_pages": fetched_pages,
        "candidate_urls": candidate_urls,
        "landing_page_links": link_observations,
        "fetch_errors": fetch_errors,
    });
    if failed_pages > 0 {
        result.mark_inspection_incomplete(&format!(
            "{} of {} landing-page fetches failed or were blocked",
            failed_pages, attempted_pages
        ));
    }
}

fn assess_fetched_page(
    original_url: &str,
    fetch: &FetchResult,
    signals: &LureSignals,
) -> PageAssessment {
    let mut assessment = PageAssessment::default();
    if fetch.error.is_some() {
        return assessment;
    }

    let final_url_lower = fetch.final_url.to_lowercase();
    let title_lower = fetch
        .page_title
        .as_deref()
        .unwrap_or_default()
        .to_lowercase();
    let page_text_lower = fetch.page_text.to_lowercase();
    let combined = format!("{} {} {}", final_url_lower, title_lower, page_text_lower);
    let has_login_form =
        fetch.form_analysis.has_login_form || fetch.form_analysis.password_fields > 0;
    let has_auth_barrier = contains_any(&combined, AUTH_BARRIER_TERMS);
    let has_device_code = contains_any(&combined, DEVICE_CODE_PAGE_TERMS);
    let has_oauth_flow = contains_any(&combined, OAUTH_URL_TERMS);
    let original_domain = extract_domain_from_url(original_url);
    let final_domain = extract_domain_from_url(&fetch.final_url);
    let redirected_to_different_domain = original_domain != final_domain;
    let lands_on_official_login = final_domain
        .as_deref()
        .is_some_and(|domain| domain_matches_suffix(domain, OFFICIAL_LOGIN_SUFFIXES));

    if signals.keyword_context && has_device_code {
        assessment.score += 0.45;
        assessment
            .categories
            .push("device_code_landing".to_string());
        assessment.evidence.push(Evidence {
            description: format!(
                "Landing page {} matches device-code phishing flow",
                fetch.final_url
            ),
            location: Some("landing_page".to_string()),
            snippet: fetch
                .page_title
                .clone()
                .or_else(|| Some(fetch.final_url.clone())),
        });
    } else if has_device_code && (lands_on_official_login || has_oauth_flow) {
        assessment.score += 0.25;
        assessment.categories.push("device_code_flow".to_string());
        assessment.evidence.push(Evidence {
            description: format!(
                "Landing page {} exposes device-code sign-in workflow",
                fetch.final_url
            ),
            location: Some("landing_page".to_string()),
            snippet: Some(fetch.final_url.clone()),
        });
    }

    if has_auth_barrier {
        assessment.score += 0.20;
        assessment
            .categories
            .push("auth_barrier_landing".to_string());
        assessment.evidence.push(Evidence {
            description: format!(
                "Landing page {} shows CAPTCHA / human-verification barrier",
                fetch.final_url
            ),
            location: Some("landing_page".to_string()),
            snippet: fetch
                .page_title
                .clone()
                .or_else(|| Some(fetch.final_url.clone())),
        });
    }

    if has_auth_barrier && has_login_form {
        assessment.score += 0.20;
        assessment
            .categories
            .push("captcha_gated_login".to_string());
    }

    if signals.keyword_context && has_login_form {
        assessment.score += 0.20;
        assessment
            .categories
            .push("phishing_landing_chain".to_string());
    }

    if redirected_to_different_domain && has_login_form {
        assessment.score += 0.15;
        assessment
            .categories
            .push("redirected_login_landing".to_string());
    }

    if lands_on_official_login && has_login_form && signals.keyword_context {
        assessment.score += 0.10;
        assessment
            .categories
            .push("official_login_landing".to_string());
    }

    assessment
}

#[async_trait]
impl SecurityModule for LandingPageScanModule {
    fn metadata(&self) -> &ModuleMetadata {
        &self.meta
    }

    fn should_run(&self, ctx: &SecurityContext) -> bool {
        let links = ctx.analysis_links();
        if links.is_empty() {
            return false;
        }
        let signals = derive_lure_signals(ctx, &self.phishing_keywords);
        if signals.keyword_context {
            return true;
        }
        links
            .iter()
            .filter_map(|link| unwrap_candidate_url(&link.url))
            .any(|url| candidate_priority(&url, &signals) >= 2)
    }

    async fn analyze(&self, ctx: &SecurityContext) -> Result<ModuleResult, EngineError> {
        let start = Instant::now();
        let signals = derive_lure_signals(ctx, &self.phishing_keywords);
        let mut candidates = collect_candidate_urls(ctx, &signals);
        let limited = candidates.len() > MAX_CANDIDATE_URLS;
        candidates.truncate(MAX_CANDIDATE_URLS);
        if candidates.is_empty() {
            return Ok(ModuleResult::not_applicable(
                &self.meta.id,
                &self.meta.name,
                self.meta.pillar,
                "No landing-page candidates worth fetching",
                start.elapsed().as_millis() as u64,
            ));
        }

        let fetcher = UrlFetcher::new(FetchConfig {
            timeout_secs: 8,
            max_redirects: 4,
            max_response_bytes: 600 * 1024,
            skip_private_ips: true,
        });

        let mut total_score = 0.0_f64;
        let mut categories = Vec::new();
        let mut evidence = Vec::new();
        let attempted_pages = candidates.len();
        let mut fetched_pages = 0usize;
        let mut fetch_errors = Vec::new();
        let mut link_observations = Vec::new();

        let fetches = join_all(candidates.iter().map(|url| fetcher.fetch(url))).await;
        for (url, fetch) in candidates.iter().zip(fetches) {
            let (original_url, extraction_source) = candidate_link_provenance(ctx, url);
            if let Some(error) = fetch.error.as_ref() {
                fetch_errors.push(format!("{}: {}", url, error));
                link_observations.push(serde_json::json!({
                    "original_url": original_url,
                    "effective_url": &fetch.final_url,
                    "extraction_source": extraction_source.as_str(),
                    "source_part": link_source_part(extraction_source),
                    "actor_role": "unknown",
                    "target_role": "unknown",
                    "speech_act": "unknown",
                    "polarity": "unknown",
                    "quote_or_forward_status": "unknown",
                    "transport_status": fetch_transport_status(error),
                    "content_status": "not_observed",
                    "ownership_status": "unknown",
                    "verification_status": "coverage_incomplete",
                    "coverage_reason": error,
                }));
                continue;
            }

            fetched_pages += 1;
            link_observations.push(serde_json::json!({
                "original_url": original_url,
                "effective_url": &fetch.final_url,
                "extraction_source": extraction_source.as_str(),
                "source_part": link_source_part(extraction_source),
                "actor_role": "unknown",
                "target_role": "unknown",
                "speech_act": "unknown",
                "polarity": "unknown",
                "quote_or_forward_status": "unknown",
                "transport_status": "reachable",
                "content_status": "observed",
                "ownership_status": "unproven",
                "verification_status": "content_observed_ownership_unproven",
                "status_code": fetch.status_code,
            }));
            let assessment = assess_fetched_page(url, &fetch, &signals);
            if assessment.score <= 0.0 {
                continue;
            }
            total_score += assessment.score;
            categories.extend(assessment.categories);
            evidence.extend(assessment.evidence);
        }

        total_score = total_score.min(1.0);
        categories.sort();
        categories.dedup();

        let duration_ms = start.elapsed().as_millis() as u64;
        let threat_level = ThreatLevel::from_score(total_score);
        let mut result = if threat_level == ThreatLevel::Safe {
            ModuleResult::safe_analyzed(
                &self.meta.id,
                &self.meta.name,
                self.meta.pillar,
                &format!(
                    "Fetched {} of {} landing page(s), no gated phishing indicators found",
                    fetched_pages, attempted_pages
                ),
                duration_ms,
            )
        } else {
            ModuleResult {
                module_id: self.meta.id.clone(),
                module_name: self.meta.name.clone(),
                pillar: self.meta.pillar,
                threat_level,
                confidence: 0.82,
                categories,
                summary: format!(
                    "Landing-page scan found {} findings across {} fetched page(s)",
                    evidence.len(),
                    fetched_pages
                ),
                evidence,
                details: serde_json::Value::Null,
                duration_ms,
                analyzed_at: Utc::now(),
                bpa: None,
                engine_id: None,
            }
        };

        attach_landing_page_coverage(
            &mut result,
            total_score,
            attempted_pages,
            fetched_pages,
            &candidates,
            link_observations,
            fetch_errors,
        );
        if limited {
            result.details["candidate_limit_reached"] = true.into();
            result.mark_inspection_incomplete("eligible URLs exceeded the landing-page scan limit");
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use vigilyx_core::models::{EmailContent, EmailLink, EmailSession, Protocol};

    fn mock_fetch(
        original_url: &str,
        final_url: &str,
        title: Option<&str>,
        page_text: &str,
        has_login_form: bool,
    ) -> FetchResult {
        FetchResult {
            url: original_url.to_string(),
            final_url: final_url.to_string(),
            status_code: 200,
            content_type: "text/html".to_string(),
            page_text: page_text.to_string(),
            page_title: title.map(str::to_string),
            form_analysis: crate::external::fetcher::FormAnalysis {
                total_forms: usize::from(has_login_form),
                login_forms: usize::from(has_login_form),
                password_fields: usize::from(has_login_form),
                input_fields: usize::from(has_login_form) * 2,
                has_login_form,
            },
            error: None,
        }
    }

    #[test]
    fn test_device_code_landing_is_scored() {
        let signals = derive_lure_signals_from_text(
            "secure voicemail microsoft 365 device code enter the code immediately",
            &[
                normalize_text("secure voicemail"),
                normalize_text("device code"),
            ],
        );
        let fetch = mock_fetch(
            "https://example.com/message",
            "https://microsoft.com/devicelogin",
            Some("Microsoft device login"),
            "Enter the code provided to you to continue",
            false,
        );

        let assessment = assess_fetched_page("https://example.com/message", &fetch, &signals);

        assert!(
            assessment.score >= 0.40,
            "device-code landing should score strongly"
        );
        assert!(
            assessment
                .categories
                .contains(&"device_code_landing".to_string())
        );
    }

    #[test]
    fn test_captcha_gated_login_is_scored() {
        let signals = derive_lure_signals_from_text(
            "review your mailbox login alert",
            &[
                normalize_text("mailbox alert"),
                normalize_text("review now"),
            ],
        );
        let fetch = mock_fetch(
            "https://mail-check.example/login",
            "https://mail-check.example/challenge",
            Some("One more step"),
            "Cloudflare Turnstile security check. Verify you are human before sign in.",
            true,
        );

        let assessment = assess_fetched_page("https://mail-check.example/login", &fetch, &signals);

        assert!(
            assessment.score >= 0.30,
            "captcha-gated login should be suspicious"
        );
        assert!(
            assessment
                .categories
                .contains(&"auth_barrier_landing".to_string())
        );
        assert!(
            assessment
                .categories
                .contains(&"captcha_gated_login".to_string())
        );
    }

    #[test]
    fn test_safe_landing_page_has_no_score() {
        let signals = derive_lure_signals_from_text("normal business email", &[]);
        let fetch = mock_fetch(
            "https://example.com/news",
            "https://example.com/news",
            Some("Quarterly update"),
            "Welcome to our quarterly business report.",
            false,
        );

        let assessment = assess_fetched_page("https://example.com/news", &fetch, &signals);
        assert_eq!(assessment.score, 0.0);
    }

    #[test]
    fn failed_landing_fetch_is_visible_as_coverage_not_clean_analysis() {
        let mut result = ModuleResult::safe_analyzed(
            "landing_page_scan",
            "Landing Page Scan",
            Pillar::Link,
            "no indicators",
            1,
        );
        attach_landing_page_coverage(
            &mut result,
            0.0,
            1,
            0,
            &["https://example.invalid/login".to_string()],
            vec![serde_json::json!({
                "transport_status": "failed",
                "content_status": "not_observed",
                "ownership_status": "unknown",
            })],
            vec!["https://example.invalid/login: timeout".to_string()],
        );

        assert!(
            result
                .categories
                .contains(&"inspection_coverage_incomplete".to_string())
        );
        assert_eq!(
            result.details["fetch_errors"].as_array().map(Vec::len),
            Some(1)
        );
        assert!(result.bpa.as_ref().is_some_and(|bpa| bpa.u > 0.99));
        assert!(result.summary.contains("not a safety claim"));
    }

    #[test]
    fn test_huawei_telemetry_callbacks_are_not_fetched_as_landing_pages() {
        let mut session = EmailSession::new(
            Protocol::Smtp,
            "10.0.0.1".to_string(),
            12345,
            "10.0.0.2".to_string(),
            25,
        );
        session.content = EmailContent {
            links: vec![EmailLink {
                url: "https://svc-drcn.developer.huawei.com/partnermessage/dadian/v2/clicknum?localMsgID=afef48094a5f43d6bc18ff838fe3615a&msgType=1&urlPageIndex=f7cf6546-809b-4359-b402-b04ae180817a&urlIndex=d5431c23-7909-41fa-8c8b-0541cfd1ff17&key=92e3d69690d94e58685eec9ecaf3e3e93d5d63f6716ad3543aa4caa6869b9de6".to_string(),
                text: Some("问卷链接".to_string()),
                suspicious: false,
            }],
            ..Default::default()
        };
        let ctx = SecurityContext::new(Arc::new(session));
        let signals = LureSignals {
            keyword_context: true,
        };

        assert!(collect_candidate_urls(&ctx, &signals).is_empty());
    }
}
