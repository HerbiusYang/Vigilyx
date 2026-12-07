//! Deployment mode API handlers
//!
//! - `mirror`: passive traffic mirroring (Sniffer)
//! - `mta`: MTA proxy mode (SMTP relay + inline verdict)
//!
//! Detection logic: check Sniffer / MTA heartbeat status (in-memory, populated by
//! internal status endpoints that Sniffer and MTA call periodically).
//!
//! PUT saves MTA parameters to DB. Mode switching requires a redeploy
//! (compose profiles), not runtime container orchestration.

use axum::{Json, extract::State, response::IntoResponse};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use vigilyx_core::{
    DEFAULT_BLOCKED_MAIL_RELAY_HOSTNAMES, validate_mail_relay_host_resolved, validate_mta_hostname,
};
use vigilyx_mta::config::{
    MTA_MAX_RECIPIENTS_DEFAULT, MTA_MAX_RECIPIENTS_MAX, MTA_MAX_RECIPIENTS_MIN,
};

use super::{ApiResponse, system::heartbeat_is_fresh};
use crate::AppState;
use crate::auth::AuthenticatedUser;

const DEPLOYMENT_MODE_KEY: &str = "deployment_mode";

const MTA_INLINE_TIMEOUT_MIN_SECS: u64 = 1;
const MTA_INLINE_TIMEOUT_MAX_SECS: u64 = 60;
const MTA_MAX_CONNECTIONS_MIN: u64 = 1;
const MTA_MAX_CONNECTIONS_MAX: u64 = 1000;
const MTA_PORT_MIN: u64 = 1;
const MTA_PORT_MAX: u64 = 65535;

fn normalize_mta_config(mta_config: Option<serde_json::Value>) -> Option<serde_json::Value> {
    let mut config = mta_config
        .filter(serde_json::Value::is_object)
        .unwrap_or_else(|| serde_json::json!({}));
    let base = config.as_object_mut().expect("configuration is an object");
    base.insert("mta_fail_open".into(), serde_json::Value::Bool(false));

    for (key, env) in [
        ("mta_downstream_host", "MTA_DOWNSTREAM_HOST"),
        ("mta_outbound_host", "MTA_OUTBOUND_HOST"),
        ("mta_hostname", "MTA_HOSTNAME"),
        ("mta_local_domains", "MTA_LOCAL_DOMAINS"),
        ("mta_trusted_upstream_cidrs", "MTA_TRUSTED_UPSTREAM_CIDRS"),
        ("mta_dlp_action", "MTA_DLP_ACTION"),
    ] {
        if let Ok(value) = std::env::var(env) {
            base.entry(key).or_insert_with(|| value.trim().into());
        }
    }
    for (key, env, default) in [
        ("mta_downstream_port", "MTA_DOWNSTREAM_PORT", 25),
        ("mta_outbound_port", "MTA_OUTBOUND_PORT", 25),
        ("mta_inline_timeout_secs", "MTA_INLINE_TIMEOUT_SECS", 8),
        ("mta_max_connections", "MTA_MAX_CONNECTIONS", 100),
        (
            "mta_max_recipients",
            "MTA_MAX_RECIPIENTS",
            MTA_MAX_RECIPIENTS_DEFAULT as u64,
        ),
    ] {
        base.entry(key).or_insert_with(|| {
            std::env::var(env)
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(default)
                .into()
        });
    }
    for (key, env) in [
        ("mta_starttls", "MTA_DOWNSTREAM_STARTTLS"),
        ("mta_outbound_starttls", "MTA_OUTBOUND_STARTTLS"),
        ("mta_dlp_enabled", "MTA_DLP_ENABLED"),
    ] {
        base.entry(key).or_insert_with(|| {
            std::env::var(env)
                .ok()
                .and_then(|value| value.parse::<bool>().ok())
                .unwrap_or(true)
                .into()
        });
    }

    normalize_mta_numeric_bounds(&mut config);
    Some(config)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeploymentMode {
    pub mode: String,
    pub source: String,
    /// True when the VIGILYX_MODE env var is set; the frontend should disable mode switching.
    #[serde(default)]
    pub locked: bool,
    /// Full MTA configuration (all fields loaded back from the DB).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mta_config: Option<serde_json::Value>,
    pub detected_services: DetectedServices,
    /// Portal mode: the frontend should be limited to the simplified UI (data security + settings only).
    #[serde(default)]
    pub portal_mode: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedServices {
    pub sniffer_online: bool,
    pub mta_online: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UpdateDeploymentMode {
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub mta_downstream_host: Option<String>,
    #[serde(default)]
    pub mta_downstream_port: Option<u16>,
    #[serde(default)]
    pub mta_outbound_host: Option<String>,
    #[serde(default)]
    pub mta_outbound_port: Option<u16>,
    #[serde(default)]
    pub mta_outbound_starttls: Option<bool>,
    #[serde(default)]
    pub mta_inline_timeout_secs: Option<u32>,
    #[serde(default)]
    pub mta_hostname: Option<String>,
    #[serde(default)]
    pub mta_max_connections: Option<u32>,
    #[serde(default)]
    pub mta_max_recipients: Option<u32>,
    #[serde(default)]
    pub mta_starttls: Option<bool>,
    #[serde(default)]
    pub mta_fail_open: Option<bool>,
    #[serde(default)]
    pub mta_local_domains: Option<String>,
    #[serde(default)]
    pub mta_trusted_upstream_cidrs: Option<String>,
    #[serde(default)]
    pub mta_dlp_enabled: Option<bool>,
    #[serde(default)]
    pub mta_dlp_action: Option<String>,
}

/// GET /api/config/deployment-mode
pub async fn get_deployment_mode(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let mode = resolve_deployment_mode(&state).await;
    ApiResponse::ok(mode)
}

/// PUT /api/config/deployment-mode
///
/// Saves MTA parameters to DB. Mode switching is a deploy-time decision
/// (compose profiles), not a runtime container operation.
pub async fn update_deployment_mode(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Json(body): Json<UpdateDeploymentMode>,
) -> axum::response::Response {
    // -- Guard: block mode switching when locked by env var --
    let env_locked = std::env::var("VIGILYX_MODE")
        .ok()
        .filter(|v| {
            let m = v.trim().to_lowercase();
            m == "mta" || m == "mirror"
        })
        .is_some();

    if env_locked && body.mode.is_some() {
        return ApiResponse::<serde_json::Value>::err(
            "Deployment mode is locked by VIGILYX_MODE env var. To change, edit .env and redeploy.",
        )
        .into_response();
    }

    if body.mta_fail_open == Some(true) {
        return ApiResponse::<serde_json::Value>::err(
            "SMTP delivery requires completed security inspection. Fail-open is disabled.",
        )
        .into_response();
    }
    if body
        .mode
        .as_deref()
        .is_some_and(|mode| !matches!(mode, "mirror" | "mta"))
    {
        return ApiResponse::<serde_json::Value>::err("Invalid deployment mode").into_response();
    }

    for attempt in 0..3 {
        let raw = match state.engine_db.get_config(DEPLOYMENT_MODE_KEY).await {
            Ok(raw) => raw,
            Err(error) => {
                return ApiResponse::<serde_json::Value>::internal_err(
                    &error,
                    "Failed to load deployment config",
                )
                .into_response();
            }
        };
        let mut merged = raw
            .as_ref()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
            .filter(serde_json::Value::is_object)
            .unwrap_or_else(|| serde_json::json!({}));
        if let Err(message) = merge_deployment_settings(&mut merged, &body) {
            return ApiResponse::<serde_json::Value>::err(message).into_response();
        }
        match state
            .engine_db
            .set_config_if_unchanged(DEPLOYMENT_MODE_KEY, raw.as_deref(), &merged.to_string())
            .await
        {
            Ok(true) => break,
            Ok(false) if attempt < 2 => continue,
            Ok(false) => {
                return (
                    axum::http::StatusCode::CONFLICT,
                    ApiResponse::<serde_json::Value>::err(
                        "Deployment config changed while saving. Retry the update.",
                    ),
                )
                    .into_response();
            }
            Err(error) => {
                return ApiResponse::<serde_json::Value>::internal_err(
                    &error,
                    "Failed to save deployment config",
                )
                .into_response();
            }
        }
    }

    // -- Step 2: mode switching is now a deploy-time decision --
    // No longer call docker-proxy to start/stop containers at runtime.
    // The frontend should communicate that a redeploy is needed.
    if let Some(ref target_mode) = body.mode
        && (target_mode == "mta" || target_mode == "mirror")
    {
        tracing::info!(
            mode = %target_mode,
            user = %user.username,
            "Deployment mode config saved (requires redeploy to take effect)"
        );
    }

    // -- Step 3: audit log --
    let db = state.engine_db.clone();
    let username = user.username.clone();
    let mode_str = body.mode.clone().unwrap_or_default();
    tokio::spawn(async move {
        let _ = db
            .write_audit_log(
                &username,
                "update_deployment_config",
                Some("config"),
                Some(&mode_str),
                None,
                None,
            )
            .await;
    });

    let resolved = resolve_deployment_mode(&state).await;
    ApiResponse::ok(resolved).into_response()
}

fn merge_deployment_settings(
    merged: &mut serde_json::Value,
    body: &UpdateDeploymentMode,
) -> Result<(), String> {
    let incoming = serde_json::to_value(body).map_err(|error| error.to_string())?;
    let base = merged.as_object_mut().ok_or("Invalid deployment config")?;
    if let Some(fields) = incoming.as_object() {
        for (key, value) in fields.iter().filter(|(_, value)| !value.is_null()) {
            base.insert(key.clone(), value.clone());
        }
    }
    base.insert("mta_fail_open".into(), serde_json::Value::Bool(false));
    normalize_mta_numeric_bounds(merged);

    if body
        .mta_downstream_host
        .as_deref()
        .is_some_and(|host| host.trim().is_empty())
    {
        return Err("Downstream SMTP host is required".to_string());
    }
    let effective = normalize_mta_config(Some(merged.clone())).unwrap_or_default();
    let allows_plaintext = std::env::var("VIGILYX_ALLOW_PLAINTEXT_SMTP")
        .is_ok_and(|value| matches!(value.as_str(), "true" | "1"));
    for (label, key, port_key, starttls_key, target_changed, transport_changed) in [
        (
            "Downstream",
            "mta_downstream_host",
            "mta_downstream_port",
            "mta_starttls",
            body.mta_downstream_host.is_some() || body.mta_downstream_port.is_some(),
            body.mta_starttls.is_some(),
        ),
        (
            "Outbound",
            "mta_outbound_host",
            "mta_outbound_port",
            "mta_outbound_starttls",
            body.mta_outbound_host.is_some() || body.mta_outbound_port.is_some(),
            body.mta_outbound_starttls.is_some(),
        ),
    ] {
        let host = effective
            .get(key)
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .trim();
        if !host.is_empty() && (target_changed || transport_changed) {
            if effective
                .get(starttls_key)
                .and_then(|value| value.as_bool())
                == Some(false)
                && !allows_plaintext
            {
                return Err(format!(
                    "{label} plaintext SMTP requires VIGILYX_ALLOW_PLAINTEXT_SMTP=true on the deployment host"
                ));
            }
            if target_changed {
                let port = effective
                    .get(port_key)
                    .and_then(|value| value.as_u64())
                    .and_then(|port| u16::try_from(port).ok())
                    .unwrap_or(25);
                validate_downstream_host(host, port)?;
            }
        }
        if target_changed && let Some(value) = merged.get_mut(key) {
            *value = host.into();
        }
    }

    if let Some(hostname) = body.mta_hostname.as_deref() {
        let normalized = validate_mta_hostname(hostname.trim())?;
        merged["mta_hostname"] = normalized.into();
    }
    if let Some(domains) = body.mta_local_domains.as_deref() {
        merged["mta_local_domains"] = domains.trim().into();
    }

    Ok(())
}

fn clamp_json_u64(config: &mut serde_json::Value, key: &str, min: u64, max: u64) {
    let Some(value) = config.get(key).and_then(|value| value.as_u64()) else {
        return;
    };
    let clamped = value.clamp(min, max);
    if let Some(base) = config.as_object_mut() {
        base.insert(key.to_string(), serde_json::json!(clamped));
    }
}

fn normalize_mta_numeric_bounds(config: &mut serde_json::Value) {
    clamp_json_u64(config, "mta_downstream_port", MTA_PORT_MIN, MTA_PORT_MAX);
    clamp_json_u64(config, "mta_outbound_port", MTA_PORT_MIN, MTA_PORT_MAX);
    clamp_json_u64(
        config,
        "mta_inline_timeout_secs",
        MTA_INLINE_TIMEOUT_MIN_SECS,
        MTA_INLINE_TIMEOUT_MAX_SECS,
    );
    clamp_json_u64(
        config,
        "mta_max_connections",
        MTA_MAX_CONNECTIONS_MIN,
        MTA_MAX_CONNECTIONS_MAX,
    );
    clamp_json_u64(
        config,
        "mta_max_recipients",
        MTA_MAX_RECIPIENTS_MIN as u64,
        MTA_MAX_RECIPIENTS_MAX as u64,
    );
}

/// Resolution priority:
/// 1. `VIGILYX_MODE` env var - highest priority, hard ops override, UI locked
/// 2. Database (user UI selection)
/// 3. Auto-detection (service heartbeat status from in-memory state)
/// 4. Default `mirror`
///
/// Service detection uses in-memory heartbeat status (populated by internal
/// endpoints that Sniffer and MTA call periodically), NOT docker-proxy.
async fn resolve_deployment_mode(state: &AppState) -> DeploymentMode {
    // Detect service status from in-memory heartbeats (no docker-proxy calls)
    let sniffer_online = {
        let status = state.monitoring.sniffer_status.read().await;
        heartbeat_is_fresh(&status.last_update, Utc::now())
    };
    let mta_online = {
        let status = state.monitoring.mta_status.read().await;
        status.is_online_at(Utc::now())
    };

    let detected_services = DetectedServices {
        sniffer_online,
        mta_online,
    };

    let portal_mode = std::env::var("PORTAL_MODE")
        .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
        .unwrap_or(false);

    // Always read MTA config parameters from the DB regardless of the mode source
    let db_config = normalize_mta_config(
        match state.engine_db.get_config(DEPLOYMENT_MODE_KEY).await {
            Ok(Some(raw)) => serde_json::from_str::<serde_json::Value>(&raw).ok(),
            _ => None,
        },
    );

    // 1. VIGILYX_MODE env var - highest priority; locked=true tells the frontend to disallow switching
    if let Ok(env_mode) = std::env::var("VIGILYX_MODE") {
        let mode = env_mode.trim().to_lowercase();
        if mode == "mta" || mode == "mirror" {
            return DeploymentMode {
                mode,
                source: "env".into(),
                locked: true,
                mta_config: db_config.clone(),
                detected_services,
                portal_mode,
            };
        }
    }

    // 2. DB saved mode
    if let Some(ref cfg) = db_config
        && let Some(mode_str) = cfg.get("mode").and_then(|v| v.as_str())
    {
        let mode = mode_str.trim().to_lowercase();
        if mode == "mta" || mode == "mirror" {
            return DeploymentMode {
                mode,
                source: "db".into(),
                locked: false,
                mta_config: db_config.clone(),
                detected_services,
                portal_mode,
            };
        }
    }

    // 3. Auto-detection from service heartbeats
    if mta_online && !sniffer_online {
        return DeploymentMode {
            mode: "mta".into(),
            source: "auto".into(),
            locked: false,
            mta_config: db_config,
            detected_services,
            portal_mode,
        };
    }

    // 4. Default: mirror
    DeploymentMode {
        mode: "mirror".into(),
        source: "default".into(),
        locked: false,
        mta_config: db_config,
        detected_services,
        portal_mode,
    }
}

/// Validate the effective downstream relay target exactly the way the MTA runtime does.
fn validate_downstream_host(host: &str, port: u16) -> Result<(), String> {
    validate_mail_relay_host_resolved(host, port, DEFAULT_BLOCKED_MAIL_RELAY_HOSTNAMES)
        .map_err(|reason| format!("Downstream host blocked: {reason}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_downstream_host_valid() {
        assert!(validate_downstream_host("10.0.0.33", 25).is_ok());
        assert!(validate_downstream_host("192.0.2.25", 25).is_ok());
    }

    #[test]
    fn test_validate_downstream_host_blocked() {
        assert!(validate_downstream_host("169.254.169.254", 25).is_err());
        assert!(validate_downstream_host("localhost", 25).is_err());
        assert!(validate_downstream_host("127.0.0.1", 25).is_err());
        assert!(validate_downstream_host("http://evil.example", 25).is_err());
        assert!(validate_downstream_host("file:///etc/passwd", 25).is_err());
    }

    #[test]
    fn test_is_recently_updated_valid() {
        let now = Utc::now().to_rfc3339();
        assert!(heartbeat_is_fresh(&now, Utc::now()));
    }

    #[test]
    fn test_is_recently_updated_stale() {
        let old = (Utc::now() - chrono::Duration::seconds(60)).to_rfc3339();
        assert!(!heartbeat_is_fresh(&old, Utc::now()));
    }

    #[test]
    fn test_is_recently_updated_empty() {
        assert!(!heartbeat_is_fresh("", Utc::now()));
    }

    #[test]
    fn test_normalize_mta_config_injects_secure_fail_closed_default() {
        let config = normalize_mta_config(Some(serde_json::json!({
            "mta_downstream_host": "mail.example.com"
        })))
        .unwrap();

        assert_eq!(config["mta_fail_open"], serde_json::Value::Bool(false));
        assert_eq!(config["mta_max_recipients"], 50);
        assert_eq!(config["mta_downstream_host"], "mail.example.com");
    }

    #[test]
    fn test_normalize_mta_config_clamps_legacy_recipient_limit_on_read() {
        let config = normalize_mta_config(Some(serde_json::json!({
            "mta_max_recipients": 50_000
        })))
        .unwrap();

        assert_eq!(config["mta_max_recipients"], 10_000);
    }

    #[test]
    fn legacy_fail_open_is_never_reported_as_enabled() {
        let config =
            normalize_mta_config(Some(serde_json::json!({ "mta_fail_open": true }))).unwrap();
        assert_eq!(config["mta_fail_open"], false);
    }

    #[test]
    fn patch_keeps_unspecified_fields_and_explicit_empty_domains() {
        let mut stored = serde_json::json!({
            "mta_local_domains": "internal.example",
            "mta_outbound_host": "192.0.2.25",
            "mta_outbound_port": 25,
            "mta_fail_open": true
        });
        let patch = serde_json::from_value(serde_json::json!({ "mta_local_domains": "" })).unwrap();
        merge_deployment_settings(&mut stored, &patch).unwrap();

        assert_eq!(stored["mta_local_domains"], "");
        assert_eq!(stored["mta_outbound_host"], "192.0.2.25");
        assert_eq!(stored["mta_outbound_port"], 25);
        assert_eq!(stored["mta_fail_open"], false);
        assert!(stored.get("mta_downstream_port").is_none());
    }

    #[test]
    fn mta_status_requires_a_fresh_online_report() {
        let now = Utc::now();
        let mut status = super::super::system::MtaStatus {
            online: false,
            last_update: now.to_rfc3339(),
            ..Default::default()
        };
        assert!(!status.is_online_at(now));
        status.online = true;
        assert!(status.is_online_at(now));
        assert!(!status.is_online_at(now + chrono::Duration::seconds(30)));
        assert!(!status.is_online_at(now - chrono::Duration::seconds(1)));
    }

    #[test]
    fn test_normalize_mta_numeric_bounds_clamps_operational_limits() {
        let mut config = serde_json::json!({
            "mta_downstream_port": 0,
            "mta_outbound_port": 70_000,
            "mta_inline_timeout_secs": 600,
            "mta_max_connections": 50_000,
            "mta_max_recipients": 50_000
        });

        normalize_mta_numeric_bounds(&mut config);

        assert_eq!(config["mta_downstream_port"], 1);
        assert_eq!(config["mta_outbound_port"], 65_535);
        assert_eq!(config["mta_inline_timeout_secs"], 60);
        assert_eq!(config["mta_max_connections"], 1000);
        assert_eq!(config["mta_max_recipients"], 10_000);
    }

    #[test]
    fn test_normalize_mta_numeric_bounds_raises_recipient_limit_to_minimum() {
        let mut config = serde_json::json!({ "mta_max_recipients": 0 });
        normalize_mta_numeric_bounds(&mut config);
        assert_eq!(config["mta_max_recipients"], 1);
    }

    #[test]
    fn test_validate_mta_hostname_rejects_smtp_response_injection() {
        let result = validate_mta_hostname("mail\r\n250-STARTTLS");
        assert!(result.is_err());
    }
}
