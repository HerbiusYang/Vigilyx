//! API routes
//!
//! Routes organized by authentication requirement:
//!
//! Public routes (no authentication):
//! - /api/health — Health check (liveness)
//! - /api/health/live — K8s liveness probe
//! - /api/health/ready — K8s readiness probe (DB/Redis/Engine)
//! - /api/metrics — Prometheus metrics (INTERNAL_API_TOKEN)
//! - /api/auth/login — Login
//!
//! JWT-authenticated routes:
//! - /api/auth/* — Password change, WebSocket ticket
//! - /api/sessions/* — Session queries
//! - /api/stats/* — Statistics
//! - /api/system/* — System status
//! - /api/database/* — Database management
//! - /api/config/* — Configuration (sniffer, syslog, time policy, etc.)
//! - /api/config/setup-status — Initial setup status
//! - /api/audit/* — Audit logs, login history
//! - /api/security/* — Security engine (pipeline, IOC, whitelist, alerts, etc.)
//! - /api/admin/nlp/* — NLP model management
//! - /api/data-security/* — Data security (HTTP session analysis)
//!
//! Internal service routes (endpoint-scoped service-token authentication):
//! - /api/system/sniffer — Sniffer status update
//! - /api/import/* — Data import
//! - /api/internal/* — Internal component queries

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    middleware,
    response::IntoResponse,
    routing::{MethodRouter, delete, get, post, put},
};
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    sync::Arc,
};

use crate::AppState;
use crate::auth::{
    ChangePasswordRequest, ChangePasswordResponse, LoginRequest, build_token_cookie, handle_logout,
    handle_me, handle_platform_change_password, handle_platform_login, require_admin,
    require_audit_read, require_auth, require_data_security_read, require_internal_token,
    require_platform_roles_access, require_platform_users_manage, require_security_read,
    require_session_feedback, require_sessions_read, require_system_read, sanitize_login_username,
};
use crate::handlers;
use crate::handlers::data_security as data_security_handlers;
use crate::handlers::ioc_handlers;
use crate::handlers::privacy as privacy_handlers;
use crate::handlers::security as security_handlers;
use crate::handlers::syslog_config as syslog_handlers;
use crate::handlers::training as training_handlers;
use crate::handlers::yara as yara_handlers;
/// Extract client IP from direct connection.

/// SEC-H02: X-Forwarded-For is NOT trusted unless the direct connection comes from
/// a known reverse proxy (configured via `TRUSTED_PROXY_IPS` / `TRUSTED_PROXY_HOSTS`).
/// Without a trusted proxy, XFF is trivially spoofable and would bypass per-IP
/// rate limiting (CWE-348).
const DEFAULT_TRUSTED_PROXY_HOSTS: &[&str] = &[
    "localhost",
    "host.docker.internal",
    "caddy",
    "vigilyx-caddy",
];

fn admin_only<S>(router: MethodRouter<S>) -> MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.route_layer(middleware::from_fn(require_admin))
}

fn audit_read_only<S>(router: MethodRouter<S>) -> MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.route_layer(middleware::from_fn(require_audit_read))
}

fn sessions_read_only<S>(router: MethodRouter<S>) -> MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.route_layer(middleware::from_fn(require_sessions_read))
}

fn security_read_only<S>(router: MethodRouter<S>) -> MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.route_layer(middleware::from_fn(require_security_read))
}

fn threat_scene_read_only<S>(router: MethodRouter<S>) -> MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    // Scene rows include subjects, recipients, and associations to individual
    // messages. Their security permission must not bypass session access.
    security_read_only(sessions_read_only(router))
}

fn system_read_only<S>(router: MethodRouter<S>) -> MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.route_layer(middleware::from_fn(require_system_read))
}

fn build_trusted_proxy_ips(
    configured_ips: Option<&str>,
    configured_hosts: Option<&str>,
) -> HashSet<IpAddr> {
    let mut trusted = HashSet::from([
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ]);

    if let Some(raw_ips) = configured_ips
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        for entry in raw_ips
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            match entry.parse::<IpAddr>() {
                Ok(ip) => {
                    trusted.insert(ip);
                }
                Err(error) => {
                    tracing::warn!(
                        proxy_ip = entry,
                        error = %error,
                        "TRUSTED_PROXY_IPS: 无法解析条目"
                    );
                }
            }
        }
    }

    let configured_hosts = configured_hosts
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let (hosts, defaults_only): (Vec<&str>, bool) = match configured_hosts {
        Some(raw_hosts) => (
            raw_hosts
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .collect(),
            false,
        ),
        None => (DEFAULT_TRUSTED_PROXY_HOSTS.to_vec(), true),
    };

    for host in hosts {
        match (host, 0).to_socket_addrs() {
            Ok(addresses) => {
                let mut resolved_any = false;
                for address in addresses {
                    resolved_any = true;
                    trusted.insert(address.ip());
                }
                if !resolved_any && !defaults_only {
                    tracing::warn!(
                        proxy_host = host,
                        "TRUSTED_PROXY_HOSTS: 条目未解析出任何 IP"
                    );
                }
            }
            Err(error) => {
                if defaults_only {
                    tracing::debug!(
                        proxy_host = host,
                        error = %error,
                        "默认可信代理主机未解析，已跳过"
                    );
                } else {
                    tracing::warn!(
                        proxy_host = host,
                        error = %error,
                        "TRUSTED_PROXY_HOSTS: 无法解析条目"
                    );
                }
            }
        }
    }

    trusted
}

fn trusted_proxy_ips() -> &'static HashSet<IpAddr> {
    static TRUSTED_PROXIES: std::sync::LazyLock<HashSet<IpAddr>> = std::sync::LazyLock::new(|| {
        let configured_ips = std::env::var("TRUSTED_PROXY_IPS").ok();
        let configured_hosts = std::env::var("TRUSTED_PROXY_HOSTS").ok();
        build_trusted_proxy_ips(configured_ips.as_deref(), configured_hosts.as_deref())
    });

    &TRUSTED_PROXIES
}

fn extract_client_ip_with_trusted(
    headers: &axum::http::HeaderMap,
    direct_addr: SocketAddr,
    trusted_proxies: &HashSet<IpAddr>,
) -> IpAddr {
    if trusted_proxies.contains(&direct_addr.ip())
        && let Some(client_ip) = extract_forwarded_client_ip(headers, trusted_proxies)
    {
        return client_ip;
    }

    direct_addr.ip()
}

/// Resolve the real client IP from an X-Forwarded-For chain.
///
/// Proxies append the address they observed to the *right* of the chain, so
/// the rightmost untrusted hop is the address the closest trusted proxy
/// actually connected from. Everything further left is client-controlled and
/// must never be trusted (CWE-348). Taking the *leftmost* untrusted hop would
/// be wrong: an attacker can prepend arbitrary XFF entries to pin a victim's
/// IP and trigger their login lockout / consume their rate-limit budget
/// (SEC-08).
///
/// Returns `None` when there is no usable untrusted hop (missing header or a
/// fully-trusted chain); callers then fall back to the direct peer address.
fn extract_forwarded_client_ip(
    headers: &axum::http::HeaderMap,
    trusted_proxies: &HashSet<IpAddr>,
) -> Option<IpAddr> {
    let xff = headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())?;

    let forwarded_ips: Vec<IpAddr> = xff
        .split(',')
        .map(str::trim)
        .filter_map(|value| value.parse::<IpAddr>().ok())
        .collect();

    let untrusted_count = forwarded_ips
        .iter()
        .filter(|ip| !trusted_proxies.contains(ip))
        .count();

    let client_ip = *forwarded_ips
        .iter()
        .rev()
        .find(|ip| !trusted_proxies.contains(ip))?;

    // Multiple untrusted hops are expected when the client sits behind its own
    // proxies, but can also indicate header forgery; log for visibility.
    if untrusted_count > 1 {
        tracing::warn!(
            x_forwarded_for = xff,
            client_ip = %client_ip,
            untrusted_hops = untrusted_count,
            "X-Forwarded-For chain has multiple untrusted hops; using rightmost"
        );
    }

    Some(client_ip)
}

pub(crate) fn extract_client_ip(
    headers: &axum::http::HeaderMap,
    direct_addr: SocketAddr,
) -> IpAddr {
    extract_client_ip_with_trusted(headers, direct_addr, trusted_proxy_ips())
}

pub(crate) fn request_originates_from_internal_network(
    headers: &axum::http::HeaderMap,
    direct_addr: SocketAddr,
) -> bool {
    let configured_cidrs = std::env::var("INTERNAL_API_SOURCE_CIDRS")
        .unwrap_or_else(|_| "127.0.0.1/32,::1/128".to_string());
    request_originates_from_configured_networks(headers, direct_addr, &configured_cidrs)
}

fn request_originates_from_configured_networks(
    headers: &axum::http::HeaderMap,
    direct_addr: SocketAddr,
    configured_cidrs: &str,
) -> bool {
    let trusted_proxies = trusted_proxy_ips();
    let client_ip = if trusted_proxies.contains(&direct_addr.ip()) {
        extract_forwarded_client_ip(headers, trusted_proxies)
    } else {
        Some(direct_addr.ip())
    };

    client_ip.is_some_and(|ip| {
        configured_cidrs
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .any(|cidr| ip_matches_cidr(ip, cidr))
    })
}

fn ip_matches_cidr(ip: IpAddr, cidr: &str) -> bool {
    let (network, prefix) = match cidr.split_once('/') {
        Some((network, prefix)) => {
            let Ok(network) = network.parse::<IpAddr>() else {
                return false;
            };
            let Ok(prefix) = prefix.parse::<u8>() else {
                return false;
            };
            (network, prefix)
        }
        None => return cidr.parse::<IpAddr>().is_ok_and(|allowed| allowed == ip),
    };

    match (ip, network) {
        (IpAddr::V4(ip), IpAddr::V4(network)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            u32::from(ip) & mask == u32::from(network) & mask
        }
        (IpAddr::V6(ip), IpAddr::V6(network)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            u128::from(ip) & mask == u128::from(network) & mask
        }
        _ => false,
    }
}

fn forwarded_proto(headers: &axum::http::HeaderMap) -> Option<&str> {
    if let Some(proto) = headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(',').next())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return Some(proto);
    }

    headers
        .get("forwarded")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value.split(',').find_map(|entry| {
                entry.split(';').find_map(|part| {
                    let (key, value) = part.split_once('=')?;
                    if !key.trim().eq_ignore_ascii_case("proto") {
                        return None;
                    }
                    Some(value.trim().trim_matches('"'))
                })
            })
        })
        .filter(|value| !value.is_empty())
}

pub(crate) fn request_is_secure(
    headers: &axum::http::HeaderMap,
    direct_addr: SocketAddr,
    default_secure: bool,
) -> bool {
    if trusted_proxy_ips().contains(&direct_addr.ip())
        && let Some(proto) = forwarded_proto(headers)
    {
        return proto.eq_ignore_ascii_case("https");
    }

    default_secure
}

pub(crate) fn extract_user_agent(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

/// Login handler (per-IP rate limiting + audit logging)
/// SEC: set the HttpOnly JWT cookie via Set-Cookie when login succeeds.
async fn login(
    State(state): State<Arc<AppState>>,
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(request): Json<LoginRequest>,
) -> axum::response::Response {
    let client_ip = extract_client_ip(&headers, addr);
    let ip = client_ip.to_string();
    let secure_cookie = request_is_secure(&headers, addr, state.secure_cookie);
    let response = handle_platform_login(
        &state.auth.config,
        &state.engine_db,
        &state.auth.login_rate_limiter,
        client_ip,
        &request,
    )
    .await;

    // Record login attempt (success or failure)
    let db = state.engine_db.clone();
    let username = sanitize_login_username(&request.username);
    let success = response.success;
    let reason = response.error.clone();
    let ip_clone = ip.clone();
    tokio::spawn(async move {
        if let Err(e) = db
            .record_login(&username, success, Some(&ip_clone), reason.as_deref())
            .await
        {
            tracing::error!(error = %e, "审计: 登录记录写入失败");
        }
        if success
            && let Err(e) = db
                .write_audit_log(&username, "login", None, None, None, Some(&ip_clone))
                .await
        {
            tracing::error!(error = %e, "审计: 登录审计日志写入失败");
        }
    });

    // Set the HttpOnly cookie on successful login; the JWT stays server-side and is not serialized into the JSON body.
    if let Some(ref token) = response.token {
        let cookie_val =
            build_token_cookie(token, state.auth.config.token_expire_secs, secure_cookie);
        let mut resp_headers = axum::http::HeaderMap::new();
        if let Ok(val) = cookie_val.parse() {
            resp_headers.insert(axum::http::header::SET_COOKIE, val);
        }
        (resp_headers, Json(response)).into_response()
    } else {
        Json(response).into_response()
    }
}

/// SEC-H02: Issue one-time WebSocket ticket (avoids JWT in URL)
async fn ws_ticket(
    State(state): State<Arc<AppState>>,
    user: crate::auth::AuthenticatedUser,
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    let client_ip = extract_client_ip(&headers, addr);
    let user_agent = extract_user_agent(&headers);

    let platform_user = match state.engine_db.get_platform_auth_user_by_id(&user.id).await {
        Ok(Some(platform_user)) if platform_user.is_active => platform_user,
        Ok(_) => return axum::http::StatusCode::UNAUTHORIZED.into_response(),
        Err(error) => {
            tracing::error!(error = %error, "failed to load WebSocket ticket principal");
            return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    match state.ws_tickets.issue_with_token_version(
        &platform_user.username,
        platform_user.token_version,
        client_ip,
        user_agent.as_deref(),
    ) {
        Some(ticket) => (
            axum::http::StatusCode::OK,
            Json(serde_json::json!({ "ticket": ticket })),
        )
            .into_response(),
        None => {
            // SEC-M12: Rate limited, return 429
            (
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({
                    "error": "票据服务繁忙，请稍后重试"
                })),
            )
                .into_response()
        }
    }
}

/// GET /api/auth/me - return the currently authenticated user (used for cookie-session validation).
async fn me(user: crate::auth::AuthenticatedUser) -> impl IntoResponse {
    handle_me(user).await
}

/// POST /api/auth/logout - revoke existing JWTs and clear the HttpOnly cookie.
async fn logout(
    State(state): State<Arc<AppState>>,
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    headers: axum::http::HeaderMap,
    user: crate::auth::AuthenticatedUser,
) -> axum::response::Response {
    // JWTs are also accepted via Authorization headers, so logout must revoke
    // the current token generation, not just clear the browser cookie.
    // SEC M-1: revocation is per user — bumping a global counter here let any
    // single logout invalidate every operator's session platform-wide.
    if let Err(e) = state
        .engine_db
        .bump_platform_user_token_version(&user.id)
        .await
    {
        return crate::handlers::ApiResponse::<serde_json::Value>::server_error(
            &e,
            "Failed to revoke auth tokens during logout",
        )
        .into_response();
    }

    state.ws_tickets.clear();
    // SEC (round-5): revoke only this user's live dashboard sockets; the
    // global epoch previously broke every operator's WebSocket on any logout.
    crate::websocket::invalidate_websocket_sessions_for_user(&state, &user.username);

    let db = state.engine_db.clone();
    let username = user.username;
    tokio::spawn(async move {
        if let Err(e) = db
            .write_audit_log(&username, "logout", Some("auth"), None, None, None)
            .await
        {
            tracing::error!(error = %e, "审计: 登出审计日志写入失败");
        }
    });

    let secure_cookie = request_is_secure(&headers, addr, state.secure_cookie);
    handle_logout(secure_cookie).await.into_response()
}

/// Change password (with audit logging)
/// SEC-M04: Extract username from JWT for audit trail (CWE-862)
async fn change_password(
    State(state): State<Arc<AppState>>,
    user: crate::auth::AuthenticatedUser,
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(request): Json<ChangePasswordRequest>,
) -> Json<ChangePasswordResponse> {
    let client_ip = extract_client_ip(&headers, addr);
    let response = match state.engine_db.get_platform_auth_user_by_id(&user.id).await {
        Ok(Some(platform_user)) => {
            handle_platform_change_password(
                &state.auth.config,
                &state.engine_db,
                &platform_user,
                &state.auth.login_rate_limiter,
                client_ip,
                &request,
            )
            .await
        }
        Ok(None) => ChangePasswordResponse {
            success: false,
            error: Some("用户不存在或已失效".into()),
        },
        Err(error) => {
            tracing::error!(error = %error, "Platform user lookup failed during password change");
            ChangePasswordResponse {
                success: false,
                error: Some("密码保存失败，请重试".into()),
            }
        }
    };

    if response.success {
        state.ws_tickets.clear();
        crate::websocket::invalidate_websocket_sessions(&state);

        let db = state.engine_db.clone();
        let username = user.username.clone();
        tokio::spawn(async move {
            if let Err(e) = db
                .write_audit_log(&username, "change_password", Some("auth"), None, None, None)
                .await
            {
                tracing::error!(error = %e, "审计: 密码修改审计日志写入失败");
            }
        });
    }

    Json(response)
}

/// Build API routes
pub fn api_routes(state: Arc<AppState>) -> Router<Arc<AppState>> {
    // Public routes (no authentication)
    let public_routes = Router::new()
        // Health checks (K8s probes)
        .route("/health", get(handlers::health_check))
        .route("/health/live", get(handlers::health::liveness))
        .route("/health/ready", get(handlers::health::public_readiness))
        // Login
        .route(
            "/auth/login",
            post(login).layer(DefaultBodyLimit::max(8 * 1024)),
        );

    // Protected routes (JWT authentication)
    let protected_routes = Router::new()
        // Session info (cookie-auth validation)
        .route("/auth/me", get(me))
        // Logout (clear the HttpOnly cookie)
        .route("/auth/logout", post(logout))
        // Password change (authenticated)
        .route("/auth/change-password", post(change_password))
        // SEC-H02: WebSocket ticket (authenticated)
        .route("/auth/ws-ticket", post(ws_ticket))
        // Sessions
        .route(
            "/sessions",
            sessions_read_only(get(handlers::list_sessions)),
        )
        .route(
            "/sessions/count",
            sessions_read_only(get(handlers::count_sessions)),
        )
        .route(
            "/sessions/{id}",
            sessions_read_only(get(handlers::get_session)),
        )
        .route(
            "/sessions/{id}/eml",
            sessions_read_only(get(handlers::download_eml)),
        )
        .route(
            "/sessions/{id}/attachments/{index}",
            sessions_read_only(get(handlers::download_attachment)),
        )
        .route(
            "/sessions/{id}/related",
            sessions_read_only(get(handlers::get_related_sessions)),
        )
        // Session security verdict
        .route(
            "/sessions/{id}/verdict",
            sessions_read_only(get(security_handlers::get_session_verdict)),
        )
        .route(
            "/sessions/{id}/security-results",
            sessions_read_only(get(security_handlers::get_session_security_results)),
        )
        // Rescan session
        .route(
            "/sessions/{id}/rescan",
            admin_only(post(security_handlers::rescan_session)),
        )
        .route(
            "/sessions/{id}/whitelist",
            admin_only(post(security_handlers::whitelist_session)),
        )
        // Session feedback
        .route(
            "/sessions/{id}/feedback",
            sessions_read_only(get(security_handlers::get_session_feedback)).merge(
                post(security_handlers::submit_feedback)
                    .route_layer(middleware::from_fn(require_session_feedback)),
            ),
        )
        .route(
            "/security/ds-learning",
            security_read_only(get(security_handlers::get_ds_learning_state)),
        )
        .route(
            "/security/ds-learning/samples",
            get(security_handlers::get_ds_learning_samples),
        )
        .route(
            "/security/ds-learning/model",
            admin_only(post(security_handlers::install_ds_model)),
        )
        .route(
            "/security/ds-learning/rollback",
            admin_only(post(security_handlers::rollback_ds_model)),
        )
        .route(
            "/privacy/access-requests",
            get(privacy_handlers::list_access_requests)
                .post(privacy_handlers::create_access_request),
        )
        .route(
            "/privacy/access-requests/{id}/approve",
            post(privacy_handlers::approve_access_request),
        )
        .route(
            "/privacy/access-requests/{id}/reject",
            post(privacy_handlers::reject_access_request),
        )
        .route(
            "/privacy/access-requests/{id}/revoke",
            post(privacy_handlers::revoke_access_request),
        )
        .route(
            "/privacy/access-requests/{id}/lease",
            get(privacy_handlers::acquire_privacy_lease),
        )
        .route(
            "/privacy/context",
            get(privacy_handlers::get_privacy_context),
        )
        .route(
            "/privacy/factor",
            post(privacy_handlers::set_operator_factor),
        )
        .route("/config/privacy", get(privacy_handlers::get_privacy_policy))
        .route(
            "/config/privacy",
            admin_only(put(privacy_handlers::update_privacy_policy)),
        )
        // Statistics
        .route("/stats", system_read_only(get(handlers::get_stats)))
        .route(
            "/stats/external-logins",
            system_read_only(get(handlers::get_external_login_stats)),
        )
        // System status
        .route(
            "/system/status",
            system_read_only(get(handlers::get_system_status)),
        )
        .route(
            "/system/metrics",
            system_read_only(get(handlers::get_system_metrics)),
        )
        .route(
            "/system/interfaces",
            system_read_only(get(handlers::get_host_interfaces)),
        )
        // Database management
        .route(
            "/database/rotate-config",
            admin_only(get(handlers::get_rotate_config).put(handlers::update_rotate_config)),
        )
        .route(
            "/database/clear",
            admin_only(delete(handlers::clear_database)),
        )
        .route(
            "/database/factory-reset",
            admin_only(post(handlers::factory_reset)),
        )
        .route(
            "/database/precise-clear",
            admin_only(post(handlers::precise_clear)),
        )
        // Audit logs and login history
        .route(
            "/audit/logs",
            audit_read_only(get(handlers::list_audit_logs)),
        )
        .route(
            "/audit/login-history",
            audit_read_only(get(handlers::list_login_history)),
        )
        // Syslog Configuration
        .route(
            "/config/syslog",
            admin_only(
                get(syslog_handlers::get_syslog_config).put(syslog_handlers::update_syslog_config),
            ),
        )
        .route(
            "/config/syslog/test",
            admin_only(post(syslog_handlers::test_syslog_connection)),
        )
        // Comment retained in English.
        .route(
            "/config/setup-status",
            admin_only(get(handlers::get_setup_status).put(handlers::update_setup_status)),
        )
        .route(
            "/config/ui-preferences",
            system_read_only(get(handlers::get_ui_preferences)),
        )
        .route(
            "/config/ui-preferences",
            put(handlers::update_ui_preferences),
        )
        // Deployment mode (mirror / mta)
        .route(
            "/config/deployment-mode",
            admin_only(get(handlers::get_deployment_mode).put(handlers::update_deployment_mode)),
        )
        // Sniffer / data security configuration (webmail_servers, http_ports)
        .route(
            "/config/sniffer",
            admin_only(
                get(security_handlers::get_sniffer_config)
                    .put(security_handlers::update_sniffer_config),
            ),
        )
        // Time policy configuration
        .route(
            "/config/time-policy",
            admin_only(
                get(security_handlers::get_time_policy_config)
                    .put(security_handlers::update_time_policy_config),
            ),
        );

    // Security engine API
    let security_routes = Router::new()
        // Pipeline configuration
        .route(
            "/security/pipeline",
            admin_only(
                get(security_handlers::get_pipeline_config)
                    .put(security_handlers::update_pipeline_config),
            ),
        )
        // Module metadata
        .route(
            "/security/modules",
            security_read_only(get(security_handlers::get_modules_metadata)),
        )
        // IOC
        .route(
            "/security/ioc",
            admin_only(get(ioc_handlers::list_ioc).post(ioc_handlers::add_ioc)),
        )
        .route(
            "/security/ioc/calibration",
            admin_only(get(ioc_handlers::get_ioc_calibration)),
        )
        .route(
            "/security/ioc/{id}",
            admin_only(delete(ioc_handlers::delete_ioc)),
        )
        .route(
            "/security/ioc/{id}/telemetry",
            admin_only(get(ioc_handlers::get_ioc_telemetry)),
        )
        .route(
            "/security/ioc/{id}/extend",
            admin_only(put(ioc_handlers::extend_ioc)),
        )
        .route(
            "/security/ioc/import",
            admin_only(post(ioc_handlers::import_ioc)),
        )
        .route(
            "/security/ioc/import-batch",
            admin_only(post(ioc_handlers::import_ioc_batch)),
        )
        .route(
            "/security/ioc/export",
            admin_only(get(ioc_handlers::export_ioc)),
        )
        // Comment retained in English.
        .route(
            "/security/whitelist",
            admin_only(
                get(security_handlers::get_whitelist)
                    .post(security_handlers::add_whitelist_entry)
                    .put(security_handlers::update_whitelist),
            ),
        )
        .route(
            "/security/whitelist/{id}",
            admin_only(delete(security_handlers::delete_whitelist_entry)),
        )
        // Comment retained in English.
        .route(
            "/security/rules",
            admin_only(
                get(security_handlers::list_disposition_rules)
                    .post(security_handlers::create_disposition_rule),
            ),
        )
        .route(
            "/security/rules/{id}",
            admin_only(put(security_handlers::update_disposition_rule)),
        )
        .route(
            "/security/rules/{id}",
            admin_only(delete(security_handlers::delete_disposition_rule)),
        )
        // Quarantine (MTA mode)
        .route(
            "/security/quarantine",
            audit_read_only(get(security_handlers::quarantine::list_quarantine)),
        )
        .route(
            "/security/quarantine/stats",
            audit_read_only(get(security_handlers::quarantine::quarantine_stats)),
        )
        .route(
            "/security/quarantine/{id}/release",
            admin_only(post(security_handlers::quarantine::release_quarantine)),
        )
        .route(
            "/security/quarantine/{id}/reconcile",
            admin_only(post(security_handlers::quarantine::reconcile_quarantine)),
        )
        .route(
            "/security/quarantine/{id}/preview",
            audit_read_only(get(security_handlers::quarantine::preview_quarantine)),
        )
        .route(
            "/security/quarantine/{id}",
            admin_only(delete(security_handlers::quarantine::delete_quarantine)),
        )
        // Security alerts (P0-P3)
        .route(
            "/security/alerts",
            admin_only(get(security_handlers::list_security_alerts)),
        )
        .route(
            "/security/alerts/{id}/acknowledge",
            admin_only(post(security_handlers::acknowledge_security_alert)),
        )
        // YARA
        .route(
            "/security/yara-rules",
            admin_only(get(yara_handlers::list_yara_rules).post(yara_handlers::create_yara_rule)),
        )
        .route(
            "/security/yara-rules/{id}",
            admin_only(put(yara_handlers::update_yara_rule)),
        )
        .route(
            "/security/yara-rules/{id}",
            admin_only(delete(yara_handlers::delete_yara_rule)),
        )
        .route(
            "/security/yara-rules/{id}/toggle",
            admin_only(put(yara_handlers::toggle_yara_rule)),
        )
        .route(
            "/security/yara-rules/validate",
            admin_only(post(yara_handlers::validate_yara_rule)),
        )
        // Recent verdicts (paginated)
        .route(
            "/security/verdicts",
            security_read_only(get(security_handlers::list_recent_verdicts)),
        )
        .route(
            "/security/semantic-model",
            security_read_only(get(security_handlers::get_semantic_model)),
        )
        .route(
            "/security/delivery-risk/details",
            sessions_read_only(security_read_only(get(
                security_handlers::list_delivery_risk_details,
            ))),
        )
        // Security statistics and engine status
        .route(
            "/security/stats",
            security_read_only(get(security_handlers::get_security_stats)),
        )
        .route(
            "/security/engine-status",
            security_read_only(get(security_handlers::get_engine_status)),
        )
        // Rescan
        .route(
            "/security/rescan",
            admin_only(post(security_handlers::trigger_rescan)),
        )
        // Feedback statistics
        .route(
            "/security/feedback/stats",
            security_read_only(get(security_handlers::get_feedback_stats)),
        )
        // AI service configuration
        .route(
            "/security/ai-config",
            admin_only(
                get(security_handlers::get_ai_config).put(security_handlers::update_ai_config),
            ),
        )
        .route(
            "/security/ai-config/test",
            admin_only(post(security_handlers::test_ai_connection)),
        )
        // Content detection rules
        .route(
            "/security/content-rules",
            security_read_only(get(security_handlers::get_content_rules)),
        )
        // Keyword override configuration
        .route(
            "/security/keyword-overrides",
            admin_only(
                get(security_handlers::get_keyword_overrides)
                    .put(security_handlers::update_keyword_overrides),
            ),
        )
        // Module data override configuration
        .route(
            "/security/module-data-overrides",
            admin_only(
                get(security_handlers::get_module_data_overrides)
                    .put(security_handlers::update_module_data_overrides),
            ),
        )
        // Email alert configuration
        .route(
            "/security/email-alert",
            admin_only(
                get(security_handlers::get_email_alert_config)
                    .put(security_handlers::update_email_alert_config),
            ),
        )
        .route(
            "/security/email-alert/test",
            admin_only(post(security_handlers::test_email_alert)),
        )
        .route(
            "/security/wechat-alert",
            admin_only(
                get(security_handlers::get_wechat_alert_config)
                    .put(security_handlers::update_wechat_alert_config),
            ),
        )
        .route(
            "/security/wechat-alert/test",
            admin_only(post(security_handlers::test_wechat_alert)),
        )
        // Comment retained in English.
        .route(
            "/security/intel-whitelist",
            admin_only(
                get(security_handlers::list_intel_whitelist)
                    .post(security_handlers::add_intel_clean),
            ),
        )
        .route(
            "/security/intel-whitelist/{id}",
            admin_only(delete(security_handlers::delete_intel_whitelist)),
        )
        // Intel source configuration (VT / AbuseIPDB)
        .route(
            "/security/intel-config",
            admin_only(
                get(security_handlers::get_intel_config)
                    .put(security_handlers::update_intel_config),
            ),
        )
        // Threat scenes (bulk mailing + bounce harvest)
        .route(
            "/security/threat-scenes",
            threat_scene_read_only(get(security_handlers::list_threat_scenes)),
        )
        .route(
            "/security/threat-scenes/stats",
            security_read_only(get(security_handlers::threat_scene_stats)),
        )
        .route(
            "/security/threat-scenes/{id}",
            threat_scene_read_only(get(security_handlers::get_threat_scene)),
        )
        .route(
            "/security/threat-scenes/{id}",
            admin_only(delete(security_handlers::delete_threat_scene)),
        )
        .route(
            "/security/threat-scenes/{id}/emails",
            threat_scene_read_only(get(security_handlers::get_scene_emails)),
        )
        .route(
            "/security/threat-scenes/{id}/acknowledge",
            admin_only(post(security_handlers::acknowledge_scene)),
        )
        .route(
            "/security/threat-scenes/{id}/block",
            admin_only(post(security_handlers::block_scene)),
        )
        .route(
            "/security/threat-scenes/{id}/resolve",
            admin_only(post(security_handlers::resolve_scene)),
        )
        .route(
            "/security/scene-rules",
            admin_only(
                get(security_handlers::get_scene_rules).put(security_handlers::update_scene_rules),
            ),
        );

    // NLP model management API
    let admin_routes = Router::new()
        .route(
            "/admin/nlp/train",
            post(training_handlers::trigger_nlp_training),
        )
        .route(
            "/admin/nlp/approve",
            post(training_handlers::approve_nlp_model),
        )
        .route(
            "/admin/nlp/status",
            get(training_handlers::get_nlp_training_status),
        )
        .route(
            "/admin/nlp/samples",
            get(training_handlers::get_training_samples),
        )
        .route(
            "/admin/nlp/samples/export",
            get(training_handlers::export_training_samples),
        )
        .route(
            "/admin/nlp/samples/{id}",
            delete(training_handlers::delete_training_sample)
                .put(training_handlers::update_training_sample),
        )
        .route(
            "/admin/nlp/progress",
            get(training_handlers::get_training_progress),
        )
        .route(
            "/admin/nlp/stats",
            get(training_handlers::get_training_stats),
        )
        .layer(middleware::from_fn(require_admin));

    // Persistent platform identity and RBAC management.  These routes are
    // narrower than the legacy admin surface and are authorized by the
    // persisted permission catalog rather than the JWT role claim.
    let platform_user_routes = Router::new()
        .route(
            "/admin/users",
            get(handlers::platform::list_users).post(handlers::platform::create_user),
        )
        .route(
            "/admin/users/{id}",
            put(handlers::platform::update_user).delete(handlers::platform::disable_user),
        )
        .layer(middleware::from_fn(require_platform_users_manage));

    let platform_role_routes = Router::new()
        .route(
            "/admin/roles",
            get(handlers::platform::list_roles).post(handlers::platform::create_role),
        )
        .route(
            "/admin/roles/{id}",
            put(handlers::platform::update_role).delete(handlers::platform::delete_role),
        )
        .route(
            "/admin/permissions",
            get(handlers::platform::list_permissions),
        )
        .layer(middleware::from_fn(require_platform_roles_access));

    // Data security API (HTTP sessions + unified outbound email review)
    let data_security_routes = Router::new()
        .route(
            "/data-security/stats",
            get(data_security_handlers::get_data_security_stats),
        )
        .route(
            "/data-security/email-reviews/stats",
            get(data_security_handlers::get_outbound_email_review_stats),
        )
        .route(
            "/data-security/email-reviews",
            get(data_security_handlers::list_outbound_email_reviews),
        )
        .route(
            "/data-security/email-reviews/{id}",
            get(data_security_handlers::get_outbound_email_review),
        )
        .route(
            "/data-security/incidents",
            get(data_security_handlers::list_data_security_incidents),
        )
        .route(
            "/data-security/incidents/{id}",
            get(data_security_handlers::get_data_security_incident),
        )
        .route(
            "/data-security/http-sessions",
            get(data_security_handlers::list_http_sessions),
        )
        .route(
            "/data-security/http-sessions/{id}",
            get(data_security_handlers::get_http_session),
        )
        .route(
            "/data-security/http-sessions/{id}/body",
            get(data_security_handlers::download_http_session_body),
        )
        .route(
            "/data-security/engine-status",
            get(data_security_handlers::get_data_security_engine_status),
        )
        .layer(middleware::from_fn(require_data_security_read));

    // Internal service routes (sniffer/engine, endpoint-scoped token auth)
    let internal_routes = Router::new()
        // SEC-M06: Prometheus metrics (internal route, token auth, CWE-306)
        .route("/metrics", get(crate::metrics::metrics_handler))
        .route("/internal/health/ready", get(handlers::health::readiness))
        // Sniffer status update
        .route("/system/sniffer", post(handlers::update_sniffer_status))
        // MTA proxy status update
        .route("/system/mta", post(handlers::update_mta_status))
        // Data import
        .route("/import/sessions", post(handlers::import_sessions))
        .route("/import/stats", post(handlers::update_stats))
        // Data security HTTP session import
        .route(
            "/data-security/import/http-sessions",
            post(data_security_handlers::import_http_sessions),
        )
        // Engine status query (internal component auth)
        .route(
            "/internal/engine-status",
            get(security_handlers::get_engine_status),
        )
        // Sniffer data security configuration (internal auth)
        .route(
            "/internal/sniffer-config",
            get(security_handlers::get_sniffer_config_internal),
        );

    // Merge protected routes and apply JWT auth middleware
    let authed = protected_routes
        .merge(security_routes)
        .merge(admin_routes)
        .merge(platform_user_routes)
        .merge(platform_role_routes)
        .merge(data_security_routes)
        .layer(middleware::from_fn_with_state(state, require_auth));

    // Internal routes with token auth middleware
    let internal_authed = internal_routes
        .layer(middleware::from_fn(crate::auth::require_internal_origin))
        .layer(middleware::from_fn(require_internal_token));

    // Final merge: public + internal (token) + JWT-authenticated
    public_routes.merge(internal_authed).merge(authed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderValue};
    use proptest::prelude::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    #[tokio::test]
    async fn threat_scene_routes_require_security_and_sessions_read() {
        use axum::{Extension, body::Body, http::Request};
        use tower::ServiceExt;

        for (permissions, expected) in [
            (vec!["security.read"], axum::http::StatusCode::FORBIDDEN),
            (vec!["sessions.read"], axum::http::StatusCode::FORBIDDEN),
            (vec!["audit.read"], axum::http::StatusCode::FORBIDDEN),
            (
                vec!["security.read", "sessions.read"],
                axum::http::StatusCode::OK,
            ),
        ] {
            let user = crate::auth::AuthenticatedUser {
                id: "synthetic-scene-user".into(),
                role_id: "role-custom".into(),
                username: "scene-reader".into(),
                display_name: "Scene Reader".into(),
                role: "viewer".into(),
                permissions: permissions.into_iter().map(str::to_string).collect(),
                must_change_password: false,
                session_id: "synthetic-auth-session".into(),
            };
            for path in [
                "/security/threat-scenes",
                "/security/threat-scenes/00000000-0000-0000-0000-000000000001",
                "/security/threat-scenes/00000000-0000-0000-0000-000000000001/emails",
            ] {
                let app = Router::new()
                    .route(path, threat_scene_read_only(get(|| async { "ok" })))
                    .layer(Extension(user.clone()));
                let response = app
                    .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(response.status(), expected, "route: {path}");
            }
        }
    }

    #[test]
    fn trusted_proxy_uses_forwarded_client_ip() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.24, 127.0.0.1"),
        );

        let direct_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8088));
        let trusted = HashSet::from([IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let client_ip = extract_client_ip_with_trusted(&headers, direct_addr, &trusted);
        assert_eq!(client_ip, "198.51.100.24".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn trusted_proxy_uses_rightmost_untrusted_hop() {
        // Spoofed victim IP prepended by the client + real client IP appended
        // by the trusted proxy: must use the rightmost untrusted hop (SEC-08),
        // otherwise an attacker can pin a victim's login lockout / rate limit.
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.66, 198.51.100.24"),
        );

        let direct_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8088));
        let trusted = HashSet::from([IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let client_ip = extract_client_ip_with_trusted(&headers, direct_addr, &trusted);
        assert_eq!(client_ip, "198.51.100.24".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn no_xff_falls_back_to_direct_addr() {
        let headers = HeaderMap::new();

        let direct_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8088));
        let trusted = HashSet::from([IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let client_ip = extract_client_ip_with_trusted(&headers, direct_addr, &trusted);
        assert_eq!(client_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn single_trusted_hop_falls_back_to_direct_addr() {
        // Chain contains only a trusted hop: no usable client address.
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("127.0.0.1"));

        let direct_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8088));
        let trusted = HashSet::from([IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let client_ip = extract_client_ip_with_trusted(&headers, direct_addr, &trusted);
        assert_eq!(client_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn fully_trusted_chain_falls_back_to_direct_addr() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("127.0.0.1, ::1"),
        );

        let direct_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8088));
        let trusted = HashSet::from([
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ]);

        let client_ip = extract_client_ip_with_trusted(&headers, direct_addr, &trusted);
        assert_eq!(client_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn fully_untrusted_chain_uses_rightmost_hop() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.1, 203.0.113.2"),
        );

        let direct_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8088));
        let trusted = HashSet::from([IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let client_ip = extract_client_ip_with_trusted(&headers, direct_addr, &trusted);
        assert_eq!(client_ip, "203.0.113.2".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn untrusted_proxy_ignores_forwarded_client_ip() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.24"));

        let direct_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 9), 8088));
        let trusted = HashSet::new();

        let client_ip = extract_client_ip_with_trusted(&headers, direct_addr, &trusted);
        assert_eq!(client_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)));
    }

    #[test]
    fn default_trusted_proxy_config_keeps_loopback_and_localhost() {
        let trusted = build_trusted_proxy_ips(None, Some("localhost"));

        assert!(trusted.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(trusted.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn request_is_secure_respects_https_forwarded_proto_from_trusted_proxy() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));

        let direct_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8088));
        assert!(request_is_secure(&headers, direct_addr, false));
    }

    #[test]
    fn request_is_secure_ignores_untrusted_forwarded_proto() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));

        let direct_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 8088));
        assert!(!request_is_secure(&headers, direct_addr, false));
    }

    #[test]
    fn internal_route_rejects_external_client_behind_trusted_proxy() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.24"));

        let direct_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8088));
        assert!(!request_originates_from_internal_network(
            &headers,
            direct_addr
        ));
    }

    #[test]
    fn internal_route_rejects_arbitrary_private_client() {
        let headers = HeaderMap::new();
        let direct_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 9), 8088));

        assert!(!request_originates_from_configured_networks(
            &headers,
            direct_addr,
            "127.0.0.1/32,172.30.250.0/24",
        ));
    }

    #[test]
    fn internal_route_accepts_explicit_service_subnet() {
        let headers = HeaderMap::new();
        let direct_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(172, 30, 250, 9), 8088));

        assert!(request_originates_from_configured_networks(
            &headers,
            direct_addr,
            "127.0.0.1/32,172.30.250.0/24",
        ));
        assert!(ip_matches_cidr(
            "2001:db8::5".parse().unwrap(),
            "2001:db8::/64"
        ));
    }

    #[test]
    fn internal_route_ignores_leftmost_private_spoof() {
        // Client prepends a private IP to look internal; the rightmost
        // untrusted hop (the address the trusted proxy actually observed)
        // is public, so the request must NOT be treated as internal (SEC-08).
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("10.0.0.9, 198.51.100.24"),
        );

        let direct_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8088));
        assert!(!request_originates_from_internal_network(
            &headers,
            direct_addr
        ));
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 192, .. ProptestConfig::default() })]

        #[test]
        fn forwarded_ip_parser_is_total_and_never_returns_a_trusted_hop(
            header_chars in prop::collection::vec(prop::char::range(' ', '~'), 0..=256),
        ) {
            let raw: String = header_chars.into_iter().collect();
            let mut headers = HeaderMap::new();
            if let Ok(value) = raw.parse() {
                headers.insert("x-forwarded-for", value);
            }
            let trusted = HashSet::from([
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ]);

            if let Some(client_ip) = extract_forwarded_client_ip(&headers, &trusted) {
                let parsed: Vec<IpAddr> = raw
                    .split(',')
                    .filter_map(|value| value.trim().parse().ok())
                    .collect();
                prop_assert!(parsed.contains(&client_ip));
                prop_assert!(!trusted.contains(&client_ip));
            }
        }

        #[test]
        fn trusted_proxy_config_is_total_for_arbitrary_ip_lists(
            configured_chars in prop::collection::vec(prop::char::range(' ', '~'), 0..=256),
        ) {
            let configured: String = configured_chars.into_iter().collect();
            let trusted = build_trusted_proxy_ips(Some(&configured), Some("127.0.0.1"));

            prop_assert!(trusted.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));
            prop_assert!(trusted.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)));
        }
    }
}
