// src/middleware.rs
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::{
    extract::{ConnectInfo, Request, State},
    http::Method,
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
};
use governor::middleware::StateInformationMiddleware;
use tower_governor::{
    errors::GovernorError,
    governor::GovernorConfigBuilder,
    key_extractor::KeyExtractor,
    GovernorLayer,
};
use tower_http::timeout::TimeoutLayer;
use uuid::Uuid;

// internal
use crate::{
    db::queries::get_user_by_id,
    error::{AppError, AppErrorResponse},
    helpers::get_user_ctx,
    render::render,
    routes::auth::USER_SESSION_KEY,
    session::Session,
    AppState,
};

#[derive(Clone, Copy)]
pub struct PeerIpKeyExtractor;

impl KeyExtractor for PeerIpKeyExtractor {
    type Key = IpAddr;

    fn extract<T>(&self, req: &axum::http::Request<T>) -> Result<Self::Key, GovernorError> {
        let peer = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|info| info.0.ip());

        match peer {
            Some(ip) if ip.is_loopback() => {
                if let Some(forwarded) = req
                    .headers()
                    .get("cf-connecting-ip")
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.trim().parse::<IpAddr>().ok())
                {
                    return Ok(forwarded);
                }
                Ok(ip)
            }
            Some(ip) => Ok(ip),
            None => Err(GovernorError::UnableToExtractKey),
        }
    }
}

pub fn auth_rate_limiter() -> GovernorLayer<PeerIpKeyExtractor, StateInformationMiddleware> {
    let config = Arc::new(
        GovernorConfigBuilder::default()
            .per_second(2)
            .burst_size(5)
            .key_extractor(PeerIpKeyExtractor)
            .use_headers()
            .finish()
            .unwrap(),
    );
    GovernorLayer { config }
}

pub fn api_rate_limiter() -> GovernorLayer<PeerIpKeyExtractor, StateInformationMiddleware> {
    let config = Arc::new(
        GovernorConfigBuilder::default()
            .per_second(10)
            .burst_size(30)
            .key_extractor(PeerIpKeyExtractor)
            .use_headers()
            .finish()
            .unwrap(),
    );
    GovernorLayer { config }
}

pub async fn same_origin_guard(req: Request, next: Next) -> Response {
    if matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        let headers = req.headers();
        let site = headers
            .get("sec-fetch-site")
            .and_then(|value| value.to_str().ok());

        let allowed = match site {
            Some(value) => value == "same-origin" || value == "none",
            None => match headers
                .get("origin")
                .and_then(|value| value.to_str().ok())
            {
                Some(origin) => {
                    let origin_host = origin
                        .split_once("://")
                        .map(|(_, rest)| rest.split('/').next().unwrap_or(""))
                        .unwrap_or("");
                    let host = headers
                        .get("host")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("");
                    origin_host.eq_ignore_ascii_case(host)
                }
                None => true,
            },
        };

        if !allowed {
            return (axum::http::StatusCode::FORBIDDEN, "cross-site request rejected")
                .into_response();
        }
    }

    next.run(req).await
}

pub async fn security_headers(req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let mut res = next.run(req).await;
    let h = res.headers_mut();

    h.insert("X-Content-Type-Options",  "nosniff".parse().unwrap());
    h.insert("X-Frame-Options",         "DENY".parse().unwrap());
    h.insert("X-XSS-Protection",        "1; mode=block".parse().unwrap());
    h.insert("Referrer-Policy",         "strict-origin-when-cross-origin".parse().unwrap());
    h.insert("Permissions-Policy",      "geolocation=(), microphone=(), camera=()".parse().unwrap());
    h.insert(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'self'; object-src 'none'; frame-ancestors 'none'"
            .parse()
            .unwrap(),
    );

    if !path.starts_with("/static") && !path.starts_with("/avatars") {
        h.insert("Cache-Control", "no-store".parse().unwrap());
        h.insert("Pragma",        "no-cache".parse().unwrap());
    }

    if !cfg!(debug_assertions) {
        h.insert(
            "Strict-Transport-Security",
            "max-age=63072000; includeSubDomains; preload".parse().unwrap(),
        );
    }

    res
}

pub async fn require_auth(session: Session, req: Request, next: Next) -> Response {
    if session.get::<String>(USER_SESSION_KEY).is_some() {
        return next.run(req).await;
    }
    Redirect::to("/auth/login").into_response()
}

pub async fn redirect_if_authed(session: Session, req: Request, next: Next) -> Response {
    if session.get::<String>(USER_SESSION_KEY).is_none() {
        return next.run(req).await;
    }
    Redirect::to("/").into_response()
}

pub async fn require_admin(
    session:      Session,
    State(state): State<Arc<AppState>>,
    req:          Request,
    next:         Next,
) -> Response {
    let user_id_str = match session.get::<String>(USER_SESSION_KEY) {
        Some(id) => id,
        None     => return Redirect::to("/auth/login").into_response(),
    };

    let user_id = match user_id_str.parse::<Uuid>() {
        Ok(id) => id,
        Err(_) => return Redirect::to("/auth/login").into_response(),
    };

    let user = match get_user_by_id(&state.pool, user_id).await {
        Ok(Some(u)) => u,
        _           => return Redirect::to("/auth/login").into_response(),
    };

    if !state.roles.has_by_id(&user.role, "access_admin") {
        let err    = AppError::Forbidden;
        let status = err.status();
        let mut ctx = tera::Context::new();
        ctx.insert("code",  &status.as_u16());
        ctx.insert("error", &err.message());
        get_user_ctx(&state.pool, &state.roles, &session, &mut ctx).await;
        return match render(&state.tera, "error.html", &mut ctx, std::time::Instant::now()) {
            Ok(body) => (status, axum::response::Html(body)).into_response(),
            Err(e)   => AppErrorResponse(state, e).into_response(),
        };
    }

    next.run(req).await
}

pub fn timeout_layer() -> TimeoutLayer {
    TimeoutLayer::new(std::time::Duration::from_secs(30))
}
