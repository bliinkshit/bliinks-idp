// src/routes/auth.rs
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{
    extract::{Form, Query, State},
    http::header,
    response::{Html, IntoResponse, Redirect, Response},
};
use once_cell::sync::Lazy;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tera::Context;
use uuid::Uuid;

// internal
use crate::{
    db::queries::{
        consume_password_reset, delete_sessions_for_user, get_invite_by_code,
        get_user_by_id, get_user_by_username, register_user, update_user_password,
    },
    db::oauth_queries::revoke_all_tokens_for_user,
    error::{AppError, AppErrorResponse},
    render::render,
    routes::captcha::CAPTCHA_SESSION_KEY,
    session::{clear_cookies, Session},
    AppState,
    render_err,
    helpers::{validate_password, get_user_ctx},
};

pub const USER_SESSION_KEY: &str = "user_id";
pub const OAUTH_NEXT_KEY:   &str = "oauth_next";

const MAX_LOGIN_FAILURES: u32 = 5;
const MAX_LOCK_SECS:      u64 = 900;

struct LoginAttempt {
    failures:     u32,
    locked_until: Option<Instant>,
}

static LOGIN_ATTEMPTS: Lazy<Mutex<HashMap<String, LoginAttempt>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

static DUMMY_HASH: Lazy<String> = Lazy::new(|| {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(b"not-a-real-password", &salt)
        .expect("dummy hash")
        .to_string()
});

fn lock_remaining(key: &str) -> Option<Duration> {
    let attempts = LOGIN_ATTEMPTS.lock().ok()?;
    let entry = attempts.get(key)?;
    let until = entry.locked_until?;
    let now = Instant::now();
    if until > now {
        Some(until - now)
    } else {
        None
    }
}

fn record_failure(key: &str) {
    if let Ok(mut attempts) = LOGIN_ATTEMPTS.lock() {
        if attempts.len() > 50_000 {
            attempts.clear();
        }
        let entry = attempts.entry(key.to_string()).or_insert(LoginAttempt {
            failures:     0,
            locked_until: None,
        });
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= MAX_LOGIN_FAILURES {
            let over = entry.failures - MAX_LOGIN_FAILURES;
            let secs = 30u64
                .saturating_mul(1u64 << over.min(5))
                .min(MAX_LOCK_SECS);
            entry.locked_until = Some(Instant::now() + Duration::from_secs(secs));
        }
    }
}

fn clear_failures(key: &str) {
    if let Ok(mut attempts) = LOGIN_ATTEMPTS.lock() {
        attempts.remove(key);
    }
}

#[derive(Deserialize)]
pub struct LoginForm {
    pub username: String,
    pub password: String,
    pub captcha:  String,
    pub remember: Option<String>,
}

#[derive(Deserialize)]
pub struct RegisterForm {
    pub username:        String,
    pub password:        String,
    #[serde(rename = "password-repeat")]
    pub password_repeat: String,
    pub captcha:         String,
    pub invite:          Option<String>,
}

#[derive(Deserialize)]
pub struct ResetForm {
    pub token:           String,
    pub password:        String,
    #[serde(rename = "password-repeat")]
    pub password_repeat: String,
}

#[derive(Deserialize)]
pub struct LoginQuery {
    pub reset: Option<String>,
}

#[derive(Deserialize)]
pub struct TokenQuery {
    pub token: Option<String>,
}

fn hash_input(input: &str) -> String {
    hex::encode(Sha256::digest(input.trim().as_bytes()))
}

fn verify_captcha(session: &mut Session, input: &str) -> bool {
    let Some(expected): Option<String> = session.get(CAPTCHA_SESSION_KEY) else {
        return false;
    };
    session.remove(CAPTCHA_SESSION_KEY);
    hash_input(&input.trim().to_uppercase()) == expected
}

pub async fn render_redirect() -> Redirect {
    Redirect::to("/auth/login")
}

pub async fn render_login(
    session:      Session,
    State(state): State<Arc<AppState>>,
    Query(query): Query<LoginQuery>,
) -> Result<Html<String>, AppErrorResponse> {
    let start = Instant::now();
    let mut ctx = Context::new();
    if query.reset.as_deref() == Some("1") {
        ctx.insert("success", "Password reset! You can now log in with your new password.");
    }
    get_user_ctx(&state.pool, &state.roles, &session, &mut ctx).await;
    render(&state.tera, "auth/login.html", &mut ctx, start)
        .map(Html)
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))
}

#[derive(Deserialize)]
pub struct InviteQuery {
    pub invite: Option<String>,
}

pub async fn render_register(
    session:      Session,
    State(state): State<Arc<AppState>>,
    Query(query): Query<InviteQuery>,
) -> Result<Html<String>, AppErrorResponse> {
    let start   = Instant::now();
    let mut ctx = Context::new();
    if let Some(code) = query.invite {
        ctx.insert("invite", &code);
    }
    get_user_ctx(&state.pool, &state.roles, &session, &mut ctx).await;
    render(&state.tera, "auth/register.html", &mut ctx, start)
        .map(Html)
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))
}

pub async fn render_reset(
    session:      Session,
    State(state): State<Arc<AppState>>,
    Query(query): Query<TokenQuery>,
) -> Result<Response, AppErrorResponse> {
    let start = Instant::now();
    let Some(token) = query.token else {
        return Ok(Redirect::to("/auth/login").into_response());
    };

    let token_hash = hash_input(&token);
    let valid = crate::db::queries::get_password_reset(&state.pool, &token_hash)
        .await
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?
        .is_some();

    let mut ctx = Context::new();
    if valid {
        ctx.insert("token", &token);
    } else {
        ctx.insert("error", "This reset link is invalid or has expired.");
    }
    get_user_ctx(&state.pool, &state.roles, &session, &mut ctx).await;

    render(&state.tera, "auth/reset.html", &mut ctx, start)
        .map(|html| Html(html).into_response())
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))
}

pub async fn handle_login(
    mut session:  Session,
    State(state): State<Arc<AppState>>,
    Form(form):   Form<LoginForm>,
) -> Result<Response, AppErrorResponse> {
    let start    = Instant::now();
    let secure   = !crate::cfg::CONFIG.general.dev;
    let remember = form.remember.as_deref() == Some("remember");
    let mut ctx  = Context::new();
    get_user_ctx(&state.pool, &state.roles, &session, &mut ctx).await;

    if !verify_captcha(&mut session, &form.captcha) {
        render_err!(state, "auth/login.html", ctx, "Invalid CAPTCHA.", start);
    }

    let username = form.username.trim();
    let attempt_key = username.to_lowercase();

    if let Some(remaining) = lock_remaining(&attempt_key) {
        tokio::time::sleep(remaining.min(Duration::from_secs(2))).await;
        render_err!(state, "auth/login.html", ctx, "Invalid username or password.", start);
    }

    let user = get_user_by_username(&state.pool, username)
        .await
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;

    let password      = form.password.clone();
    let password_hash = user
        .as_ref()
        .map(|u| u.password.clone())
        .unwrap_or_else(|| DUMMY_HASH.clone());

    let verified = tokio::task::spawn_blocking(move || {
        PasswordHash::new(&password_hash)
            .ok()
            .and_then(|parsed| Argon2::default().verify_password(password.as_bytes(), &parsed).ok())
            .is_some()
    })
    .await
    .map_err(|e| AppErrorResponse(Arc::clone(&state), AppError::Internal(e.to_string())))?;

    let user = match user {
        Some(u)
            if verified
                && !u.is_deleted()
                && state.roles.has_by_id(&u.role, "login") =>
        {
            u
        }
        _ => {
            record_failure(&attempt_key);
            render_err!(state, "auth/login.html", ctx, "Invalid username or password.", start);
        }
    };

    clear_failures(&attempt_key);

    let next: Option<String> = session.get(OAUTH_NEXT_KEY);
    let user_id = user.id;

    session.remember = remember;
    session.user_id  = Some(user_id);
    session.insert(USER_SESSION_KEY, &user_id);
    session.remove(OAUTH_NEXT_KEY);
    session.regenerate().await;

    let dest         = next.as_deref().unwrap_or("/");
    let mut response = Redirect::to(dest).into_response();
    let headers      = response.headers_mut();
    headers.append(header::SET_COOKIE, session.cookie_header(secure));
    if remember {
        headers.append(header::SET_COOKIE, session.remember_cookie_header(secure));
    }
    Ok(response)
}

pub async fn handle_register(
    mut session:  Session,
    State(state): State<Arc<AppState>>,
    Form(form):   Form<RegisterForm>,
) -> Result<Response, AppErrorResponse> {
    let start   = Instant::now();
    let secure  = !crate::cfg::CONFIG.general.dev;
    let mut ctx = Context::new();
    get_user_ctx(&state.pool, &state.roles, &session, &mut ctx).await;

    if !verify_captcha(&mut session, &form.captcha) {
        render_err!(state, "auth/register.html", ctx, "Invalid CAPTCHA.", start);
    }

    let username = form.username.trim();

    if username.is_empty() {
        render_err!(state, "auth/register.html", ctx, "Username cannot be empty.", start);
    }
    if username.len() < 2 || username.len() > 32 {
        render_err!(state, "auth/register.html", ctx, "Username must be 2-32 characters.", start);
    }
    if !username.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        render_err!(state, "auth/register.html", ctx, "Username may only contain ASCII letters, numbers, and underscores.", start);
    }
    if let Err(msg) = validate_password(&form.password, &form.password_repeat) {
        render_err!(state, "auth/register.html", ctx, msg, start);
    }

    let invite_code = form.invite.as_deref().map(|s| s.trim()).filter(|s| !s.is_empty());

    let (role_id, used_invite) = if let Some(code) = invite_code {
        let invite = get_invite_by_code(&state.pool, code)
            .await
            .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;

        match invite {
            Some(inv) => {
                let member_role_id = state.roles.id_for_name("member")
                    .ok_or_else(|| AppErrorResponse(Arc::clone(&state), AppError::Internal("RBAC: member role not found in cache.".into())))?;
                (member_role_id, Some(inv.code))
            }
            None => render_err!(state, "auth/register.html", ctx, "Invalid or already-used invite code.", start),
        }
    } else {
        let pending_role_id = state.roles.id_for_name("pending")
            .ok_or_else(|| AppErrorResponse(Arc::clone(&state), AppError::Internal("RBAC: pending role not found in cache.".into())))?;
        (pending_role_id, None)
    };

    let is_member = role_id == state.roles.id_for_name("member").unwrap_or_default();

    let password = form.password.clone();
    let hash = tokio::task::spawn_blocking(move || {
        let salt = SaltString::generate(&mut OsRng);
        Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map(|h| h.to_string())
    })
    .await
    .map_err(|e| AppErrorResponse(Arc::clone(&state), AppError::Internal(e.to_string())))?;
    let hash = hash
        .map_err(|e| AppErrorResponse(Arc::clone(&state), AppError::Internal(e.to_string())))?;

    let id = Uuid::new_v4();

    let inserted = register_user(
        &state.pool,
        id,
        username,
        &hash,
        role_id,
        used_invite.as_deref(),
    )
    .await
    .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;

    if !inserted {
        ctx.insert(
            "success",
            "Account created! You'll need to wait for an admin to approve you before logging in.",
        );
    } else {
        let success_msg = if is_member {
            "Account created! You can now log in."
        } else {
            "Account created! You'll need to wait for an admin to approve you before logging in."
        };
        ctx.insert("success", success_msg);
    }

    let html = render(&state.tera, "auth/register.html", &mut ctx, start)
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;

    Ok((
        [(header::SET_COOKIE, session.cookie_header(secure))],
        Html(html),
    ).into_response())
}

pub async fn handle_reset(
    session:      Session,
    State(state): State<Arc<AppState>>,
    Form(form):   Form<ResetForm>,
) -> Result<Response, AppErrorResponse> {
    let start      = Instant::now();
    let secure     = !crate::cfg::CONFIG.general.dev;
    let token_hash = hash_input(&form.token);
    let mut ctx    = Context::new();
    ctx.insert("token", &form.token);
    get_user_ctx(&state.pool, &state.roles, &session, &mut ctx).await;

    let user_id = consume_password_reset(&state.pool, &token_hash)
        .await
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;

    let user_id = match user_id {
        Some(id) => id,
        None     => render_err!(state, "auth/reset.html", ctx, "This reset link is invalid or has expired.", start),
    };

    if let Err(msg) = validate_password(&form.password, &form.password_repeat) {
        render_err!(state, "auth/reset.html", ctx, msg, start);
    }

    let user = get_user_by_id(&state.pool, user_id)
        .await
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?
        .ok_or_else(|| AppErrorResponse(Arc::clone(&state), AppError::Internal("User not found".into())))?;

    let password = form.password.clone();
    let hash = tokio::task::spawn_blocking(move || {
        let salt = SaltString::generate(&mut OsRng);
        Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map(|h| h.to_string())
    })
    .await
    .map_err(|e| AppErrorResponse(Arc::clone(&state), AppError::Internal(e.to_string())))?;
    let hash = hash
        .map_err(|e| AppErrorResponse(Arc::clone(&state), AppError::Internal(e.to_string())))?;

    update_user_password(&state.pool, user.id, &hash)
        .await
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;

    delete_sessions_for_user(&state.pool, user.id)
        .await
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;

    revoke_all_tokens_for_user(&state.pool, user.id)
        .await
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;

    session.destroy().await;

    Ok((
        clear_cookies(secure),
        Redirect::to("/auth/login?reset=1"),
    ).into_response())
}

pub async fn handle_logout(session: Session) -> Response {
    let secure = !crate::cfg::CONFIG.general.dev;
    session.destroy().await;
    (clear_cookies(secure), Redirect::to("/auth/login")).into_response()
}
