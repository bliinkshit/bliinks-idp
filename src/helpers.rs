// src/helpers.rs
use sqlx::PgPool;
use tera::Context;
use axum::http::HeaderMap;
use uuid::Uuid;

// internal
use crate::{
    db::{
    models::User,
    notification_queries::count_unread,
    queries::get_user_by_id,
},
    rbac::RoleCache,
    routes::auth::USER_SESSION_KEY,
    session::Session,
};

pub async fn get_user_ctx(pool: &PgPool, roles: &RoleCache, session: &Session, ctx: &mut Context) {
    let mut blank = || {
        ctx.insert("auth_username",     &Option::<String>::None);
        ctx.insert("auth_role",         &"");
        ctx.insert("auth_display_name", &Option::<String>::None);
        ctx.insert("auth_color",        &Option::<String>::None);
        ctx.insert("unread_count",      &0_i64);
        ctx.insert("csrf_token",        &crate::csrf::token(session));
    };

    let Some(user_id_str) = session.get::<String>(USER_SESSION_KEY) else {
        blank();
        return;
    };
    let Ok(user_id) = user_id_str.parse::<Uuid>() else {
        blank();
        return;
    };
    let Ok(Some(user)) = get_user_by_id(pool, user_id).await else {
        blank();
        return;
    };

        let unread_count = count_unread(pool, user_id)
        .await
        .unwrap_or(0);

    let role_name = roles.name_for_id(&user.role).unwrap_or_default();
    ctx.insert("auth_username",     &user.username);
    ctx.insert("auth_role",         &role_name);
    ctx.insert("auth_display_name", &user.display_name);
    ctx.insert("auth_color",        &user.color);
    ctx.insert("unread_count", &unread_count);
    ctx.insert("csrf_token",        &crate::csrf::token(session));
}

pub fn insert_user_ctx(ctx: &mut Context, user: &User, roles: &RoleCache) {
    let role_name = roles.name_for_id(&user.role).unwrap_or_default();
    ctx.insert("auth_username",     &user.username);
    ctx.insert("auth_role",         &role_name);
    ctx.insert("auth_display_name", &user.display_name);
    ctx.insert("auth_color",        &user.color);
}

pub fn base_url_from_headers(headers: &HeaderMap) -> String {
    if let Some(public_url) = crate::cfg::CONFIG.server.public_url.as_deref() {
        return public_url.trim_end_matches('/').to_string();
    }

    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("http");
    format!("{}://{}", scheme, host)
}

#[macro_export]
macro_rules! render_err {
    ($state:expr, $template:expr, $ctx:expr, $msg:expr, $start:expr) => {{
        $ctx.insert("error", $msg);
        let html = $crate::render::render(&$state.tera, $template, &mut $ctx, $start)
            .map_err(|e| $crate::error::AppErrorResponse(Arc::clone(&$state), e))?;
        return Ok(axum::response::IntoResponse::into_response(axum::response::Html(html)));
    }};
}

#[macro_export]
macro_rules! render_server_error {
    ($result:expr, $state:expr, $session:expr) => {
        match $result {
            Ok(v)  => v,
            Err(e) => return Ok($crate::routes::error::render_error(
                axum::extract::State(Arc::clone(&$state)),
                $session,
                $crate::error::AppError::Internal(e.to_string()),
            ).await.into_response()),
        }
    };
}

const COMMON_PASSWORDS: &[&str] = &[
    "123456", "12345678", "123456789", "password", "password1", "qwerty",
    "qwerty123", "letmein", "welcome", "admin", "admin123", "abc123",
    "iloveyou", "monkey", "dragon", "football", "baseball", "sunshine",
    "princess", "master", "login", "passw0rd", "starwars", "trustno1",
];

pub fn validate_password(password: &str, password_repeat: &str) -> Result<(), &'static str> {
    if password.len() < 12 {
        return Err("Password must be at least 12 characters.");
    }
    if password.len() > 128 {
        return Err("Password must be 128 characters or fewer.");
    }
    if !password.chars().any(|c| c.is_ascii_lowercase())
        || !password.chars().any(|c| c.is_ascii_uppercase())
        || !password.chars().any(|c| c.is_ascii_digit())
    {
        return Err("Password must include upper case, lower case and a digit.");
    }
    if COMMON_PASSWORDS.contains(&password.to_lowercase().as_str()) {
        return Err("That password is too common.");
    }
    if password != password_repeat {
        return Err("Passwords do not match.");
    }
    Ok(())
}
