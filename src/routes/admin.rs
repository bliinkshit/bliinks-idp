// src/routes/admin.rs
use std::sync::Arc;
use std::time::Instant;

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHasher, SaltString},
    Argon2,
};
use axum::{
    extract::{Form, State},
    http::HeaderMap,
    response::{Html, IntoResponse, Response, Redirect},
};
use serde::Deserialize;
use tera::Context;
use uuid::Uuid;
use tokio::fs;

// internal
use crate::{
    csrf,
    db::{
        models::User,
        oauth_queries::{
            add_redirect_uri, create_client, delete_client, get_all_clients, revoke_all_tokens_for_user, update_client_notification_settings,
        },
        queries::{
            count_admins, delete_sessions_for_user, delete_user, get_all_users, get_user_by_id,
            issue_password_reset, set_user_role,
        },
    },
    error::{AppError, AppErrorResponse},
    rbac::RoleCache,
    render::render,
    AppState,
    session::{clear_cookies, Session},
    routes::avatar::AVATAR_DIR,
    helpers::{get_user_ctx, base_url_from_headers},
};

#[derive(serde::Serialize)]
struct TemplateUser {
    id:                String,
    username:          String,
    role:              String,
    role_id:           String,
    display_name:      Option<String>,
    color:             Option<String>,
    avatar_updated_at: Option<String>,
    date_created:      String,
    deleted_at:        Option<String>,
}

impl TemplateUser {
    fn from_user(user: User, roles: &RoleCache) -> Self {
        let role = roles.name_for_id(&user.role).unwrap_or_default();
        Self {
            id:                user.id.to_string(),
            username:          user.username,
            role,
            role_id:           user.role.to_string(),
            display_name:      user.display_name,
            color:             user.color,
            avatar_updated_at: user.avatar_updated_at.map(|t| t.to_rfc3339()),
            date_created:      user.date_created.to_rfc3339(),
            deleted_at:        user.deleted_at.map(|t| t.to_rfc3339()),
        }
    }
}

#[derive(Deserialize)]
pub struct SetRoleForm {
    pub user_id:    String,
    pub role:       String,
    pub csrf_token: String,
}

#[derive(Deserialize)]
pub struct ResetForm {
    pub user_id:    String,
    pub csrf_token: String,
}

#[derive(Deserialize)]
pub struct CreateClientForm {
    pub name:         String,
    pub redirect_uri: String,
    pub csrf_token:   String,
}

#[derive(Deserialize)]
pub struct DeleteClientForm {
    pub client_id:  String,
    pub csrf_token: String,
}

#[derive(Deserialize)]
pub struct ClientNotificationSettingsForm {
    pub client_id:             String,
    pub base_url:              String,
    pub notifications_enabled: Option<String>,
    pub csrf_token:            String,
}

#[derive(Deserialize)]
pub struct ForceDeleteForm {
    pub user_id:    String,
    pub csrf_token: String,
}

fn valid_redirect_uri(uri: &str) -> bool {
    let uri = uri.trim();
    if uri.is_empty()
        || uri.len() > 2048
        || uri.contains('#')
        || uri.contains('*')
        || uri.chars().any(char::is_whitespace)
    {
        return false;
    }
    uri.starts_with("https://")
        || uri.starts_with("http://localhost")
        || uri.starts_with("http://127.0.0.1")
}

async fn build_ctx(
    state:   &Arc<AppState>,
    session: &Session,
) -> Result<Context, AppErrorResponse> {
    let all_users = get_all_users(&state.pool)
        .await
        .map_err(|e| AppErrorResponse(Arc::clone(state), e))?;

    let clients_raw = get_all_clients(&state.pool)
        .await
        .map_err(|e| AppErrorResponse(Arc::clone(state), e))?;

    let clients: Vec<_> = clients_raw.into_iter().map(|c| serde_json::json!({
        "id":         c.id.to_string(),
        "name":       c.name,
        "created_at": c.created_at.to_rfc3339(),
        "base_url":   c.base_url,
        "notifications_enabled": c.notifications_enabled,
    })).collect();

    let deleted_id = state.roles.id_for_name("deleted").unwrap_or_default();
    let banned_id  = state.roles.id_for_name("banned").unwrap_or_default();
    let pending_id = state.roles.id_for_name("pending").unwrap_or_default();

    let mut pending: Vec<TemplateUser> = Vec::new();
    let mut active:  Vec<TemplateUser> = Vec::new();
    let mut banned:  Vec<TemplateUser> = Vec::new();
    let mut deleted: Vec<TemplateUser> = Vec::new();

    for user in all_users {
        let role_id = user.role;
        let tu = TemplateUser::from_user(user, &state.roles);
        if role_id == deleted_id {
            deleted.push(tu);
        } else if role_id == banned_id {
            banned.push(tu);
        } else if role_id == pending_id {
            pending.push(tu);
        } else {
            active.push(tu);
        }
    }

    let mut ctx = Context::new();
    ctx.insert("title",   "Admin Panel");
    ctx.insert("pending", &pending);
    ctx.insert("active",  &active);
    ctx.insert("banned",  &banned);
    ctx.insert("deleted", &deleted);
    ctx.insert("clients", &clients);
    ctx.insert("csrf_token", &csrf::token(session));
    Ok(ctx)
}

fn resolve_role_id(state: &Arc<AppState>, role_name: &str) -> Option<Uuid> {
    let allowed = ["pending", "member", "admin", "banned"];
    if !allowed.contains(&role_name) {
        return None;
    }
    state.roles.id_for_name(role_name)
}

async fn admin_error(
    state:   &Arc<AppState>,
    session: &Session,
    message: &str,
) -> Result<Response, AppErrorResponse> {
    let mut ctx = build_ctx(state, session).await?;
    get_user_ctx(&state.pool, &state.roles, session, &mut ctx).await;
    ctx.insert("error", message);
    render(&state.tera, "admin.html", &mut ctx, Instant::now())
        .map(|html| Html(html).into_response())
        .map_err(|e| AppErrorResponse(Arc::clone(state), e))
}

pub async fn render_admin(
    session:      Session,
    State(state): State<Arc<AppState>>,
) -> Result<Html<String>, AppErrorResponse> {
    let start   = Instant::now();
    let mut ctx = build_ctx(&state, &session).await?;
    get_user_ctx(&state.pool, &state.roles, &session, &mut ctx).await;
    render(&state.tera, "admin.html", &mut ctx, start)
        .map(Html)
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))
}

pub async fn handle_set_role(
    session:      Session,
    State(state): State<Arc<AppState>>,
    Form(form):   Form<SetRoleForm>,
) -> Result<Response, AppErrorResponse> {
    if !csrf::valid(&session, &form.csrf_token) {
        return Err(AppErrorResponse(Arc::clone(&state), AppError::Forbidden));
    }

    let user_id = match form.user_id.parse::<Uuid>() {
        Ok(id) => id,
        Err(_) => return admin_error(&state, &session, "Invalid user ID.").await,
    };

    let role_id = match resolve_role_id(&state, &form.role) {
        Some(id) => id,
        None     => return admin_error(&state, &session, "Invalid role.").await,
    };

    let target = get_user_by_id(&state.pool, user_id)
        .await
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;

    let Some(target) = target else {
        return admin_error(&state, &session, "Invalid user ID.").await;
    };

    let target_is_admin = state.roles.has_by_id(&target.role, "access_admin");
    let new_is_admin    = state.roles.has_by_id(&role_id, "access_admin");

    if target_is_admin && !new_is_admin {
        let admins = count_admins(&state.pool)
            .await
            .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;
        if admins <= 1 {
            return admin_error(&state, &session, "Cannot demote the last administrator.").await;
        }
    }

    set_user_role(&state.pool, user_id, role_id)
        .await
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;

    if !state.roles.has_by_id(&role_id, "login") {
        delete_sessions_for_user(&state.pool, user_id)
            .await
            .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;
        revoke_all_tokens_for_user(&state.pool, user_id)
            .await
            .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;
    }

    let mut ctx = build_ctx(&state, &session).await?;
    get_user_ctx(&state.pool, &state.roles, &session, &mut ctx).await;
    ctx.insert("success", "User role updated.");
    render(&state.tera, "admin.html", &mut ctx, Instant::now())
        .map(|html| Html(html).into_response())
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))
}

pub async fn handle_issue_reset(
    session:      Session,
    State(state): State<Arc<AppState>>,
    headers:      HeaderMap,
    Form(form):   Form<ResetForm>,
) -> Result<Response, AppErrorResponse> {
    if !csrf::valid(&session, &form.csrf_token) {
        return Err(AppErrorResponse(Arc::clone(&state), AppError::Forbidden));
    }

    let user_id = form.user_id.parse::<Uuid>()
        .map_err(|_| AppErrorResponse(Arc::clone(&state), AppError::BadRequest("Invalid user ID.".into())))?;

    let base_url  = base_url_from_headers(&headers);
    let reset_url = issue_password_reset(&state.pool, user_id, &base_url)
        .await
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;

    let mut ctx = build_ctx(&state, &session).await?;
    get_user_ctx(&state.pool, &state.roles, &session, &mut ctx).await;
    ctx.insert("reset_url", &reset_url);
    render(&state.tera, "admin.html", &mut ctx, Instant::now())
        .map(|html| Html(html).into_response())
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))
}

pub async fn handle_create_client(
    session:      Session,
    State(state): State<Arc<AppState>>,
    Form(form):   Form<CreateClientForm>,
) -> Result<Response, AppErrorResponse> {
    if !csrf::valid(&session, &form.csrf_token) {
        return Err(AppErrorResponse(Arc::clone(&state), AppError::Forbidden));
    }

    if form.name.trim().is_empty() {
        return admin_error(&state, &session, "App name cannot be empty.").await;
    }

    if !valid_redirect_uri(&form.redirect_uri) {
        return admin_error(
            &state,
            &session,
            "Redirect URI must be an absolute https URL (http is allowed only for localhost).",
        )
        .await;
    }

    let id     = Uuid::new_v4();
    let secret = Uuid::new_v4().to_string();

    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(secret.as_bytes(), &salt)
        .map_err(|e| AppErrorResponse(Arc::clone(&state), AppError::Internal(e.to_string())))?
        .to_string();

    create_client(&state.pool, id, &hash, form.name.trim())
        .await
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;

    add_redirect_uri(&state.pool, id, form.redirect_uri.trim())
        .await
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;

    let mut ctx = build_ctx(&state, &session).await?;
    get_user_ctx(&state.pool, &state.roles, &session, &mut ctx).await;
    ctx.insert("new_client_id",     &id.to_string());
    ctx.insert("new_client_secret", &secret);
    render(&state.tera, "admin.html", &mut ctx, Instant::now())
        .map(|html| Html(html).into_response())
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))
}

pub async fn handle_client_notification_settings(
    session:      Session,
    State(state): State<Arc<AppState>>,
    Form(form):   Form<ClientNotificationSettingsForm>,
) -> Result<Redirect, AppErrorResponse> {
    if !csrf::valid(&session, &form.csrf_token) {
        return Err(AppErrorResponse(Arc::clone(&state), AppError::Forbidden));
    }

    let client_id = form.client_id.parse::<Uuid>()
        .map_err(|_| {
            AppErrorResponse(
                Arc::clone(&state),
                AppError::BadRequest("Invalid client ID.".into()),
            )
        })?;

    let base_url = form.base_url.trim().trim_end_matches('/');

    let base_url = if base_url.is_empty() {
        None
    } else {
        if !base_url.starts_with("https://") {
            return Err(AppErrorResponse(
                Arc::clone(&state),
                AppError::BadRequest(
                    "Base URL must begin with https://".into(),
                ),
            ));
        }

        Some(base_url)
    };

    let notifications_enabled =
        form.notifications_enabled.is_some();

    if notifications_enabled && base_url.is_none() {
        return Err(AppErrorResponse(
            Arc::clone(&state),
            AppError::BadRequest(
                "A base URL is required when notifications are enabled.".into(),
            ),
        ));
    }

    let updated = update_client_notification_settings(
        &state.pool,
        client_id,
        base_url,
        notifications_enabled,
    )
    .await
    .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;

    if !updated {
        return Err(AppErrorResponse(
            Arc::clone(&state),
            AppError::NotFound,
        ));
    }

    Ok(Redirect::to("/admin"))
}

pub async fn handle_delete_client(
    session:      Session,
    State(state): State<Arc<AppState>>,
    Form(form):   Form<DeleteClientForm>,
) -> Result<Response, AppErrorResponse> {
    if !csrf::valid(&session, &form.csrf_token) {
        return Err(AppErrorResponse(Arc::clone(&state), AppError::Forbidden));
    }

    let client_id = form.client_id.parse::<Uuid>()
        .map_err(|_| AppErrorResponse(Arc::clone(&state), AppError::BadRequest("Invalid client ID.".into())))?;

    delete_client(&state.pool, client_id)
        .await
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;

    let mut ctx = build_ctx(&state, &session).await?;
    get_user_ctx(&state.pool, &state.roles, &session, &mut ctx).await;
    ctx.insert("success", "OAuth client deleted.");
    render(&state.tera, "admin.html", &mut ctx, Instant::now())
        .map(|html| Html(html).into_response())
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))
}

pub async fn handle_force_delete(
    session:      Session,
    State(state): State<Arc<AppState>>,
    Form(form):   Form<ForceDeleteForm>,
) -> Result<Response, AppErrorResponse> {
    if !csrf::valid(&session, &form.csrf_token) {
        return Err(AppErrorResponse(Arc::clone(&state), AppError::Forbidden));
    }

    let secure  = !crate::cfg::CONFIG.general.dev;
    let user_id = form.user_id.parse::<Uuid>()
        .map_err(|_| AppErrorResponse(Arc::clone(&state), AppError::BadRequest("Invalid user ID.".into())))?;

    let target = get_user_by_id(&state.pool, user_id)
        .await
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;

    if let Some(target) = &target {
        if state.roles.has_by_id(&target.role, "access_admin") {
            let admins = count_admins(&state.pool)
                .await
                .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;
            if admins <= 1 {
                return admin_error(&state, &session, "Cannot delete the last administrator.").await;
            }
        }
    }

    let deleted_role_id = state.roles.id_for_name("deleted")
        .ok_or_else(|| AppErrorResponse(Arc::clone(&state), AppError::Internal("RBAC: deleted role not found in cache.".into())))?;

    delete_user(&state.pool, user_id, deleted_role_id)
        .await
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;

    delete_sessions_for_user(&state.pool, user_id)
        .await
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;

    revoke_all_tokens_for_user(&state.pool, user_id)
        .await
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))?;

    let _ = fs::remove_file(format!("{}/{}.gif", AVATAR_DIR, user_id)).await;

    let self_delete = session
        .get::<String>(crate::routes::auth::USER_SESSION_KEY)
        .and_then(|id| id.parse::<Uuid>().ok())
        .map(|id| id == user_id)
        .unwrap_or(false);

    if self_delete {
        session.destroy().await;
        return Ok((clear_cookies(secure), Redirect::to("/auth/login")).into_response());
    }

    let mut ctx = build_ctx(&state, &session).await?;
    get_user_ctx(&state.pool, &state.roles, &session, &mut ctx).await;
    ctx.insert("success", "User deleted.");
    render(&state.tera, "admin.html", &mut ctx, Instant::now())
        .map(|html| Html(html).into_response())
        .map_err(|e| AppErrorResponse(Arc::clone(&state), e))
}
