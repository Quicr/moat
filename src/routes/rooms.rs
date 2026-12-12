// SPDX-FileCopyrightText: Copyright (c) 2025 Cisco
// SPDX-License-Identifier: BSD-2-Clause

//! Room management routes.
//!
//! Provides CRUD operations for rooms (namespace containers) and
//! member management with role-based access control.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::db::{self, MemberRole, RoomScope, RoomVisibility, ScopeAccess};
use crate::error::AppError;
use crate::routes::auth::AuthUser;
use crate::token::Relay;
use crate::AppState;

#[derive(Deserialize, ToSchema)]
pub struct CreateRoomRequest {
    pub name: String,
    pub namespace_prefix: String,
    pub visibility: Option<RoomVisibility>,
    /// Namespace prefixes tokens for this room are scoped to. When omitted,
    /// tokens cover `namespace_prefix` only.
    pub scopes: Option<Vec<RoomScopeRequest>>,
    /// Organization the room belongs to. Defaults to the default org.
    pub org: Option<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct RoomScopeRequest {
    pub namespace_prefix: String,
    /// Defaults to `pubsub`.
    pub access: Option<ScopeAccess>,
}

/// Upper bound on scopes per room, to keep minted tokens a sensible size.
const MAX_ROOM_SCOPES: usize = 32;

#[derive(Deserialize, IntoParams)]
pub struct ListRoomsQuery {
    /// Maximum number of rooms to return (default 100, max 1000).
    pub limit: Option<i64>,
    /// Offset for pagination.
    pub offset: Option<i64>,
    /// Only rooms of this organization (`default` for the default org). Omit to list all.
    pub org: Option<String>,
}

/// The org rooms belong to when none is named; stored as NULL.
pub(crate) const DEFAULT_ORG: &str = "default";

/// What a requested org is stored as: None for the default org. Other orgs
/// must exist (POST /v2/orgs).
pub(crate) async fn org_key<'a>(
    state: &AppState,
    name: Option<&'a str>,
) -> Result<Option<&'a str>, AppError> {
    match name {
        None | Some(DEFAULT_ORG) => Ok(None),
        Some(name) => {
            if db::get_org(state.db.pool(), name).await?.is_none() {
                return Err(AppError::NotFound(format!(
                    "organization {name:?} not found"
                )));
            }
            Ok(Some(name))
        }
    }
}

/// Fill in the default org's name for rooms stored without one.
pub(crate) fn resolve_org(room: &mut db::Room) {
    if room.org.is_none() {
        room.org = Some(DEFAULT_ORG.into());
    }
}

/// Lowercase letters, digits and dashes, 1-48 long, starting with a letter or digit.
fn is_valid_org_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 48
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && name != DEFAULT_ORG
}

/// Operator-only endpoints take `Authorization: Bearer <MOAT_ADMIN_TOKEN>`.
/// Without MOAT_ADMIN_TOKEN they are disabled.
fn require_admin(state: &AppState, headers: &HeaderMap) -> Result<(), AppError> {
    let Some(expected) = state
        .config
        .admin_token
        .as_deref()
        .filter(|t| !t.is_empty())
    else {
        return Err(AppError::Forbidden(
            "organizations are created by the operator; this server has no admin token".into(),
        ));
    };
    let given = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(|| AppError::Unauthorized("missing admin token".into()))?;
    // Compare without an early exit, so timing does not reveal a matching prefix.
    let matches = given.len() == expected.len()
        && given
            .bytes()
            .zip(expected.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0;
    if !matches {
        return Err(AppError::Forbidden(
            "organizations are created by the operator".into(),
        ));
    }
    Ok(())
}

#[derive(Deserialize, ToSchema)]
pub struct CreateOrgRequest {
    pub name: String,
}

#[utoipa::path(
    get,
    path = "/v2/orgs",
    responses((status = 200, description = "Organizations; the default org is not listed", body = Vec<db::Org>)),
    tag = "rooms"
)]
pub async fn list_orgs(State(state): State<Arc<AppState>>) -> Result<Json<Vec<db::Org>>, AppError> {
    Ok(Json(db::list_orgs(state.db.pool()).await?))
}

#[utoipa::path(
    post,
    path = "/v2/orgs",
    request_body = CreateOrgRequest,
    responses(
        (status = 201, description = "Organization created", body = db::Org),
        (status = 400, description = "Invalid or taken name"),
        (status = 401, description = "Missing admin token"),
        (status = 403, description = "Wrong admin token, or MOAT_ADMIN_TOKEN unset"),
    ),
    security(("admin" = [])),
    tag = "rooms"
)]
pub async fn create_org(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateOrgRequest>,
) -> Result<(StatusCode, Json<db::Org>), AppError> {
    require_admin(&state, &headers)?;
    let name = body.name.trim();
    if !is_valid_org_name(name) {
        return Err(AppError::BadRequest(
            "organization names are 1-48 lowercase letters, digits or dashes, and not \"default\""
                .into(),
        ));
    }
    let org = db::create_org(state.db.pool(), name)
        .await
        .map_err(|e| match &e {
            sqlx::Error::Database(d) if d.is_unique_violation() => {
                AppError::BadRequest(format!("organization {name:?} already exists"))
            }
            _ => AppError::Database(e),
        })?;
    Ok((StatusCode::CREATED, Json(org)))
}

#[utoipa::path(
    get,
    path = "/v2/relays",
    responses(
        (status = 200, description = "Relays tokens can be minted for, default first", body = Vec<Relay>),
    ),
    tag = "rooms"
)]
pub async fn list_relays(State(state): State<Arc<AppState>>) -> Json<Vec<Relay>> {
    Json(state.minter.relays().cloned().collect())
}

#[utoipa::path(
    post,
    path = "/v2/rooms",
    request_body = CreateRoomRequest,
    responses(
        (status = 201, description = "Room created", body = db::Room),
        (status = 400, description = "Invalid room name or namespace"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer" = [])),
    tag = "rooms"
)]
pub async fn create_room(
    State(state): State<Arc<AppState>>,
    AuthUser(user_id): AuthUser,
    Json(body): Json<CreateRoomRequest>,
) -> Result<(StatusCode, Json<db::Room>), AppError> {
    // Validate room name
    let name = body.name.trim();
    if name.is_empty() || name.len() > 256 {
        return Err(AppError::BadRequest(
            "room name must be 1-256 characters".into(),
        ));
    }

    // Validate namespace prefix.
    // MoQ Transport treats namespace tuple entries as opaque bytes. Moat uses
    // '/' as the separator between tuple entries in the REST API. We reject
    // control characters (breaks logs/display) and empty segments, but
    // otherwise allow any valid UTF-8 — the bytes are what matter on the wire.
    let ns = body.namespace_prefix.trim();
    if !is_valid_namespace(ns) {
        return Err(AppError::BadRequest(
            "namespace_prefix must be 1-512 bytes, must not contain control characters, and must not have empty segments between '/' separators".into(),
        ));
    }

    let scopes = validate_scopes(body.scopes.unwrap_or_default())?;

    let (mine, total) = db::count_rooms(state.db.pool(), user_id).await?;
    if state.config.max_rooms_per_user > 0 && mine >= state.config.max_rooms_per_user {
        return Err(AppError::Forbidden(format!(
            "you have created {mine} rooms, the most one account may create"
        )));
    }
    if state.config.max_rooms > 0 && total >= state.config.max_rooms {
        return Err(AppError::Forbidden(
            "this server has reached its room limit".into(),
        ));
    }

    let visibility = body.visibility.unwrap_or(RoomVisibility::Public);
    let org = org_key(&state, body.org.as_deref()).await?;
    let mut room = db::create_room(state.db.pool(), name, ns, visibility, &scopes, org, user_id)
        .await
        .map_err(|e| match &e {
            sqlx::Error::Database(d) if d.is_unique_violation() => AppError::BadRequest(
                "a room with this name or namespace prefix already exists in this organization"
                    .into(),
            ),
            _ => AppError::Database(e),
        })?;
    resolve_org(&mut room);

    if let Err(e) = db::add_room_member(state.db.pool(), room.id, user_id, MemberRole::Admin).await
    {
        tracing::error!(error = %e, room_id = %room.id, "failed to add creator as room admin");
    }

    Ok((StatusCode::CREATED, Json(room)))
}

#[utoipa::path(
    get,
    path = "/v2/rooms",
    params(ListRoomsQuery),
    responses(
        (status = 200, description = "List of rooms", body = Vec<db::Room>),
    ),
    tag = "rooms"
)]
pub async fn list_rooms(
    State(state): State<Arc<AppState>>,
    Query(query): Query<ListRoomsQuery>,
) -> Result<Json<Vec<db::Room>>, AppError> {
    let limit = query.limit.unwrap_or(100).clamp(1, 1000);
    let offset = query.offset.unwrap_or(0).max(0);
    let org = match query.org.as_deref() {
        Some(name) => Some(org_key(&state, Some(name)).await?),
        None => None,
    };
    let mut rooms = db::list_rooms(state.db.pool(), limit, offset, org).await?;
    for room in &mut rooms {
        resolve_org(room);
    }
    Ok(Json(rooms))
}

#[utoipa::path(
    get,
    path = "/v2/rooms/{room_id}",
    params(("room_id" = Uuid, Path, description = "Room UUID")),
    responses(
        (status = 200, description = "Room details", body = db::Room),
        (status = 404, description = "Room not found"),
    ),
    tag = "rooms"
)]
pub async fn get_room(
    State(state): State<Arc<AppState>>,
    Path(room_id): Path<Uuid>,
) -> Result<Json<db::Room>, AppError> {
    let mut room = db::get_room_by_id(state.db.pool(), room_id)
        .await?
        .ok_or_else(|| AppError::NotFound("room not found".into()))?;
    resolve_org(&mut room);
    Ok(Json(room))
}

#[derive(Deserialize, ToSchema)]
pub struct AddMemberRequest {
    pub user_id: Uuid,
    pub role: MemberRole,
}

#[utoipa::path(
    post,
    path = "/v2/rooms/{room_id}/members",
    params(("room_id" = Uuid, Path, description = "Room UUID")),
    request_body = AddMemberRequest,
    responses(
        (status = 201, description = "Member added", body = db::RoomMember),
        (status = 404, description = "Room not found"),
    ),
    tag = "rooms"
)]
pub async fn add_member(
    State(state): State<Arc<AppState>>,
    Path(room_id): Path<Uuid>,
    Json(body): Json<AddMemberRequest>,
) -> Result<(StatusCode, Json<db::RoomMember>), AppError> {
    db::get_room_by_id(state.db.pool(), room_id)
        .await?
        .ok_or_else(|| AppError::NotFound("room not found".into()))?;

    let member = db::add_room_member(state.db.pool(), room_id, body.user_id, body.role).await?;
    Ok((StatusCode::CREATED, Json(member)))
}

#[utoipa::path(
    get,
    path = "/v2/rooms/{room_id}/members",
    params(("room_id" = Uuid, Path, description = "Room UUID")),
    responses(
        (status = 200, description = "List of members", body = Vec<db::RoomMember>),
    ),
    tag = "rooms"
)]
pub async fn list_members(
    State(state): State<Arc<AppState>>,
    Path(room_id): Path<Uuid>,
) -> Result<Json<Vec<db::RoomMember>>, AppError> {
    let members = db::list_room_members(state.db.pool(), room_id).await?;
    Ok(Json(members))
}

#[utoipa::path(
    delete,
    path = "/v2/rooms/{room_id}/members/{user_id}",
    params(
        ("room_id" = Uuid, Path, description = "Room UUID"),
        ("user_id" = Uuid, Path, description = "User UUID"),
    ),
    responses(
        (status = 200, description = "Member removed"),
        (status = 404, description = "Member not found"),
    ),
    tag = "rooms"
)]
pub async fn remove_member(
    State(state): State<Arc<AppState>>,
    Path((room_id, user_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, AppError> {
    let removed = db::remove_room_member(state.db.pool(), room_id, user_id).await?;
    if !removed {
        return Err(AppError::NotFound("member not found".into()));
    }
    Ok(Json(serde_json::json!({"removed": true})))
}

/// Validate a namespace prefix (extracted for testability).
///
/// MoQ Transport treats each namespace tuple entry as opaque bytes, so we
/// are intentionally permissive here. The only constraints are:
/// - 1–512 bytes total
/// - No ASCII control characters (breaks logs, display, and could be used
///   for injection in downstream systems)
/// - No empty segments between `/` separators (each tuple entry must be
///   at least one byte on the wire)
fn validate_scopes(requested: Vec<RoomScopeRequest>) -> Result<Vec<RoomScope>, AppError> {
    if requested.len() > MAX_ROOM_SCOPES {
        return Err(AppError::BadRequest(format!(
            "a room can have at most {MAX_ROOM_SCOPES} scopes"
        )));
    }
    let mut scopes: Vec<RoomScope> = Vec::with_capacity(requested.len());
    for scope in requested {
        let ns = scope.namespace_prefix.trim();
        if !is_valid_namespace(ns) {
            return Err(AppError::BadRequest(format!(
                "invalid scope namespace_prefix: {ns:?}"
            )));
        }
        if scopes.iter().any(|s| s.namespace_prefix == ns) {
            return Err(AppError::BadRequest(format!(
                "duplicate scope namespace_prefix: {ns:?}"
            )));
        }
        scopes.push(RoomScope {
            namespace_prefix: ns.to_string(),
            access: scope.access.unwrap_or(ScopeAccess::PubSub),
        });
    }
    Ok(scopes)
}

fn is_valid_namespace(ns: &str) -> bool {
    !ns.is_empty()
        && ns.len() <= 512
        && !ns.chars().any(|c| c.is_ascii_control())
        && !ns.starts_with('/')
        && !ns.ends_with('/')
        && !ns.contains("//")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn org_names() {
        for ok in ["acme", "a", "team-7", "0day"] {
            assert!(is_valid_org_name(ok), "{ok}");
        }
        for bad in ["", "Acme", "-x", "a b", "a/b", "default", &"x".repeat(49)] {
            assert!(!is_valid_org_name(bad), "{bad}");
        }
    }

    fn scope(ns: &str, access: Option<ScopeAccess>) -> RoomScopeRequest {
        RoomScopeRequest {
            namespace_prefix: ns.into(),
            access,
        }
    }

    #[test]
    fn scopes_default_to_pubsub_and_keep_order() {
        let scopes = validate_scopes(vec![
            scope("a/chat/r", None),
            scope(" a/dir ", Some(ScopeAccess::Subscribe)),
        ])
        .unwrap();
        assert_eq!(scopes[0].namespace_prefix, "a/chat/r");
        assert_eq!(scopes[0].access, ScopeAccess::PubSub);
        assert_eq!(scopes[1].namespace_prefix, "a/dir");
        assert_eq!(scopes[1].access, ScopeAccess::Subscribe);
    }

    #[test]
    fn scopes_reject_invalid_duplicate_and_too_many() {
        assert!(validate_scopes(vec![scope("a//b", None)]).is_err());
        assert!(validate_scopes(vec![scope("a/b", None), scope("a/b", None)]).is_err());
        let many = (0..=MAX_ROOM_SCOPES)
            .map(|i| scope(&format!("a/{i}"), None))
            .collect();
        assert!(validate_scopes(many).is_err());
        assert!(validate_scopes(vec![]).unwrap().is_empty());
    }

    #[test]
    fn valid_namespaces() {
        assert!(is_valid_namespace("mocha/room1"));
        assert!(is_valid_namespace("conference/2024/track-a"));
        assert!(is_valid_namespace("a_b.c-d/e"));
        assert!(is_valid_namespace("simple"));
        // MoQ namespace fields are bytes — unicode, spaces, special chars are fine
        assert!(is_valid_namespace("room name"));
        assert!(is_valid_namespace("emoji🔥"));
        assert!(is_valid_namespace("ns;value"));
        assert!(is_valid_namespace("ns with spaces/sub"));
        assert!(is_valid_namespace("日本語/部屋"));
    }

    #[test]
    fn invalid_namespaces() {
        assert!(!is_valid_namespace(""), "empty");
        assert!(!is_valid_namespace("room\ttab"), "tab is a control char");
        assert!(
            !is_valid_namespace("room\nline"),
            "newline is a control char"
        );
        assert!(!is_valid_namespace("room\0null"), "null byte");
        assert!(
            !is_valid_namespace("/leading"),
            "leading slash = empty first segment"
        );
        assert!(
            !is_valid_namespace("trailing/"),
            "trailing slash = empty last segment"
        );
        assert!(
            !is_valid_namespace("a//b"),
            "double slash = empty middle segment"
        );
    }

    #[test]
    fn namespace_max_length() {
        let long = "a".repeat(512);
        assert!(is_valid_namespace(&long), "exactly 512 should be valid");
        let too_long = "a".repeat(513);
        assert!(!is_valid_namespace(&too_long), "513 should be invalid");
    }

    #[test]
    fn namespace_deeply_nested() {
        assert!(is_valid_namespace("a/b/c/d/e/f/g/h"));
    }

    #[test]
    fn namespace_single_char_segments() {
        assert!(is_valid_namespace("a/b/c"));
    }

    // --- Room name validation (inline in create_room handler) ---

    fn is_valid_room_name(name: &str) -> bool {
        let trimmed = name.trim();
        !trimmed.is_empty() && trimmed.len() <= 256
    }

    #[test]
    fn room_name_valid() {
        assert!(is_valid_room_name("my-room"));
        assert!(is_valid_room_name("  padded  ")); // trimmed to "padded"
        assert!(is_valid_room_name("x")); // 1 char
    }

    #[test]
    fn room_name_invalid() {
        assert!(!is_valid_room_name(""), "empty");
        assert!(!is_valid_room_name("   "), "whitespace only");
        let long = "a".repeat(257);
        assert!(!is_valid_room_name(&long), "too long");
    }

    #[test]
    fn room_name_max_length() {
        let exactly_256 = "a".repeat(256);
        assert!(is_valid_room_name(&exactly_256));
    }
}
