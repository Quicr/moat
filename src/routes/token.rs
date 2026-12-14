// SPDX-FileCopyrightText: Copyright (c) 2025 Cisco
// SPDX-License-Identifier: BSD-2-Clause

//! Token minting routes.
//!
//! Provides authenticated and anonymous token minting for MoQ relay access.
//! Tokens are scoped to specific rooms with publish/subscribe permissions.

use std::sync::Arc;

use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use anyhow::Context;

use crate::db::{self, RoomScope, RoomVisibility, ScopeAccess};
use crate::error::AppError;
use crate::routes::auth::{self, AuthUser};
use crate::token::{MintRequest, MintScope, MintedToken, TokenProfile, TokenRole};
use crate::AppState;
use chrono::Utc;

#[derive(Serialize, ToSchema)]
pub struct TokenKeysResponse {
    /// `iss` of every token moat mints.
    pub issuer: String,
    pub keys: Vec<TokenKey>,
}

#[derive(Serialize, ToSchema)]
pub struct TokenKey {
    pub alg: String,
    /// SPKI PEM, as relays such as moqx take it (`auth.es256_keys[].public_key_file`).
    pub public_key_pem: String,
}

/// The public key tokens are signed with, so relays and validators (catapult)
/// can check them without asking the operator.
#[utoipa::path(
    get,
    path = "/v2/keys",
    responses((status = 200, description = "Token signing keys", body = TokenKeysResponse)),
    tag = "token"
)]
pub async fn token_keys(State(state): State<Arc<AppState>>) -> Json<TokenKeysResponse> {
    Json(TokenKeysResponse {
        issuer: state.config.c4m_issuer.clone(),
        keys: state
            .minter
            .public_key_pem()
            .map(|pem| TokenKey {
                alg: "ES256".into(),
                public_key_pem: pem.into(),
            })
            .into_iter()
            .collect(),
    })
}

#[derive(Deserialize, ToSchema)]
pub struct MintTokenRequest {
    pub room_id: String,
    #[schema(value_type = Option<String>)]
    pub role: Option<TokenRole>,
    /// Relay the token is for (GET /v2/relays); it decides the token profile
    /// and audience. Defaults to the first relay with `profile`, else the default relay.
    pub relay: Option<String>,
    /// Token encoding the client expects (`c4m-01` or `c4m-02`). With `relay`, a
    /// mismatch is refused rather than minted.
    #[schema(value_type = Option<String>)]
    pub profile: Option<TokenProfile>,
    /// Organization to look `room_id` up in when it is a room name.
    pub org: Option<String>,
    /// A shorter lifetime for this token, in seconds: at least
    /// [`MIN_TOKEN_LIFETIME_SECS`], and capped at the server's default.
    pub lifetime_secs: Option<u64>,
    /// Add `moqt-reval` with this interval in seconds (c4m-02 relays only), so the
    /// relay ends the actions this token authorized when it expires, not only new
    /// requests. The relay sets its own minimum (moqx: 10 s by default).
    pub reval_secs: Option<u64>,
}

/// How long a minted token lasts, and whether the relay revalidates it.
struct Timing {
    lifetime_secs: u64,
    reval_secs: Option<u64>,
}

/// Shortest lifetime a client may ask for.
pub const MIN_TOKEN_LIFETIME_SECS: u64 = 10;

/// The lifetime to mint with: the server default, or a shorter one the client asked for.
fn token_lifetime(requested: Option<u64>, default: u64) -> Result<u64, AppError> {
    match requested {
        None => Ok(default),
        Some(secs) if secs < MIN_TOKEN_LIFETIME_SECS => Err(AppError::BadRequest(format!(
            "lifetime_secs must be at least {MIN_TOKEN_LIFETIME_SECS}"
        ))),
        Some(secs) => Ok(secs.min(default)),
    }
}

#[derive(Serialize, ToSchema)]
pub struct MintTokenResponse {
    pub token: String,
    pub expires_at: u64,
    /// Relay the token was minted for; only that relay (audience) accepts it.
    pub relay: String,
    pub scopes: Vec<MintTokenScope>,
    pub dpop: bool,
}

#[derive(Serialize, ToSchema)]
pub struct MintTokenScope {
    pub actions: Vec<String>,
    pub namespace: String,
}

#[utoipa::path(
    post,
    path = "/v2/token",
    request_body = MintTokenRequest,
    responses(
        (status = 200, description = "Token minted successfully", body = MintTokenResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Insufficient permissions"),
        (status = 404, description = "Room not found"),
    ),
    security(("bearer" = [])),
    tag = "token"
)]
pub async fn mint_token(
    State(state): State<Arc<AppState>>,
    AuthUser(user_id): AuthUser,
    Json(body): Json<MintTokenRequest>,
) -> Result<Json<MintTokenResponse>, AppError> {
    let room = get_room_by_id_or_name(&state, &body.room_id, body.org.as_deref()).await?;

    // Look up user once for both visibility check and token subject
    let user = db::get_user_by_id(state.db.pool(), user_id)
        .await
        .context("failed to fetch user")?
        .ok_or_else(|| AppError::NotFound("user not found".into()))?;

    // Enforce visibility rules
    let existing_role = db::get_member_role(state.db.pool(), room.id, user_id)
        .await
        .context("failed to check room membership")?;
    let member_role = match (room.visibility, existing_role) {
        // Already a member — always allowed
        (_, Some(role)) => role,
        // Private rooms require explicit membership
        (RoomVisibility::Private, None) => {
            return Err(AppError::Forbidden(
                "this is a private room — you need an invite link or to be added by a member"
                    .into(),
            ));
        }
        // Authenticated rooms reject guest users
        (RoomVisibility::Authenticated, None) => {
            if user.idp_provider == "guest" {
                return Err(AppError::Forbidden(
                    "this room requires sign-in — please log in with your identity provider to join"
                        .into(),
                ));
            }
            db::add_room_member(state.db.pool(), room.id, user_id, db::MemberRole::Admin)
                .await
                .context("failed to auto-join authenticated room")?;
            db::MemberRole::Admin
        }
        // Public — auto-join as admin
        (RoomVisibility::Public, None) => {
            db::add_room_member(state.db.pool(), room.id, user_id, db::MemberRole::Admin)
                .await
                .context("failed to auto-join public room")?;
            db::MemberRole::Admin
        }
    };

    let token_role = resolve_role(body.role, member_role)?;
    let lifetime = token_lifetime(body.lifetime_secs, state.config.token_lifetime_secs)?;

    let (minted, scopes, relay) = mint_for_room(
        &state,
        &room,
        &user.email,
        token_role,
        body.relay.as_deref(),
        body.profile,
        Timing {
            lifetime_secs: lifetime,
            reval_secs: body.reval_secs,
        },
    )?;
    let expires_at = Utc::now().timestamp() as u64 + minted.expires_in;

    Ok(Json(MintTokenResponse {
        token: minted.token,
        expires_at,
        relay,
        scopes: scopes
            .into_iter()
            .map(|(actions, namespace)| MintTokenScope { actions, namespace })
            .collect(),
        dpop: false,
    }))
}

#[derive(Deserialize, ToSchema)]
pub struct AnonTokenRequest {
    /// Room ID (UUID) or room name
    pub room_id: String,
    pub role: Option<String>,
    /// Relay the token is for (GET /v2/relays); it decides the token profile
    /// and audience. Defaults to the first relay with `profile`, else the default relay.
    pub relay: Option<String>,
    /// Token encoding the client expects (`c4m-01` or `c4m-02`). With `relay`, a
    /// mismatch is refused rather than minted.
    #[schema(value_type = Option<String>)]
    pub profile: Option<TokenProfile>,
    /// Organization to look `room_id` up in when it is a room name.
    pub org: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct AnonTokenResponse {
    pub token: String,
    pub expires_at: u64,
    /// Relay the token was minted for; only that relay (audience) accepts it.
    pub relay: String,
    pub scopes: Vec<AnonTokenScope>,
    pub dpop: bool,
}

#[derive(Serialize, ToSchema)]
pub struct AnonTokenScope {
    pub actions: Vec<String>,
    pub namespace: String,
}

#[utoipa::path(
    post,
    path = "/v2/token/anonymous",
    request_body = AnonTokenRequest,
    responses(
        (status = 200, description = "Anonymous token minted", body = AnonTokenResponse),
        (status = 403, description = "Room does not allow anonymous access"),
        (status = 404, description = "Room not found"),
    ),
    tag = "token"
)]
pub async fn mint_anonymous(
    State(state): State<Arc<AppState>>,
    Json(body): Json<AnonTokenRequest>,
) -> Result<Json<AnonTokenResponse>, AppError> {
    let (email, display_name, subject) = auth::generate_guest_identity();

    let user = db::upsert_user(
        state.db.pool(),
        &email,
        "guest",
        &subject,
        Some(&display_name),
    )
    .await?;

    let room = get_room_by_id_or_name(&state, &body.room_id, body.org.as_deref()).await?;

    // Guests can only join public rooms
    match room.visibility {
        RoomVisibility::Authenticated => {
            return Err(AppError::Forbidden(
                "this room requires sign-in — please log in with your identity provider to join"
                    .into(),
            ));
        }
        RoomVisibility::Private => {
            return Err(AppError::Forbidden(
                "this is a private room — you need an invite link or to be added by a member"
                    .into(),
            ));
        }
        RoomVisibility::Public => {}
    }

    let token_role = match body.role.as_deref() {
        Some("publisher") => TokenRole::Publisher,
        Some("subscriber") => TokenRole::Subscriber,
        Some("pubsub") => TokenRole::PubSub,
        Some(r) => {
            return Err(AppError::BadRequest(format!("invalid role: {r}")));
        }
        // Guests default to PubSub for public rooms
        None => TokenRole::PubSub,
    };

    let member_role = match token_role {
        TokenRole::Subscriber => db::MemberRole::Subscriber,
        _ => db::MemberRole::Admin,
    };
    db::add_room_member(state.db.pool(), room.id, user.id, member_role).await?;

    let (minted, scopes, relay) = mint_for_room(
        &state,
        &room,
        &user.email,
        token_role,
        body.relay.as_deref(),
        body.profile,
        Timing {
            lifetime_secs: state.config.token_lifetime_secs,
            reval_secs: None,
        },
    )?;
    let expires_at = Utc::now().timestamp() as u64 + minted.expires_in;

    Ok(Json(AnonTokenResponse {
        token: minted.token,
        expires_at,
        relay,
        scopes: scopes
            .into_iter()
            .map(|(actions, namespace)| AnonTokenScope { actions, namespace })
            .collect(),
        dpop: false,
    }))
}

/// Actions and namespace of one scope a minted token grants.
type GrantedScope = (Vec<String>, String);

/// Mint a token for every scope of `room`, limited by `role`, for the named
/// relay (or the one `profile` picks). Returns the token, per granted scope
/// its actions and namespace, and the relay name.
fn mint_for_room(
    state: &AppState,
    room: &db::Room,
    subject: &str,
    role: TokenRole,
    relay: Option<&str>,
    profile: Option<TokenProfile>,
    timing: Timing,
) -> Result<(MintedToken, Vec<GrantedScope>, String), AppError> {
    let relay = match relay {
        Some(name) => state
            .minter
            .relay(name)
            .ok_or_else(|| AppError::BadRequest(format!("unknown relay {name:?}")))?,
        None => state.minter.pick(profile).ok_or_else(|| {
            AppError::BadRequest(match profile {
                Some(p) => format!("no relay is configured for {p} tokens"),
                None => "no relay is configured".into(),
            })
        })?,
    };
    if let Some(profile) = profile {
        if profile != relay.profile {
            return Err(AppError::BadRequest(format!(
                "relay {:?} verifies {} tokens, not {}",
                relay.name, relay.profile, profile
            )));
        }
    }
    if timing.reval_secs.is_some() && relay.profile != TokenProfile::C4m02 {
        return Err(AppError::BadRequest(format!(
            "relay {:?} verifies {} tokens, which carry no moqt-reval",
            relay.name, relay.profile
        )));
    }
    let room_scopes = effective_scopes(room);
    let mint_scopes: Vec<MintScope> = room_scopes
        .iter()
        .map(|s| MintScope {
            namespace_parts: s.namespace_prefix.split('/').map(str::as_bytes).collect(),
            publish: matches!(s.access, ScopeAccess::PubSub | ScopeAccess::Publish),
            subscribe: matches!(s.access, ScopeAccess::PubSub | ScopeAccess::Subscribe),
        })
        .collect();

    let minted = state.minter.mint(
        &MintRequest {
            subject,
            scopes: &mint_scopes,
            role,
            lifetime_secs: timing.lifetime_secs,
            reval_secs: timing.reval_secs,
        },
        &relay.name,
    )?;

    let granted = room_scopes
        .iter()
        .zip(&mint_scopes)
        .filter_map(|(rs, ms)| {
            let actions = scope_actions(
                ms.publish && role.can_publish(),
                ms.subscribe && role.can_subscribe(),
            );
            (!actions.is_empty()).then(|| (actions, rs.namespace_prefix.clone()))
        })
        .collect();

    Ok((minted, granted, relay.name.clone()))
}

/// The room's explicit scopes, or its `namespace_prefix` as a single pubsub scope.
fn effective_scopes(room: &db::Room) -> Vec<RoomScope> {
    if room.scopes.is_empty() {
        vec![RoomScope {
            namespace_prefix: room.namespace_prefix.clone(),
            access: ScopeAccess::PubSub,
        }]
    } else {
        room.scopes.clone()
    }
}

/// Look up a room by UUID, or by name within `org` (required for names).
async fn get_room_by_id_or_name(
    state: &AppState,
    id_or_name: &str,
    org: Option<&str>,
) -> Result<db::Room, AppError> {
    let pool = state.db.pool();
    let room = if let Ok(room_id) = Uuid::parse_str(id_or_name) {
        db::get_room_by_id(pool, room_id).await?
    } else {
        let org = crate::routes::rooms::require_org(state, org).await?;
        db::get_room_by_name(pool, id_or_name, org).await?
    };
    room.ok_or_else(|| AppError::NotFound("room not found".into()))
}

fn resolve_role(
    requested: Option<TokenRole>,
    membership: db::MemberRole,
) -> Result<TokenRole, AppError> {
    let effective = match membership {
        db::MemberRole::Admin => requested.unwrap_or(TokenRole::PubSub),
        db::MemberRole::Publisher => {
            let role = requested.unwrap_or(TokenRole::Publisher);
            if role == TokenRole::Subscriber {
                return Err(AppError::Forbidden(
                    "publisher members cannot request subscriber-only tokens".into(),
                ));
            }
            role
        }
        db::MemberRole::Subscriber => {
            let role = requested.unwrap_or(TokenRole::Subscriber);
            if role != TokenRole::Subscriber {
                return Err(AppError::Forbidden(
                    "subscriber members can only get subscriber tokens".into(),
                ));
            }
            role
        }
    };
    Ok(effective)
}

#[cfg(test)]
fn token_role_actions(role: TokenRole) -> Vec<String> {
    scope_actions(role.can_publish(), role.can_subscribe())
}

fn scope_actions(publish: bool, subscribe: bool) -> Vec<String> {
    let mut actions = Vec::new();
    if publish {
        actions.push("publish".into());
    }
    if subscribe {
        actions.push("subscribe".into());
    }
    actions
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::MemberRole;

    // --- token_lifetime tests ---

    #[test]
    fn lifetime_defaults_to_the_server_default() {
        assert_eq!(token_lifetime(None, 3600).unwrap(), 3600);
    }

    #[test]
    fn lifetime_can_be_shortened() {
        assert_eq!(token_lifetime(Some(30), 3600).unwrap(), 30);
        assert_eq!(
            token_lifetime(Some(MIN_TOKEN_LIFETIME_SECS), 3600).unwrap(),
            MIN_TOKEN_LIFETIME_SECS
        );
    }

    #[test]
    fn lifetime_is_capped_at_the_server_default() {
        assert_eq!(token_lifetime(Some(86_400), 3600).unwrap(), 3600);
    }

    #[test]
    fn lifetime_below_the_minimum_is_refused() {
        assert!(matches!(
            token_lifetime(Some(5), 3600),
            Err(AppError::BadRequest(_))
        ));
        assert!(matches!(
            token_lifetime(Some(0), 3600),
            Err(AppError::BadRequest(_))
        ));
    }

    // --- resolve_role tests ---

    #[test]
    fn admin_defaults_to_pubsub() {
        let result = resolve_role(None, MemberRole::Admin).unwrap();
        assert_eq!(result, TokenRole::PubSub);
    }

    #[test]
    fn admin_can_request_any_role() {
        assert_eq!(
            resolve_role(Some(TokenRole::Publisher), MemberRole::Admin).unwrap(),
            TokenRole::Publisher,
        );
        assert_eq!(
            resolve_role(Some(TokenRole::Subscriber), MemberRole::Admin).unwrap(),
            TokenRole::Subscriber,
        );
        assert_eq!(
            resolve_role(Some(TokenRole::PubSub), MemberRole::Admin).unwrap(),
            TokenRole::PubSub,
        );
    }

    #[test]
    fn publisher_defaults_to_publisher() {
        let result = resolve_role(None, MemberRole::Publisher).unwrap();
        assert_eq!(result, TokenRole::Publisher);
    }

    #[test]
    fn publisher_can_request_pubsub() {
        let result = resolve_role(Some(TokenRole::PubSub), MemberRole::Publisher).unwrap();
        assert_eq!(result, TokenRole::PubSub);
    }

    #[test]
    fn publisher_cannot_request_subscriber() {
        let result = resolve_role(Some(TokenRole::Subscriber), MemberRole::Publisher);
        assert!(result.is_err());
    }

    #[test]
    fn subscriber_defaults_to_subscriber() {
        let result = resolve_role(None, MemberRole::Subscriber).unwrap();
        assert_eq!(result, TokenRole::Subscriber);
    }

    #[test]
    fn subscriber_cannot_request_publisher() {
        let result = resolve_role(Some(TokenRole::Publisher), MemberRole::Subscriber);
        assert!(result.is_err());
    }

    #[test]
    fn subscriber_cannot_request_pubsub() {
        let result = resolve_role(Some(TokenRole::PubSub), MemberRole::Subscriber);
        assert!(result.is_err());
    }

    // --- token_role_actions tests ---

    #[test]
    fn pubsub_has_both_actions() {
        let actions = token_role_actions(TokenRole::PubSub);
        assert_eq!(actions, vec!["publish", "subscribe"]);
    }

    #[test]
    fn publisher_has_publish_only() {
        let actions = token_role_actions(TokenRole::Publisher);
        assert_eq!(actions, vec!["publish"]);
    }

    #[test]
    fn subscriber_has_subscribe_only() {
        let actions = token_role_actions(TokenRole::Subscriber);
        assert_eq!(actions, vec!["subscribe"]);
    }

    // --- effective_scopes / scope_actions ---

    fn room_with(scopes: Vec<RoomScope>) -> db::Room {
        db::Room {
            id: Uuid::new_v4(),
            name: "r".into(),
            namespace_prefix: "app/r".into(),
            visibility: RoomVisibility::Public,
            org: "acme".into(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            scopes,
        }
    }

    #[test]
    fn room_without_scopes_uses_namespace_prefix() {
        let scopes = effective_scopes(&room_with(vec![]));
        assert_eq!(scopes.len(), 1);
        assert_eq!(scopes[0].namespace_prefix, "app/r");
        assert_eq!(scopes[0].access, ScopeAccess::PubSub);
    }

    #[test]
    fn room_with_scopes_ignores_namespace_prefix() {
        let scopes = effective_scopes(&room_with(vec![
            RoomScope {
                namespace_prefix: "app/chat/r".into(),
                access: ScopeAccess::PubSub,
            },
            RoomScope {
                namespace_prefix: "app/dir".into(),
                access: ScopeAccess::Subscribe,
            },
        ]));
        let prefixes: Vec<&str> = scopes.iter().map(|s| s.namespace_prefix.as_str()).collect();
        assert_eq!(prefixes, vec!["app/chat/r", "app/dir"]);
    }

    #[test]
    fn scope_actions_combinations() {
        assert_eq!(scope_actions(true, true), vec!["publish", "subscribe"]);
        assert_eq!(scope_actions(true, false), vec!["publish"]);
        assert_eq!(scope_actions(false, true), vec!["subscribe"]);
        assert!(scope_actions(false, false).is_empty());
    }

    // --- TokenRole deserialization ---

    #[test]
    fn token_role_deserializes_lowercase() {
        assert_eq!(
            serde_json::from_str::<TokenRole>("\"publisher\"").unwrap(),
            TokenRole::Publisher
        );
        assert_eq!(
            serde_json::from_str::<TokenRole>("\"subscriber\"").unwrap(),
            TokenRole::Subscriber
        );
        assert_eq!(
            serde_json::from_str::<TokenRole>("\"pubsub\"").unwrap(),
            TokenRole::PubSub
        );
    }

    #[test]
    fn token_role_rejects_unknown() {
        assert!(serde_json::from_str::<TokenRole>("\"admin\"").is_err());
        assert!(serde_json::from_str::<TokenRole>("\"Publisher\"").is_err());
    }

    // --- UUID-vs-name parsing (get_room_by_id_or_name logic) ---

    #[test]
    fn uuid_string_parses_as_uuid() {
        let id = "550e8400-e29b-41d4-a716-446655440000";
        assert!(uuid::Uuid::parse_str(id).is_ok());
    }

    #[test]
    fn room_name_does_not_parse_as_uuid() {
        assert!(uuid::Uuid::parse_str("my-room").is_err());
        assert!(uuid::Uuid::parse_str("general").is_err());
        assert!(uuid::Uuid::parse_str("room-123").is_err());
    }
}
