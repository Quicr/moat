// SPDX-FileCopyrightText: Copyright (c) 2025 Cisco
// SPDX-License-Identifier: BSD-2-Clause

pub(crate) mod auth;
pub(crate) mod invites;
pub(crate) mod privacypass;
pub(crate) mod rooms;
pub(crate) mod token;
mod web;

use std::sync::Arc;

use axum::routing::{get, post};
use axum::Router;
use tower::limit::ConcurrencyLimitLayer;
use tower::ServiceBuilder;

use crate::AppState;

pub fn router() -> Router<Arc<AppState>> {
    // Rate-limited auth routes: cap concurrent in-flight requests to prevent abuse
    let auth_limit = ServiceBuilder::new().layer(ConcurrencyLimitLayer::new(64));

    Router::new()
        // Auth (rate-limited)
        .route("/v2/auth/guest", post(auth::guest_login))
        .route("/v2/auth/google", post(auth::google_login))
        .route("/v2/invites/:code/redeem", post(invites::redeem_invite))
        .route("/v2/token/anonymous", post(token::mint_anonymous))
        .layer(auth_limit)
        // Privacy Pass
        .route(
            "/v2/auth/privacypass/challenge",
            post(privacypass::challenge),
        )
        .route(
            "/v2/auth/privacypass/token-request",
            post(privacypass::token_request_proxy),
        )
        // Token minting
        .route("/v2/token", post(token::mint_token))
        .route("/v2/keys", get(token::token_keys))
        // Room management
        .route("/v2/rooms", get(rooms::list_rooms).post(rooms::create_room))
        .route("/v2/relays", get(rooms::list_relays))
        .route("/v2/orgs", get(rooms::list_orgs).post(rooms::create_org))
        .route("/v2/rooms/:room_id", get(rooms::get_room))
        .route(
            "/v2/rooms/:room_id/members",
            get(rooms::list_members).post(rooms::add_member),
        )
        .route(
            "/v2/rooms/:room_id/members/:user_id",
            axum::routing::delete(rooms::remove_member),
        )
        // Invites
        .route("/v2/rooms/:room_id/invites", post(invites::create_invite))
        // Landing page
        .route("/", get(web::landing))
        // Web UI (dashboard)
        .route("/app", get(web::index))
        .route("/app.js", get(web::app_js))
        .route("/style.css", get(web::style_css))
        // Health
        .route("/health", get(health))
        .route("/v2/health", get(health))
}

async fn health() -> &'static str {
    "ok"
}
