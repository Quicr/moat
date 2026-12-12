// SPDX-FileCopyrightText: Copyright (c) 2025 Cisco
// SPDX-License-Identifier: BSD-2-Clause

//! Token minting abstraction layer.
//!
//! Defines the `TokenMinter` trait and `MinterRegistry` for pluggable token
//! formats. Currently supports C4M (CAT4MoQT) with COSE_Sign1 encoding, in
//! two profiles: c4m-01 (Cloudflare) and c4m-02 (catapult relays such as moqx).

mod c4m;
mod c4m02;

use crate::config::Config;

pub use c4m::C4mMinter;
pub use c4m02::C4m02Minter;

/// Token encoding a relay expects. Relays disagree on the C4M draft, so the
/// client names the profile of the relay it is about to connect to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize, utoipa::ToSchema)]
pub enum TokenProfile {
    /// draft-ietf-moq-c4m-01: moqt claim 327, SETUP action 0.
    #[default]
    #[serde(rename = "c4m-01")]
    C4m01,
    /// draft-ietf-moq-c4m-02: moqt claim -65537 as `{0: scopes}`, SETUP action 1.
    #[serde(rename = "c4m-02")]
    C4m02,
}

#[derive(Debug, Clone)]
pub struct MintRequest<'a> {
    pub subject: &'a str,
    pub scopes: &'a [MintScope<'a>],
    pub role: TokenRole,
    pub lifetime_secs: u64,
}

/// One namespace prefix to authorize, and which sides of it the room allows.
/// The minter further limits these by the request's role.
#[derive(Debug, Clone)]
pub struct MintScope<'a> {
    pub namespace_parts: Vec<&'a [u8]>,
    pub publish: bool,
    pub subscribe: bool,
}

impl<'a> MintScope<'a> {
    /// A prefix the room allows both publishing and subscribing on.
    pub fn pubsub(namespace_parts: Vec<&'a [u8]>) -> Self {
        Self {
            namespace_parts,
            publish: true,
            subscribe: true,
        }
    }
}

impl TokenRole {
    pub fn can_publish(self) -> bool {
        matches!(self, TokenRole::Publisher | TokenRole::PubSub)
    }

    pub fn can_subscribe(self) -> bool {
        matches!(self, TokenRole::Subscriber | TokenRole::PubSub)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum TokenRole {
    Publisher,
    Subscriber,
    PubSub,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MintedToken {
    pub token: String,
    pub token_type: u64,
    pub expires_in: u64,
}

pub trait TokenMinter: Send + Sync {
    fn mint(&self, request: &MintRequest) -> anyhow::Result<MintedToken>;
}

pub struct MinterRegistry {
    minters: Vec<(TokenProfile, Box<dyn TokenMinter>)>,
}

impl MinterRegistry {
    pub fn from_config(config: &Config) -> anyhow::Result<Self> {
        let mut minters: Vec<(TokenProfile, Box<dyn TokenMinter>)> = Vec::new();

        if let Some(ref key_path) = config.c4m_private_key {
            let pem = std::fs::read_to_string(key_path)?;
            let c4m = C4mMinter::new(
                &pem,
                config.c4m_issuer.clone(),
                config.c4m_audience.clone(),
                config.token_lifetime_secs,
            )?;
            let c4m02 = C4m02Minter::new(
                &pem,
                config.c4m_issuer.clone(),
                config
                    .c4m02_audience
                    .clone()
                    .unwrap_or_else(|| config.c4m_audience.clone()),
                config.token_lifetime_secs,
            )?;
            tracing::info!("C4M token minters enabled (c4m-01, c4m-02)");
            minters.push((TokenProfile::C4m01, Box::new(c4m)));
            minters.push((TokenProfile::C4m02, Box::new(c4m02)));
        }

        if minters.is_empty() {
            tracing::warn!("no token minter configured — token endpoint will fail");
        }

        Ok(Self { minters })
    }

    pub fn mint(
        &self,
        request: &MintRequest,
        profile: TokenProfile,
    ) -> anyhow::Result<MintedToken> {
        let (_, minter) = self
            .minters
            .iter()
            .find(|(p, _)| *p == profile)
            .ok_or_else(|| anyhow::anyhow!("no token minter configured for {profile:?}"))?;
        minter.mint(request)
    }
}
