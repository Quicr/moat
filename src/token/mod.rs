// SPDX-FileCopyrightText: Copyright (c) 2025 Cisco
// SPDX-License-Identifier: BSD-2-Clause

//! Token minting abstraction layer.
//!
//! Defines the `TokenMinter` trait and `MinterRegistry` for pluggable token
//! formats. Currently supports C4M (CAT4MoQT) with COSE_Sign1 encoding, in
//! two profiles: c4m-01 (Cloudflare) and c4m-02 (catapult relays such as moqx).
//!
//! Tokens are minted for a relay: a configured name, the token profile that
//! relay verifies, and the `aud` it expects. Rooms do not belong to a relay;
//! the client names the relay it is about to connect to.

mod c4m;
mod c4m02;

use crate::config::Config;

pub use c4m::C4mMinter;
pub use c4m02::C4m02Minter;

/// Token encoding a relay expects. Relays disagree on the C4M draft, so the
/// client names the profile of the relay it is about to connect to.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    serde::Deserialize,
    serde::Serialize,
    utoipa::ToSchema,
)]
pub enum TokenProfile {
    /// draft-ietf-moq-c4m-01: moqt claim 327, SETUP action 0.
    #[default]
    #[serde(rename = "c4m-01")]
    C4m01,
    /// draft-ietf-moq-c4m-02: moqt claim -65537 as `{0: scopes}`, SETUP action 1.
    #[serde(rename = "c4m-02")]
    C4m02,
}

impl std::fmt::Display for TokenProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::C4m01 => "c4m-01",
            Self::C4m02 => "c4m-02",
        })
    }
}

impl std::str::FromStr for TokenProfile {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        match s {
            "c4m-01" => Ok(Self::C4m01),
            "c4m-02" => Ok(Self::C4m02),
            other => anyhow::bail!("unknown token profile {other:?} (expected c4m-01 or c4m-02)"),
        }
    }
}

/// A relay (deployment) tokens can be minted for.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
pub struct Relay {
    pub name: String,
    pub profile: TokenProfile,
    pub audience: String,
}

/// Parse `MOAT_RELAYS`: comma-separated `name=profile:audience` entries, the
/// first being the default relay (used when a request names none). Unset
/// means one relay, `default`, minting c4m-01 tokens for `default_audience`,
/// which is how moat behaved before relays were configurable.
pub fn parse_relays(spec: Option<&str>, default_audience: &str) -> anyhow::Result<Vec<Relay>> {
    let Some(spec) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(vec![Relay {
            name: "default".into(),
            profile: TokenProfile::C4m01,
            audience: default_audience.into(),
        }]);
    };
    let mut relays: Vec<Relay> = Vec::new();
    for entry in spec.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (name, rest) = entry
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("relay {entry:?}: expected name=profile:audience"))?;
        let (profile, audience) = rest
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("relay {entry:?}: expected name=profile:audience"))?;
        let (name, audience) = (name.trim(), audience.trim());
        if name.is_empty() || audience.is_empty() {
            anyhow::bail!("relay {entry:?}: name and audience must not be empty");
        }
        if relays.iter().any(|t| t.name == name) {
            anyhow::bail!("relay {name:?} is listed twice");
        }
        relays.push(Relay {
            name: name.into(),
            profile: profile.trim().parse()?,
            audience: audience.into(),
        });
    }
    if relays.is_empty() {
        anyhow::bail!("MOAT_RELAYS lists no relays");
    }
    Ok(relays)
}

#[derive(Debug, Clone)]
pub struct MintRequest<'a> {
    pub subject: &'a str,
    pub scopes: &'a [MintScope<'a>],
    pub role: TokenRole,
    pub lifetime_secs: u64,
    /// `moqt-reval` interval in seconds (c4m-02 only). The relay then also ends
    /// actions the token authorized, not just new requests, once it expires.
    pub reval_secs: Option<u64>,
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
    relays: Vec<(Relay, Box<dyn TokenMinter>)>,
    /// SPKI PEM of the ES256 key tokens are signed with, for relays and validators.
    public_key_pem: Option<String>,
}

impl MinterRegistry {
    pub fn from_config(config: &Config) -> anyhow::Result<Self> {
        let relays = parse_relays(config.relays.as_deref(), &config.c4m_audience)?;
        let Some(ref key_path) = config.c4m_private_key else {
            tracing::warn!("no token minter configured — token endpoint will fail");
            return Ok(Self {
                relays: Vec::new(),
                public_key_pem: None,
            });
        };
        let pem = std::fs::read_to_string(key_path)?;
        let public_key_pem = {
            use p256::pkcs8::{DecodePrivateKey, EncodePublicKey, LineEnding};
            p256::ecdsa::SigningKey::from_pkcs8_pem(&pem)
                .map_err(|e| anyhow::anyhow!("invalid ES256 private key PEM: {e}"))?
                .verifying_key()
                .to_public_key_pem(LineEnding::LF)
                .map_err(|e| anyhow::anyhow!("cannot encode the public key: {e}"))?
        };
        let mut minters: Vec<(Relay, Box<dyn TokenMinter>)> = Vec::new();
        for relay in relays {
            let minter: Box<dyn TokenMinter> = match relay.profile {
                TokenProfile::C4m01 => Box::new(C4mMinter::new(
                    &pem,
                    config.c4m_issuer.clone(),
                    relay.audience.clone(),
                    config.token_lifetime_secs,
                )?),
                TokenProfile::C4m02 => Box::new(C4m02Minter::new(
                    &pem,
                    config.c4m_issuer.clone(),
                    relay.audience.clone(),
                    config.token_lifetime_secs,
                )?),
            };
            tracing::info!(
                relay = %relay.name,
                profile = %relay.profile,
                audience = %relay.audience,
                "C4M relay enabled"
            );
            minters.push((relay, minter));
        }
        Ok(Self {
            relays: minters,
            public_key_pem: Some(public_key_pem),
        })
    }

    /// The public key tokens verify with, if a signing key is configured.
    pub fn public_key_pem(&self) -> Option<&str> {
        self.public_key_pem.as_deref()
    }

    /// Configured relays, default first.
    pub fn relays(&self) -> impl Iterator<Item = &Relay> {
        self.relays.iter().map(|(r, _)| r)
    }

    pub fn relay(&self, name: &str) -> Option<&Relay> {
        self.relays().find(|r| r.name == name)
    }

    /// The relay a request that names none gets: the first one with `profile`
    /// when a profile is given, else the default (first) relay.
    pub fn pick(&self, profile: Option<TokenProfile>) -> Option<&Relay> {
        match profile {
            Some(p) => self.relays().find(|r| r.profile == p),
            None => self.relays().next(),
        }
    }

    pub fn mint(&self, request: &MintRequest, relay: &str) -> anyhow::Result<MintedToken> {
        let (_, minter) = self
            .relays
            .iter()
            .find(|(r, _)| r.name == relay)
            .ok_or_else(|| anyhow::anyhow!("no token minter configured for relay {relay:?}"))?;
        minter.mint(request)
    }
}

#[cfg(test)]
mod relay_tests {
    use super::*;

    #[test]
    fn unset_is_one_c4m01_default_relay() {
        let t = parse_relays(None, "relay-uid").unwrap();
        assert_eq!(
            t,
            vec![Relay {
                name: "default".into(),
                profile: TokenProfile::C4m01,
                audience: "relay-uid".into()
            }]
        );
    }

    #[test]
    fn parses_relays_in_order() {
        let t = parse_relays(Some("cloudflare=c4m-01:abc, moqx=c4m-02:moqx"), "x").unwrap();
        assert_eq!(t.len(), 2);
        assert_eq!(t[0].name, "cloudflare");
        assert_eq!(t[0].profile, TokenProfile::C4m01);
        assert_eq!(t[1].name, "moqx");
        assert_eq!(t[1].profile, TokenProfile::C4m02);
        assert_eq!(t[1].audience, "moqx");
    }

    #[test]
    fn rejects_bad_specs() {
        assert!(parse_relays(Some("moqx"), "x").is_err());
        assert!(parse_relays(Some("moqx=c4m-03:moqx"), "x").is_err());
        assert!(parse_relays(Some("a=c4m-01:x,a=c4m-02:y"), "x").is_err());
        assert!(parse_relays(Some("=c4m-01:x"), "x").is_err());
    }
}
