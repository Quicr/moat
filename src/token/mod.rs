// SPDX-FileCopyrightText: Copyright (c) 2025 Cisco
// SPDX-License-Identifier: BSD-2-Clause

//! Token minting abstraction layer.
//!
//! Defines the `TokenMinter` trait and `MinterRegistry` for pluggable token
//! formats. Currently supports C4M (CAT4MoQT) with COSE_Sign1 encoding, in
//! two profiles: c4m-01 (Cloudflare) and c4m-02 (catapult relays such as moqx).
//!
//! Tokens are minted per tenant. A tenant is one relay deployment: a name,
//! the token profile its relays verify, and the `aud` they expect. Each room
//! belongs to one tenant, so a room's token only ever works on its tenant's
//! relays.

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

/// One relay deployment that tokens are minted for.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
pub struct Tenant {
    pub name: String,
    pub profile: TokenProfile,
    pub audience: String,
}

/// Parse `MOAT_TENANTS`: comma-separated `name=profile:audience` entries, the
/// first being the default tenant (rooms created before tenants existed
/// belong to it). Unset means one tenant, `default`, minting c4m-01 tokens
/// for `default_audience`, which is how moat behaved before tenants.
pub fn parse_tenants(spec: Option<&str>, default_audience: &str) -> anyhow::Result<Vec<Tenant>> {
    let Some(spec) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(vec![Tenant {
            name: "default".into(),
            profile: TokenProfile::C4m01,
            audience: default_audience.into(),
        }]);
    };
    let mut tenants: Vec<Tenant> = Vec::new();
    for entry in spec.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (name, rest) = entry
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("tenant {entry:?}: expected name=profile:audience"))?;
        let (profile, audience) = rest
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("tenant {entry:?}: expected name=profile:audience"))?;
        let (name, audience) = (name.trim(), audience.trim());
        if name.is_empty() || audience.is_empty() {
            anyhow::bail!("tenant {entry:?}: name and audience must not be empty");
        }
        if tenants.iter().any(|t| t.name == name) {
            anyhow::bail!("tenant {name:?} is listed twice");
        }
        tenants.push(Tenant {
            name: name.into(),
            profile: profile.trim().parse()?,
            audience: audience.into(),
        });
    }
    if tenants.is_empty() {
        anyhow::bail!("MOAT_TENANTS lists no tenants");
    }
    Ok(tenants)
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
    tenants: Vec<(Tenant, Box<dyn TokenMinter>)>,
}

impl MinterRegistry {
    pub fn from_config(config: &Config) -> anyhow::Result<Self> {
        let tenants = parse_tenants(config.tenants.as_deref(), &config.c4m_audience)?;
        let Some(ref key_path) = config.c4m_private_key else {
            tracing::warn!("no token minter configured — token endpoint will fail");
            return Ok(Self {
                tenants: Vec::new(),
            });
        };
        let pem = std::fs::read_to_string(key_path)?;
        let mut minters: Vec<(Tenant, Box<dyn TokenMinter>)> = Vec::new();
        for tenant in tenants {
            let minter: Box<dyn TokenMinter> = match tenant.profile {
                TokenProfile::C4m01 => Box::new(C4mMinter::new(
                    &pem,
                    config.c4m_issuer.clone(),
                    tenant.audience.clone(),
                    config.token_lifetime_secs,
                )?),
                TokenProfile::C4m02 => Box::new(C4m02Minter::new(
                    &pem,
                    config.c4m_issuer.clone(),
                    tenant.audience.clone(),
                    config.token_lifetime_secs,
                )?),
            };
            tracing::info!(
                tenant = %tenant.name,
                profile = ?tenant.profile,
                audience = %tenant.audience,
                "C4M tenant enabled"
            );
            minters.push((tenant, minter));
        }
        Ok(Self { tenants: minters })
    }

    /// Configured tenants, default first.
    pub fn tenants(&self) -> impl Iterator<Item = &Tenant> {
        self.tenants.iter().map(|(t, _)| t)
    }

    pub fn tenant(&self, name: &str) -> Option<&Tenant> {
        self.tenants().find(|t| t.name == name)
    }

    /// The tenant rooms without one belong to.
    pub fn default_tenant(&self) -> Option<&Tenant> {
        self.tenants().next()
    }

    pub fn mint(&self, request: &MintRequest, tenant: &str) -> anyhow::Result<MintedToken> {
        let (_, minter) = self
            .tenants
            .iter()
            .find(|(t, _)| t.name == tenant)
            .ok_or_else(|| anyhow::anyhow!("no token minter configured for tenant {tenant:?}"))?;
        minter.mint(request)
    }
}

#[cfg(test)]
mod tenant_tests {
    use super::*;

    #[test]
    fn unset_is_one_c4m01_default_tenant() {
        let t = parse_tenants(None, "relay-uid").unwrap();
        assert_eq!(
            t,
            vec![Tenant {
                name: "default".into(),
                profile: TokenProfile::C4m01,
                audience: "relay-uid".into()
            }]
        );
    }

    #[test]
    fn parses_tenants_in_order() {
        let t = parse_tenants(Some("cloudflare=c4m-01:abc, moqx=c4m-02:moqx"), "x").unwrap();
        assert_eq!(t.len(), 2);
        assert_eq!(t[0].name, "cloudflare");
        assert_eq!(t[0].profile, TokenProfile::C4m01);
        assert_eq!(t[1].name, "moqx");
        assert_eq!(t[1].profile, TokenProfile::C4m02);
        assert_eq!(t[1].audience, "moqx");
    }

    #[test]
    fn rejects_bad_specs() {
        assert!(parse_tenants(Some("moqx"), "x").is_err());
        assert!(parse_tenants(Some("moqx=c4m-03:moqx"), "x").is_err());
        assert!(parse_tenants(Some("a=c4m-01:x,a=c4m-02:y"), "x").is_err());
        assert!(parse_tenants(Some("=c4m-01:x"), "x").is_err());
    }
}
