// SPDX-FileCopyrightText: Copyright (c) 2025 Cisco
// SPDX-License-Identifier: BSD-2-Clause

//! C4M draft-02 token minter, for relays that verify with catapult (moqx).
//!
//! draft-ietf-moq-c4m-02 differs from the c4m-01 encoding `C4mMinter`
//! produces, and a c4m-02 relay refuses a c4m-01 token:
//!
//! - the `moqt` claim uses the private-use label -65537 (draft-02 Appendix),
//!   not 327, and its value is a map whose key 0 holds the scopes array;
//! - action codes follow draft-02 Table 1, so SETUP is 1, not 0;
//! - `aud` is a single text string.
//!
//! The token is a tagged COSE_Sign1 (tag 18) signed with ES256, protected
//! header `{alg: -7, typ: "CAT"}`, raw r||s signature, no `kid` (catapult
//! tries every ES256 key when `kid` is absent). `cat-token` only encodes
//! c4m-01, so this module builds the CBOR itself.

use ciborium::Value;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey;

use super::{MintRequest, MintedToken, TokenMinter};

/// Private-use claim label for `moqt` (draft-ietf-moq-c4m-02 Appendix).
pub const CLAIM_MOQT: i64 = -65537;
/// `moqt-reval` claim label: draft-02's private-use placeholder, as catapult reads it.
pub const CLAIM_MOQT_REVAL: i64 = -65538;

/// Token type 1 (CAT) in SETUP AUTHORIZATION_TOKEN, unchanged from c4m-01.
const C4M_TOKEN_TYPE: u64 = 1;

/// MoQT actions, draft-ietf-moq-c4m-02 Table 1.
pub mod action {
    pub const SETUP: u64 = 1;
    pub const PUBLISH_NAMESPACE: u64 = 2;
    pub const SUBSCRIBE_NAMESPACE: u64 = 3;
    pub const SUBSCRIBE: u64 = 4;
    pub const REQUEST_UPDATE: u64 = 5;
    pub const PUBLISH: u64 = 6;
    pub const FETCH: u64 = 7;
    pub const TRACK_STATUS: u64 = 8;
    pub const SUBSCRIBE_TRACKS: u64 = 9;
}

/// Actions a publisher needs under a namespace.
const PUBLISHER_ACTIONS: &[u64] = &[action::PUBLISH_NAMESPACE, action::PUBLISH];

/// Actions a subscriber needs under a namespace. Beyond c4m-01's
/// SubscribeNamespace + Subscribe + Fetch, a c4m-02 relay checks
/// SUBSCRIBE_TRACKS, TRACK_STATUS and REQUEST_UPDATE separately.
const SUBSCRIBER_ACTIONS: &[u64] = &[
    action::SUBSCRIBE_NAMESPACE,
    action::SUBSCRIBE,
    action::REQUEST_UPDATE,
    action::FETCH,
    action::TRACK_STATUS,
    action::SUBSCRIBE_TRACKS,
];

pub struct C4m02Minter {
    signing_key: SigningKey,
    issuer: String,
    audience: String,
    default_lifetime: u64,
}

impl C4m02Minter {
    pub fn new(
        private_key_pem: &str,
        issuer: String,
        audience: String,
        default_lifetime: u64,
    ) -> anyhow::Result<Self> {
        let signing_key = SigningKey::from_pkcs8_pem(private_key_pem)
            .map_err(|e| anyhow::anyhow!("invalid ES256 private key PEM: {e}"))?;
        Ok(Self {
            signing_key,
            issuer,
            audience,
            default_lifetime,
        })
    }
}

fn int(v: i64) -> Value {
    Value::Integer(v.into())
}

fn actions(codes: &[u64]) -> Value {
    Value::Array(codes.iter().map(|&a| Value::Integer(a.into())).collect())
}

/// One scope: the actions, then one exact match per namespace field. With no
/// trailing nil, descendants of the namespace match too, so a room scope
/// `studio/<slug>` covers each participant's `studio/<slug>/<id>`.
fn ns_scope(codes: &[u64], parts: &[&[u8]]) -> Value {
    let ns = parts.iter().map(|p| Value::Bytes(p.to_vec())).collect();
    Value::Array(vec![actions(codes), Value::Array(ns)])
}

fn to_cbor(v: &Value) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(v, &mut out)?;
    Ok(out)
}

impl TokenMinter for C4m02Minter {
    fn mint(&self, request: &MintRequest) -> anyhow::Result<MintedToken> {
        let lifetime = if request.lifetime_secs > 0 {
            request.lifetime_secs
        } else {
            self.default_lifetime
        };
        let now = chrono::Utc::now().timestamp();

        // Scope 0: SETUP, needed for session admission. The relay ignores a
        // namespace on a setup scope, so it carries none.
        let mut scopes = vec![Value::Array(vec![actions(&[action::SETUP])])];
        for scope in request.scopes {
            if scope.publish && request.role.can_publish() {
                scopes.push(ns_scope(PUBLISHER_ACTIONS, &scope.namespace_parts));
            }
            if scope.subscribe && request.role.can_subscribe() {
                scopes.push(ns_scope(SUBSCRIBER_ACTIONS, &scope.namespace_parts));
            }
        }

        let mut claims = vec![
            (int(1), Value::Text(self.issuer.clone())),
            (int(2), Value::Text(request.subject.to_string())),
            (int(3), Value::Text(self.audience.clone())),
            (int(4), int(now + lifetime as i64)),
            (int(6), int(now)),
            (
                int(CLAIM_MOQT),
                Value::Map(vec![(int(0), Value::Array(scopes))]),
            ),
        ];
        if let Some(reval) = request.reval_secs {
            claims.push((int(CLAIM_MOQT_REVAL), int(reval as i64)));
        }
        let claims = Value::Map(claims);
        let payload = to_cbor(&claims)?;
        let protected = to_cbor(&Value::Map(vec![
            (int(1), int(-7)),
            (int(16), Value::Text("CAT".into())),
        ]))?;

        // RFC 9052 §4.4 Sig_structure for COSE_Sign1, empty external_aad.
        let to_be_signed = to_cbor(&Value::Array(vec![
            Value::Text("Signature1".into()),
            Value::Bytes(protected.clone()),
            Value::Bytes(Vec::new()),
            Value::Bytes(payload.clone()),
        ]))?;
        let signature: Signature = self.signing_key.sign(&to_be_signed);

        let sign1 = Value::Tag(
            18,
            Box::new(Value::Array(vec![
                Value::Bytes(protected),
                Value::Map(Vec::new()),
                Value::Bytes(payload),
                Value::Bytes(signature.to_bytes().to_vec()),
            ])),
        );

        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        Ok(MintedToken {
            token: URL_SAFE_NO_PAD.encode(to_cbor(&sign1)?),
            token_type: C4M_TOKEN_TYPE,
            expires_in: lifetime,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::{MintScope, TokenRole};
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::VerifyingKey;
    use p256::pkcs8::EncodePrivateKey;

    fn key_pem() -> (String, VerifyingKey) {
        let sk = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let vk = *sk.verifying_key();
        let pem = sk
            .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
            .unwrap()
            .to_string();
        (pem, vk)
    }

    fn mint(role: TokenRole) -> (Vec<Value>, VerifyingKey) {
        mint_with(role, None)
    }

    fn mint_with(role: TokenRole, reval_secs: Option<u64>) -> (Vec<Value>, VerifyingKey) {
        let (pem, vk) = key_pem();
        let minter = C4m02Minter::new(&pem, "moat".into(), "moqx".into(), 3600).unwrap();
        let scopes = [MintScope::pubsub(vec![b"studio", b"room1"])];
        let minted = minter
            .mint(&MintRequest {
                subject: "user@test",
                scopes: &scopes,
                role,
                lifetime_secs: 300,
                reval_secs,
            })
            .unwrap();
        assert_eq!(minted.token_type, 1);
        let bytes = URL_SAFE_NO_PAD.decode(&minted.token).unwrap();
        match ciborium::de::from_reader(&bytes[..]).unwrap() {
            Value::Tag(18, inner) => match *inner {
                Value::Array(items) => (items, vk),
                other => panic!("expected array in tag 18, got {other:?}"),
            },
            other => panic!("expected COSE_Sign1 tag 18, got {other:?}"),
        }
    }

    fn claim(payload: &Value, key: i64) -> &Value {
        let Value::Map(entries) = payload else {
            panic!("payload is not a map")
        };
        entries
            .iter()
            .find(|(k, _)| *k == int(key))
            .map(|(_, v)| v)
            .unwrap_or_else(|| panic!("missing claim {key}"))
    }

    fn moqt_scopes(items: &[Value]) -> Vec<Value> {
        let payload: Value = ciborium::de::from_reader(&items[2].as_bytes().unwrap()[..]).unwrap();
        assert!(
            !matches!(&payload, Value::Map(e) if e.iter().any(|(k, _)| *k == int(327))),
            "c4m-02 token must not carry the c4m-01 label 327"
        );
        let Value::Map(moqt) = claim(&payload, CLAIM_MOQT) else {
            panic!("moqt claim must be a map")
        };
        assert_eq!(moqt.len(), 1);
        assert_eq!(moqt[0].0, int(0), "scopes live under key 0");
        moqt[0].1.as_array().unwrap().clone()
    }

    #[test]
    fn signature_verifies_over_sig_structure() {
        let (items, vk) = mint(TokenRole::PubSub);
        let to_be_signed = to_cbor(&Value::Array(vec![
            Value::Text("Signature1".into()),
            items[0].clone(),
            Value::Bytes(Vec::new()),
            items[2].clone(),
        ]))
        .unwrap();
        let sig = Signature::from_slice(items[3].as_bytes().unwrap()).unwrap();
        vk.verify(&to_be_signed, &sig).unwrap();
    }

    #[test]
    fn protected_header_is_es256_cat() {
        let (items, _) = mint(TokenRole::PubSub);
        let header: Value = ciborium::de::from_reader(&items[0].as_bytes().unwrap()[..]).unwrap();
        assert_eq!(claim(&header, 1), &int(-7));
        assert_eq!(claim(&header, 16), &Value::Text("CAT".into()));
    }

    #[test]
    fn audience_is_a_single_string() {
        let (items, _) = mint(TokenRole::PubSub);
        let payload: Value = ciborium::de::from_reader(&items[2].as_bytes().unwrap()[..]).unwrap();
        assert_eq!(claim(&payload, 3), &Value::Text("moqx".into()));
    }

    #[test]
    fn pubsub_grants_setup_publisher_and_subscriber_scopes() {
        let (items, _) = mint(TokenRole::PubSub);
        let scopes = moqt_scopes(&items);
        let ns = Value::Array(vec![
            Value::Bytes(b"studio".to_vec()),
            Value::Bytes(b"room1".to_vec()),
        ]);
        assert_eq!(
            scopes,
            vec![
                Value::Array(vec![actions(&[action::SETUP])]),
                Value::Array(vec![actions(PUBLISHER_ACTIONS), ns.clone()]),
                Value::Array(vec![actions(SUBSCRIBER_ACTIONS), ns]),
            ]
        );
    }

    fn payload(items: &[Value]) -> Value {
        ciborium::de::from_reader(&items[2].as_bytes().unwrap()[..]).unwrap()
    }

    #[test]
    fn moqt_reval_is_set_only_when_asked() {
        let (items, _) = mint_with(TokenRole::Publisher, Some(30));
        assert_eq!(claim(&payload(&items), CLAIM_MOQT_REVAL), &int(30));

        let (items, _) = mint(TokenRole::Publisher);
        let Value::Map(entries) = payload(&items) else {
            panic!("payload is not a map")
        };
        assert!(!entries.iter().any(|(k, _)| *k == int(CLAIM_MOQT_REVAL)));
    }

    #[test]
    fn subscriber_role_omits_publisher_scope() {
        let (items, _) = mint(TokenRole::Subscriber);
        let scopes = moqt_scopes(&items);
        assert_eq!(scopes.len(), 2);
        assert_eq!(
            scopes[1].as_array().unwrap()[0],
            actions(SUBSCRIBER_ACTIONS)
        );
    }
}
