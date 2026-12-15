//! Protected all-of signature envelopes. Trust anchors and required suites are local policy.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{Signature, Signer as _, SigningKey as EdKey, VerifyingKey};
use fips204::{
    ml_dsa_65,
    traits::{SerDes as _, Signer as _, Verifier as _},
};
#[cfg(feature = "slh-dsa")]
use fips205::{
    slh_dsa_sha2_128s as slh,
    traits::{SerDes as _, Signer as _, Verifier as _},
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::canon::{protocol_bytes, to_jcs_bytes};

pub const DOM_STH: &str = "sigil:sth:v1";
pub const DOM_AUTH: &str = "sigil:auth:v1";
pub const DOM_CAPSULE: &str = "sigil:capsule:v1";
pub const DOM_ERASURE: &str = "sigil:erasure:v1";
pub const DOM_RECOVERY: &str = "sigil:recovery:v1";
pub const DOM_FORK: &str = "sigil:fork:v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SignatureAlg {
    MlDsa65,
    Ed25519,
    #[allow(non_camel_case_types)]
    SlhDsaSha2_128s,
}

/// The default hybrid post-quantum-ready profile requires both signatures in this order.
pub const DEFAULT_SUITE: [SignatureAlg; 2] = [SignatureAlg::MlDsa65, SignatureAlg::Ed25519];

/// The optional third signature never replaces either default leg.
pub const SLH_SUITE: [SignatureAlg; 3] = [
    SignatureAlg::MlDsa65,
    SignatureAlg::Ed25519,
    SignatureAlg::SlhDsaSha2_128s,
];

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedEnvelopeHeader {
    pub domain: String,
    pub suite: Vec<SignatureAlg>,
    pub alg: SignatureAlg,
    pub index: usize,
    pub key_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureEnvelope {
    pub header: ProtectedEnvelopeHeader,
    pub signature_hex: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureBundle {
    pub suite: Vec<SignatureAlg>,
    pub envelopes: Vec<SignatureEnvelope>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum CryptoError {
    #[error("suite, envelope count, algorithm, or signed index does not match")]
    SuiteCommitmentMismatch,
    #[error("signature domain is not the expected SIGIL domain")]
    DomainMismatch,
    #[error("algorithm unavailable in this build")]
    AlgorithmUnavailable,
    #[error("signing key is not in the trust anchors")]
    UnknownKey,
    #[error("malformed or ambiguous key")]
    InvalidKey,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("invalid signed-note line")]
    InvalidNote,
    #[error("key generation or signing failed: {0}")]
    SigningFailed(&'static str),
    #[error("canonical JSON: {0}")]
    Canonicalization(String),
}

impl From<serde_json::Error> for CryptoError {
    fn from(error: serde_json::Error) -> Self {
        Self::Canonicalization(error.to_string())
    }
}

impl SignatureAlg {
    fn available(self) -> Result<(), CryptoError> {
        if self == Self::SlhDsaSha2_128s && !cfg!(feature = "slh-dsa") {
            return Err(CryptoError::AlgorithmUnavailable);
        }
        Ok(())
    }

    fn signature_len(self) -> usize {
        match self {
            Self::MlDsa65 => ml_dsa_65::SIG_LEN,
            Self::Ed25519 => 64,
            Self::SlhDsaSha2_128s => 7856,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKey {
    pub alg: SignatureAlg,
    pub bytes: Vec<u8>,
}

impl PublicKey {
    pub fn key_id(&self) -> String {
        hex::encode(&Sha256::digest(&self.bytes)[..8])
    }

    pub(crate) fn verify_raw(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let key = self.bytes.as_slice();
        let bad_key = |_| CryptoError::InvalidKey;
        let bad_sig = |_| CryptoError::InvalidSignature;
        let valid = match self.alg {
            SignatureAlg::MlDsa65 => {
                let pk = ml_dsa_65::PublicKey::try_from_bytes(key.try_into().map_err(bad_key)?)
                    .map_err(|_| CryptoError::InvalidKey)?;
                pk.verify(message, signature.try_into().map_err(bad_sig)?, &[])
            }
            SignatureAlg::Ed25519 => {
                let pk = VerifyingKey::from_bytes(key.try_into().map_err(bad_key)?)
                    .map_err(|_| CryptoError::InvalidKey)?;
                let sig =
                    Signature::from_slice(signature).map_err(|_| CryptoError::InvalidSignature)?;
                pk.verify_strict(message, &sig).is_ok()
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlg::SlhDsaSha2_128s => {
                let pk = slh::PublicKey::try_from_bytes(key.try_into().map_err(bad_key)?)
                    .map_err(|_| CryptoError::InvalidKey)?;
                pk.verify(message, signature.try_into().map_err(bad_sig)?, &[])
            }
            #[cfg(not(feature = "slh-dsa"))]
            SignatureAlg::SlhDsaSha2_128s => return Err(CryptoError::AlgorithmUnavailable),
        };
        if valid {
            Ok(())
        } else {
            Err(CryptoError::InvalidSignature)
        }
    }
}

enum Secret {
    MlDsa65(Box<Zeroizing<ml_dsa_65::PrivateKey>>),
    #[cfg(feature = "public-fixtures")]
    PublicFixtureMlDsa65(Box<Zeroizing<ml_dsa_65::PrivateKey>>),
    Ed25519(Zeroizing<[u8; 32]>),
    #[cfg(feature = "slh-dsa")]
    Slh(Zeroizing<slh::PrivateKey>),
}

/// Private material is neither serializable nor printable. Dalek's temporary
/// expanded signer also wipes its secret on drop via its `zeroize` feature.
pub struct SigningKey {
    secret: Secret,
    public: PublicKey,
}

#[cfg(feature = "public-fixtures")]
pub(crate) fn public_fixture_seed(algorithm: &[u8], label: &str) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"sigil:public-fixture:v1\0")
        .chain_update(algorithm)
        .chain_update([0])
        .chain_update(label.as_bytes())
        .finalize()
        .into()
}

#[cfg(feature = "public-fixtures")]
impl SigningKey {
    /// Publicly reproducible test key. Never install this key as a real trust anchor.
    pub fn public_fixture_ed25519(label: &str) -> Self {
        let seed = Zeroizing::new(public_fixture_seed(b"Ed25519", label));
        let bytes = EdKey::from_bytes(&seed).verifying_key().to_bytes().to_vec();
        Self {
            secret: Secret::Ed25519(seed),
            public: PublicKey {
                alg: SignatureAlg::Ed25519,
                bytes,
            },
        }
    }

    /// Public test keys with deterministic signatures. `generate` never constructs this signer.
    pub fn public_fixture_suite(label: &str) -> [Self; 2] {
        use fips204::traits::KeyGen;
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&public_fixture_seed(b"MlDsa65", label));
        [
            Self {
                secret: Secret::PublicFixtureMlDsa65(Box::new(Zeroizing::new(sk))),
                public: PublicKey {
                    alg: SignatureAlg::MlDsa65,
                    bytes: pk.into_bytes().to_vec(),
                },
            },
            Self::public_fixture_ed25519(label),
        ]
    }
}

impl SigningKey {
    pub fn generate(alg: SignatureAlg) -> Result<Self, CryptoError> {
        let (secret, bytes) = match alg {
            SignatureAlg::MlDsa65 => {
                let (pk, sk) = ml_dsa_65::try_keygen().map_err(CryptoError::SigningFailed)?;
                (
                    Secret::MlDsa65(Box::new(Zeroizing::new(sk))),
                    pk.into_bytes().to_vec(),
                )
            }
            SignatureAlg::Ed25519 => {
                let mut seed = Zeroizing::new([0; 32]);
                OsRng.try_fill_bytes(&mut seed[..]).map_err(|_| {
                    CryptoError::SigningFailed("operating system randomness unavailable")
                })?;
                let pk = EdKey::from_bytes(&seed).verifying_key();
                (Secret::Ed25519(seed), pk.to_bytes().to_vec())
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlg::SlhDsaSha2_128s => {
                let (pk, sk) = slh::try_keygen().map_err(CryptoError::SigningFailed)?;
                (Secret::Slh(Zeroizing::new(sk)), pk.into_bytes().to_vec())
            }
            #[cfg(not(feature = "slh-dsa"))]
            SignatureAlg::SlhDsaSha2_128s => return Err(CryptoError::AlgorithmUnavailable),
        };
        Ok(Self {
            secret,
            public: PublicKey { alg, bytes },
        })
    }

    pub fn alg(&self) -> SignatureAlg {
        self.public.alg
    }

    pub fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    pub(crate) fn sign_raw(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Ok(match &self.secret {
            Secret::MlDsa65(sk) => sk
                .try_sign(message, &[])
                .map_err(CryptoError::SigningFailed)?
                .to_vec(),
            #[cfg(feature = "public-fixtures")]
            Secret::PublicFixtureMlDsa65(sk) => sk
                .try_sign_with_seed(&[0; 32], message, &[])
                .map_err(CryptoError::SigningFailed)?
                .to_vec(),
            Secret::Ed25519(seed) => EdKey::from_bytes(seed).sign(message).to_bytes().to_vec(),
            #[cfg(feature = "slh-dsa")]
            Secret::Slh(sk) => sk
                .try_sign(message, &[], true)
                .map_err(CryptoError::SigningFailed)?
                .to_vec(),
        })
    }
}

fn check_domain(domain: &str) -> Result<(), CryptoError> {
    match domain {
        DOM_STH | DOM_AUTH | DOM_CAPSULE | DOM_ERASURE | DOM_RECOVERY | DOM_FORK => Ok(()),
        _ => Err(CryptoError::DomainMismatch),
    }
}

fn check_suite(suite: &[SignatureAlg]) -> Result<(), CryptoError> {
    if suite == DEFAULT_SUITE || suite == SLH_SUITE {
        Ok(())
    } else {
        Err(CryptoError::SuiteCommitmentMismatch)
    }
}

fn preimage(header: &ProtectedEnvelopeHeader, jcs_payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let jcs_header = to_jcs_bytes(header)?;
    Ok([
        header.domain.as_bytes(),
        &[0],
        &jcs_header,
        &[0],
        jcs_payload,
    ]
    .concat())
}

pub fn sign_bundle<T: Serialize>(
    domain: &str,
    payload: &T,
    keys: &[SigningKey],
) -> Result<SignatureBundle, CryptoError> {
    check_domain(domain)?;
    let suite: Vec<_> = keys.iter().map(SigningKey::alg).collect();
    check_suite(&suite)?;
    let jcs = protocol_bytes(payload)?;
    let mut envelopes = Vec::with_capacity(keys.len());
    for (index, key) in keys.iter().enumerate() {
        let header = ProtectedEnvelopeHeader {
            domain: domain.into(),
            suite: suite.clone(),
            alg: key.alg(),
            index,
            key_id: key.public.key_id(),
        };
        let signature_hex = hex::encode(key.sign_raw(&preimage(&header, &jcs)?)?);
        envelopes.push(SignatureEnvelope {
            header,
            signature_hex,
        });
    }
    Ok(SignatureBundle { suite, envelopes })
}

/// Accept the default hybrid post-quantum-ready suite or its exact SLH extension.
/// Use `verify_bundle_with_suite` where policy requires the third signature.
pub fn verify_bundle<T: Serialize>(
    expected_domain: &str,
    payload: &T,
    bundle: &SignatureBundle,
    trusted_keys: &[PublicKey],
) -> Result<(), CryptoError> {
    let policy: &[SignatureAlg] = if bundle.suite == SLH_SUITE {
        &SLH_SUITE
    } else {
        &DEFAULT_SUITE
    };
    verify_bundle_with_suite(expected_domain, payload, bundle, trusted_keys, policy)
}

/// Pin the exact suite for the artifact, independently of the bundle. An
/// optional SLH-DSA leg is additive: neither default leg may be omitted.
pub fn verify_bundle_with_suite<T: Serialize>(
    expected_domain: &str,
    payload: &T,
    bundle: &SignatureBundle,
    trusted_keys: &[PublicKey],
    required_suite: &[SignatureAlg],
) -> Result<(), CryptoError> {
    check_domain(expected_domain)?;
    check_suite(required_suite)?;
    if bundle.suite != required_suite || bundle.envelopes.len() != required_suite.len() {
        return Err(CryptoError::SuiteCommitmentMismatch);
    }
    let jcs = protocol_bytes(payload)?;
    let mut unresolved = None;
    for (i, env) in bundle.envelopes.iter().enumerate() {
        let h = &env.header;
        if h.suite != bundle.suite || h.alg != required_suite[i] || h.index != i {
            return Err(CryptoError::SuiteCommitmentMismatch);
        }
        if h.domain != expected_domain {
            return Err(CryptoError::DomainMismatch);
        }
        let lower_hex = |s: &str, n: usize| {
            s.len() == 2 * n
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        };
        if !lower_hex(&h.key_id, 8) {
            return Err(CryptoError::InvalidKey);
        }
        if !lower_hex(&env.signature_hex, h.alg.signature_len()) {
            return Err(CryptoError::InvalidSignature);
        }
        // Still check the remaining legs: an unknown key must not mask a bad signature.
        if let Err(e) = h.alg.available() {
            unresolved = Some(e);
            continue;
        }
        let mut candidates = trusted_keys
            .iter()
            .filter(|k| k.alg == h.alg && k.key_id() == h.key_id);
        let Some(key) = candidates.next() else {
            unresolved.get_or_insert(CryptoError::UnknownKey);
            continue;
        };
        if candidates.any(|other| other != key) {
            return Err(CryptoError::InvalidKey);
        }
        let signature =
            hex::decode(&env.signature_hex).map_err(|_| CryptoError::InvalidSignature)?;
        key.verify_raw(&preimage(h, &jcs)?, &signature)?;
    }
    unresolved.map_or(Ok(()), Err)
}

pub(crate) fn valid_note_name(name: &str) -> bool {
    (1..=255).contains(&name.len())
        && !name
            .chars()
            .any(|c| c == '+' || c < ' ' || c.is_whitespace())
}

// The 4-byte C2SP note hint is not the 8-byte envelope key ID or a trust anchor.
fn note_key(name: &str, type_id: u8, public_key: &[u8]) -> Result<([u8; 4], usize), CryptoError> {
    let (key_len, payload_len) = match type_id {
        0x01 => (32, 64),
        0x04 => (32, 8 + 64),
        0x06 => (fips204::ml_dsa_44::PK_LEN, 8 + fips204::ml_dsa_44::SIG_LEN),
        _ => return Err(CryptoError::InvalidNote),
    };
    if !valid_note_name(name) || public_key.len() != key_len {
        return Err(CryptoError::InvalidNote);
    }
    let digest = Sha256::new()
        .chain_update(name.as_bytes())
        .chain_update([b'\n', type_id])
        .chain_update(public_key)
        .finalize();
    Ok(([digest[0], digest[1], digest[2], digest[3]], payload_len))
}

pub(crate) fn note_line(
    name: &str,
    type_id: u8,
    public_key: &[u8],
    payload: &[u8],
) -> Result<String, CryptoError> {
    let (id, length) = note_key(name, type_id, public_key)?;
    if payload.len() != length {
        return Err(CryptoError::InvalidNote);
    }
    let data = STANDARD.encode([id.as_slice(), payload].concat());
    Ok(format!("\u{2014} {name} {data}"))
}

pub(crate) fn parse_note_line(
    name: &str,
    type_id: u8,
    public_key: &[u8],
    line: &str,
) -> Result<Vec<u8>, CryptoError> {
    let (id, length) = note_key(name, type_id, public_key)?;
    let bytes = decode_note_frame(name, length, line)?;
    if bytes[..4] != id {
        return Err(CryptoError::InvalidNote);
    }
    Ok(bytes[4..].to_vec())
}

/// Syntax only, independent of the availability of a trusted verification key.
pub(crate) fn decode_note_frame(
    name: &str,
    length: usize,
    line: &str,
) -> Result<Vec<u8>, CryptoError> {
    let (label, data) = line
        .strip_prefix("\u{2014} ")
        .and_then(|s| s.split_once(' '))
        .ok_or(CryptoError::InvalidNote)?;
    if !valid_note_name(label) || label != name || data.len() != (4 + length).div_ceil(3) * 4 {
        return Err(CryptoError::InvalidNote);
    }
    let bytes = STANDARD
        .decode(data)
        .map_err(|_| CryptoError::InvalidNote)?;
    if bytes.len() != 4 + length {
        return Err(CryptoError::InvalidNote);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn keys() -> ([SigningKey; 2], [PublicKey; 2]) {
        let signers = DEFAULT_SUITE.map(|alg| SigningKey::generate(alg).unwrap());
        let pins = signers.each_ref().map(SigningKey::public_key);
        (signers, pins)
    }

    #[test]
    fn hybrid_roundtrip_signs_the_specified_bytes() {
        let (signers, pins) = keys();
        let payload = json!({"z": 2, "a": 1});
        let bundle = sign_bundle(DOM_AUTH, &payload, &signers).unwrap();
        let wire = serde_json::to_vec(&bundle).unwrap();
        let bundle: SignatureBundle = serde_json::from_slice(&wire).unwrap();
        verify_bundle(DOM_AUTH, &payload, &bundle, &pins).unwrap();
        assert_eq!(bundle.suite, DEFAULT_SUITE);
        for (i, (env, pk)) in bundle.envelopes.iter().zip(&pins).enumerate() {
            let alg = ["MlDsa65", "Ed25519"][i];
            let id = pk.key_id();
            let header = format!(
                r#"{{"alg":"{alg}","domain":"sigil:auth:v1","index":{i},"key_id":"{id}","suite":["MlDsa65","Ed25519"]}}"#
            );
            let message = [
                b"sigil:auth:v1\0".as_slice(),
                header.as_bytes(),
                b"\0{\"a\":1,\"z\":2}",
            ]
            .concat();
            pk.verify_raw(&message, &hex::decode(&env.signature_hex).unwrap())
                .unwrap();
        }
    }

    #[test]
    fn stripping_pq_fails_even_if_the_remaining_header_is_rewritten() {
        let (signers, pins) = keys();
        let mut bundle = sign_bundle(DOM_CAPSULE, &7, &signers).unwrap();
        bundle.suite.remove(0);
        bundle.envelopes.remove(0);
        let mismatch = Err(CryptoError::SuiteCommitmentMismatch);
        assert_eq!(verify_bundle(DOM_CAPSULE, &7, &bundle, &pins), mismatch);
        bundle.envelopes[0].header.suite = bundle.suite.clone();
        bundle.envelopes[0].header.index = 0;
        assert_eq!(verify_bundle(DOM_CAPSULE, &7, &bundle, &pins), mismatch);
        assert_eq!(
            sign_bundle(DOM_CAPSULE, &7, &signers[1..]),
            Err(CryptoError::SuiteCommitmentMismatch)
        );
    }

    #[test]
    fn domains_are_allowlisted_bound_and_checked_against_policy() {
        let (signers, pins) = keys();
        let mut bundle = sign_bundle(DOM_RECOVERY, &5, &signers).unwrap();
        assert_eq!(
            verify_bundle(DOM_AUTH, &5, &bundle, &pins),
            Err(CryptoError::DomainMismatch)
        );
        for env in &mut bundle.envelopes {
            env.header.domain = DOM_AUTH.into();
        }
        assert_eq!(
            verify_bundle(DOM_AUTH, &5, &bundle, &pins),
            Err(CryptoError::InvalidSignature)
        );
        assert_eq!(
            sign_bundle("other", &5, &signers),
            Err(CryptoError::DomainMismatch)
        );
        assert_eq!(
            verify_bundle("other", &5, &bundle, &pins),
            Err(CryptoError::DomainMismatch)
        );
    }

    #[test]
    fn index_algorithm_suite_and_count_are_not_advisory() {
        let (signers, pins) = keys();
        let good = sign_bundle(DOM_STH, &1, &signers).unwrap();
        let reject = |b: &SignatureBundle| {
            assert_eq!(
                verify_bundle(DOM_STH, &1, b, &pins),
                Err(CryptoError::SuiteCommitmentMismatch)
            );
        };
        let mut bad = good.clone();
        bad.envelopes[1].header.index = 0;
        reject(&bad);
        bad = good.clone();
        bad.envelopes[1].header.alg = SignatureAlg::MlDsa65;
        reject(&bad);
        bad = good.clone();
        bad.envelopes[1].header.suite.reverse();
        reject(&bad);
        bad = good.clone();
        bad.envelopes.swap(0, 1);
        reject(&bad);
        bad = good.clone();
        bad.envelopes.pop();
        reject(&bad);
        bad = good;
        bad.envelopes.push(bad.envelopes[1].clone());
        reject(&bad);
        reject(&SignatureBundle {
            suite: vec![],
            envelopes: vec![],
        });
    }

    #[test]
    fn both_signatures_and_payload_bytes_must_verify() {
        let (signers, pins) = keys();
        let good = sign_bundle(DOM_ERASURE, &23, &signers).unwrap();
        assert_eq!(
            verify_bundle(DOM_ERASURE, &24, &good, &pins),
            Err(CryptoError::InvalidSignature)
        );
        for i in 0..2 {
            let mut bad = good.clone();
            let mut bytes = hex::decode(&bad.envelopes[i].signature_hex).unwrap();
            bytes[0] ^= 1;
            bad.envelopes[i].signature_hex = hex::encode(bytes);
            assert_eq!(
                verify_bundle(DOM_ERASURE, &23, &bad, &pins),
                Err(CryptoError::InvalidSignature)
            );
        }
    }

    #[test]
    fn missing_trust_does_not_mask_a_deterministic_invalid_leg() {
        let (signers, pins) = keys();
        let mut bundle = sign_bundle(DOM_FORK, &true, &signers).unwrap();
        assert_eq!(
            verify_bundle(DOM_FORK, &true, &bundle, &pins[1..]),
            Err(CryptoError::UnknownKey)
        );
        bundle.envelopes[1].signature_hex = "ff".repeat(64);
        assert_eq!(
            verify_bundle(DOM_FORK, &true, &bundle, &pins[1..]),
            Err(CryptoError::InvalidSignature)
        );
        bundle.envelopes[0].header.key_id = "NOT-HEX".into();
        assert_eq!(
            verify_bundle(DOM_FORK, &true, &bundle, &pins),
            Err(CryptoError::InvalidKey)
        );
    }

    #[test]
    fn c2sp_operator_note_interoperates_with_the_published_signed_note() {
        let name = "example.com/foo";
        let vkey = STANDARD
            .decode("AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k")
            .unwrap();
        let pk = PublicKey {
            alg: SignatureAlg::Ed25519,
            bytes: vkey[1..].to_vec(),
        };
        assert_eq!(pk.key_id(), "75be0ebd4485da8d");
        let line = concat!(
            "\u{2014} example.com/foo ",
            "Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM="
        );
        let sig = parse_note_line(name, 0x01, &pk.bytes, line).unwrap();
        pk.verify_raw(b"This is an example message.\n", &sig)
            .unwrap();
        assert_eq!(note_line(name, 0x01, &pk.bytes, &sig).unwrap(), line);
        assert!(parse_note_line(name, 0x01, &pk.bytes, line.trim_end_matches('=')).is_err());
        assert!(parse_note_line(name, 0x04, &pk.bytes, line).is_err());
    }

    #[cfg(not(feature = "slh-dsa"))]
    #[test]
    fn disabled_slh_dsa_is_unavailable_not_an_invalid_signature() {
        let alg = SignatureAlg::SlhDsaSha2_128s;
        assert!(matches!(
            SigningKey::generate(alg),
            Err(CryptoError::AlgorithmUnavailable)
        ));
        let pk = PublicKey {
            alg,
            bytes: vec![0; 32],
        };
        assert_eq!(
            pk.verify_raw(b"input", &[]),
            Err(CryptoError::AlgorithmUnavailable)
        );
    }

    #[cfg(feature = "slh-dsa")]
    #[test]
    fn optional_slh_dsa_is_a_real_additional_signature() {
        let signers = SLH_SUITE.map(|alg| SigningKey::generate(alg).unwrap());
        let pins = signers.each_ref().map(SigningKey::public_key);
        let head = crate::merkle::MerkleTree::default()
            .sign_sth("log", "log", &signers, "2026-01-01T00:00:00Z")
            .unwrap();
        head.verify("log", &pins).unwrap();
        let mut bundle = head.signatures;
        assert_eq!(bundle.envelopes[2].signature_hex.len(), 7856 * 2);
        verify_bundle_with_suite(DOM_STH, &head.payload, &bundle, &pins, &SLH_SUITE).unwrap();
        let sig = &mut bundle.envelopes[2].signature_hex;
        let mut bytes = hex::decode(sig.as_bytes()).unwrap();
        bytes[0] ^= 1;
        *sig = hex::encode(bytes);
        assert_eq!(
            verify_bundle_with_suite(DOM_STH, &head.payload, &bundle, &pins, &SLH_SUITE),
            Err(CryptoError::InvalidSignature)
        );
    }
}
