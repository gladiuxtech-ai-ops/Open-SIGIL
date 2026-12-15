//! C2SP witness cosignatures and portable evidence of log equivocation.

use std::collections::BTreeSet;

use fips204::{
    ml_dsa_44,
    traits::{SerDes, Signer, Verifier},
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::canon::MAX_SAFE_INTEGER;
use crate::crypto::{
    note_line, parse_note_line, valid_note_name, CryptoError, PublicKey, SignatureAlg, SigningKey,
};
use crate::merkle::{ConsistencyReceipt, MerkleError, SignedTreeHead, SthPayload};

pub const FORK_PROOF_VERSION: &str = "sigil-fork-v1";

#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u8)]
pub enum WitnessSigType {
    Ed25519_0x04 = 0x04,
    MlDsa44_0x06 = 0x06,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessCosignature {
    pub witness_name: String,
    pub timestamp_unix: u64,
    pub sig_type: WitnessSigType,
    pub c2sp_cosig_line: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForkProof {
    pub version: String,
    pub origin: String,
    pub tree_size: u64,
    pub sth_a: SignedTreeHead,
    pub sth_b: SignedTreeHead,
    pub witness_a: WitnessCosignature,
    pub witness_b: WitnessCosignature,
}

/// Verifier configuration, never taken from the receipt or fork proof.
#[derive(Clone, Copy)]
pub struct PinnedLog<'a> {
    pub origin: &'a str,
    pub operator_name: &'a str,
    pub operator_keys: &'a [PublicKey],
    /// Exact operator suite, in order. Cold logs can pin [`crate::crypto::SLH_SUITE`].
    pub required_suite: &'a [SignatureAlg],
}

/// The name, type and public key provisioned together by the verifier.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedWitness {
    pub witness_name: String,
    pub sig_type: WitnessSigType,
    pub public_key: Vec<u8>,
}

#[derive(Debug, Error)]
pub enum WitnessError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Merkle(#[from] MerkleError),
    #[error("ML-DSA-44 signing: {0}")]
    SigningFailed(&'static str),
    #[error("invalid log or witness pins")]
    InvalidTrust,
    #[error("checkpoint origin does not match pinned log")]
    OriginMismatch,
    #[error("issued witness timestamp exceeds the I-JSON safe integer limit")]
    TimestampOutOfRange,
    #[error("insufficient witness quorum")]
    InsufficientWitnessQuorum,
    #[error("not a same-origin, same-size checkpoint fork")]
    InvalidFork,
}

impl<'a> PinnedLog<'a> {
    pub fn new(origin: &'a str, operator_name: &'a str, operator_keys: &'a [PublicKey]) -> Self {
        Self {
            origin,
            operator_name,
            operator_keys,
            required_suite: &crate::crypto::DEFAULT_SUITE,
        }
    }

    fn check_suite(&self, sth: &SignedTreeHead) -> Result<(), CryptoError> {
        if sth.signatures.suite.as_slice() != self.required_suite {
            return Err(CryptoError::SuiteCommitmentMismatch);
        }
        Ok(())
    }

    fn verified_payload<'s>(
        &self,
        sth: &'s SignedTreeHead,
    ) -> Result<&'s SthPayload, WitnessError> {
        if self.operator_keys.is_empty() {
            return Err(WitnessError::InvalidTrust);
        }
        if sth.payload.origin != self.origin {
            return Err(WitnessError::OriginMismatch);
        }
        self.check_suite(sth)?;
        // STH verification binds the exact three-line body to the signed origin, size and root.
        sth.verify(self.operator_name, self.operator_keys)?;
        Ok(&sth.payload)
    }
}

impl TrustedWitness {
    pub(crate) fn validate(&self, operator_keys: &[PublicKey]) -> Result<(), WitnessError> {
        let key_len = match self.sig_type {
            WitnessSigType::Ed25519_0x04 => 32,
            WitnessSigType::MlDsa44_0x06 => ml_dsa_44::PK_LEN,
        };
        if self.public_key.len() != key_len
            || !valid_note_name(&self.witness_name)
            || operator_keys.iter().any(|key| key.bytes == self.public_key)
        {
            return Err(WitnessError::InvalidTrust);
        }
        Ok(())
    }
}

// Both callers supply an authenticated STH payload and a validated witness name.
fn signing_message(
    sth: &SthPayload,
    witness_name: &str,
    sig_type: WitnessSigType,
    timestamp_unix: u64,
) -> Result<Vec<u8>, WitnessError> {
    match sig_type {
        WitnessSigType::Ed25519_0x04 => Ok(format!(
            "cosignature/v1\ntime {timestamp_unix}\n{}",
            sth.c2sp_checkpoint_body
        )
        .into_bytes()),
        WitnessSigType::MlDsa44_0x06 => {
            let name_len =
                u8::try_from(witness_name.len()).map_err(|_| WitnessError::InvalidTrust)?;
            let origin_len =
                u8::try_from(sth.origin.len()).map_err(|_| MerkleError::SthBodyMismatch)?;
            let mut root = [0; 32];
            hex::decode_to_slice(&sth.sha256_root_hex, &mut root)
                .map_err(|_| MerkleError::InvalidRoot)?;

            Ok([
                b"subtree/v1\n\0".as_slice(),
                &[name_len],
                witness_name.as_bytes(),
                &timestamp_unix.to_be_bytes(),
                &[origin_len],
                sth.origin.as_bytes(),
                &0u64.to_be_bytes(),
                &sth.tree_size.to_be_bytes(),
                &root,
            ]
            .concat())
        }
    }
}

/// Borrow private keys without exporting the Ed25519 seed or serializing the ML-DSA key.
pub enum WitnessSigner<'a> {
    Ed25519(&'a SigningKey),
    MlDsa44(&'a Zeroizing<ml_dsa_44::PrivateKey>),
    #[cfg(feature = "public-fixtures")]
    PublicFixtureMlDsa44(Box<Zeroizing<ml_dsa_44::PrivateKey>>),
}

impl WitnessSigner<'_> {
    /// Publicly reproducible witness for test vectors, never an independent production witness.
    #[cfg(feature = "public-fixtures")]
    pub fn public_fixture_ml_dsa44(label: &str) -> Self {
        use fips204::traits::KeyGen;
        let (_, sk) =
            ml_dsa_44::KG::keygen_from_seed(&crate::crypto::public_fixture_seed(b"MlDsa44", label));
        Self::PublicFixtureMlDsa44(Box::new(Zeroizing::new(sk)))
    }

    pub fn public_key(&self, witness_name: &str) -> Result<TrustedWitness, WitnessError> {
        if !valid_note_name(witness_name) {
            return Err(WitnessError::InvalidTrust);
        }
        let (sig_type, public_key) = match self {
            Self::Ed25519(key) => {
                let pk = key.public_key();
                if pk.alg != SignatureAlg::Ed25519 {
                    return Err(WitnessError::InvalidTrust);
                }
                (WitnessSigType::Ed25519_0x04, pk.bytes)
            }
            Self::MlDsa44(key) => (
                WitnessSigType::MlDsa44_0x06,
                key.get_public_key().into_bytes().to_vec(),
            ),
            #[cfg(feature = "public-fixtures")]
            Self::PublicFixtureMlDsa44(key) => (
                WitnessSigType::MlDsa44_0x06,
                key.get_public_key().into_bytes().to_vec(),
            ),
        };
        Ok(TrustedWitness {
            witness_name: witness_name.to_owned(),
            sig_type,
            public_key,
        })
    }

    fn sign_verified(
        &self,
        pin: &TrustedWitness,
        timestamp_unix: u64,
        sth: &SthPayload,
    ) -> Result<WitnessCosignature, WitnessError> {
        let msg = signing_message(sth, &pin.witness_name, pin.sig_type, timestamp_unix)?;
        let sig = match self {
            Self::Ed25519(key) => key.sign_raw(&msg)?,
            Self::MlDsa44(key) => key
                .try_sign(&msg, &[])
                .map_err(WitnessError::SigningFailed)?
                .to_vec(),
            #[cfg(feature = "public-fixtures")]
            Self::PublicFixtureMlDsa44(key) => key
                .try_sign_with_seed(&[0; 32], &msg, &[])
                .map_err(WitnessError::SigningFailed)?
                .to_vec(),
        };
        let mut payload = timestamp_unix.to_be_bytes().to_vec();
        payload.extend_from_slice(&sig);
        let line = note_line(
            &pin.witness_name,
            pin.sig_type as u8,
            &pin.public_key,
            &payload,
        )?;
        Ok(WitnessCosignature {
            witness_name: pin.witness_name.clone(),
            timestamp_unix,
            sig_type: pin.sig_type,
            c2sp_cosig_line: line,
        })
    }
}

/// In-memory history for one witness key and pinned log. The caller must keep a single writer
/// for this pair and durably persist [`Self::latest`] before publishing each cosignature.
/// Crash recovery and protection against restoring an older snapshot are outside this module.
pub struct Witness<'a> {
    signer: WitnessSigner<'a>,
    pin: TrustedWitness,
    log: PinnedLog<'a>,
    last: Option<SignedTreeHead>,
}

impl<'a> Witness<'a> {
    /// Start a new history at the first authenticated head, of any size. Not for lost state.
    pub fn bootstrap(
        signer: WitnessSigner<'a>,
        witness_name: &str,
        log: PinnedLog<'a>,
    ) -> Result<Self, WitnessError> {
        if log.operator_keys.is_empty()
            || !valid_note_name(log.origin)
            || !valid_note_name(log.operator_name)
        {
            return Err(WitnessError::InvalidTrust);
        }
        let pin = signer.public_key(witness_name)?;
        pin.validate(log.operator_keys)?;
        Ok(Self {
            signer,
            pin,
            log,
            last: None,
        })
    }

    /// Restore this pair's own last persisted head. Authentication does not prove freshness.
    pub fn resume(
        signer: WitnessSigner<'a>,
        witness_name: &str,
        log: PinnedLog<'a>,
        last: SignedTreeHead,
    ) -> Result<Self, WitnessError> {
        let mut witness = Self::bootstrap(signer, witness_name, log)?;
        witness.log.verified_payload(&last)?;
        witness.last = Some(last);
        Ok(witness)
    }

    pub fn latest(&self) -> Option<&SignedTreeHead> {
        self.last.as_ref()
    }

    /// First use takes no proof. Same-size reissues must preserve both commitments;
    /// growth requires a SHA-256 consistency proof bound to the exact old and new payloads.
    /// Issued timestamps must be I-JSON safe integers so SIGIL receipts can be sealed.
    pub fn cosign(
        &mut self,
        timestamp_unix: u64,
        sth: &SignedTreeHead,
        consistency: Option<&ConsistencyReceipt>,
    ) -> Result<WitnessCosignature, WitnessError> {
        if timestamp_unix > MAX_SAFE_INTEGER {
            return Err(WitnessError::TimestampOutOfRange);
        }
        // A receipt with the right payload can carry different signatures from the request.
        let next = self.log.verified_payload(sth)?;
        let previous = self.last.as_ref().map(|s| &s.payload);
        if let Some(proof) = consistency {
            self.log.check_suite(&proof.first_sth)?;
            self.log.check_suite(&proof.second_sth)?;
            if previous != Some(&proof.first_sth.payload) || next != &proof.second_sth.payload {
                return Err(MerkleError::ConsistencyProofFailed.into());
            }
            // Authenticates both embedded heads, checks size order and verifies the Merkle path.
            proof.verify(self.log.operator_name, self.log.operator_keys)?;
        } else if let Some(prev) = previous {
            if prev.tree_size != next.tree_size
                || prev.sha256_root_hex != next.sha256_root_hex
                || prev.sha384_state_root_hex != next.sha384_state_root_hex
            {
                return Err(MerkleError::ConsistencyProofFailed.into());
            }
        }
        let note = self.signer.sign_verified(&self.pin, timestamp_unix, next)?;
        self.last = Some(sth.clone());
        Ok(note)
    }
}

impl WitnessCosignature {
    /// A missing public key cannot excuse a malformed note or a mismatched wire timestamp.
    pub(crate) fn check_frame(&self) -> Result<(), CryptoError> {
        let signature_len = match self.sig_type {
            WitnessSigType::Ed25519_0x04 => 64,
            WitnessSigType::MlDsa44_0x06 => ml_dsa_44::SIG_LEN,
        };
        let frame = crate::crypto::decode_note_frame(
            &self.witness_name,
            8 + signature_len,
            &self.c2sp_cosig_line,
        )?;
        if !frame[4..].starts_with(&self.timestamp_unix.to_be_bytes()) {
            return Err(CryptoError::InvalidNote);
        }
        Ok(())
    }

    /// Imported C2SP notes retain their full `u64` wire timestamp, independent of SIGIL issuance.
    pub fn verify(
        &self,
        sth: &SignedTreeHead,
        log: &PinnedLog<'_>,
        trusted: &[TrustedWitness],
    ) -> Result<(), WitnessError> {
        let sth = log.verified_payload(sth)?;
        trusted
            .iter()
            .try_for_each(|pin| pin.validate(log.operator_keys))?;
        self.verified_key(sth, trusted).map(|_| ())
    }

    // The note key hash is just a hint. Same-name pins must be distinguished by verification.
    pub(crate) fn verified_key<'a>(
        &self,
        sth: &SthPayload,
        trusted: impl IntoIterator<Item = &'a TrustedWitness>,
    ) -> Result<&'a [u8], WitnessError> {
        let timestamp = self.timestamp_unix.to_be_bytes();
        for pin in trusted {
            if pin.witness_name != self.witness_name || pin.sig_type != self.sig_type {
                continue;
            }
            let Ok(payload) = parse_note_line(
                &pin.witness_name,
                pin.sig_type as u8,
                &pin.public_key,
                &self.c2sp_cosig_line,
            ) else {
                continue;
            };
            let Some(sig) = payload.strip_prefix(timestamp.as_slice()) else {
                continue;
            };
            let msg = signing_message(sth, &pin.witness_name, pin.sig_type, self.timestamp_unix)?;
            let valid = match pin.sig_type {
                WitnessSigType::Ed25519_0x04 => {
                    let key = PublicKey {
                        alg: SignatureAlg::Ed25519,
                        bytes: pin.public_key.clone(),
                    };
                    match key.verify_raw(&msg, sig) {
                        Ok(()) => true,
                        Err(CryptoError::InvalidSignature) => false,
                        Err(e) => return Err(e.into()),
                    }
                }
                WitnessSigType::MlDsa44_0x06 => {
                    let bytes = pin
                        .public_key
                        .as_slice()
                        .try_into()
                        .map_err(|_| WitnessError::InvalidTrust)?;
                    let key = ml_dsa_44::PublicKey::try_from_bytes(bytes)
                        .map_err(|_| WitnessError::InvalidTrust)?;
                    let sig = sig.try_into().map_err(|_| CryptoError::InvalidSignature)?;
                    key.verify(&msg, sig, &[])
                }
            };
            if valid {
                return Ok(&pin.public_key);
            }
        }
        Err(CryptoError::InvalidSignature.into())
    }
}

/// Default 2-of-3 policy. Aliases do not enlarge the set of pinned keys or the vote count.
/// Separate Ed25519 cosigners must use separate keys: their signatures do not bind names.
pub fn verify_witness_quorum(
    sth: &SignedTreeHead,
    cosignatures: &[WitnessCosignature],
    log: &PinnedLog<'_>,
    trusted: &[TrustedWitness],
) -> Result<(), WitnessError> {
    let sth = log.verified_payload(sth)?;
    let mut pinned_keys = BTreeSet::new();
    for pin in trusted {
        pin.validate(log.operator_keys)?;
        pinned_keys.insert(pin.public_key.as_slice());
    }
    if pinned_keys.len() != 3 {
        return Err(WitnessError::InvalidTrust);
    }
    let mut signers = BTreeSet::new();
    for sig in cosignatures {
        signers.insert(sig.verified_key(sth, trusted)?);
    }
    if signers.len() < 2 {
        return Err(WitnessError::InsufficientWitnessQuorum);
    }
    Ok(())
}

impl ForkProof {
    pub(crate) fn check_conflict(&self) -> Result<(), (&'static str, &'static str)> {
        if self.version != FORK_PROOF_VERSION {
            return Err(("version", "unsupported fork proof version"));
        }
        for (head, field) in [
            (&self.sth_a, "sth_a.payload.origin"),
            (&self.sth_b, "sth_b.payload.origin"),
        ] {
            if head.payload.origin != self.origin {
                return Err((field, "both checkpoints must name the forked origin"));
            }
        }
        let (a, b) = (&self.sth_a.payload, &self.sth_b.payload);
        if a.tree_size != self.tree_size || b.tree_size != self.tree_size {
            return Err(("tree_size", "both signed sizes must equal the fork size"));
        }
        if a.sha256_root_hex == b.sha256_root_hex {
            return Err((
                "sth_b.payload.sha256_root_hex",
                "equal roots do not prove a fork",
            ));
        }
        Ok(())
    }

    pub fn verify(
        &self,
        log: &PinnedLog<'_>,
        trusted: &[TrustedWitness],
    ) -> Result<(), WitnessError> {
        if self.origin != log.origin || self.check_conflict().is_err() {
            return Err(WitnessError::InvalidFork);
        }
        self.witness_a.verify(&self.sth_a, log, trusted)?;
        self.witness_b.verify(&self.sth_b, log, trusted)
    }
}

#[cfg(test)]
mod tests {
    use std::slice::from_ref;

    use super::*;
    use crate::crypto::{sign_bundle, DEFAULT_SUITE, DOM_STH, SLH_SUITE};
    use crate::merkle::MerkleTree;

    const ORIGIN: &str = "example.org/log";
    const OPERATOR: &str = "operator.example";

    struct Operator {
        keys: [SigningKey; 2],
        pins: [PublicKey; 2],
    }

    impl WitnessSigner<'_> {
        // Wire tests and deliberate fork fixtures do not maintain an honest witness history.
        fn cosign(
            &self,
            name: &str,
            timestamp: u64,
            sth: &SignedTreeHead,
            log: &PinnedLog<'_>,
        ) -> Result<WitnessCosignature, WitnessError> {
            let sth = log.verified_payload(sth)?;
            let pin = self.public_key(name)?;
            pin.validate(log.operator_keys)?;
            self.sign_verified(&pin, timestamp, sth)
        }
    }

    impl Operator {
        fn new() -> Self {
            let keys = DEFAULT_SUITE.map(|alg| SigningKey::generate(alg).unwrap());
            let pins = keys.each_ref().map(SigningKey::public_key);
            Self { keys, pins }
        }

        fn log<'a>(&'a self, origin: &'a str) -> PinnedLog<'a> {
            PinnedLog::new(origin, OPERATOR, &self.pins)
        }

        fn head(&self, origin: &str, leaves: &[u8]) -> SignedTreeHead {
            let mut tree = MerkleTree::default();
            for leaf in leaves {
                tree.append(leaf).unwrap();
            }
            tree.sign_sth(origin, OPERATOR, &self.keys, "2026-01-01T00:00:00Z")
                .unwrap()
        }
    }

    fn ed_key() -> SigningKey {
        SigningKey::generate(SignatureAlg::Ed25519).unwrap()
    }

    fn raw_note(pin: &TrustedWitness, ts: u64, sig: &[u8]) -> WitnessCosignature {
        let payload = [&ts.to_be_bytes()[..], sig].concat();
        let line = note_line(
            &pin.witness_name,
            pin.sig_type as u8,
            &pin.public_key,
            &payload,
        )
        .unwrap();
        WitnessCosignature {
            witness_name: pin.witness_name.clone(),
            timestamp_unix: ts,
            sig_type: pin.sig_type,
            c2sp_cosig_line: line,
        }
    }

    fn assert_refuses(
        witness: &mut Witness<'_>,
        sth: &SignedTreeHead,
        proof: Option<&ConsistencyReceipt>,
    ) {
        let before = serde_json::to_vec(&witness.latest()).unwrap();
        assert!(witness.cosign(9, sth, proof).is_err());
        assert_eq!(serde_json::to_vec(&witness.latest()).unwrap(), before);
    }

    #[test]
    fn cold_policy_rejects_an_authentic_two_leg_head() {
        let op = Operator::new();
        let log = op.log(ORIGIN);
        let cold = PinnedLog {
            required_suite: &SLH_SUITE,
            ..log
        };
        let sth = op.head(ORIGIN, &[1]);
        let key = ed_key();
        let signer = WitnessSigner::Ed25519(&key);
        let pin = signer.public_key("w").unwrap();
        let note = signer.cosign("w", 1, &sth, &log).unwrap();
        note.verify(&sth, &log, from_ref(&pin)).unwrap();
        assert!(matches!(
            note.verify(&sth, &cold, from_ref(&pin)),
            Err(WitnessError::Crypto(CryptoError::SuiteCommitmentMismatch))
        ));
        let mut witness = Witness::bootstrap(signer, "w", cold).unwrap();
        assert!(matches!(
            witness.cosign(1, &sth, None),
            Err(WitnessError::Crypto(CryptoError::SuiteCommitmentMismatch))
        ));
        assert!(witness.latest().is_none());
    }

    #[test]
    fn only_issued_timestamps_are_limited_to_safe_integers() {
        let op = Operator::new();
        let log = op.log(ORIGIN);
        let first = op.head(ORIGIN, &[]);
        let reissue = MerkleTree::default()
            .sign_sth(ORIGIN, OPERATOR, &op.keys, "2026-01-02T00:00:00Z")
            .unwrap();
        let key = ed_key();
        let signer = WitnessSigner::Ed25519(&key);
        let pin = signer.public_key("w").unwrap();
        let imported = signer.cosign("w", u64::MAX, &reissue, &log).unwrap();
        imported.verify(&reissue, &log, &[pin]).unwrap();
        assert!(crate::canon::protocol_bytes(&imported).is_err());

        let mut witness = Witness::bootstrap(signer, "w", log).unwrap();
        let issued = witness.cosign(MAX_SAFE_INTEGER, &first, None).unwrap();
        assert!(crate::canon::protocol_bytes(&issued).is_ok());
        assert!(matches!(
            witness.cosign(MAX_SAFE_INTEGER + 1, &reissue, None),
            Err(WitnessError::TimestampOutOfRange)
        ));
        assert_eq!(witness.latest().unwrap().payload, first.payload);
    }

    #[test]
    fn mixed_default_quorum_checks_every_submitted_note() {
        let op = Operator::new();
        let log = op.log(ORIGIN);
        let sth = op.head(ORIGIN, &[1]);
        let ed = ed_key();
        let (ml_pk, ml_sk) = ml_dsa_44::try_keygen().unwrap();
        let ml_sk = Zeroizing::new(ml_sk);
        let pins = [
            TrustedWitness {
                witness_name: "one".into(),
                sig_type: WitnessSigType::Ed25519_0x04,
                public_key: ed.public_key().bytes,
            },
            TrustedWitness {
                witness_name: "two".into(),
                sig_type: WitnessSigType::MlDsa44_0x06,
                public_key: ml_pk.into_bytes().to_vec(),
            },
            WitnessSigner::Ed25519(&ed_key())
                .public_key("three")
                .unwrap(),
        ];
        let mut ed_witness = Witness::bootstrap(WitnessSigner::Ed25519(&ed), "one", log).unwrap();
        let mut ml_witness =
            Witness::bootstrap(WitnessSigner::MlDsa44(&ml_sk), "two", log).unwrap();
        let mut notes = vec![
            ed_witness.cosign(1, &sth, None).unwrap(),
            ml_witness.cosign(2, &sth, None).unwrap(),
        ];
        verify_witness_quorum(&sth, &notes, &log, &pins).unwrap();
        for count in [0, 1] {
            assert!(matches!(
                verify_witness_quorum(&sth, &notes[..count], &log, &pins),
                Err(WitnessError::InsufficientWitnessQuorum)
            ));
        }
        let mut extra = notes[1].clone();
        extra.timestamp_unix += 1;
        notes.push(extra);
        assert!(matches!(
            verify_witness_quorum(&sth, &notes, &log, &pins),
            Err(WitnessError::Crypto(CryptoError::InvalidSignature))
        ));
    }

    #[test]
    fn witness_resumes_and_extends_only_between_exact_authenticated_heads() {
        let op = Operator::new();
        let log = op.log(ORIGIN);
        let key = ed_key();
        let mut tree = MerkleTree::default();
        let head = |tree: &MerkleTree| {
            tree.sign_sth(ORIGIN, OPERATOR, &op.keys, "2026-01-01T00:00:00Z")
                .unwrap()
        };
        tree.append(&1u8).unwrap();
        let first = head(&tree);
        tree.append(&2u8).unwrap();
        let second = head(&tree);
        let proof = tree
            .consistency_receipt(&first, &second, OPERATOR, &op.pins)
            .unwrap();
        let mut unsigned_first = first.clone();
        unsigned_first.c2sp_operator_sig_line.clear();
        let saved = {
            let mut w = Witness::bootstrap(WitnessSigner::Ed25519(&key), "w", log).unwrap();
            assert!(w.latest().is_none());
            assert_refuses(&mut w, &unsigned_first, None);
            assert_refuses(&mut w, &second, Some(&proof));
            w.cosign(1, &first, None).unwrap();
            w.latest().unwrap().clone()
        };
        let resume = |last| Witness::resume(WitnessSigner::Ed25519(&key), "w", log, last);
        assert!(resume(unsigned_first.clone()).is_err());
        let mut w = resume(saved).unwrap();
        assert_eq!(w.latest().unwrap().payload, first.payload);
        assert_refuses(&mut w, &second, None);

        // Matching payloads do not pin either embedded signature bundle's suite.
        for first_endpoint in [true, false] {
            let mut mismatched = proof.clone();
            let endpoint = if first_endpoint {
                &mut mismatched.first_sth
            } else {
                &mut mismatched.second_sth
            };
            endpoint.signatures.suite = SLH_SUITE.to_vec();
            assert!(matches!(
                w.cosign(9, &second, Some(&mismatched)),
                Err(WitnessError::Crypto(CryptoError::SuiteCommitmentMismatch))
            ));
        }

        // Each substituted receipt still proves the same roots and sizes under valid signatures.
        for substitute_first in [true, false] {
            let mut substituted = proof.clone();
            let end = if substitute_first {
                &mut substituted.first_sth
            } else {
                &mut substituted.second_sth
            };
            end.payload.ts_utc = "2026-01-02T00:00:00Z".into();
            end.signatures = sign_bundle(DOM_STH, &end.payload, &op.keys).unwrap();
            substituted.verify(OPERATOR, &op.pins).unwrap();
            assert_refuses(&mut w, &second, Some(&substituted));
        }
        let mut unsigned_second = second.clone();
        unsigned_second.c2sp_operator_sig_line.clear();
        assert_refuses(&mut w, &unsigned_second, Some(&proof));
        let mut broken_path = proof.clone();
        broken_path.proof_hashes_hex.clear();
        for invalid in [
            broken_path,
            ConsistencyReceipt {
                first_sth: unsigned_first,
                ..proof.clone()
            },
            ConsistencyReceipt {
                second_sth: unsigned_second,
                ..proof.clone()
            },
        ] {
            assert_refuses(&mut w, &second, Some(&invalid));
        }

        let mut equivalent = proof.clone();
        for end in [&mut equivalent.first_sth, &mut equivalent.second_sth] {
            end.signatures = sign_bundle(DOM_STH, &end.payload, &op.keys).unwrap();
        }
        let note = w.cosign(9, &second, Some(&equivalent)).unwrap();
        let pin = WitnessSigner::Ed25519(&key).public_key("w").unwrap();
        note.verify(&second, &log, &[pin]).unwrap();
        assert_eq!(
            serde_json::to_vec(w.latest().unwrap()).unwrap(),
            serde_json::to_vec(&second).unwrap()
        );
        assert_refuses(&mut w, &first, None);
        let mut reversed = proof;
        std::mem::swap(&mut reversed.first_sth, &mut reversed.second_sth);
        assert_refuses(&mut w, &first, Some(&reversed));
    }

    #[test]
    fn same_size_reissue_requires_both_commitments_to_be_unchanged() {
        let op = Operator::new();
        let log = op.log(ORIGIN);
        let key = ed_key();
        let first = op.head(ORIGIN, &[1]);
        let mut w = Witness::resume(WitnessSigner::Ed25519(&key), "w", log, first.clone()).unwrap();
        let mut reissued = first;
        reissued.payload.ts_utc = "2026-01-02T00:00:00Z".into();
        reissued.signatures = sign_bundle(DOM_STH, &reissued.payload, &op.keys).unwrap();
        w.cosign(2, &reissued, None).unwrap();
        assert_eq!(w.latest().unwrap().payload, reissued.payload);

        // Isolate a SHA-256-only fork and a SHA-384-only fork; both are operator-authentic.
        let mut other_root = op.head(ORIGIN, &[2]);
        let mut other_state = reissued;
        std::mem::swap(
            &mut other_root.payload.sha384_state_root_hex,
            &mut other_state.payload.sha384_state_root_hex,
        );
        for mut conflict in [other_root, other_state] {
            conflict.signatures = sign_bundle(DOM_STH, &conflict.payload, &op.keys).unwrap();
            log.verified_payload(&conflict).unwrap();
            assert_refuses(&mut w, &conflict, None);
        }
    }

    #[test]
    fn ed25519_signs_the_text_checkpoint() {
        let op = Operator::new();
        let log = op.log(ORIGIN);
        let sth = op.head(ORIGIN, &[]);
        let ts = 0x0102_0304_0506_0708;
        let msg = b"cosignature/v1\ntime 72623859790382856\nexample.org/log\n0\n\
                    47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n";

        let ed = ed_key();
        let signer = WitnessSigner::Ed25519(&ed);
        let pin = signer.public_key("ed").unwrap();
        let note = signer.cosign("ed", ts, &sth, &log).unwrap();
        let payload = parse_note_line("ed", 0x04, &pin.public_key, &note.c2sp_cosig_line).unwrap();
        assert_eq!(payload.len(), 8 + 64);
        assert_eq!(&payload[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&payload[8..], ed.sign_raw(msg).unwrap().as_slice());

        let verified = log.verified_payload(&sth).unwrap();
        let binary = signing_message(verified, "ed", WitnessSigType::MlDsa44_0x06, ts).unwrap();
        let wrong = raw_note(&pin, ts, &ed.sign_raw(&binary).unwrap());
        assert!(matches!(
            wrong.verify(&sth, &log, from_ref(&pin)),
            Err(WitnessError::Crypto(CryptoError::InvalidSignature))
        ));
    }

    #[test]
    fn ml_dsa_44_cosigned_subtree_wire_bytes() {
        let name = "w\u{e9}";
        let origin = "l\u{1f331}g";
        let ts = 0x0102_0304_0506_0708;
        let op = Operator::new();
        let log = op.log(origin);
        let sth = op.head(origin, &[]);
        let expected = hex::decode(concat!(
            "737562747265652f76310a00", // 12-byte label, including LF and NUL
            "0377c3a9",                 // 3 UTF-8 bytes, 2 characters
            "0102030405060708",
            "066cf09f8cb167", // 6 UTF-8 bytes, 3 characters
            "0000000000000000",
            "0000000000000000",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ))
        .unwrap();
        let (pk, sk) = ml_dsa_44::try_keygen().unwrap();
        let sk = Zeroizing::new(sk);
        let signer = WitnessSigner::MlDsa44(&sk);
        let pin = signer.public_key(name).unwrap();
        assert_eq!(pin.public_key.len(), 1312);
        let verified = log.verified_payload(&sth).unwrap();
        assert_eq!(
            signing_message(verified, name, pin.sig_type, ts).unwrap(),
            expected
        );
        let note = signer.cosign(name, ts, &sth, &log).unwrap();
        let payload = parse_note_line(name, 0x06, &pin.public_key, &note.c2sp_cosig_line).unwrap();
        assert_eq!(payload.len(), 8 + 2420);
        assert_eq!(&payload[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(pk.verify(&expected, payload[8..].try_into().unwrap(), &[]));

        // At 258 leaves only the last 40 bytes (end and root) change.
        let grown = op.head(origin, &[0; 258]);
        let verified = log.verified_payload(&grown).unwrap();
        let mut grown_bytes = expected;
        let end = grown_bytes.len() - 40;
        grown_bytes[end..end + 8].copy_from_slice(b"\0\0\0\0\0\0\x01\x02");
        hex::decode_to_slice(&verified.sha256_root_hex, &mut grown_bytes[end + 8..]).unwrap();
        let imported = raw_note(&pin, ts, &sk.try_sign(&grown_bytes, &[]).unwrap());
        imported.verify(&grown, &log, from_ref(&pin)).unwrap();
    }

    #[test]
    fn ml_dsa_44_rejects_text_context_and_identity_substitution() {
        let op = Operator::new();
        let log = op.log(ORIGIN);
        let sth = op.head(ORIGIN, &[1]);
        let (_, sk) = ml_dsa_44::try_keygen().unwrap();
        let sk = Zeroizing::new(sk);
        let signer = WitnessSigner::MlDsa44(&sk);
        let pins = [
            signer.public_key("alice").unwrap(),
            signer.public_key("alias").unwrap(),
            WitnessSigner::Ed25519(&ed_key()).public_key("b").unwrap(),
            WitnessSigner::Ed25519(&ed_key()).public_key("c").unwrap(),
        ];
        let note = signer.cosign("alice", 7, &sth, &log).unwrap();
        let verified = log.verified_payload(&sth).unwrap();
        let text = format!("cosignature/v1\ntime 7\n{}", verified.c2sp_checkpoint_body);
        let binary = signing_message(verified, "alice", pins[0].sig_type, 7).unwrap();
        let payload =
            parse_note_line("alice", 0x06, &pins[0].public_key, &note.c2sp_cosig_line).unwrap();
        for bad in [
            raw_note(&pins[0], 7, &sk.try_sign(text.as_bytes(), &[]).unwrap()),
            raw_note(&pins[0], 7, &sk.try_sign(&binary, b"nonempty").unwrap()),
            raw_note(&pins[1], 7, &payload[8..]), // Correct note hint, wrong signed name.
        ] {
            assert!(matches!(
                bad.verify(&sth, &log, &pins),
                Err(WitnessError::Crypto(CryptoError::InvalidSignature))
            ));
        }
        let other = op.head("other.log", &[1]);
        assert!(matches!(
            note.verify(&other, &op.log("other.log"), &pins),
            Err(WitnessError::Crypto(CryptoError::InvalidSignature))
        ));
        let alias = signer.cosign("alias", 7, &sth, &log).unwrap();
        assert!(matches!(
            verify_witness_quorum(&sth, &[note, alias], &log, &pins),
            Err(WitnessError::InsufficientWitnessQuorum)
        ));
    }

    #[test]
    fn name_limits_are_utf8_byte_limits_for_both_algorithms() {
        let limit = format!("{}x", "\u{e9}".repeat(127));
        let over = "\u{e9}".repeat(128);
        let op = Operator::new();
        let log = op.log(&limit);
        let sth = op.head(&limit, &[1]);
        let ed = ed_key();
        let (_, ml) = ml_dsa_44::try_keygen().unwrap();
        let ml = Zeroizing::new(ml);
        for signer in [WitnessSigner::Ed25519(&ed), WitnessSigner::MlDsa44(&ml)] {
            let pin = signer.public_key(&limit).unwrap();
            let note = signer.cosign(&limit, 1, &sth, &log).unwrap();
            note.verify(&sth, &log, from_ref(&pin)).unwrap();
            for name in ["", over.as_str(), "a+b", "a\u{2003}b", "a\x1fb"] {
                assert!(matches!(
                    signer.public_key(name),
                    Err(WitnessError::InvalidTrust)
                ));
                let invalid = TrustedWitness {
                    witness_name: name.into(),
                    ..pin.clone()
                };
                assert!(matches!(
                    note.verify(&sth, &log, &[invalid]),
                    Err(WitnessError::InvalidTrust)
                ));
            }
            assert!(matches!(
                signer.cosign(&over, 1, &sth, &log),
                Err(WitnessError::InvalidTrust)
            ));
            let mut invalid = sth.clone();
            invalid.payload.origin = over.clone();
            assert!(matches!(
                signer.cosign(&limit, 1, &invalid, &op.log(&over)),
                Err(WitnessError::Merkle(MerkleError::SthBodyMismatch))
            ));
        }
    }

    #[test]
    fn key_bytes_not_labels_or_repeated_notes_determine_quorum() {
        let op = Operator::new();
        let log = op.log(ORIGIN);
        let sth = op.head(ORIGIN, &[1]);
        let (a, b) = (ed_key(), ed_key());
        let (a, b) = (WitnessSigner::Ed25519(&a), WitnessSigner::Ed25519(&b));
        let pins = [
            a.public_key("same").unwrap(),
            a.public_key("alias").unwrap(),
            b.public_key("same").unwrap(),
            WitnessSigner::Ed25519(&ed_key())
                .public_key("third")
                .unwrap(),
        ];
        let first = a.cosign("same", 1, &sth, &log).unwrap();
        let alias = a.cosign("alias", 2, &sth, &log).unwrap();
        let votes = [first.clone(), first.clone(), alias];
        assert!(matches!(
            verify_witness_quorum(&sth, &votes, &log, &pins),
            Err(WitnessError::InsufficientWitnessQuorum)
        ));
        assert!(matches!(
            verify_witness_quorum(&sth, &votes, &log, &pins[..3]),
            Err(WitnessError::InvalidTrust)
        ));
        let second = b.cosign("same", 1, &sth, &log).unwrap();
        verify_witness_quorum(&sth, &[first, second], &log, &pins).unwrap();
    }

    #[test]
    fn ml_dsa_65_public_key_cannot_be_presented_as_ml_dsa_44() {
        let op = Operator::new();
        let log = op.log(ORIGIN);
        let sth = op.head(ORIGIN, &[1]);
        let (_, sk) = ml_dsa_44::try_keygen().unwrap();
        let sk = Zeroizing::new(sk);
        let signer = WitnessSigner::MlDsa44(&sk);
        let note = signer.cosign("ml", 1, &sth, &log).unwrap();
        let other = SigningKey::generate(SignatureAlg::MlDsa65).unwrap();
        let mut pin = signer.public_key("ml").unwrap();
        pin.public_key = other.public_key().bytes;
        assert_eq!(pin.public_key.len(), 1952);
        assert!(matches!(
            note.verify(&sth, &log, from_ref(&pin)),
            Err(WitnessError::InvalidTrust)
        ));
        assert!(matches!(
            WitnessSigner::Ed25519(&other).public_key("ed"),
            Err(WitnessError::InvalidTrust)
        ));
    }

    #[test]
    fn a_valid_operator_signature_is_not_an_independent_witness() {
        let op = Operator::new();
        let log = op.log(ORIGIN);
        let sth = op.head(ORIGIN, &[1]);
        let key = op
            .keys
            .iter()
            .find(|k| k.public_key().alg == SignatureAlg::Ed25519)
            .unwrap();
        let signer = WitnessSigner::Ed25519(key);
        let pin = signer.public_key("not-the-operator").unwrap();
        assert!(matches!(
            Witness::bootstrap(signer, &pin.witness_name, log),
            Err(WitnessError::InvalidTrust)
        ));
        let msg = format!(
            "cosignature/v1\ntime 1\n{}",
            sth.payload.c2sp_checkpoint_body
        );
        let sig = key.sign_raw(msg.as_bytes()).unwrap();
        let note = raw_note(&pin, 1, &sig);
        assert!(matches!(
            note.verify(&sth, &log, from_ref(&pin)),
            Err(WitnessError::InvalidTrust)
        ));
        let pins = [
            pin,
            WitnessSigner::Ed25519(&ed_key()).public_key("b").unwrap(),
            WitnessSigner::Ed25519(&ed_key()).public_key("c").unwrap(),
        ];
        assert!(matches!(
            verify_witness_quorum(&sth, &[note], &log, &pins),
            Err(WitnessError::InvalidTrust)
        ));
    }

    #[test]
    fn timestamp_note_key_type_and_signature_tampering_are_invalid() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        let op = Operator::new();
        let log = op.log(ORIGIN);
        let sth = op.head(ORIGIN, &[1]);
        let key = ed_key();
        let signer = WitnessSigner::Ed25519(&key);
        let pin = signer.public_key("alice").unwrap();
        let good = signer.cosign("alice", 19, &sth, &log).unwrap();
        let payload =
            parse_note_line("alice", 0x04, &pin.public_key, &good.c2sp_cosig_line).unwrap();
        let reject = |note: WitnessCosignature| {
            assert!(matches!(
                note.verify(&sth, &log, from_ref(&pin)),
                Err(WitnessError::Crypto(CryptoError::InvalidSignature))
            ));
        };
        reject(WitnessCosignature {
            timestamp_unix: 20,
            ..good.clone()
        });
        let changed_time = raw_note(&pin, 20, &payload[8..]);
        reject(WitnessCosignature {
            timestamp_unix: 19,
            ..changed_time.clone()
        });
        reject(changed_time);
        reject(WitnessCosignature {
            sig_type: WitnessSigType::MlDsa44_0x06,
            ..good.clone()
        });
        reject(WitnessCosignature {
            witness_name: "mallory".into(),
            ..good.clone()
        });
        reject(raw_note(
            &signer.public_key("mallory").unwrap(),
            19,
            &payload[8..],
        ));
        let mut bad_sig = payload[8..].to_vec();
        bad_sig[63] = 0xff; // Noncanonical Ed25519 scalar.
        reject(raw_note(&pin, 19, &bad_sig));

        let (prefix, data) = good.c2sp_cosig_line.rsplit_once(' ').unwrap();
        let encoded = data.trim_end_matches('\n');
        let ending = &data[encoded.len()..];
        let framed = STANDARD.decode(encoded).unwrap();
        let line_for = |bytes: &[u8]| format!("{prefix} {}{ending}", STANDARD.encode(bytes));
        let mut wrong_hint = framed.clone();
        wrong_hint[0] ^= 1;
        let mut long = framed.clone();
        long.push(0);
        for line in [
            String::new(),
            format!("{}\n", good.c2sp_cosig_line),
            good.c2sp_cosig_line.replace("alice", "mallory"),
            line_for(&wrong_hint),
            line_for(&framed[..4]),
            line_for(&framed[..framed.len() - 1]),
            line_for(&long),
        ] {
            reject(WitnessCosignature {
                c2sp_cosig_line: line,
                ..good.clone()
            });
        }
    }

    fn branch(
        op: &Operator,
        signer: &WitnessSigner<'_>,
        origin: &str,
        leaves: &[u8],
    ) -> (SignedTreeHead, WitnessCosignature) {
        let sth = op.head(origin, leaves);
        let note = signer.cosign("w", 7, &sth, &op.log(origin)).unwrap();
        (sth, note)
    }

    fn fork(op: &Operator, signer: &WitnessSigner<'_>) -> ForkProof {
        let (sth_a, witness_a) = branch(op, signer, ORIGIN, &[1]);
        let (sth_b, witness_b) = branch(op, signer, ORIGIN, &[2]);
        ForkProof {
            version: "sigil-fork-v1".into(),
            origin: ORIGIN.into(),
            tree_size: 1,
            sth_a,
            sth_b,
            witness_a,
            witness_b,
        }
    }

    #[test]
    fn a_fork_accepts_one_double_signer_or_two_independent_witnesses() {
        let op = Operator::new();
        let log = op.log(ORIGIN);
        let key = ed_key();
        let signer = WitnessSigner::Ed25519(&key);
        let wire = serde_json::to_vec(&fork(&op, &signer)).unwrap();
        let proof: ForkProof = serde_json::from_slice(&wire).unwrap();
        let pin = signer.public_key("w").unwrap();
        proof.verify(&log, from_ref(&pin)).unwrap();
        assert!(proof.verify(&log, &[]).is_err());
        let impostor = WitnessSigner::Ed25519(&ed_key()).public_key("w").unwrap();
        assert!(proof.verify(&log, &[impostor]).is_err());

        let (_, sk) = ml_dsa_44::try_keygen().unwrap();
        let sk = Zeroizing::new(sk);
        let second = WitnessSigner::MlDsa44(&sk);
        let witness_b = second.cosign("other", 8, &proof.sth_b, &log).unwrap();
        let mixed = ForkProof { witness_b, ..proof };
        mixed
            .verify(&log, &[pin, second.public_key("other").unwrap()])
            .unwrap();
    }

    #[test]
    fn fork_authenticates_each_sth_and_its_own_cosignature() {
        let op = Operator::new();
        let log = op.log(ORIGIN);
        let key = ed_key();
        let signer = WitnessSigner::Ed25519(&key);
        let pins = [signer.public_key("w").unwrap()];
        let proof = fork(&op, &signer);
        for side_a in [true, false] {
            let mut bad = proof.clone();
            let sth = if side_a {
                &mut bad.sth_a
            } else {
                &mut bad.sth_b
            };
            // Alter only the operator-signed metadata, leaving the witnessed checkpoint intact.
            sth.payload.ts_utc = "2026-01-02T00:00:00Z".into();
            assert!(matches!(
                bad.verify(&log, &pins),
                Err(WitnessError::Merkle(_))
            ));
            let mut bad = proof.clone();
            if side_a {
                bad.witness_a = proof.witness_b.clone();
            } else {
                bad.witness_b = proof.witness_a.clone();
            }
            assert!(matches!(
                bad.verify(&log, &pins),
                Err(WitnessError::Crypto(CryptoError::InvalidSignature))
            ));
        }
        assert!(proof.verify(&Operator::new().log(ORIGIN), &pins).is_err());
    }

    #[test]
    fn fork_requires_matching_metadata_and_genuinely_conflicting_heads() {
        let op = Operator::new();
        let log = op.log(ORIGIN);
        let key = ed_key();
        let signer = WitnessSigner::Ed25519(&key);
        let pins = [signer.public_key("w").unwrap()];
        let proof = fork(&op, &signer);
        for bad in [
            ForkProof {
                version: String::new(),
                ..proof.clone()
            },
            ForkProof {
                origin: "other.log".into(),
                ..proof.clone()
            },
            ForkProof {
                tree_size: 2,
                ..proof.clone()
            },
            ForkProof {
                sth_b: proof.sth_a.clone(),
                witness_b: proof.witness_a.clone(),
                ..proof.clone()
            },
        ] {
            assert!(matches!(
                bad.verify(&log, &pins),
                Err(WitnessError::InvalidFork)
            ));
        }
        for (origin, leaves) in [("other.log", &[2][..]), (ORIGIN, &[2, 3][..])] {
            let (sth_b, witness_b) = branch(&op, &signer, origin, leaves);
            let bad = ForkProof {
                sth_b,
                witness_b,
                ..proof.clone()
            };
            assert!(bad.verify(&log, &pins).is_err());
        }
    }
}
