//! Flat, offline-verifiable receipts for the hybrid post-quantum-ready profile.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::authority::{
    uuid_v4, valid_nonce, ActorKind, AuthorityTier, AuthorizationStatement, EffectMode,
    ExecutionCapsule, LogEntry, SeparationPolicy, Verdict, AUTHORIZATION_VERSION, CAPSULE_VERSION,
};
use crate::canon::MAX_SAFE_INTEGER;
use crate::crypto::{
    valid_note_name, verify_bundle, verify_bundle_with_suite, CryptoError, PublicKey, SignatureAlg,
    SignatureBundle, DEFAULT_SUITE, DOM_STH,
};
use crate::merkle::{
    parse_ts_utc, ConsistencyReceipt, Hash, InclusionReceipt, MerkleError, SignedTreeHead,
    CONSISTENCY_VERSION, INCLUSION_VERSION, STH_VERSION,
};
use crate::recovery::{RecoveryKind, RECOVERY_VERSION};
use crate::store::DestructionEvidence;
use crate::witness::{ForkProof, TrustedWitness, WitnessCosignature};

pub const RECEIPT_PROFILE: &str = "sigil-local-json-v1";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkedAuthorizationProof {
    pub statement: AuthorizationStatement,
    pub signatures: SignatureBundle,
    pub inclusion: InclusionReceipt,
    pub sth_override: Option<SignedTreeHead>,
}

impl LinkedAuthorizationProof {
    pub fn shared(
        statement: AuthorizationStatement,
        signatures: SignatureBundle,
        inclusion: InclusionReceipt,
    ) -> Self {
        Self {
            statement,
            signatures,
            inclusion,
            sth_override: None,
        }
    }

    pub fn historical(
        statement: AuthorizationStatement,
        signatures: SignatureBundle,
        inclusion: InclusionReceipt,
        sth: SignedTreeHead,
    ) -> Self {
        Self {
            sth_override: Some(sth),
            ..Self::shared(statement, signatures, inclusion)
        }
    }

    /// Reuse an authorization receipt's leaf at its original checkpoint. The executor's
    /// receipt does not embed the historical bundle, its consistency proof or its witnesses.
    pub fn from_historical_receipt(receipt: ReceiptBundle) -> Option<Self> {
        let LogEntry::Authorization(statement) = receipt.entry else {
            return None;
        };
        Some(Self::historical(
            statement,
            receipt.entry_signatures,
            receipt.inclusion,
            receipt.sth,
        ))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptBundle {
    pub profile: String,
    pub sth: SignedTreeHead,
    pub inclusion: InclusionReceipt,
    pub consistency: Option<ConsistencyReceipt>,
    pub entry: LogEntry,
    pub entry_signatures: SignatureBundle,
    pub linked_authorization: Option<LinkedAuthorizationProof>,
    pub witness_cosignatures: Vec<WitnessCosignature>,
}

impl ReceiptBundle {
    pub fn new(
        sth: SignedTreeHead,
        inclusion: InclusionReceipt,
        entry: LogEntry,
        entry_signatures: SignatureBundle,
    ) -> Self {
        Self {
            profile: RECEIPT_PROFILE.into(),
            sth,
            inclusion,
            consistency: None,
            entry,
            entry_signatures,
            linked_authorization: None,
            witness_cosignatures: Vec::new(),
        }
    }

    pub fn with_linked_authorization(mut self, proof: LinkedAuthorizationProof) -> Self {
        self.linked_authorization = Some(proof);
        self
    }

    pub fn with_consistency(mut self, proof: ConsistencyReceipt) -> Self {
        self.consistency = Some(proof);
        self
    }

    pub fn with_witness_cosignatures(mut self, cosignatures: Vec<WitnessCosignature>) -> Self {
        self.witness_cosignatures = cosignatures;
        self
    }

    pub fn verify(&self, policy: &VerificationPolicy) -> VerificationReport {
        policy.verifier().verify(self)
    }
}

#[derive(Clone, Debug)]
pub struct LivePolicyState {
    pub consent_epoch: u64,
    pub kill_switch_epoch: u64,
    pub now_utc: String,
    /// Hexadecimal nonces indexed in lowercase.
    pub seen_nonces: HashSet<String>,
    pub consumed_authorization_ids: HashSet<Uuid>,
}

#[derive(Clone, Debug)]
pub struct VerificationPolicy {
    /// If set, every checkpoint (including consistency and authorization siblings) must name this log.
    pub origin: Option<String>,
    /// Trust anchors for STHs and operational entries (capsules, erasures and recovery).
    pub trusted_operator_keys: Vec<PublicKey>,
    /// Human signing suites are provisioned by approver ID, not inferred from a signed claim.
    pub trusted_approver_keys: HashMap<String, Vec<PublicKey>>,
    /// Optional C2SP operator name pin. Without it, only the key, not the label, is pinned.
    pub operator_name: Option<String>,
    pub trusted_witness_keys: Vec<TrustedWitness>,
    pub witness_threshold: usize,
    pub require_witness_quorum: bool,
    pub stream_floors: HashMap<String, u64>,
    pub require_stream_floor: bool,
    /// Omit for historical verification; current replay state is not historical evidence.
    pub live_state: Option<LivePolicyState>,
    pub min_erasure_evidence: DestructionEvidence,
}

impl Default for VerificationPolicy {
    fn default() -> Self {
        Self {
            origin: None,
            trusted_operator_keys: Vec::new(),
            trusted_approver_keys: HashMap::new(),
            operator_name: None,
            trusted_witness_keys: Vec::new(),
            witness_threshold: 2,
            require_witness_quorum: false,
            stream_floors: HashMap::new(),
            require_stream_floor: false,
            live_state: None,
            min_erasure_evidence: DestructionEvidence::SoftwareLog,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum VerificationStatus {
    Valid,
    Invalid,
    Indeterminate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum VerificationLayer {
    L1,
    L2,
    L3,
    L4,
    L5,
    L6,
    L7,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum VerificationCode {
    UnsupportedProfile,
    InvalidSchema,
    LinkPresenceMismatch,
    SthBodyMismatch,
    TreeSizeMismatch,
    InclusionProofFailed,
    ConsistencyProofFailed,
    SuiteCommitmentMismatch,
    UnknownKey,
    AlgorithmUnavailable,
    InvalidSignature,
    SignatureDomainMismatch,
    InvalidSigningKey,
    InvalidOperatorNote,
    ActorKeyMismatch,
    EntryOriginMismatch,
    InvalidSequenceNumber,
    StaleSequenceNumber,
    MissingStreamFloor,
    NonHumanApprover,
    SeparationViolation,
    InvalidNonce,
    ConsentEpochMismatch,
    KillSwitchEpochMismatch,
    InvalidLiveTimestamp,
    AuthorizationExpired,
    NonceAlreadySeen,
    AuthorizationAlreadyConsumed,
    InvalidCausalLink,
    UnexplainedDispatchDivergence,
    InvalidWitnessKey,
    InvalidWitnessSignature,
    InsufficientWitnessQuorum,
    OriginMismatch,
    InvalidFork,
    InvalidSubjectDigest,
    InsufficientErasureEvidence,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct VerificationFinding {
    pub status: VerificationStatus,
    pub layer: VerificationLayer,
    pub step: u8,
    pub field: String,
    pub code: VerificationCode,
    pub reason: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct VerificationReport {
    pub status: VerificationStatus,
    pub findings: Vec<VerificationFinding>,
}

struct Verifier<'a> {
    policy: &'a VerificationPolicy,
    findings: Vec<VerificationFinding>,
}

impl VerificationPolicy {
    fn verifier(&self) -> Verifier<'_> {
        Verifier {
            policy: self,
            findings: Vec::new(),
        }
    }

    pub fn verify_sth(&self, head: &SignedTreeHead) -> VerificationReport {
        let mut v = self.verifier();
        v.checkpoint(2, "sth", head);
        v.sth_signatures(3, "sth", head, None);
        v.finish()
    }

    pub fn verify_consistency(&self, proof: &ConsistencyReceipt) -> VerificationReport {
        let mut v = self.verifier();
        v.consistency(proof);
        v.finish()
    }

    /// Authenticate both sides independently: missing trust on one side must not hide
    /// bad evidence on the other. Use the same exact suite as `PinnedLog::new`. A
    /// double-signing witness can itself prove equivocation.
    pub fn verify_fork_proof(&self, proof: &ForkProof) -> VerificationReport {
        let mut v = self.verifier();
        if let Err((field, reason)) = proof.check_conflict() {
            v.invalid(1, L6, field, InvalidFork, reason);
        }
        let heads = [("sth_a", &proof.sth_a), ("sth_b", &proof.sth_b)];
        for (path, head) in heads {
            v.checkpoint(2, path, head);
        }
        for (path, head) in heads {
            v.sth_signatures(3, path, head, Some(&DEFAULT_SUITE));
        }
        let pins = v.witness_pins();
        for (path, note, head) in [
            ("witness_a", &proof.witness_a, &proof.sth_a),
            ("witness_b", &proof.witness_b, &proof.sth_b),
        ] {
            v.witness_key(path, note, head, &pins);
        }
        v.finish()
    }
}

use VerificationCode::*;
use VerificationLayer::*;
use VerificationStatus::{Indeterminate, Invalid, Valid};

fn lower_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn has_text(value: Option<&str>) -> bool {
    value.is_some_and(|text| !text.trim().is_empty())
}

impl<'a> Verifier<'a> {
    fn record(
        &mut self,
        status: VerificationStatus,
        step: u8,
        layer: VerificationLayer,
        field: impl Into<String>,
        code: VerificationCode,
        reason: impl Into<String>,
    ) {
        self.findings.push(VerificationFinding {
            status,
            step,
            layer,
            field: field.into(),
            code,
            reason: reason.into(),
        });
    }

    fn invalid(
        &mut self,
        step: u8,
        layer: VerificationLayer,
        field: impl Into<String>,
        code: VerificationCode,
        reason: impl Into<String>,
    ) {
        self.record(Invalid, step, layer, field, code, reason);
    }

    fn verify(mut self, bundle: &ReceiptBundle) -> VerificationReport {
        self.schema(bundle); // 1
        let root = self.checkpoint(2, "sth", &bundle.sth);
        self.sth_signatures(3, "sth", &bundle.sth, None);
        self.inclusion(
            (4, 5),
            "",
            &bundle.entry,
            &bundle.inclusion,
            &bundle.sth,
            root,
        );
        if let Some(proof) = &bundle.consistency {
            self.consistency(proof); // 6
        }
        self.entry_signatures(
            7,
            "entry_signatures",
            &bundle.entry,
            &bundle.entry_signatures,
        );
        self.controls(8, "entry", &bundle.entry);
        if let LogEntry::Execution(capsule) = &bundle.entry {
            self.causal_chain(bundle, capsule, root); // 9
        }
        self.witnesses(bundle); // 10
        self.erasure(bundle); // 11
        self.finish()
    }

    fn finish(self) -> VerificationReport {
        // 12: An unresolved check must not mask any independently invalid evidence.
        let status = if self
            .findings
            .iter()
            .any(|finding| finding.status == Invalid)
        {
            Invalid
        } else if self.findings.is_empty() {
            Valid
        } else {
            Indeterminate
        };
        VerificationReport {
            status,
            findings: self.findings,
        }
    }

    fn schema(&mut self, bundle: &ReceiptBundle) {
        if bundle.profile != RECEIPT_PROFILE {
            self.invalid(
                1,
                L1,
                "profile",
                UnsupportedProfile,
                "unsupported JSON receipt profile",
            );
        }
        for (field, actual, expected) in [
            (
                "sth.payload.version",
                bundle.sth.payload.version.as_str(),
                STH_VERSION,
            ),
            (
                "inclusion.version",
                bundle.inclusion.version.as_str(),
                INCLUSION_VERSION,
            ),
        ] {
            if actual != expected {
                self.invalid(1, L4, field, InvalidSchema, "unsupported protocol version");
            }
        }
        for (field, signatures) in [
            ("sth.signatures.suite", &bundle.sth.signatures),
            ("entry_signatures.suite", &bundle.entry_signatures),
        ] {
            if signatures.suite.is_empty() {
                self.invalid(
                    1,
                    L2,
                    field,
                    SuiteCommitmentMismatch,
                    "a signature suite must not be empty",
                );
            }
        }
        self.entry_schema("entry", &bundle.entry);
        let linked = bundle.linked_authorization.as_ref();
        let valid_presence = match &bundle.entry {
            LogEntry::Execution(capsule) if capsule.authorization_statement_id.is_some() => {
                linked.is_some()
            }
            LogEntry::Execution(capsule) => {
                capsule.verdict.is_refusal()
                    && linked.is_none()
                    && has_text(capsule.refusal_reason.as_deref())
            }
            _ => linked.is_none(),
        };
        if !valid_presence {
            self.invalid(1, L5, "linked_authorization", LinkPresenceMismatch,
                "only an execution naming an authorization may carry a link; an unlinked execution must be a pre-authorization refusal");
        }
        if let Some(proof) = linked {
            self.entry_schema(
                "linked_authorization.statement",
                &LogEntry::Authorization(proof.statement.clone()),
            );
            if proof.inclusion.version != INCLUSION_VERSION {
                self.invalid(
                    1,
                    L4,
                    "linked_authorization.inclusion.version",
                    InvalidSchema,
                    "unsupported inclusion proof version",
                );
            }
            if proof.signatures.suite.is_empty() {
                self.invalid(
                    1,
                    L2,
                    "linked_authorization.signatures.suite",
                    SuiteCommitmentMismatch,
                    "a signature suite must not be empty",
                );
            }
        }
    }

    fn entry_schema(&mut self, path: &str, entry: &LogEntry) {
        let (layer, version, expected, key_field) = match entry {
            LogEntry::Authorization(a) => (L5, &a.version, AUTHORIZATION_VERSION, "actor_key_id"),
            LogEntry::Execution(e) => (L5, &e.version, CAPSULE_VERSION, "executor_key_id"),
            LogEntry::Erasure(e) => (L3, &e.version, "sigil-erasure-v1", "actor_key_id"),
            LogEntry::Recovery(e) => (L7, &e.version, RECOVERY_VERSION, "actor_key_id"),
        };
        let mut require = |ok: bool, field, reason| {
            if !ok {
                self.invalid(1, layer, format!("{path}.{field}"), InvalidSchema, reason);
            }
        };
        let meta = entry.metadata();
        require(version == expected, "version", "unsupported entry version");
        require(
            valid_note_name(meta.origin),
            "origin",
            "expected a checkpoint origin",
        );
        require(
            lower_hex(meta.stream_id, 32),
            "stream_id",
            "expected 128-bit lowercase hex",
        );
        require(
            meta.seq <= MAX_SAFE_INTEGER,
            "seq",
            "sequence is outside the safe JSON integer range",
        );
        require(
            if meta.seq == 1 {
                meta.prev_hash.is_none()
            } else {
                meta.prev_hash.is_some_and(|hash| lower_hex(hash, 96))
            },
            "prev_hash",
            "only the first sequence omits the previous SHA-384 entry hash",
        );
        require(
            parse_ts_utc(meta.ts_utc).is_ok(),
            "ts_utc",
            "expected an RFC 3339 UTC timestamp",
        );
        require(
            lower_hex(meta.key_id, 16),
            key_field,
            "expected an 8-byte lowercase key ID",
        );

        match entry {
            LogEntry::Authorization(a) => {
                for (field, value) in [
                    ("statement_id", &a.statement_id),
                    ("authorization_id", &a.authorization_id),
                ] {
                    require(uuid_v4(value).is_some(), field, "expected a UUID v4");
                }
                for (field, value) in [
                    ("proposal_body_sha384", &a.proposal_body_sha384),
                    ("rendering_hash", &a.rendering_hash),
                    ("authorized_request_digest", &a.authorized_request_digest),
                ] {
                    require(
                        lower_hex(value, 96),
                        field,
                        "expected a lowercase SHA-384 digest",
                    );
                }
                for (field, value) in [
                    ("proposal_id", &a.proposal_id),
                    ("initiator_id", &a.initiator_id),
                    ("approver_id", &a.approver_id),
                ] {
                    require(has_text(Some(value)), field, "identifier must not be empty");
                }
                require(
                    parse_ts_utc(&a.expiry_utc).is_ok(),
                    "expiry_utc",
                    "expected an RFC 3339 UTC timestamp",
                );
                for (field, epoch) in [
                    ("consent_epoch", a.consent_epoch),
                    ("kill_switch_epoch", a.kill_switch_epoch),
                    ("authority_epoch", a.authority_epoch),
                ] {
                    require(
                        epoch <= MAX_SAFE_INTEGER,
                        field,
                        "epoch is outside the safe JSON integer range",
                    );
                }
            }
            LogEntry::Execution(e) => {
                require(
                    uuid_v4(&e.capsule_id).is_some(),
                    "capsule_id",
                    "expected a UUID v4",
                );
                for (field, value) in [
                    ("authorization_statement_id", &e.authorization_statement_id),
                    ("authorization_id", &e.authorization_id),
                    ("intent_capsule_id", &e.intent_capsule_id),
                ] {
                    require(
                        value.as_deref().is_none_or(|id| uuid_v4(id).is_some()),
                        field,
                        "expected a UUID v4 when present",
                    );
                }
                for (field, value) in [
                    (
                        "authorization_digest_sha384",
                        &e.authorization_digest_sha384,
                    ),
                    ("dispatched_request_digest", &e.dispatched_request_digest),
                    ("confirmed_effect_digest", &e.confirmed_effect_digest),
                ] {
                    require(
                        value.as_deref().is_none_or(|digest| lower_hex(digest, 96)),
                        field,
                        "expected a lowercase SHA-384 digest when present",
                    );
                }
                let authorized = e.authorization_statement_id.is_some();
                require(
                    e.authorization_digest_sha384.is_some() == authorized,
                    "authorization_digest_sha384",
                    "the digest must accompany the authorization statement ID",
                );
                require(
                    e.authorization_id.is_some() == authorized,
                    "authorization_id",
                    "the token ID must accompany the authorization statement ID",
                );
                require(
                    !e.verdict.is_refusal() || has_text(e.refusal_reason.as_deref()),
                    "refusal_reason",
                    "a refusal must explain why dispatch did not occur",
                );
            }
            LogEntry::Erasure(e) => {
                require(
                    uuid_v4(&e.statement_id).is_some(),
                    "statement_id",
                    "expected a UUID v4",
                );
                require(
                    lower_hex(&e.destroyed_dek_id, 96),
                    "destroyed_dek_id",
                    "expected a lowercase SHA-384 key fingerprint",
                );
            }
            LogEntry::Recovery(e) => {
                require(
                    has_text(Some(&e.event_id)),
                    "event_id",
                    "identifier must not be empty",
                );
                require(
                    lower_hex(&e.reference_digest_sha384, 96),
                    "reference_digest_sha384",
                    "expected a lowercase SHA-384 digest",
                );
                require(
                    e.new_origin
                        .as_deref()
                        .map_or(e.kind != RecoveryKind::ForkDetected, valid_note_name),
                    "new_origin",
                    "fork recovery must name a valid new checkpoint origin",
                );
            }
        }
    }

    fn checkpoint(&mut self, step: u8, path: &str, head: &SignedTreeHead) -> Option<Hash> {
        if self
            .policy
            .origin
            .as_ref()
            .is_some_and(|origin| origin != &head.payload.origin)
        {
            self.invalid(
                step,
                L4,
                format!("{path}.payload.origin"),
                OriginMismatch,
                "checkpoint does not belong to the pinned log",
            );
        }
        match head.payload.checkpoint_root() {
            Ok(root) => Some(root),
            Err(error) => {
                let (field, code) = match error {
                    MerkleError::SthBodyMismatch => ("c2sp_checkpoint_body", SthBodyMismatch),
                    MerkleError::InvalidTimestamp => ("ts_utc", InvalidSchema),
                    MerkleError::UnsupportedVersion => ("version", InvalidSchema),
                    _ => ("sha256_root_hex/sha384_state_root_hex", InvalidSchema),
                };
                self.invalid(
                    step,
                    L4,
                    format!("{path}.payload.{field}"),
                    code,
                    error.to_string(),
                );
                None
            }
        }
    }

    fn signatures(&mut self, step: u8, field: impl Into<String>, result: Result<(), CryptoError>) {
        let Err(error) = result else { return };
        let (status, code) = match error {
            CryptoError::UnknownKey => (Indeterminate, UnknownKey),
            CryptoError::AlgorithmUnavailable => (Indeterminate, AlgorithmUnavailable),
            CryptoError::SuiteCommitmentMismatch => (Invalid, SuiteCommitmentMismatch),
            CryptoError::DomainMismatch => (Invalid, SignatureDomainMismatch),
            CryptoError::InvalidKey => (Invalid, InvalidSigningKey),
            CryptoError::InvalidNote => (Invalid, InvalidOperatorNote),
            CryptoError::Canonicalization(_) => (Invalid, InvalidSchema),
            _ => (Invalid, InvalidSignature),
        };
        self.record(status, step, L2, field, code, error.to_string());
    }

    fn sth_signatures(
        &mut self,
        step: u8,
        path: &str,
        head: &SignedTreeHead,
        required_suite: Option<&[SignatureAlg]>,
    ) {
        let policy = self.policy;
        let keys = &policy.trusted_operator_keys;
        self.signatures(
            step,
            format!("{path}.signatures"),
            match required_suite {
                Some(suite) => {
                    verify_bundle_with_suite(DOM_STH, &head.payload, &head.signatures, keys, suite)
                }
                None => verify_bundle(DOM_STH, &head.payload, &head.signatures, keys),
            },
        );
        let name = policy.operator_name.as_deref().unwrap_or_else(|| {
            head.c2sp_operator_sig_line
                .strip_prefix("\u{2014} ")
                .and_then(|line| line.split_once(' '))
                .map_or("", |(name, _)| name)
        });
        let note_path = format!("{path}.c2sp_operator_sig_line");
        match head.verify_operator_note(name, keys) {
            Ok(()) => {}
            Err(MerkleError::Crypto(error)) => self.signatures(step, note_path, Err(error)),
            Err(error) => self.invalid(
                step,
                L2,
                format!("{path}.payload.actor_key_id"),
                ActorKeyMismatch,
                error.to_string(),
            ),
        }
    }

    fn inclusion(
        &mut self,
        steps: (u8, u8),
        prefix: &str,
        entry: &LogEntry,
        proof: &InclusionReceipt,
        head: &SignedTreeHead,
        root: Option<Hash>,
    ) {
        if proof.check_tree_size(head.payload.tree_size).is_err() {
            let field = if proof.tree_size != head.payload.tree_size {
                "tree_size"
            } else {
                "leaf_index"
            };
            self.invalid(
                steps.0,
                L4,
                format!("{prefix}inclusion.{field}"),
                TreeSizeMismatch,
                "inclusion size and leaf index must be within the signed tree size",
            );
            return;
        }
        if entry.metadata().origin != head.payload.origin {
            let field = if prefix.is_empty() {
                "entry.origin".into()
            } else {
                format!("{prefix}statement.origin")
            };
            self.invalid(
                steps.1,
                L4,
                field,
                EntryOriginMismatch,
                "entry origin differs from its checkpoint origin",
            );
        }
        if let Some(Err(error)) = root.map(|root| proof.verify_path(entry, root)) {
            self.invalid(
                steps.1,
                L4,
                format!("{prefix}inclusion.audit_path_hex"),
                InclusionProofFailed,
                error.to_string(),
            );
        }
    }

    fn consistency(&mut self, proof: &ConsistencyReceipt) {
        let start = self.findings.len();
        let first = self.checkpoint(6, "consistency.first_sth", &proof.first_sth);
        self.sth_signatures(6, "consistency.first_sth", &proof.first_sth, None);
        let second = self.checkpoint(6, "consistency.second_sth", &proof.second_sth);
        self.sth_signatures(6, "consistency.second_sth", &proof.second_sth, None);
        if self.findings[start..].iter().any(|f| f.status == Invalid) {
            self.invalid(
                6,
                L4,
                "consistency",
                ConsistencyProofFailed,
                "a consistency endpoint is invalid",
            );
        }
        if proof.version != CONSISTENCY_VERSION {
            self.invalid(
                6,
                L4,
                "consistency.version",
                ConsistencyProofFailed,
                "unsupported consistency proof version",
            );
        }
        if proof.first_sth.payload.tree_size > proof.second_sth.payload.tree_size {
            self.invalid(
                6,
                L4,
                "consistency.first_sth.payload.tree_size",
                ConsistencyProofFailed,
                "the first signed tree size exceeds the second",
            );
        } else if let Some(Err(error)) = first.zip(second).map(|(a, b)| proof.verify_path(a, b)) {
            self.invalid(
                6,
                L4,
                "consistency.proof_hashes_hex",
                ConsistencyProofFailed,
                error.to_string(),
            );
        }
    }

    fn entry_signatures(
        &mut self,
        step: u8,
        field: &str,
        entry: &LogEntry,
        signatures: &SignatureBundle,
    ) {
        let domain = entry.domain();
        let keys = &self.policy.trusted_operator_keys;
        let result = match entry {
            LogEntry::Authorization(a) => {
                let keys = self
                    .policy
                    .trusted_approver_keys
                    .get(&a.approver_id)
                    .map_or(&[][..], Vec::as_slice);
                verify_bundle(domain, a, signatures, keys)
            }
            LogEntry::Execution(e) => verify_bundle(domain, e, signatures, keys),
            LogEntry::Erasure(e) => verify_bundle(domain, e, signatures, keys),
            LogEntry::Recovery(e) => verify_bundle(domain, e, signatures, keys),
        };
        self.signatures(step, field, result);
        let ed = signatures
            .envelopes
            .iter()
            .find(|envelope| envelope.header.alg == SignatureAlg::Ed25519);
        if ed.is_some_and(|envelope| envelope.header.key_id != entry.metadata().key_id) {
            self.invalid(
                step,
                L2,
                format!("{field}.envelopes"),
                ActorKeyMismatch,
                "the declared signing key does not match the Ed25519 envelope",
            );
        }
    }

    fn controls(&mut self, step: u8, path: &str, entry: &LogEntry) {
        let meta = entry.metadata();
        if meta.seq == 0 {
            self.invalid(
                step,
                L4,
                format!("{path}.seq"),
                InvalidSequenceNumber,
                "sequence numbering starts at one",
            );
        }
        match self.policy.stream_floors.get(meta.stream_id) {
            Some(&floor) if meta.seq <= floor => self.invalid(
                step,
                L4,
                format!("{path}.seq"),
                StaleSequenceNumber,
                format!("sequence must be greater than floor {floor}"),
            ),
            None if self.policy.require_stream_floor => self.record(
                Indeterminate,
                step,
                L4,
                format!("{path}.stream_id"),
                MissingStreamFloor,
                "policy requires a floor for this stream",
            ),
            _ => {}
        }
        let LogEntry::Authorization(a) = entry else {
            return;
        };
        let live = self.policy.live_state.as_ref();
        let mut require = |ok: bool, field, code, reason| {
            if !ok {
                self.invalid(step, L5, format!("{path}.{field}"), code, reason);
            }
        };
        require(
            a.approver_kind == ActorKind::Human,
            "approver_kind",
            NonHumanApprover,
            "the approver must be human",
        );
        require(
            a.initiator_id != a.approver_id
                || (a.initiator_kind == ActorKind::Human
                    && a.separation_policy == SeparationPolicy::SoloHumanOverride),
            "approver_id",
            SeparationViolation,
            "self-approval is allowed only for a human with an explicit solo override",
        );
        require(
            valid_nonce(&a.nonce),
            "nonce",
            InvalidNonce,
            "nonce must have at least 32 hexadecimal characters",
        );

        if let Some(live) = live {
            require(
                a.consent_epoch == live.consent_epoch,
                "consent_epoch",
                ConsentEpochMismatch,
                "authorization does not match the current consent epoch",
            );
            require(
                a.kill_switch_epoch == live.kill_switch_epoch,
                "kill_switch_epoch",
                KillSwitchEpochMismatch,
                "authorization does not match the current kill-switch epoch",
            );
            require(
                !live.seen_nonces.contains(&a.nonce.to_ascii_lowercase()),
                "nonce",
                NonceAlreadySeen,
                "authorization nonce has already been seen",
            );
            require(
                !uuid_v4(&a.authorization_id)
                    .is_some_and(|id| live.consumed_authorization_ids.contains(&id)),
                "authorization_id",
                AuthorizationAlreadyConsumed,
                "authorization token has already been consumed",
            );
            match (parse_ts_utc(&live.now_utc), parse_ts_utc(&a.expiry_utc)) {
                (Ok(now), Ok(expiry)) if now >= expiry => self.invalid(
                    step,
                    L5,
                    format!("{path}.expiry_utc"),
                    AuthorizationExpired,
                    "the current instant must be strictly before expiry",
                ),
                (Err(_), _) => self.invalid(
                    step,
                    L5,
                    "policy.live_state.now_utc",
                    InvalidLiveTimestamp,
                    "policy now_utc is not an RFC 3339 UTC timestamp",
                ),
                _ => {}
            }
        }
    }

    fn causal_chain(
        &mut self,
        bundle: &ReceiptBundle,
        capsule: &ExecutionCapsule,
        shared_root: Option<Hash>,
    ) {
        let mut require = |ok: bool, field, reason| {
            if !ok {
                self.invalid(9, L5, field, InvalidCausalLink, reason);
            }
        };
        require(
            !capsule.human_disposed || has_text(capsule.approver_id.as_deref()),
            "entry.approver_id",
            "human disposition must name the approver",
        );
        require(
            (capsule.effect_mode == EffectMode::Confirmed)
                == capsule.confirmed_effect_digest.is_some(),
            "entry.confirmed_effect_digest",
            "an effect digest must be present exactly when the effect is confirmed",
        );
        if capsule.verdict == Verdict::Deferred || capsule.verdict.is_refusal() {
            require(
                capsule.effect_mode == EffectMode::NotApplicable,
                "entry.effect_mode",
                "intent and refusal capsules cannot claim an effect",
            );
            require(
                capsule.dispatched_request_digest.is_none(),
                "entry.dispatched_request_digest",
                "intent and refusal capsules precede dispatch",
            );
            require(
                capsule.intent_capsule_id.is_none(),
                "entry.intent_capsule_id",
                "intent and refusal capsules cannot link a previous dispatch intent",
            );
        } else if capsule.verdict.is_terminal() {
            require(
                capsule
                    .intent_capsule_id
                    .as_ref()
                    .is_some_and(|id| uuid_v4(id) != uuid_v4(&capsule.capsule_id)),
                "entry.intent_capsule_id",
                "terminal capsule must link a distinct write-ahead intent",
            );
            require(
                capsule.dispatched_request_digest.is_some(),
                "entry.dispatched_request_digest",
                "terminal capsule must commit the dispatched request",
            );
            require(
                capsule.effect_mode != EffectMode::NotApplicable,
                "entry.effect_mode",
                "terminal capsule must indicate a confirmed or unconfirmed dispatch",
            );
        }
        let Some(linked) = &bundle.linked_authorization else {
            return;
        };
        let head = linked.sth_override.as_ref().unwrap_or(&bundle.sth);
        let root = if linked.sth_override.is_some() {
            let root = self.checkpoint(9, "linked_authorization.sth_override", head);
            self.sth_signatures(9, "linked_authorization.sth_override", head, None);
            root
        } else {
            shared_root
        };
        let a = &linked.statement;
        let entry = LogEntry::Authorization(a.clone());
        self.inclusion(
            (9, 9),
            "linked_authorization.",
            &entry,
            &linked.inclusion,
            head,
            root,
        );
        self.entry_signatures(
            9,
            "linked_authorization.signatures",
            &entry,
            &linked.signatures,
        );
        self.controls(9, "linked_authorization.statement", &entry);

        let mut require = |ok: bool, field, reason| {
            if !ok {
                self.invalid(9, L5, field, InvalidCausalLink, reason);
            }
        };
        let shared_tree = head.payload.origin == bundle.sth.payload.origin
            && head.payload.tree_size == bundle.sth.payload.tree_size
            && head.payload.sha256_root_hex == bundle.sth.payload.sha256_root_hex;
        require(
            !shared_tree || linked.inclusion.leaf_index < bundle.inclusion.leaf_index,
            "linked_authorization.inclusion.leaf_index",
            "in the same tree, authorization must precede the capsule",
        );
        require(
            capsule.authorization_statement_id.as_ref() == Some(&a.statement_id),
            "entry.authorization_statement_id",
            "statement ID does not match the linked authorization",
        );
        require(
            a.digest_sha384()
                .is_ok_and(|digest| capsule.authorization_digest_sha384.as_ref() == Some(&digest)),
            "entry.authorization_digest_sha384",
            "digest does not match JCS of the linked authorization statement",
        );
        require(
            capsule.authorization_id.as_ref() == Some(&a.authorization_id),
            "entry.authorization_id",
            "token ID does not match the linked authorization",
        );
        require(
            capsule
                .approver_id
                .as_ref()
                .is_none_or(|id| id == &a.approver_id),
            "entry.approver_id",
            "approver ID does not match the linked authorization",
        );
        if capsule.verdict == Verdict::Deferred
            || capsule.verdict.is_terminal()
            || capsule.dispatched_request_digest.is_some()
        {
            require(
                a.decision_type.approves(),
                "linked_authorization.statement.decision_type",
                "intent or dispatch requires an approving decision",
            );
            require(
                a.authority_tier != AuthorityTier::C,
                "linked_authorization.statement.authority_tier",
                "Tier C authorizations are draft-only",
            );
        }
        if capsule
            .dispatched_request_digest
            .as_ref()
            .is_some_and(|digest| digest != &a.authorized_request_digest)
            && !has_text(capsule.divergence_reason.as_deref())
        {
            self.invalid(
                9,
                L5,
                "entry.divergence_reason",
                UnexplainedDispatchDivergence,
                "dispatched request differs from the authorized request without an explanation",
            );
        }
    }

    fn witness_pins(&mut self) -> Vec<&'a TrustedWitness> {
        let policy = self.policy;
        let mut pins = Vec::new();
        for (index, pin) in policy.trusted_witness_keys.iter().enumerate() {
            if let Err(error) = pin.validate(&policy.trusted_operator_keys) {
                self.invalid(
                    10,
                    L6,
                    format!("policy.trusted_witness_keys[{index}]"),
                    InvalidWitnessKey,
                    error.to_string(),
                );
            } else {
                pins.push(pin);
            }
        }
        pins
    }

    fn witness_key<'k>(
        &mut self,
        field: &str,
        note: &WitnessCosignature,
        head: &SignedTreeHead,
        pins: &[&'k TrustedWitness],
    ) -> Option<&'k [u8]> {
        if !pins.iter().any(|p| p.witness_name == note.witness_name) {
            if let Err(error) = note.check_frame() {
                self.invalid(
                    10,
                    L6,
                    format!("{field}.c2sp_cosig_line"),
                    InvalidWitnessSignature,
                    error.to_string(),
                );
                return None;
            }
            self.record(
                Indeterminate,
                10,
                L6,
                format!("{field}.witness_name"),
                UnknownKey,
                "no public key is pinned for this witness",
            );
            return None;
        }
        if !pins
            .iter()
            .any(|p| p.witness_name == note.witness_name && p.sig_type == note.sig_type)
        {
            self.invalid(
                10,
                L6,
                format!("{field}.sig_type"),
                InvalidWitnessKey,
                "cosignature type does not match its pinned witness key",
            );
            return None;
        }
        match note.verified_key(&head.payload, pins.iter().copied()) {
            Ok(key) => Some(key),
            Err(error) => {
                self.invalid(
                    10,
                    L6,
                    format!("{field}.c2sp_cosig_line"),
                    InvalidWitnessSignature,
                    error.to_string(),
                );
                None
            }
        }
    }

    fn witnesses(&mut self, bundle: &ReceiptBundle) {
        let policy = self.policy;
        let pins = self.witness_pins();
        let mut voters = HashSet::new();
        for (index, note) in bundle.witness_cosignatures.iter().enumerate() {
            if let Some(key) = self.witness_key(
                &format!("witness_cosignatures[{index}]"),
                note,
                &bundle.sth,
                &pins,
            ) {
                voters.insert(key);
            }
        }
        if policy.require_witness_quorum && voters.len() < policy.witness_threshold {
            self.record(
                Indeterminate,
                10,
                L6,
                "witness_cosignatures",
                InsufficientWitnessQuorum,
                format!(
                    "{} distinct pinned witnesses verified; policy requires {}",
                    voters.len(),
                    policy.witness_threshold
                ),
            );
        }
    }

    fn erasure(&mut self, bundle: &ReceiptBundle) {
        let LogEntry::Erasure(erasure) = &bundle.entry else {
            return;
        };
        if !lower_hex(&erasure.subject_id_sha384, 96) {
            self.invalid(
                11,
                L3,
                "entry.subject_id_sha384",
                InvalidSubjectDigest,
                "subject identifier must be a lowercase SHA-384 digest, not raw identifying data",
            );
        }
        if erasure.destruction_evidence_level < self.policy.min_erasure_evidence {
            self.record(
                Indeterminate,
                11,
                L3,
                "entry.destruction_evidence_level",
                InsufficientErasureEvidence,
                format!(
                    "evidence is {:?}; policy requires {:?}",
                    erasure.destruction_evidence_level, self.policy.min_erasure_evidence
                ),
            );
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::authority::{
        new_stream_id, signer_id, DataClass, DecisionType, LedgerJournal, LocalLedger,
    };
    use crate::canon::to_jcs_bytes;
    use crate::crypto::{SigningKey, DEFAULT_SUITE};
    use crate::digest::sha384_hex;
    use crate::merkle::MerkleTree;

    pub const ORIGIN: &str = "log.example";
    pub const OPERATOR: &str = "operator.example";
    pub const APPROVER: &str = "reviewer";
    pub const TS: &str = "2026-01-01T00:00:00Z";
    pub const NOW: &str = "2026-01-02T00:00:00Z";
    pub const ACTION: [&str; 2] = ["archive", "record"];

    pub struct Keys {
        pub operator: [SigningKey; 2],
        pub human: [SigningKey; 2],
    }

    impl Keys {
        pub fn new() -> Self {
            let suite = || DEFAULT_SUITE.map(|alg| SigningKey::generate(alg).unwrap());
            Self {
                operator: suite(),
                human: suite(),
            }
        }

        pub fn operator_pins(&self) -> Vec<PublicKey> {
            self.operator.iter().map(SigningKey::public_key).collect()
        }

        pub fn policy(&self) -> VerificationPolicy {
            VerificationPolicy {
                trusted_operator_keys: self.operator_pins(),
                trusted_approver_keys: HashMap::from([(
                    APPROVER.into(),
                    self.human.iter().map(SigningKey::public_key).collect(),
                )]),
                operator_name: Some(OPERATOR.into()),
                ..Default::default()
            }
        }

        pub fn live_policy(&self, auth: &AuthorizationStatement) -> VerificationPolicy {
            VerificationPolicy {
                stream_floors: HashMap::from([(auth.stream_id.clone(), 0)]),
                live_state: Some(LivePolicyState {
                    consent_epoch: auth.consent_epoch,
                    kill_switch_epoch: auth.kill_switch_epoch,
                    now_utc: NOW.into(),
                    seen_nonces: HashSet::new(),
                    consumed_authorization_ids: HashSet::new(),
                }),
                ..self.policy()
            }
        }

        pub fn authorization(&self) -> AuthorizationStatement {
            AuthorizationStatement {
                version: AUTHORIZATION_VERSION.into(),
                statement_id: Uuid::new_v4().to_string(),
                origin: ORIGIN.into(),
                stream_id: new_stream_id().unwrap(),
                seq: 1,
                prev_hash: None,
                ts_utc: TS.into(),
                proposal_id: "proposal".into(),
                proposal_body_sha384: sha384_hex(b"proposal"),
                decision_type: DecisionType::EditAndApprove,
                rendering_hash: sha384_hex(b"rendered proposal"),
                authorized_request_digest: sha384_hex(&to_jcs_bytes(&ACTION).unwrap()),
                cas_object_ref: None,
                supersedes: None,
                authorization_id: Uuid::new_v4().to_string(),
                nonce: new_stream_id().unwrap(),
                initiator_kind: ActorKind::Agent,
                initiator_id: "initiator".into(),
                approver_kind: ActorKind::Human,
                approver_id: APPROVER.into(),
                separation_policy: SeparationPolicy::DualControlRequired,
                consent_epoch: 3,
                kill_switch_epoch: 2,
                authority_epoch: 1,
                data_class: DataClass::Private,
                authority_tier: AuthorityTier::B,
                expiry_utc: "2026-01-03T00:00:00Z".into(),
                actor_key_id: signer_id(&self.human).unwrap(),
            }
        }

        pub fn head(&self, tree: &MerkleTree, origin: &str) -> SignedTreeHead {
            tree.sign_sth(origin, OPERATOR, &self.operator, TS).unwrap()
        }

        pub fn auth_receipt(
            &self,
            ledger: &mut LocalLedger<impl LedgerJournal>,
            statement: AuthorizationStatement,
        ) -> ReceiptBundle {
            let index = ledger
                .append_entry(LogEntry::Authorization(statement), &self.human)
                .unwrap();
            let sth = self.head(ledger.tree(), ledger.origin());
            ledger.receipt(index, sth).unwrap()
        }
    }
}

#[cfg(test)]
mod tests {
    use fips204::ml_dsa_44;
    use zeroize::Zeroizing;

    use super::test_support::*;
    use super::*;
    use crate::authority::{new_stream_id, signer_id};
    use crate::canon::protocol_bytes;
    use crate::crypto::{note_line, sign_bundle, SigningKey, DOM_ERASURE};
    use crate::digest::sha384_hex;
    use crate::merkle::MerkleTree;
    use crate::recovery::RecoveryEvent;
    use crate::store::Store;
    use crate::witness::{PinnedLog, Witness, WitnessSigType, WitnessSigner};

    fn execution(
        keys: &Keys,
        a: AuthorizationStatement,
        ordered: bool,
        edit: impl FnOnce(&mut ExecutionCapsule),
    ) -> ReceiptBundle {
        let intent = ExecutionCapsule {
            version: CAPSULE_VERSION.into(),
            capsule_id: Uuid::new_v4().to_string(),
            origin: ORIGIN.into(),
            stream_id: new_stream_id().unwrap(),
            seq: 1,
            prev_hash: None,
            ts_utc: NOW.into(),
            authorization_statement_id: Some(a.statement_id.clone()),
            authorization_digest_sha384: Some(a.digest_sha384().unwrap()),
            authorization_id: Some(a.authorization_id.clone()),
            intent_capsule_id: None,
            verdict: Verdict::Deferred,
            human_disposed: true,
            approver_id: Some(a.approver_id.clone()),
            dispatched_request_digest: None,
            effect_mode: EffectMode::NotApplicable,
            confirmed_effect_digest: None,
            divergence_reason: None,
            refusal_reason: None,
            executor_key_id: signer_id(&keys.operator).unwrap(),
        };
        let intent_id = intent.capsule_id.clone();
        let write_ahead = LogEntry::Execution(intent.clone());
        let mut capsule = ExecutionCapsule {
            capsule_id: Uuid::new_v4().to_string(),
            seq: 2,
            prev_hash: Some(sha384_hex(&protocol_bytes(&write_ahead).unwrap())),
            intent_capsule_id: Some(intent_id),
            verdict: Verdict::Executed,
            dispatched_request_digest: Some(a.authorized_request_digest.clone()),
            effect_mode: EffectMode::Confirmed,
            confirmed_effect_digest: Some(sha384_hex(b"effect")),
            ..intent
        };
        edit(&mut capsule);
        let a_entry = LogEntry::Authorization(a.clone());
        let entry = LogEntry::Execution(capsule);
        let mut tree = MerkleTree::default();
        let (auth_index, exec_index, leaves) = if ordered {
            (0, 2, [&a_entry, &write_ahead, &entry])
        } else {
            (2, 1, [&write_ahead, &entry, &a_entry])
        };
        tree.append(leaves[0]).unwrap();
        let first = keys.head(&tree, ORIGIN);
        for leaf in &leaves[1..] {
            tree.append(*leaf).unwrap();
        }
        let sth = keys.head(&tree, ORIGIN);
        let consistency = tree
            .consistency_receipt(&first, &sth, OPERATOR, &keys.operator_pins())
            .unwrap();
        let proof = LinkedAuthorizationProof::shared(
            a,
            a_entry.sign(&keys.human).unwrap(),
            tree.inclusion_receipt(auth_index, 3).unwrap(),
        );
        let signatures = entry.sign(&keys.operator).unwrap();
        ReceiptBundle::new(
            sth,
            tree.inclusion_receipt(exec_index, 3).unwrap(),
            entry,
            signatures,
        )
        .with_linked_authorization(proof)
        .with_consistency(consistency)
    }

    fn fixture() -> (Keys, ReceiptBundle) {
        let keys = Keys::new();
        let bundle = execution(&keys, keys.authorization(), true, |_| {});
        (keys, bundle)
    }

    fn standalone(keys: &Keys, entry: LogEntry) -> ReceiptBundle {
        let mut tree = MerkleTree::default();
        tree.append(&entry).unwrap();
        let signing_keys = if matches!(entry, LogEntry::Authorization(_)) {
            &keys.human
        } else {
            &keys.operator
        };
        let signatures = entry.sign(signing_keys).unwrap();
        ReceiptBundle::new(
            keys.head(&tree, ORIGIN),
            tree.inclusion_receipt(0, 1).unwrap(),
            entry,
            signatures,
        )
    }

    fn finding(
        report: &VerificationReport,
        status: VerificationStatus,
        step: u8,
        code: VerificationCode,
    ) {
        assert!(
            report.findings.iter().any(|f| f.status == status
                && f.step == step
                && f.code == code
                && !f.reason.is_empty()),
            "{report:?}"
        );
    }

    #[test]
    fn shared_sth_execution_roundtrips_as_flat_valid_json() {
        let (keys, bundle) = fixture();
        let wire = serde_json::to_value(bundle).unwrap();
        assert_eq!(wire["entry"]["entry_type"], "execution");
        let linked = wire["linked_authorization"].as_object().unwrap();
        assert_eq!(linked.len(), 4);
        assert!(linked["sth_override"].is_null());
        let bundle: ReceiptBundle = serde_json::from_value(wire).unwrap();
        let report = bundle.verify(&keys.policy());
        assert_eq!(report.status, Valid, "{report:?}");
        assert!(report.findings.is_empty());
    }

    #[test]
    fn schema_rejects_invalid_profile_and_missing_or_unexpected_link() {
        let (keys, mut bundle) = fixture();
        bundle.profile.push_str("-unsupported");
        let linked = bundle.linked_authorization.take().unwrap();
        let report = bundle.verify(&keys.policy());
        assert_eq!(report.status, Invalid);
        finding(&report, Invalid, 1, UnsupportedProfile);
        finding(&report, Invalid, 1, LinkPresenceMismatch);

        let recovery = RecoveryEvent {
            version: RECOVERY_VERSION.into(),
            event_id: Uuid::new_v4().to_string(),
            origin: ORIGIN.into(),
            stream_id: new_stream_id().unwrap(),
            seq: 1,
            prev_hash: None,
            kind: RecoveryKind::EvidenceUpgrade,
            reference_digest_sha384: sha384_hex(b"evidence"),
            new_origin: None,
            ts_utc: TS.into(),
            actor_key_id: signer_id(&keys.operator).unwrap(),
        };
        for entry in [
            LogEntry::Authorization(linked.statement.clone()),
            LogEntry::Erasure(shred(&keys)),
            LogEntry::Recovery(recovery),
        ] {
            let standalone = standalone(&keys, entry);
            assert_eq!(standalone.verify(&keys.policy()).status, Valid);
            finding(
                &standalone
                    .with_linked_authorization(linked.clone())
                    .verify(&keys.policy()),
                Invalid,
                1,
                LinkPresenceMismatch,
            );
        }
        for verdict in [
            Verdict::Executed,
            Verdict::Deferred,
            Verdict::Errored,
            Verdict::TimedOut,
            Verdict::NeedsInput,
            Verdict::Blocked,
            Verdict::Denied,
        ] {
            let mut no_auth = execution(&keys, keys.authorization(), true, |capsule| {
                capsule.verdict = verdict;
                capsule.authorization_statement_id = None;
                capsule.authorization_id = None;
                capsule.authorization_digest_sha384 = None;
            });
            no_auth.linked_authorization = None;
            finding(
                &no_auth.verify(&keys.policy()),
                Invalid,
                1,
                LinkPresenceMismatch,
            );
        }
    }

    #[test]
    fn authentic_envelopes_and_operator_note_cannot_excuse_a_noncanonical_body() {
        let (keys, mut bundle) = fixture();
        let head = &mut bundle.sth;
        head.payload.c2sp_checkpoint_body.push('\n');
        head.signatures = sign_bundle(DOM_STH, &head.payload, &keys.operator).unwrap();
        let key = &keys.operator[1];
        let signature = key
            .sign_raw(head.payload.c2sp_checkpoint_body.as_bytes())
            .unwrap();
        head.c2sp_operator_sig_line =
            note_line(OPERATOR, 0x01, &key.public_key().bytes, &signature).unwrap();
        let report = bundle.verify(&keys.policy());
        finding(&report, Invalid, 2, SthBodyMismatch);
        assert!(!report.findings.iter().any(|f| f.step == 3));
    }

    #[test]
    fn single_bundle_authenticates_but_does_not_rebuild_the_rolling_root() {
        let (keys, mut bundle) = fixture();
        bundle.consistency = None;
        bundle.sth.payload.sha384_state_root_hex = "ef".repeat(48);
        finding(&bundle.verify(&keys.policy()), Invalid, 3, InvalidSignature);
        bundle.sth.signatures = sign_bundle(DOM_STH, &bundle.sth.payload, &keys.operator).unwrap();
        assert_eq!(bundle.verify(&keys.policy()).status, Valid);
    }

    #[test]
    fn unknown_operator_key_is_indeterminate_but_a_bad_note_is_invalid() {
        let (keys, mut bundle) = fixture();
        let mut policy = keys.policy();
        policy.trusted_operator_keys.clear();
        let report = bundle.verify(&policy);
        assert_eq!(report.status, Indeterminate);
        finding(&report, Indeterminate, 3, UnknownKey);
        bundle.sth.c2sp_operator_sig_line.clear();
        let report = bundle.verify(&policy);
        assert_eq!(report.status, Invalid);
        finding(&report, Invalid, 3, InvalidOperatorNote);
    }

    #[test]
    fn stripping_the_pq_leg_fails_for_head_entry_and_link_suites() {
        let (keys, bundle) = fixture();
        for step in [3, 7, 9] {
            let mut bad = bundle.clone();
            let signatures = match step {
                3 => &mut bad.sth.signatures,
                7 => &mut bad.entry_signatures,
                _ => &mut bad.linked_authorization.as_mut().unwrap().signatures,
            };
            signatures.suite.remove(0);
            signatures.envelopes.remove(0);
            signatures.envelopes[0]
                .header
                .suite
                .clone_from(&signatures.suite);
            signatures.envelopes[0].header.index = 0;
            let report = bad.verify(&keys.policy());
            assert_eq!(report.status, Invalid);
            finding(&report, Invalid, step, SuiteCommitmentMismatch);
        }
    }

    #[test]
    fn inclusion_size_and_index_are_pinned_to_the_checkpoint() {
        let (keys, bundle) = fixture();
        for bad in [
            InclusionReceipt {
                tree_size: 4,
                ..bundle.inclusion.clone()
            },
            InclusionReceipt {
                leaf_index: 3,
                ..bundle.inclusion.clone()
            },
        ] {
            let report = ReceiptBundle {
                inclusion: bad,
                ..bundle.clone()
            }
            .verify(&keys.policy());
            assert_eq!(report.status, Invalid);
            finding(&report, Invalid, 4, TreeSizeMismatch);
        }
    }

    #[test]
    fn one_byte_inclusion_flip_is_invalid_even_with_unresolved_trust() {
        let (keys, mut bundle) = fixture();
        let hash = &mut bundle.inclusion.audit_path_hex[0];
        let mut bytes = hex::decode(&*hash).unwrap();
        bytes[0] ^= 1;
        *hash = hex::encode(bytes);
        for keys_known in [true, false] {
            let mut policy = keys.policy();
            if !keys_known {
                policy.trusted_operator_keys.clear();
            }
            let report = bundle.verify(&policy);
            assert_eq!(report.status, Invalid);
            finding(&report, Invalid, 5, InclusionProofFailed);
            if !keys_known {
                finding(&report, Indeterminate, 3, UnknownKey);
            }
            assert!(report
                .findings
                .windows(2)
                .all(|pair| pair[0].step <= pair[1].step));
        }
    }

    #[test]
    fn consistency_checks_order_path_and_both_signed_endpoints() {
        let (keys, bundle) = fixture();
        let policy = keys.policy();
        assert_eq!(bundle.verify(&policy).status, Valid);
        for case in 0..4 {
            let mut bundle = bundle.clone();
            let proof = bundle.consistency.as_mut().unwrap();
            match case {
                0 => std::mem::swap(&mut proof.first_sth, &mut proof.second_sth),
                1 => proof.proof_hashes_hex[0] = "00".repeat(32),
                2 => proof.first_sth.payload.tree_size += 1,
                _ => proof.second_sth.signatures.envelopes[1].signature_hex = "00".repeat(64),
            }
            let report = bundle.verify(&policy);
            assert_eq!(report.status, Invalid);
            finding(&report, Invalid, 6, ConsistencyProofFailed);
        }
    }

    #[test]
    fn entry_signatures_require_the_variant_domain_and_enrolled_approver() {
        let (keys, mut bundle) = fixture();
        let LogEntry::Execution(capsule) = &bundle.entry else {
            panic!("expected capsule")
        };
        bundle.entry_signatures = sign_bundle(DOM_ERASURE, capsule, &keys.operator).unwrap();
        finding(
            &bundle.verify(&keys.policy()),
            Invalid,
            7,
            SignatureDomainMismatch,
        );

        let a = keys.authorization();
        let good = standalone(&keys, LogEntry::Authorization(a.clone()));
        let mut policy = keys.policy();
        policy.trusted_approver_keys.clear();
        let report = good.verify(&policy);
        assert_eq!(report.status, Indeterminate);
        finding(&report, Indeterminate, 7, UnknownKey);
        let bad = standalone(
            &keys,
            LogEntry::Authorization(AuthorizationStatement {
                actor_key_id: "00".repeat(8),
                ..a
            }),
        );
        finding(&bad.verify(&keys.policy()), Invalid, 7, ActorKeyMismatch);
    }

    #[test]
    fn stream_floor_applies_to_capsule_and_link_once_each() {
        let (keys, bundle) = fixture();
        let meta = bundle.entry.metadata();
        let a = &bundle.linked_authorization.as_ref().unwrap().statement;
        let mut policy = keys.policy();
        policy.stream_floors = HashMap::from([
            (meta.stream_id.into(), meta.seq),
            (a.stream_id.clone(), a.seq),
        ]);
        let report = bundle.verify(&policy);
        assert_eq!(report.status, Invalid);
        finding(&report, Invalid, 8, StaleSequenceNumber);
        finding(&report, Invalid, 9, StaleSequenceNumber);
        assert_eq!(report.findings.len(), 2);

        policy.require_stream_floor = true;
        policy.stream_floors.insert(a.stream_id.clone(), 0);
        policy.stream_floors.remove(meta.stream_id);
        let report = bundle.verify(&policy);
        assert_eq!(report.status, Indeterminate);
        finding(&report, Indeterminate, 8, MissingStreamFloor);
        assert_eq!(
            serde_json::to_value(&report).unwrap()["findings"][0]["code"],
            "MissingStreamFloor"
        );
    }

    #[test]
    fn authorization_nonce_sequence_and_live_controls_are_checked() {
        let (keys, bundle) = fixture();
        let a = &bundle.linked_authorization.as_ref().unwrap().statement;
        let mut policy = keys.live_policy(a);
        assert_eq!(bundle.verify(&policy).status, Valid);
        let live = policy.live_state.as_mut().unwrap();
        live.now_utc = a.expiry_utc.replace('Z', "+00:00");
        live.kill_switch_epoch += 1;
        live.seen_nonces.insert(a.nonce.to_ascii_lowercase());
        live.consumed_authorization_ids
            .insert(uuid_v4(&a.authorization_id).unwrap());
        let report = bundle.verify(&policy);
        assert_eq!(report.status, Invalid);
        for code in [
            AuthorizationExpired,
            KillSwitchEpochMismatch,
            NonceAlreadySeen,
            AuthorizationAlreadyConsumed,
        ] {
            finding(&report, Invalid, 9, code);
        }
        let invalid = AuthorizationStatement {
            seq: 0,
            prev_hash: Some("01".repeat(48)),
            nonce: "z".repeat(32),
            ..a.clone()
        };
        let report = standalone(&keys, LogEntry::Authorization(invalid)).verify(&keys.policy());
        finding(&report, Invalid, 8, InvalidSequenceNumber);
        finding(&report, Invalid, 8, InvalidNonce);
    }

    #[test]
    fn causal_link_binds_capsule_ids_effect_approver_and_authorization_order() {
        let (keys, _) = fixture();
        let mut bundle = execution(&keys, keys.authorization(), false, |_| {});
        finding(
            &bundle.verify(&keys.policy()),
            Invalid,
            9,
            InvalidCausalLink,
        );
        bundle.linked_authorization.as_mut().unwrap().sth_override = Some(bundle.sth.clone());
        finding(
            &bundle.verify(&keys.policy()),
            Invalid,
            9,
            InvalidCausalLink,
        );

        let bad = execution(&keys, keys.authorization(), true, |capsule| {
            capsule.authorization_id = Some(Uuid::new_v4().to_string());
            capsule.authorization_statement_id = Some(Uuid::new_v4().to_string());
            capsule.authorization_digest_sha384 = Some(sha384_hex(b"different statement"));
            capsule.confirmed_effect_digest = None;
            capsule.approver_id = None;
            capsule.intent_capsule_id = None;
        });
        let report = bad.verify(&keys.policy());
        assert_eq!(report.status, Invalid);
        assert_eq!(report.findings.len(), 6, "{report:?}");
        assert!(report
            .findings
            .iter()
            .all(|f| f.step == 9 && f.code == InvalidCausalLink));

        let mut bad = execution(&keys, keys.authorization(), true, |_| {});
        bad.linked_authorization
            .as_mut()
            .unwrap()
            .inclusion
            .tree_size += 1;
        finding(&bad.verify(&keys.policy()), Invalid, 9, TreeSizeMismatch);
    }

    #[test]
    fn dispatched_divergence_must_be_explained() {
        let keys = Keys::new();
        let a = keys.authorization();
        let divergent = |reason| {
            execution(&keys, a.clone(), true, |capsule| {
                capsule.dispatched_request_digest = Some(sha384_hex(b"different request"));
                capsule.divergence_reason = reason;
            })
        };
        let report = divergent(None).verify(&keys.policy());
        assert_eq!(report.status, Invalid);
        finding(&report, Invalid, 9, UnexplainedDispatchDivergence);
        assert_eq!(
            divergent(Some("executor recorded a request substitution".into()))
                .verify(&keys.policy())
                .status,
            Valid
        );
    }

    #[test]
    fn mixed_witness_quorum_deduplicates_keys_and_checks_every_note() {
        let (keys, bundle) = fixture();
        let ed = SigningKey::generate(SignatureAlg::Ed25519).unwrap();
        let (_, ml) = ml_dsa_44::try_keygen().unwrap();
        let ml = Zeroizing::new(ml);
        let pins = keys.operator_pins();
        let log = PinnedLog::new(ORIGIN, OPERATOR, &pins);
        let ed_signer = || WitnessSigner::Ed25519(&ed);
        let ml_signer = || WitnessSigner::MlDsa44(&ml);
        let mut policy = keys.policy();
        policy.require_witness_quorum = true;
        policy.trusted_witness_keys = vec![
            ed_signer().public_key("first").unwrap(),
            ed_signer().public_key("alias").unwrap(),
            ml_signer().public_key("second").unwrap(),
        ];
        let first = Witness::bootstrap(ed_signer(), "first", log)
            .unwrap()
            .cosign(1, &bundle.sth, None)
            .unwrap();
        let alias = Witness::bootstrap(ed_signer(), "alias", log)
            .unwrap()
            .cosign(2, &bundle.sth, None)
            .unwrap();
        let second = Witness::bootstrap(ml_signer(), "second", log)
            .unwrap()
            .cosign(3, &bundle.sth, None)
            .unwrap();
        let duplicates =
            bundle
                .clone()
                .with_witness_cosignatures(vec![first.clone(), alias, first.clone()]);
        let report = duplicates.verify(&policy);
        assert_eq!(report.status, Indeterminate);
        finding(&report, Indeterminate, 10, InsufficientWitnessQuorum);

        let mixed = bundle.with_witness_cosignatures(vec![first, second.clone()]);
        assert_eq!(mixed.verify(&policy).status, Valid);
        let mut bad = mixed.clone();
        bad.witness_cosignatures.push(WitnessCosignature {
            timestamp_unix: 4,
            ..second
        });
        finding(&bad.verify(&policy), Invalid, 10, InvalidWitnessSignature);
        let mut bad = mixed.clone();
        bad.witness_cosignatures[0].sig_type = WitnessSigType::MlDsa44_0x06;
        finding(&bad.verify(&policy), Invalid, 10, InvalidWitnessKey);

        policy.trusted_witness_keys[2].public_key = keys.operator[0].public_key().bytes;
        finding(&mixed.verify(&policy), Invalid, 10, InvalidWitnessKey);
        policy.trusted_witness_keys[0].public_key = keys.operator[1].public_key().bytes;
        finding(&mixed.verify(&policy), Invalid, 10, InvalidWitnessKey);
    }

    fn shred(keys: &Keys) -> crate::store::ErasureTransition {
        let mut store = Store::new();
        store.put_object(b"object", "subject").unwrap();
        store
            .shred_subject(
                "subject",
                ORIGIN,
                &new_stream_id().unwrap(),
                1,
                None,
                "withdrawn",
                &signer_id(&keys.operator).unwrap(),
            )
            .unwrap()
    }

    #[test]
    fn erasure_requires_a_digest_and_the_requested_evidence_level() {
        let keys = Keys::new();
        let mut erasure = shred(&keys);
        let mut policy = keys.policy();
        let bundle = standalone(&keys, LogEntry::Erasure(erasure.clone()));
        assert_eq!(bundle.verify(&policy).status, Valid);
        policy.min_erasure_evidence = DestructionEvidence::HardwareAttested;
        let report = bundle.verify(&policy);
        assert_eq!(report.status, Indeterminate);
        finding(&report, Indeterminate, 11, InsufficientErasureEvidence);
        erasure.subject_id_sha384.make_ascii_uppercase();
        for digest in [erasure.subject_id_sha384.clone(), "raw subject".into()] {
            erasure.subject_id_sha384 = digest;
            let report = standalone(&keys, LogEntry::Erasure(erasure.clone())).verify(&policy);
            assert_eq!(report.status, Invalid);
            finding(&report, Invalid, 11, InvalidSubjectDigest);
            finding(&report, Indeterminate, 11, InsufficientErasureEvidence);
        }
    }
}
