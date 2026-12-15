//! Causal authority and receipt-gated, write-ahead execution.

use std::collections::HashSet;
use std::io;
use std::time::SystemTime;

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::{Uuid, Variant, Version};

use crate::canon::{protocol_bytes, to_jcs_bytes};
use crate::crypto::{
    sign_bundle, valid_note_name, CryptoError, SignatureAlg, SignatureBundle, SigningKey, DOM_AUTH,
    DOM_CAPSULE, DOM_ERASURE, DOM_RECOVERY,
};
use crate::digest::sha384_hex;
use crate::merkle::{MerkleError, MerkleTree, SignedTreeHead};
use crate::receipt::{ReceiptBundle, VerificationPolicy, VerificationStatus};
use crate::recovery::RecoveryEvent;
use crate::store::{utc_timestamp, ErasureTransition};

pub const AUTHORIZATION_VERSION: &str = "sigil-auth-v1";
pub const CAPSULE_VERSION: &str = "sigil-capsule-v1";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "entry_type", rename_all = "snake_case")]
pub enum LogEntry {
    Authorization(AuthorizationStatement),
    Execution(ExecutionCapsule),
    Erasure(ErasureTransition),
    Recovery(RecoveryEvent),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DecisionType {
    AcceptAndSupersede,
    EditAndApprove,
    Reject,
    Dispute,
}

impl DecisionType {
    pub(crate) fn approves(self) -> bool {
        matches!(self, Self::AcceptAndSupersede | Self::EditAndApprove)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ActorKind {
    Agent,
    Human,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SeparationPolicy {
    DualControlRequired,
    SoloHumanOverride,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DataClass {
    Public,
    Internal,
    Private,
    Secret,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AuthorityTier {
    A,
    B,
    C,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Verdict {
    Executed,
    Blocked,
    Denied,
    Errored,
    TimedOut,
    NeedsInput,
    Deferred,
}

impl Verdict {
    pub(crate) fn is_refusal(self) -> bool {
        matches!(self, Self::Blocked | Self::Denied)
    }

    pub(crate) fn is_terminal(self) -> bool {
        matches!(self, Self::Executed | Self::Errored | Self::TimedOut)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum EffectMode {
    NotApplicable,
    DispatchedUnconfirmed,
    Confirmed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationStatement {
    pub version: String,
    pub statement_id: String,
    pub origin: String,
    pub stream_id: String,
    pub seq: u64,
    pub prev_hash: Option<String>,
    pub ts_utc: String,
    pub proposal_id: String,
    pub proposal_body_sha384: String,
    pub decision_type: DecisionType,
    pub rendering_hash: String,
    pub authorized_request_digest: String,
    pub cas_object_ref: Option<String>,
    pub supersedes: Option<String>,
    pub authorization_id: String,
    pub nonce: String,
    pub initiator_kind: ActorKind,
    pub initiator_id: String,
    pub approver_kind: ActorKind,
    pub approver_id: String,
    pub separation_policy: SeparationPolicy,
    pub consent_epoch: u64,
    pub kill_switch_epoch: u64,
    pub authority_epoch: u64,
    pub data_class: DataClass,
    pub authority_tier: AuthorityTier,
    pub expiry_utc: String,
    pub actor_key_id: String,
}

impl AuthorizationStatement {
    pub fn digest_sha384(&self) -> Result<String, serde_json::Error> {
        Ok(sha384_hex(&protocol_bytes(self)?))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionCapsule {
    pub version: String,
    pub capsule_id: String,
    pub origin: String,
    pub stream_id: String,
    pub seq: u64,
    pub prev_hash: Option<String>,
    pub ts_utc: String,
    pub authorization_statement_id: Option<String>,
    pub authorization_digest_sha384: Option<String>,
    pub authorization_id: Option<String>,
    pub intent_capsule_id: Option<String>,
    pub verdict: Verdict,
    pub human_disposed: bool,
    pub approver_id: Option<String>,
    pub dispatched_request_digest: Option<String>,
    pub effect_mode: EffectMode,
    pub confirmed_effect_digest: Option<String>,
    pub divergence_reason: Option<String>,
    pub refusal_reason: Option<String>,
    pub executor_key_id: String,
}

pub(crate) struct EntryMetadata<'a> {
    pub origin: &'a str,
    pub stream_id: &'a str,
    pub seq: u64,
    pub prev_hash: Option<&'a str>,
    pub ts_utc: &'a str,
    pub key_id: &'a str,
}

impl LogEntry {
    pub fn domain(&self) -> &'static str {
        match self {
            Self::Authorization(_) => DOM_AUTH,
            Self::Execution(_) => DOM_CAPSULE,
            Self::Erasure(_) => DOM_ERASURE,
            Self::Recovery(_) => DOM_RECOVERY,
        }
    }

    /// Sign the untagged variant payload. The domain identifies its type; the Merkle leaf
    /// also includes the tag. This lets a standalone authorization reuse its signatures in a link.
    pub fn sign(&self, keys: &[SigningKey]) -> Result<SignatureBundle, CryptoError> {
        let domain = self.domain();
        match self {
            Self::Authorization(value) => sign_bundle(domain, value, keys),
            Self::Execution(value) => sign_bundle(domain, value, keys),
            Self::Erasure(value) => sign_bundle(domain, value, keys),
            Self::Recovery(value) => sign_bundle(domain, value, keys),
        }
    }

    pub(crate) fn metadata(&self) -> EntryMetadata<'_> {
        macro_rules! metadata {
            ($value:ident, $key:ident) => {
                EntryMetadata {
                    origin: &$value.origin,
                    stream_id: &$value.stream_id,
                    seq: $value.seq,
                    prev_hash: $value.prev_hash.as_deref(),
                    ts_utc: &$value.ts_utc,
                    key_id: &$value.$key,
                }
            };
        }
        match self {
            Self::Authorization(value) => metadata!(value, actor_key_id),
            Self::Execution(value) => metadata!(value, executor_key_id),
            Self::Erasure(value) => metadata!(value, actor_key_id),
            Self::Recovery(value) => metadata!(value, actor_key_id),
        }
    }
}

#[derive(Default)]
pub struct TierAToken(());
#[derive(Default)]
pub struct TierBToken(());
#[derive(Default)]
pub struct TierCDraftOnly(());

mod private {
    use super::{AuthorityTier, TierAToken, TierBToken};

    pub trait Sealed {
        const TIER: AuthorityTier;
    }

    impl Sealed for TierAToken {
        const TIER: AuthorityTier = AuthorityTier::A;
    }

    impl Sealed for TierBToken {
        const TIER: AuthorityTier = AuthorityTier::B;
    }
}

pub trait ExecutableTier: private::Sealed {}
impl ExecutableTier for TierAToken {}
impl ExecutableTier for TierBToken {}

pub(crate) fn uuid_v4(value: &str) -> Option<Uuid> {
    Uuid::parse_str(value).ok().filter(|id| {
        id.get_version() == Some(Version::Random) && id.get_variant() == Variant::RFC4122
    })
}

pub(crate) fn valid_nonce(value: &str) -> bool {
    value.len() >= 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn random_128() -> Result<[u8; 16], LedgerError> {
    let mut bytes = [0; 16];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| LedgerError::EntropyUnavailable)?;
    Ok(bytes)
}

pub(crate) fn new_id() -> Result<String, LedgerError> {
    Ok(uuid::Builder::from_random_bytes(random_128()?)
        .into_uuid()
        .to_string())
}

/// Issue a log stream identifier with 128 bits of OS randomness.
pub fn new_stream_id() -> Result<String, LedgerError> {
    Ok(hex::encode(random_128()?))
}

pub(crate) fn signer_id(keys: &[SigningKey]) -> Result<String, CryptoError> {
    keys.iter()
        .find(|key| key.alg() == SignatureAlg::Ed25519)
        .map(|key| key.public_key().key_id())
        .ok_or(CryptoError::SuiteCommitmentMismatch)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerRecord {
    pub entry: LogEntry,
    pub signatures: SignatureBundle,
    /// Local metadata, not part of the signed wire receipt. Present only on an intent;
    /// the consumed authorization ID is part of the signed capsule in this same record.
    pub consumed_nonce: Option<String>,
}

/// One exclusive writer per ledger. Persist the entire record as one transaction, returning
/// success only once committed. After an error, reload committed records before any new write.
/// This core does not provide filesystem durability or protection against journal rollback.
pub trait LedgerJournal {
    fn commit(&mut self, record: &LedgerRecord) -> io::Result<()>;
}

/// Use for ephemeral ledgers only. The records survive unwinding but not process loss.
#[derive(Default)]
pub struct MemoryJournal;

impl LedgerJournal for MemoryJournal {
    fn commit(&mut self, _: &LedgerRecord) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum LedgerError {
    #[error(transparent)]
    Merkle(#[from] MerkleError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("operating system randomness unavailable")]
    EntropyUnavailable,
    #[error("clock outside supported UTC timestamp range")]
    ClockOutOfRange,
    #[error("invalid ledger origin or origin does not match the record or checkpoint")]
    OriginMismatch,
    #[error("execution capsules must be appended through the executor")]
    ExecutionRequiresDispatch,
    #[error("invalid or repeated journal consumption record")]
    InvalidConsumption,
    #[error("journal commit failed: {0}")]
    Journal(#[source] io::Error),
    #[error("reload committed records after a journal failure before writing again")]
    JournalNeedsRecovery,
}

/// Local signed log and replay ledger. The Merkle tree and replay indices are projections
/// of the same committed records, so publishing an intent cannot omit consuming its token.
pub struct LocalLedger<J: LedgerJournal> {
    journal: J,
    needs_recovery: bool,
    origin: String,
    tree: MerkleTree,
    records: Vec<LedgerRecord>,
    consumed: HashSet<Uuid>,
    seen_nonces: HashSet<String>,
    execution_stream_id: String,
    execution_seq: u64,
    prev_execution_hash: Option<String>,
}

impl<J: LedgerJournal> LocalLedger<J> {
    pub fn new(origin: &str, journal: J) -> Result<Self, LedgerError> {
        if !valid_note_name(origin) {
            return Err(LedgerError::OriginMismatch);
        }
        Ok(Self {
            journal,
            needs_recovery: false,
            origin: origin.into(),
            tree: MerkleTree::default(),
            records: Vec::new(),
            consumed: HashSet::new(),
            seen_nonces: HashSet::new(),
            execution_stream_id: new_stream_id()?,
            execution_seq: 0,
            prev_execution_hash: None,
        })
    }

    /// Replay a trusted journal in append order without redispatching any effect. A new
    /// execution stream starts on resume, while committed intent tokens stay consumed.
    pub fn resume(
        origin: &str,
        journal: J,
        committed: impl IntoIterator<Item = LedgerRecord>,
    ) -> Result<Self, LedgerError> {
        let mut ledger = Self::new(origin, journal)?;
        for record in committed {
            let consumption = ledger.check_record(&record)?;
            let bytes = protocol_bytes(&record.entry).map_err(MerkleError::Canon)?;
            ledger.apply_record(record, &bytes, consumption);
        }
        Ok(ledger)
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn tree(&self) -> &MerkleTree {
        &self.tree
    }

    pub fn records(&self) -> &[LedgerRecord] {
        &self.records
    }

    pub fn append_entry(
        &mut self,
        entry: LogEntry,
        keys: &[SigningKey],
    ) -> Result<u64, LedgerError> {
        if matches!(entry, LogEntry::Execution(_)) {
            return Err(LedgerError::ExecutionRequiresDispatch);
        }
        let signatures = entry.sign(keys)?;
        self.commit_record(LedgerRecord {
            entry,
            signatures,
            consumed_nonce: None,
        })
    }

    pub fn sign_sth(
        &self,
        operator_name: &str,
        keys: &[SigningKey],
        ts_utc: &str,
    ) -> Result<SignedTreeHead, MerkleError> {
        self.tree
            .sign_sth(&self.origin, operator_name, keys, ts_utc)
    }

    pub fn receipt(
        &self,
        leaf_index: u64,
        sth: SignedTreeHead,
    ) -> Result<ReceiptBundle, LedgerError> {
        if sth.payload.origin != self.origin {
            return Err(LedgerError::OriginMismatch);
        }
        let inclusion = self
            .tree
            .inclusion_receipt(leaf_index, sth.payload.tree_size)?;
        let record = &self.records[leaf_index as usize];
        Ok(ReceiptBundle::new(
            sth,
            inclusion,
            record.entry.clone(),
            record.signatures.clone(),
        ))
    }

    fn check_record(&self, record: &LedgerRecord) -> Result<Option<(Uuid, String)>, LedgerError> {
        if record.entry.metadata().origin != self.origin {
            return Err(LedgerError::OriginMismatch);
        }
        match (&record.entry, &record.consumed_nonce) {
            (LogEntry::Execution(capsule), nonce) if capsule.verdict == Verdict::Deferred => {
                let id = capsule
                    .authorization_id
                    .as_deref()
                    .and_then(uuid_v4)
                    .ok_or(LedgerError::InvalidConsumption)?;
                let nonce = nonce
                    .as_deref()
                    .filter(|s| valid_nonce(s))
                    .ok_or(LedgerError::InvalidConsumption)?
                    .to_ascii_lowercase();
                if self.consumed.contains(&id) || self.seen_nonces.contains(&nonce) {
                    return Err(LedgerError::InvalidConsumption);
                }
                Ok(Some((id, nonce)))
            }
            (_, None) => Ok(None),
            _ => Err(LedgerError::InvalidConsumption),
        }
    }

    fn apply_record(
        &mut self,
        record: LedgerRecord,
        bytes: &[u8],
        consumption: Option<(Uuid, String)>,
    ) -> u64 {
        let index = self.tree.append_bytes(bytes);
        self.records.push(record);
        if let Some((id, nonce)) = consumption {
            self.consumed.insert(id);
            self.seen_nonces.insert(nonce);
        }
        index
    }

    fn commit_record(&mut self, record: LedgerRecord) -> Result<u64, LedgerError> {
        let bytes = protocol_bytes(&record.entry).map_err(MerkleError::Canon)?;
        self.commit_canonical(record, &bytes)
    }

    fn commit_canonical(&mut self, record: LedgerRecord, bytes: &[u8]) -> Result<u64, LedgerError> {
        if self.needs_recovery {
            return Err(LedgerError::JournalNeedsRecovery);
        }
        let consumption = self.check_record(&record)?;
        if let Err(error) = self.journal.commit(&record) {
            self.needs_recovery = true;
            return Err(LedgerError::Journal(error));
        }
        Ok(self.apply_record(record, bytes, consumption))
    }

    fn capsule(
        &self,
        authorization: Option<&AuthorizationStatement>,
        keys: &[SigningKey],
    ) -> Result<ExecutionCapsule, LedgerError> {
        Ok(ExecutionCapsule {
            version: CAPSULE_VERSION.into(),
            capsule_id: new_id()?,
            origin: self.origin.clone(),
            stream_id: self.execution_stream_id.clone(),
            seq: self.execution_seq + 1,
            prev_hash: self.prev_execution_hash.clone(),
            ts_utc: utc_timestamp(SystemTime::now()).map_err(|_| LedgerError::ClockOutOfRange)?,
            authorization_statement_id: authorization.map(|a| a.statement_id.clone()),
            authorization_digest_sha384: authorization
                .map(AuthorizationStatement::digest_sha384)
                .transpose()
                .map_err(MerkleError::Canon)?,
            authorization_id: authorization.map(|a| a.authorization_id.clone()),
            intent_capsule_id: None,
            verdict: Verdict::Deferred,
            human_disposed: authorization.is_some(),
            approver_id: authorization.map(|a| a.approver_id.clone()),
            dispatched_request_digest: None,
            effect_mode: EffectMode::NotApplicable,
            confirmed_effect_digest: None,
            divergence_reason: None,
            refusal_reason: None,
            executor_key_id: signer_id(keys)?,
        })
    }

    fn append_capsule(
        &mut self,
        capsule: ExecutionCapsule,
        consumed_nonce: Option<String>,
        keys: &[SigningKey],
    ) -> Result<u64, LedgerError> {
        let seq = capsule.seq;
        let entry = LogEntry::Execution(capsule);
        let signatures = entry.sign(keys)?;
        let bytes = protocol_bytes(&entry).map_err(MerkleError::Canon)?;
        let digest = sha384_hex(&bytes);
        let index = self.commit_canonical(
            LedgerRecord {
                entry,
                signatures,
                consumed_nonce,
            },
            &bytes,
        )?;
        self.execution_seq = seq;
        self.prev_execution_hash = Some(digest);
        Ok(index)
    }
}

pub struct DispatchRequest<'a> {
    pub authorization: Option<&'a ReceiptBundle>,
    pub policy: &'a VerificationPolicy,
    /// Trusted classification of the impending action, not a claim from the receipt.
    pub data_class: DataClass,
    pub executor_keys: &'a [SigningKey],
}

/// `Some` is the SHA-384 digest of a confirmed effect; `None` records an unconfirmed dispatch.
pub enum DispatchOutcome {
    Executed(Option<[u8; 48]>),
    Errored(Option<[u8; 48]>),
    TimedOut(Option<[u8; 48]>),
}

#[derive(Debug, Eq, PartialEq)]
pub enum DispatchResult {
    Refused {
        capsule_index: u64,
    },
    Dispatched {
        intent_index: u64,
        terminal_index: u64,
    },
}

#[derive(Debug, Error)]
pub enum DispatchError {
    #[error("execution not started: {0}")]
    BeforeDispatch(#[from] LedgerError),
    #[error("dispatch may have taken effect; terminal seal failed for intent leaf {intent_index}: {source}")]
    TerminalSeal {
        intent_index: u64,
        source: LedgerError,
    },
}

/// Invoke `dispatch` with exactly the canonical bytes committed by the authorization, and
/// only after committing the signed intent. The caller supplies current live state and an
/// explicit stream floor (zero for new streams). Panic or process loss leaves an unresolved
/// intent in the journal; neither that intent nor a failed terminal seal warrants a retry.
///
/// ```compile_fail,E0277
/// use sigil_core::authority::{dispatch_action, DispatchRequest, LocalLedger, MemoryJournal, TierCDraftOnly};
///
/// fn attempt(ledger: &mut LocalLedger<MemoryJournal>, request: DispatchRequest<'_>) {
///     let _ = dispatch_action(TierCDraftOnly::default(), ledger, request, &(), |_| unreachable!());
/// }
/// ```
pub fn dispatch_action<T: ExecutableTier>(
    _tier: T,
    ledger: &mut LocalLedger<impl LedgerJournal>,
    request: DispatchRequest<'_>,
    action: &impl Serialize,
    dispatch: impl FnOnce(&[u8]) -> DispatchOutcome,
) -> Result<DispatchResult, DispatchError> {
    let mut authorization = None;
    let attempt = (|| {
        let bundle = request
            .authorization
            .ok_or((Verdict::Blocked, "NoAuthorization".into()))?;
        let deny = |reason: &str| (Verdict::Denied, reason.to_owned());
        let LogEntry::Authorization(statement) = &bundle.entry else {
            return Err(deny("ExpectedAuthorizationEntry"));
        };
        let report = bundle.verify(request.policy);
        if report.status != VerificationStatus::Valid {
            let code = report
                .findings
                .iter()
                .find(|finding| finding.status == report.status)
                .map_or_else(
                    || "AuthorizationNotVerified".to_owned(),
                    |finding| format!("{:?}", finding.code),
                );
            return Err((Verdict::Denied, code));
        }
        authorization = Some(statement);
        if request.policy.live_state.is_none() {
            return Err(deny("MissingLivePolicyState"));
        }
        if !request
            .policy
            .stream_floors
            .contains_key(&statement.stream_id)
        {
            return Err(deny("MissingStreamFloor"));
        }
        if !statement.decision_type.approves() {
            return Err(deny("DecisionDoesNotApprove"));
        }
        if statement.authority_tier != T::TIER {
            return Err(deny("AuthorityTierMismatch"));
        }
        if statement.data_class != request.data_class {
            return Err(deny("DataClassMismatch"));
        }
        let id =
            uuid_v4(&statement.authorization_id).ok_or_else(|| deny("InvalidAuthorizationId"))?;
        if ledger.consumed.contains(&id) {
            return Err(deny("AuthorizationAlreadyConsumed"));
        }
        let nonce = statement.nonce.to_ascii_lowercase();
        if ledger.seen_nonces.contains(&nonce) {
            return Err(deny("NonceAlreadySeen"));
        }
        let bytes = to_jcs_bytes(action).map_err(|_| deny("InvalidActionSerialization"))?;
        let digest = sha384_hex(&bytes);
        if statement.authorized_request_digest != digest {
            return Err(deny("AuthorizedRequestDigestMismatch"));
        }
        Ok((bytes, digest, nonce))
    })();

    let keys = request.executor_keys;
    let mut capsule = ledger.capsule(authorization, keys)?;
    let (bytes, digest, nonce) = match attempt {
        Ok(prepared) => prepared,
        Err((verdict, reason)) => {
            capsule.verdict = verdict;
            capsule.refusal_reason = Some(reason);
            let capsule_index = ledger.append_capsule(capsule, None, keys)?;
            return Ok(DispatchResult::Refused { capsule_index });
        }
    };

    let intent_id = capsule.capsule_id.clone();
    let intent_index = ledger.append_capsule(capsule, Some(nonce), keys)?;
    let (verdict, effect) = match dispatch(&bytes) {
        DispatchOutcome::Executed(effect) => (Verdict::Executed, effect),
        DispatchOutcome::Errored(effect) => (Verdict::Errored, effect),
        DispatchOutcome::TimedOut(effect) => (Verdict::TimedOut, effect),
    };
    let terminal_index = (|| {
        let mut terminal = ledger.capsule(authorization, keys)?;
        terminal.intent_capsule_id = Some(intent_id);
        terminal.verdict = verdict;
        terminal.dispatched_request_digest = Some(digest);
        terminal.effect_mode = if effect.is_some() {
            EffectMode::Confirmed
        } else {
            EffectMode::DispatchedUnconfirmed
        };
        terminal.confirmed_effect_digest = effect.map(hex::encode);
        ledger.append_capsule(terminal, None, keys)
    })()
    .map_err(|source| DispatchError::TerminalSeal {
        intent_index,
        source,
    })?;
    Ok(DispatchResult::Dispatched {
        intent_index,
        terminal_index,
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use super::*;
    use crate::crypto::verify_bundle;
    use crate::digest::sha384;
    use crate::receipt::test_support::*;
    use crate::receipt::LinkedAuthorizationProof;

    #[derive(Default)]
    struct TestJournal {
        commits: Rc<RefCell<Vec<LedgerRecord>>>,
        fail_at: Option<usize>,
    }

    impl LedgerJournal for TestJournal {
        fn commit(&mut self, record: &LedgerRecord) -> io::Result<()> {
            let mut commits = self.commits.borrow_mut();
            if self.fail_at == Some(commits.len()) {
                return Err(io::Error::other("journal offline"));
            }
            commits.push(record.clone());
            Ok(())
        }
    }

    fn request<'a>(
        keys: &'a Keys,
        policy: &'a VerificationPolicy,
        authorization: Option<&'a ReceiptBundle>,
    ) -> DispatchRequest<'a> {
        DispatchRequest {
            authorization,
            policy,
            data_class: DataClass::Private,
            executor_keys: &keys.operator,
        }
    }

    fn capsule(record: &LedgerRecord) -> &ExecutionCapsule {
        let LogEntry::Execution(capsule) = &record.entry else {
            panic!("expected capsule")
        };
        capsule
    }

    fn refused<'a>(
        keys: &Keys,
        ledger: &'a LocalLedger<impl LedgerJournal>,
        result: DispatchResult,
        verdict: Verdict,
        reason: &str,
    ) -> &'a ExecutionCapsule {
        let DispatchResult::Refused { capsule_index } = result else {
            panic!("expected refusal")
        };
        let record = &ledger.records()[capsule_index as usize];
        let capsule = capsule(record);
        assert_eq!(capsule.verdict, verdict);
        assert_eq!(capsule.effect_mode, EffectMode::NotApplicable);
        assert_eq!(capsule.refusal_reason.as_deref(), Some(reason));
        assert!(capsule.dispatched_request_digest.is_none());
        assert!(record.consumed_nonce.is_none());
        verify_bundle(
            DOM_CAPSULE,
            capsule,
            &record.signatures,
            &keys.operator_pins(),
        )
        .unwrap();
        capsule
    }

    #[test]
    fn signed_intent_consumption_precedes_dispatch_and_terminal_confirms_effect() {
        let keys = Keys::new();
        let journal = TestJournal::default();
        let commits = Rc::clone(&journal.commits);
        let mut ledger = LocalLedger::new(ORIGIN, journal).unwrap();
        let a = keys.authorization();
        let policy = keys.live_policy(&a);
        let auth = keys.auth_receipt(&mut ledger, a.clone());
        let result = dispatch_action(
            TierBToken::default(),
            &mut ledger,
            request(&keys, &policy, Some(&auth)),
            &ACTION,
            |bytes| {
                assert_eq!(bytes, br#"["archive","record"]"#);
                let committed = commits.borrow();
                assert_eq!(committed.len(), 2);
                let record = &committed[1];
                let intent = capsule(record);
                assert_eq!(record.consumed_nonce.as_deref(), Some(a.nonce.as_str()));
                assert_eq!(intent.authorization_id.as_ref(), Some(&a.authorization_id));
                assert_eq!(intent.verdict, Verdict::Deferred);
                assert_eq!(intent.effect_mode, EffectMode::NotApplicable);
                assert!(intent.dispatched_request_digest.is_none());
                verify_bundle(
                    DOM_CAPSULE,
                    intent,
                    &record.signatures,
                    &keys.operator_pins(),
                )
                .unwrap();
                DispatchOutcome::Executed(Some(sha384(b"confirmed")))
            },
        )
        .unwrap();
        assert_eq!(
            result,
            DispatchResult::Dispatched {
                intent_index: 1,
                terminal_index: 2
            }
        );
        assert_eq!(ledger.tree().tree_size(), 3);
        assert_eq!(commits.borrow().len(), 3);
        let (intent, terminal) = (capsule(&ledger.records()[1]), capsule(&ledger.records()[2]));
        assert_eq!(terminal.verdict, Verdict::Executed);
        assert_eq!(terminal.effect_mode, EffectMode::Confirmed);
        assert_eq!(
            terminal.dispatched_request_digest.as_ref(),
            Some(&a.authorized_request_digest)
        );
        assert_eq!(
            terminal.confirmed_effect_digest,
            Some(sha384_hex(b"confirmed"))
        );
        assert_eq!(
            terminal.intent_capsule_id.as_ref(),
            Some(&intent.capsule_id)
        );
        assert_eq!(terminal.seq, intent.seq + 1);
        assert_eq!(
            terminal.prev_hash,
            Some(sha384_hex(
                &protocol_bytes(&ledger.records()[1].entry).unwrap()
            ))
        );

        let head = keys.head(ledger.tree(), ORIGIN);
        let link = LinkedAuthorizationProof::shared(
            a,
            auth.entry_signatures,
            ledger
                .tree()
                .inclusion_receipt(0, head.payload.tree_size)
                .unwrap(),
        );
        for index in [1, 2] {
            let bundle = ledger
                .receipt(index, head.clone())
                .unwrap()
                .with_linked_authorization(link.clone());
            let report = bundle.verify(&keys.policy());
            assert_eq!(report.status, VerificationStatus::Valid, "{report:?}");
        }
    }

    #[test]
    fn replay_is_logged_as_denied_without_redispatch() {
        let keys = Keys::new();
        let mut ledger = LocalLedger::new(ORIGIN, MemoryJournal).unwrap();
        let a = keys.authorization();
        let policy = keys.live_policy(&a);
        let auth = keys.auth_receipt(&mut ledger, a.clone());
        dispatch_action(
            TierBToken::default(),
            &mut ledger,
            request(&keys, &policy, Some(&auth)),
            &ACTION,
            |_| DispatchOutcome::Executed(None),
        )
        .unwrap();

        let result = dispatch_action(
            TierBToken::default(),
            &mut ledger,
            request(&keys, &policy, Some(&auth)),
            &ACTION,
            |_| panic!("must not redispatch"),
        )
        .unwrap();
        let denial = refused(
            &keys,
            &ledger,
            result,
            Verdict::Denied,
            "AuthorizationAlreadyConsumed",
        );
        assert_eq!(denial.authorization_id.as_ref(), Some(&a.authorization_id));
        assert_eq!(ledger.tree().tree_size(), 4);
    }

    #[test]
    fn differently_spelled_tokens_and_nonces_cannot_bypass_replay_checks() {
        let keys = Keys::new();
        let mut ledger = LocalLedger::new(ORIGIN, MemoryJournal).unwrap();
        let mut a = keys.authorization();
        a.nonce = "ab".repeat(16);
        let policy = keys.live_policy(&a);
        let first = keys.auth_receipt(&mut ledger, a.clone());
        dispatch_action(
            TierBToken::default(),
            &mut ledger,
            request(&keys, &policy, Some(&first)),
            &ACTION,
            |_| DispatchOutcome::Executed(None),
        )
        .unwrap();

        for (id, nonce, reason) in [
            (
                uuid_v4(&a.authorization_id).unwrap().simple().to_string(),
                new_stream_id().unwrap(),
                "AuthorizationAlreadyConsumed",
            ),
            (
                new_id().unwrap(),
                a.nonce.to_ascii_uppercase(),
                "NonceAlreadySeen",
            ),
        ] {
            let bundle = keys.auth_receipt(
                &mut ledger,
                AuthorizationStatement {
                    authorization_id: id,
                    nonce,
                    statement_id: new_id().unwrap(),
                    ..a.clone()
                },
            );
            let result = dispatch_action(
                TierBToken::default(),
                &mut ledger,
                request(&keys, &policy, Some(&bundle)),
                &ACTION,
                |_| panic!("must not redispatch"),
            )
            .unwrap();
            refused(&keys, &ledger, result, Verdict::Denied, reason);
        }
    }

    #[test]
    fn stale_consent_is_signed_as_a_denial_without_a_trusted_link() {
        let keys = Keys::new();
        let mut ledger = LocalLedger::new(ORIGIN, MemoryJournal).unwrap();
        let a = keys.authorization();
        let mut policy = keys.live_policy(&a);
        policy.live_state.as_mut().unwrap().consent_epoch += 1;
        let auth = keys.auth_receipt(&mut ledger, a);
        let result = dispatch_action(
            TierBToken::default(),
            &mut ledger,
            request(&keys, &policy, Some(&auth)),
            &ACTION,
            |_| panic!("stale consent"),
        )
        .unwrap();
        let denial = refused(
            &keys,
            &ledger,
            result,
            Verdict::Denied,
            "ConsentEpochMismatch",
        );
        assert!(denial.authorization_statement_id.is_none());
        let bundle = ledger.receipt(1, keys.head(ledger.tree(), ORIGIN)).unwrap();
        assert_eq!(
            bundle.verify(&keys.policy()).status,
            VerificationStatus::Valid
        );
    }

    #[test]
    fn missing_authorization_appends_a_standalone_blocked_receipt() {
        let keys = Keys::new();
        let policy = keys.policy();
        let mut ledger = LocalLedger::new(ORIGIN, MemoryJournal).unwrap();
        let result = dispatch_action(
            TierBToken::default(),
            &mut ledger,
            request(&keys, &policy, None),
            &ACTION,
            |_| panic!("no authorization"),
        )
        .unwrap();
        let blocked = refused(&keys, &ledger, result, Verdict::Blocked, "NoAuthorization");
        assert!(blocked.authorization_statement_id.is_none());
        assert!(blocked.authorization_digest_sha384.is_none());
        assert!(blocked.authorization_id.is_none());
        assert!(!blocked.human_disposed);
        assert_eq!(
            ledger
                .receipt(0, keys.head(ledger.tree(), ORIGIN))
                .unwrap()
                .verify(&policy)
                .status,
            VerificationStatus::Valid
        );
    }

    #[test]
    fn even_a_solo_override_does_not_allow_agent_self_approval() {
        let keys = Keys::new();
        let mut ledger = LocalLedger::new(ORIGIN, MemoryJournal).unwrap();
        for approver_kind in [ActorKind::Agent, ActorKind::Human] {
            let mut a = keys.authorization();
            a.initiator_id.clone_from(&a.approver_id);
            a.approver_kind = approver_kind;
            a.separation_policy = SeparationPolicy::SoloHumanOverride;
            let policy = keys.live_policy(&a);
            let auth = keys.auth_receipt(&mut ledger, a);
            let result = dispatch_action(
                TierBToken::default(),
                &mut ledger,
                request(&keys, &policy, Some(&auth)),
                &ACTION,
                |_| panic!("agent self-approval"),
            )
            .unwrap();
            let reason = if approver_kind == ActorKind::Agent {
                "NonHumanApprover"
            } else {
                "SeparationViolation"
            };
            refused(&keys, &ledger, result, Verdict::Denied, reason);
        }
    }

    #[test]
    fn human_solo_override_allows_self_approval_but_dual_control_does_not() {
        let keys = Keys::new();
        let mut ledger = LocalLedger::new(ORIGIN, MemoryJournal).unwrap();
        for separation_policy in [
            SeparationPolicy::DualControlRequired,
            SeparationPolicy::SoloHumanOverride,
        ] {
            let mut a = keys.authorization();
            a.initiator_kind = ActorKind::Human;
            a.initiator_id.clone_from(&a.approver_id);
            a.separation_policy = separation_policy;
            let policy = keys.live_policy(&a);
            let auth = keys.auth_receipt(&mut ledger, a);
            let result = dispatch_action(
                TierBToken::default(),
                &mut ledger,
                request(&keys, &policy, Some(&auth)),
                &ACTION,
                |_| {
                    assert_eq!(separation_policy, SeparationPolicy::SoloHumanOverride);
                    DispatchOutcome::Executed(None)
                },
            )
            .unwrap();
            if separation_policy == SeparationPolicy::DualControlRequired {
                refused(
                    &keys,
                    &ledger,
                    result,
                    Verdict::Denied,
                    "SeparationViolation",
                );
            } else {
                assert!(matches!(result, DispatchResult::Dispatched { .. }));
            }
        }
    }

    #[test]
    fn dispatch_denies_wrong_tier_class_decision_digest_or_missing_live_context() {
        let keys = Keys::new();
        let mut ledger = LocalLedger::new(ORIGIN, MemoryJournal).unwrap();
        for reason in [
            "AuthorityTierMismatch",
            "DataClassMismatch",
            "DecisionDoesNotApprove",
            "AuthorizedRequestDigestMismatch",
            "MissingLivePolicyState",
            "MissingStreamFloor",
            "UnknownKey",
        ] {
            let mut a = keys.authorization();
            let mut policy = keys.live_policy(&a);
            match reason {
                "AuthorityTierMismatch" => a.authority_tier = AuthorityTier::C,
                "DataClassMismatch" => a.data_class = DataClass::Secret,
                "DecisionDoesNotApprove" => a.decision_type = DecisionType::Reject,
                "AuthorizedRequestDigestMismatch" => {
                    a.authorized_request_digest = sha384_hex(b"other action")
                }
                "MissingLivePolicyState" => policy.live_state = None,
                "MissingStreamFloor" => policy.stream_floors.clear(),
                "UnknownKey" => policy.trusted_operator_keys.clear(),
                _ => unreachable!(),
            }
            let auth = keys.auth_receipt(&mut ledger, a);
            let result = dispatch_action(
                TierBToken::default(),
                &mut ledger,
                request(&keys, &policy, Some(&auth)),
                &ACTION,
                |_| panic!("failed dispatch check"),
            )
            .unwrap();
            refused(&keys, &ledger, result, Verdict::Denied, reason);
        }
    }

    #[test]
    fn errored_and_timed_out_dispatches_still_seal_terminal_capsules() {
        let keys = Keys::new();
        let mut ledger = LocalLedger::new(ORIGIN, MemoryJournal).unwrap();
        for (verdict, outcome) in [
            (Verdict::Errored, DispatchOutcome::Errored(None)),
            (Verdict::TimedOut, DispatchOutcome::TimedOut(None)),
        ] {
            let mut a = keys.authorization();
            a.authority_tier = AuthorityTier::A;
            let policy = keys.live_policy(&a);
            let auth = keys.auth_receipt(&mut ledger, a.clone());
            let result = dispatch_action(
                TierAToken::default(),
                &mut ledger,
                request(&keys, &policy, Some(&auth)),
                &ACTION,
                |_| outcome,
            )
            .unwrap();
            let DispatchResult::Dispatched { terminal_index, .. } = result else {
                panic!("expected terminal outcome")
            };
            let terminal = capsule(&ledger.records()[terminal_index as usize]);
            assert_eq!(terminal.verdict, verdict);
            assert_eq!(terminal.effect_mode, EffectMode::DispatchedUnconfirmed);
            assert_eq!(
                terminal.dispatched_request_digest.as_ref(),
                Some(&a.authorized_request_digest)
            );
            assert!(terminal.confirmed_effect_digest.is_none());
        }
    }

    #[test]
    fn failed_intent_commit_never_dispatches_or_partially_advances_the_ledger() {
        let keys = Keys::new();
        let journal = TestJournal {
            fail_at: Some(1),
            ..Default::default()
        };
        let commits = Rc::clone(&journal.commits);
        let mut ledger = LocalLedger::new(ORIGIN, journal).unwrap();
        let a = keys.authorization();
        let policy = keys.live_policy(&a);
        let auth = keys.auth_receipt(&mut ledger, a);
        let dispatch = |ledger: &mut LocalLedger<TestJournal>| {
            dispatch_action(
                TierBToken::default(),
                ledger,
                request(&keys, &policy, Some(&auth)),
                &ACTION,
                |_| panic!("intent commit failed"),
            )
        };
        assert!(matches!(
            dispatch(&mut ledger),
            Err(DispatchError::BeforeDispatch(LedgerError::Journal(_)))
        ));
        assert_eq!(commits.borrow().len(), 1);
        assert_eq!(ledger.tree().tree_size(), 1);
        assert!(ledger.consumed.is_empty() && ledger.seen_nonces.is_empty());
        assert!(matches!(
            dispatch(&mut ledger),
            Err(DispatchError::BeforeDispatch(
                LedgerError::JournalNeedsRecovery
            ))
        ));
    }

    #[test]
    fn terminal_seal_failure_leaves_consumed_intent_on_journal_resume() {
        let keys = Keys::new();
        let journal = TestJournal {
            fail_at: Some(2),
            ..Default::default()
        };
        let commits = Rc::clone(&journal.commits);
        let mut ledger = LocalLedger::new(ORIGIN, journal).unwrap();
        let a = keys.authorization();
        let policy = keys.live_policy(&a);
        let auth = keys.auth_receipt(&mut ledger, a);
        let result = dispatch_action(
            TierBToken::default(),
            &mut ledger,
            request(&keys, &policy, Some(&auth)),
            &ACTION,
            |_| DispatchOutcome::TimedOut(None),
        );
        assert!(matches!(
            result,
            Err(DispatchError::TerminalSeal {
                intent_index: 1,
                source: LedgerError::Journal(_)
            })
        ));
        let committed = commits.borrow().clone();
        assert_eq!(committed.len(), 2);
        assert_eq!(capsule(&committed[1]).verdict, Verdict::Deferred);
        let mut resumed = LocalLedger::resume(ORIGIN, MemoryJournal, committed).unwrap();
        assert_eq!(resumed.tree().root_hash(), ledger.tree().root_hash());
        let result = dispatch_action(
            TierBToken::default(),
            &mut resumed,
            request(&keys, &policy, Some(&auth)),
            &ACTION,
            |_| panic!("restored intent must not redispatch"),
        )
        .unwrap();
        refused(
            &keys,
            &resumed,
            result,
            Verdict::Denied,
            "AuthorizationAlreadyConsumed",
        );
    }
}
