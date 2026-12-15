#![forbid(unsafe_code)]
//! An in-memory audit of a synthetic intake. Routing plaintext and the raw subject ID stay out of the log.

use std::collections::HashMap;
use std::error::Error;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fips204::ml_dsa_44;
use serde::{Deserialize, Serialize};
use sigil_core::authority::{
    dispatch_action, new_stream_id, ActorKind, AuthorityTier, AuthorizationStatement, DataClass,
    DecisionType, DispatchOutcome, DispatchRequest, DispatchResult, EffectMode, ExecutionCapsule,
    LocalLedger, LogEntry, MemoryJournal, SeparationPolicy, TierBToken, Verdict,
    AUTHORIZATION_VERSION,
};
use sigil_core::canon::to_jcs_bytes;
use sigil_core::crypto::{SignatureAlg, SigningKey, DEFAULT_SUITE};
use sigil_core::digest::{sha384, sha384_hex};
use sigil_core::merkle::{MerkleError, MerkleTree, SignedTreeHead};
use sigil_core::receipt::{
    LinkedAuthorizationProof, LivePolicyState, ReceiptBundle, VerificationCode, VerificationPolicy,
    VerificationStatus,
};
use sigil_core::recovery::{re_genesis, RecoveryKind};
use sigil_core::store::{DestructionEvidence, ObjectRef, Store, StoreError};
use sigil_core::witness::{
    verify_witness_quorum, ForkProof, PinnedLog, TrustedWitness, Witness, WitnessError,
    WitnessSigType, WitnessSigner, FORK_PROOF_VERSION,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use uuid::Uuid;
use zeroize::Zeroizing;

const INTAKE: &str = "Community Legal Intake #42";
const SUBJECT: &str = "s-8e17c29b0d54";
const ORIGIN: &str = "intake-log.example";
const NEW_ORIGIN: &str = "recovered-intake-log.example";
const OPERATOR: &str = "operator.example";
const REVIEWER: &str = "reviewer-1";

type Ledger = LocalLedger<MemoryJournal>;
type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Serialize, Deserialize)]
struct Routing<'a> {
    intake: &'a str,
    queue: &'a str,
}

impl Routing<'_> {
    fn render(&self) -> String {
        format!("{}\nRoute to: {}\n", self.intake, self.queue)
    }
}

fn utc(time: SystemTime) -> String {
    OffsetDateTime::from(time)
        .format(&Rfc3339)
        .expect("current UTC timestamp")
}

fn statement(bundle: &ReceiptBundle) -> &AuthorizationStatement {
    let LogEntry::Authorization(a) = &bundle.entry else {
        panic!("expected a sealed authorization")
    };
    a
}

fn capsule(bundle: &ReceiptBundle) -> &ExecutionCapsule {
    let LogEntry::Execution(c) = &bundle.entry else {
        panic!("expected a sealed capsule")
    };
    c
}

fn valid(bundle: &ReceiptBundle, policy: &VerificationPolicy) {
    let report = bundle.verify(policy);
    assert_eq!(report.status, VerificationStatus::Valid, "{report:?}");
}

fn finding(
    bundle: &ReceiptBundle,
    policy: &VerificationPolicy,
    status: VerificationStatus,
    code: VerificationCode,
) {
    let report = bundle.verify(policy);
    assert_eq!(report.status, status, "{report:?}");
    assert_eq!(
        report.findings.first().map(|f| (f.status, f.code)),
        Some((status, code)),
        "{report:?}"
    );
}

fn checked_receipt(
    ledger: &Ledger,
    index: u64,
    head: &SignedTreeHead,
    approval: &ReceiptBundle,
    policy: &VerificationPolicy,
) -> Result<ReceiptBundle> {
    let mut bundle = ledger.receipt(index, head.clone())?;
    if matches!(&bundle.entry, LogEntry::Execution(c) if c.authorization_statement_id.is_some()) {
        let preceding = approval.inclusion.leaf_index;
        assert!(preceding < index);
        bundle = bundle.with_linked_authorization(LinkedAuthorizationProof::shared(
            statement(approval).clone(),
            approval.entry_signatures.clone(),
            ledger
                .tree()
                .inclusion_receipt(preceding, head.payload.tree_size)?,
        ));
    }
    valid(&bundle, policy);
    Ok(bundle)
}

fn refused(ledger: &mut Ledger, request: DispatchRequest<'_>, action: &Routing<'_>) -> Result<u64> {
    let mut called = false;
    let result = dispatch_action(TierBToken::default(), ledger, request, action, |_| {
        called = true;
        DispatchOutcome::Executed(None)
    })?;
    assert!(!called, "refused action reached the dispatcher");
    let DispatchResult::Refused { capsule_index } = result else {
        panic!("expected a refusal")
    };
    Ok(capsule_index)
}

fn verify_history(
    ledger: &Ledger,
    heads: &[&SignedTreeHead],
    approval: &ReceiptBundle,
    policy: &VerificationPolicy,
) -> Result<()> {
    let final_head = heads.last().expect("post-erasure checkpoint");
    let mut checkpoints = heads.iter().copied().peekable();
    let mut rebuilt = MerkleTree::default();
    let mut tips = HashMap::new();
    for record in ledger.records() {
        let index = rebuilt.append(&record.entry)?;
        checked_receipt(ledger, index, final_head, approval, policy)?;
        let bytes = to_jcs_bytes(&record.entry)?;
        assert!(!std::str::from_utf8(&bytes)?.contains(SUBJECT));
        let (stream, seq, prev) = match &record.entry {
            LogEntry::Authorization(a) => (&a.stream_id, a.seq, &a.prev_hash),
            LogEntry::Execution(c) => (&c.stream_id, c.seq, &c.prev_hash),
            LogEntry::Erasure(e) => (&e.stream_id, e.seq, &e.prev_hash),
            LogEntry::Recovery(e) => (&e.stream_id, e.seq, &e.prev_hash),
        };
        let previous = tips.insert(stream, (seq, sha384_hex(&bytes)));
        assert_eq!(seq, previous.as_ref().map_or(1, |(n, _)| n + 1));
        assert_eq!(*prev, previous.map(|(_, hash)| hash));

        if let Some(head) = checkpoints.next_if(|h| h.payload.tree_size == rebuilt.tree_size()) {
            head.verify(OPERATOR, &policy.trusted_operator_keys)?;
            assert_eq!(head.payload.origin, ORIGIN);
            assert_eq!(
                head.payload.sha256_root_hex,
                hex::encode(rebuilt.root_hash())
            );
            assert_eq!(
                head.payload.sha384_state_root_hex,
                hex::encode(rebuilt.state_root())
            );
        }
    }
    assert!(
        checkpoints.next().is_none(),
        "missing historical checkpoint"
    );
    assert_eq!(rebuilt.tree_size(), final_head.payload.tree_size);
    Ok(())
}

fn check_mutations(good: &ReceiptBundle, policy: &VerificationPolicy) -> Result<()> {
    use VerificationCode::*;
    use VerificationStatus::{Indeterminate, Invalid};

    valid(good, policy);
    let mut bad = good.clone();
    bad.inclusion.tree_size += 1;
    finding(&bad, policy, Invalid, TreeSizeMismatch);

    let mut bad = good.clone();
    let stripped = bad.entry_signatures.envelopes.remove(0);
    assert_eq!(stripped.header.alg, SignatureAlg::MlDsa65);
    finding(&bad, policy, Invalid, SuiteCommitmentMismatch);

    let mut bad = good.clone();
    let LogEntry::Authorization(a) = &mut bad.entry else {
        panic!("expected signed statement")
    };
    let before = to_jcs_bytes(a)?;
    a.authority_epoch ^= 1;
    let after = to_jcs_bytes(a)?;
    assert_eq!(before.len(), after.len());
    assert_eq!(before.iter().zip(&after).filter(|(a, b)| a != b).count(), 1);
    finding(&bad, policy, Invalid, InclusionProofFailed);

    let mut bad = good.clone();
    bad.witness_cosignatures.pop().expect("second witness");
    finding(&bad, policy, Indeterminate, InsufficientWitnessQuorum);
    Ok(())
}

fn witness<'a>(
    name: &str,
    signer: WitnessSigner<'a>,
    log: PinnedLog<'a>,
) -> Result<(TrustedWitness, Witness<'a>)> {
    Ok((
        signer.public_key(name)?,
        Witness::bootstrap(signer, name, log)?,
    ))
}

fn main() -> Result<()> {
    let suite =
        || DEFAULT_SUITE.map(|alg| SigningKey::generate(alg).expect("generate signing key"));
    let operator = suite();
    let human = suite();
    let audit = VerificationPolicy {
        trusted_operator_keys: operator.each_ref().map(SigningKey::public_key).into(),
        trusted_approver_keys: HashMap::from([(
            REVIEWER.into(),
            human.each_ref().map(SigningKey::public_key).into(),
        )]),
        operator_name: Some(OPERATOR.into()),
        ..Default::default()
    };
    let now = SystemTime::now();
    let stream = new_stream_id()?;
    let mut live = VerificationPolicy {
        stream_floors: HashMap::from([(stream.clone(), 0)]),
        live_state: Some(LivePolicyState {
            consent_epoch: 1,
            kill_switch_epoch: 1,
            now_utc: utc(now),
            seen_nonces: Default::default(),
            consumed_authorization_ids: Default::default(),
        }),
        ..audit.clone()
    };
    let mut ledger = Ledger::new(ORIGIN, MemoryJournal)?;
    let checkpoint = |log: &Ledger| log.sign_sth(OPERATOR, &operator, &utc(SystemTime::now()));
    let mut store = Store::new();
    let original = Routing {
        intake: INTAKE,
        queue: "intake screening",
    };
    let original_bytes = to_jcs_bytes(&original)?;
    let old_ref = store.put_object(&original_bytes, SUBJECT)?;
    let previous = AuthorizationStatement {
        version: AUTHORIZATION_VERSION.into(),
        statement_id: Uuid::new_v4().to_string(),
        origin: ORIGIN.into(),
        stream_id: stream,
        seq: 1,
        prev_hash: None,
        ts_utc: utc(now),
        proposal_id: "routing-1".into(),
        proposal_body_sha384: sha384_hex(&original_bytes),
        decision_type: DecisionType::AcceptAndSupersede,
        rendering_hash: sha384_hex(original.render().as_bytes()),
        authorized_request_digest: sha384_hex(&original_bytes),
        cas_object_ref: Some(old_ref.address.clone()),
        supersedes: None,
        authorization_id: Uuid::new_v4().to_string(),
        nonce: new_stream_id()?,
        initiator_kind: ActorKind::Agent,
        initiator_id: "draft-agent".into(),
        approver_kind: ActorKind::Human,
        approver_id: REVIEWER.into(),
        separation_policy: SeparationPolicy::DualControlRequired,
        consent_epoch: 1,
        kill_switch_epoch: 1,
        authority_epoch: 1,
        data_class: DataClass::Private,
        authority_tier: AuthorityTier::B,
        expiry_utc: utc(now + Duration::from_secs(3600)),
        actor_key_id: human[1].public_key().key_id(),
    };
    let prior_index = ledger.append_entry(LogEntry::Authorization(previous), &human)?;
    let prior = ledger.receipt(prior_index, checkpoint(&ledger)?)?;
    valid(&prior, &live);

    // An agent proposal is not a grant. Renewed consent and a human edit produce a new one.
    live.live_state.as_mut().unwrap().consent_epoch += 1;
    let request = |authorization| DispatchRequest {
        authorization,
        policy: &live,
        data_class: DataClass::Private,
        executor_keys: &operator,
    };
    let draft = Routing {
        queue: "general review",
        ..original
    };
    let proposed_digest = sha384_hex(&to_jcs_bytes(&draft)?);
    let blocked = refused(&mut ledger, request(None), &draft)?;
    let edited = Routing {
        queue: "document review",
        ..draft
    };
    let edited_bytes = to_jcs_bytes(&edited)?;
    let edited_ref = store.put_object(&edited_bytes, SUBJECT)?;
    let previous = statement(&prior);
    let edit = AuthorizationStatement {
        statement_id: Uuid::new_v4().to_string(),
        seq: previous.seq + 1,
        prev_hash: Some(sha384_hex(&to_jcs_bytes(&prior.entry)?)),
        ts_utc: utc(SystemTime::now()),
        proposal_id: "routing-2".into(),
        proposal_body_sha384: proposed_digest,
        decision_type: DecisionType::EditAndApprove,
        rendering_hash: sha384_hex(edited.render().as_bytes()),
        authorized_request_digest: sha384_hex(&edited_bytes),
        cas_object_ref: Some(edited_ref.address.clone()),
        supersedes: previous.cas_object_ref.clone(),
        consent_epoch: 2,
        authorization_id: Uuid::new_v4().to_string(),
        nonce: new_stream_id()?,
        ..previous.clone()
    };
    let auth_index = ledger.append_entry(LogEntry::Authorization(edit), &human)?;
    let last_valid_sth = checkpoint(&ledger)?; // Retained with the authorization before dispatch.
    let approval = ledger.receipt(auth_index, last_valid_sth.clone())?;
    valid(&approval, &live);
    let a = statement(&approval);
    assert_eq!(a.decision_type, DecisionType::EditAndApprove);
    assert_eq!(previous.cas_object_ref.as_ref(), Some(&old_ref.address));
    assert_eq!(a.supersedes, previous.cas_object_ref);
    assert_eq!(a.cas_object_ref.as_ref(), Some(&edited_ref.address));
    assert_ne!(a.cas_object_ref, a.supersedes);
    assert_eq!(a.proposal_body_sha384, sha384_hex(&to_jcs_bytes(&draft)?));
    assert_eq!(a.rendering_hash, sha384_hex(edited.render().as_bytes()));
    assert_ne!(a.proposal_body_sha384, a.authorized_request_digest);

    let mut routed_to = String::new();
    let result = dispatch_action(
        TierBToken::default(),
        &mut ledger,
        request(Some(&approval)),
        &edited,
        |bytes| {
            assert_eq!(bytes, edited_bytes);
            assert_eq!(sha384_hex(bytes), a.authorized_request_digest);
            let delivered: Routing<'_> =
                serde_json::from_slice(bytes).expect("canonical routing request");
            assert_eq!(delivered.intake, INTAKE);
            routed_to = delivered.queue.to_owned();
            DispatchOutcome::Executed(Some(sha384(routed_to.as_bytes())))
        },
    )?;
    let DispatchResult::Dispatched {
        intent_index,
        terminal_index,
    } = result
    else {
        panic!("approved edit was not dispatched")
    };
    let execution_sth = checkpoint(&ledger)?;
    let intent = checked_receipt(&ledger, intent_index, &execution_sth, &approval, &audit)?;
    let terminal = checked_receipt(&ledger, terminal_index, &execution_sth, &approval, &audit)?;
    let i = capsule(&intent);
    let t = capsule(&terminal);
    assert!(auth_index < intent_index && intent_index < terminal_index);
    assert_eq!(
        (i.verdict, i.effect_mode),
        (Verdict::Deferred, EffectMode::NotApplicable)
    );
    assert_eq!(
        ledger.records()[intent_index as usize]
            .consumed_nonce
            .as_ref(),
        Some(&a.nonce)
    );
    assert_eq!(
        (t.verdict, t.effect_mode),
        (Verdict::Executed, EffectMode::Confirmed)
    );
    assert_eq!(t.intent_capsule_id.as_ref(), Some(&i.capsule_id));
    assert_eq!(
        t.dispatched_request_digest.as_ref(),
        Some(&a.authorized_request_digest)
    );
    assert_eq!(routed_to, edited.queue);
    assert_eq!(
        t.confirmed_effect_digest,
        Some(sha384_hex(edited.queue.as_bytes()))
    );
    let extension = ledger.tree().consistency_receipt(
        &last_valid_sth,
        &execution_sth,
        OPERATOR,
        &audit.trusted_operator_keys,
    )?;
    assert_eq!(approval.entry_signatures.suite, DEFAULT_SUITE);
    assert_eq!(terminal.sth.signatures.suite, DEFAULT_SUITE);
    println!("[PASS] Proof 1: {INTAKE}: human edit bound rendering_hash and authorized_request_digest; prior version SUPERSEDED. Deferred/NotApplicable -> Executed/Confirmed: VALID under a shared hybrid post-quantum-ready [ML-DSA-65, Ed25519] STH");

    let replay = refused(&mut ledger, request(Some(&approval)), &edited)?;
    let stale = refused(&mut ledger, request(Some(&prior)), &original)?;
    let refusals_sth = checkpoint(&ledger)?;
    for (index, verdict, reason, linked) in [
        (
            replay,
            Verdict::Denied,
            "AuthorizationAlreadyConsumed",
            true,
        ),
        (stale, Verdict::Denied, "ConsentEpochMismatch", false),
        (blocked, Verdict::Blocked, "NoAuthorization", false),
    ] {
        let receipt = checked_receipt(&ledger, index, &refusals_sth, &approval, &audit)?;
        let c = capsule(&receipt);
        assert_eq!(
            (c.verdict, c.effect_mode),
            (verdict, EffectMode::NotApplicable)
        );
        assert_eq!(c.refusal_reason.as_deref(), Some(reason));
        assert_eq!(receipt.linked_authorization.is_some(), linked);
    }
    // TierCDraftOnly does not implement the sealed ExecutableTier bound of dispatch_action.
    println!("[PASS] Proof 2: replay and stale consent Denied, pre-authorization Blocked; all three refusal receipts VALID without dispatch. TierCDraftOnly is excluded at compile time");

    // SUPERSEDED describes a signed edge, not a rewrite of the old leaf or its CAS object.
    let superseded = ObjectRef {
        address: a.supersedes.clone().expect("superseded CAS address"),
    };
    let current = ObjectRef {
        address: a.cas_object_ref.clone().expect("edited CAS address"),
    };
    assert_eq!(previous.cas_object_ref.as_ref(), Some(&superseded.address));
    assert_eq!(a.prev_hash, Some(sha384_hex(&to_jcs_bytes(&prior.entry)?)));
    assert_eq!(superseded.address, sha384_hex(&original_bytes));
    assert_eq!(current.address, sha384_hex(&edited_bytes));
    assert_eq!(store.revert_o1(&superseded, SUBJECT)?, original_bytes);
    assert_eq!(store.get_object(&superseded, SUBJECT)?, original_bytes);
    assert_eq!(store.get_object(&current, SUBJECT)?, edited_bytes);
    println!("[PASS] Proof 3: O(1) CAS version lookup restored the exact prior bytes; both sealed versions remain readable");

    live.live_state.as_mut().unwrap().consent_epoch += 1;
    finding(
        &approval,
        &live,
        VerificationStatus::Invalid,
        VerificationCode::ConsentEpochMismatch,
    );
    let erasure = store.shred_subject(
        SUBJECT,
        ORIGIN,
        &new_stream_id()?,
        1,
        None,
        "ConsentWithdrawn",
        &operator[1].public_key().key_id(),
    )?;
    assert_eq!(erasure.subject_id_sha384, sha384_hex(SUBJECT.as_bytes()));
    assert_eq!(
        erasure.destruction_evidence_level,
        DestructionEvidence::SoftwareLog
    );
    ledger.append_entry(LogEntry::Erasure(erasure), &operator)?;
    for object in [&superseded, &current] {
        assert_eq!(
            store.get_object(object, SUBJECT),
            Err(StoreError::SubjectShredded)
        );
        assert_eq!(
            store.revert_o1(object, SUBJECT),
            Err(StoreError::SubjectShredded)
        );
    }
    let audit_sth = checkpoint(&ledger)?;
    verify_history(
        &ledger,
        &[
            &prior.sth,
            &last_valid_sth,
            &execution_sth,
            &refusals_sth,
            &audit_sth,
        ],
        &approval,
        &audit,
    )?;
    println!("[PASS] Proof 4: consent withdrawn; DEK zeroization logged as SoftwareLog with a hashed subject ID. Reads and rollback returned SubjectShredded; rebuilt history and STHs VALID");

    let pinned = PinnedLog::new(ORIGIN, OPERATOR, &audit.trusted_operator_keys);
    let ed_key = SigningKey::generate(SignatureAlg::Ed25519)?;
    let ml_key = Zeroizing::new(ml_dsa_44::try_keygen()?.1);
    let third_key = SigningKey::generate(SignatureAlg::Ed25519)?;
    let (pin_ed, mut ed) = witness("witness-1", WitnessSigner::Ed25519(&ed_key), pinned)?;
    let (pin_ml, mut ml) = witness("witness-2", WitnessSigner::MlDsa44(&ml_key), pinned)?;
    let (pin_third, mut third) = witness("witness-3", WitnessSigner::Ed25519(&third_key), pinned)?;
    let quorum = VerificationPolicy {
        trusted_witness_keys: vec![pin_ed, pin_ml, pin_third],
        witness_threshold: 2,
        require_witness_quorum: true,
        ..audit.clone()
    };
    let ts = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let notes = vec![
        ed.cosign(ts, &audit_sth, None)?,
        ml.cosign(ts, &audit_sth, None)?,
    ];
    let witnessed = ledger
        .receipt(auth_index, audit_sth.clone())?
        .with_witness_cosignatures(notes);
    check_mutations(&witnessed, &quorum)?;
    println!("[PASS] Proof 5: INVALID: TreeSizeMismatch, SuiteCommitmentMismatch, InclusionProofFailed; INDETERMINATE: InsufficientWitnessQuorum");

    let pins = &quorum.trusted_witness_keys;
    let votes = &witnessed.witness_cosignatures;
    assert_eq!(
        (votes[0].sig_type, votes[1].sig_type),
        (WitnessSigType::Ed25519_0x04, WitnessSigType::MlDsa44_0x06)
    );
    verify_witness_quorum(&audit_sth, votes, &pinned, pins)?;
    // Same genuine entries, but the operator publishes a different order after execution.
    let records = ledger.records();
    let (prefix, tail) = records.split_at(records.len() - 2);
    assert!(execution_sth.payload.tree_size <= prefix.len() as u64);
    let mut alternate = MerkleTree::default();
    for record in prefix.iter().chain(tail.iter().rev()) {
        alternate.append(&record.entry)?;
    }
    let other = alternate.sign_sth(ORIGIN, OPERATOR, &operator, &utc(SystemTime::now()))?;
    assert_eq!(other.payload.tree_size, audit_sth.payload.tree_size);
    assert_ne!(
        other.payload.sha256_root_hex,
        audit_sth.payload.sha256_root_hex
    );
    assert!(matches!(
        ed.cosign(ts, &other, None),
        Err(WitnessError::Merkle(MerkleError::ConsistencyProofFailed))
    ));
    assert_eq!(ed.latest().unwrap().payload, audit_sth.payload);
    let fork = ForkProof {
        version: FORK_PROOF_VERSION.into(),
        origin: ORIGIN.into(),
        tree_size: audit_sth.payload.tree_size,
        witness_a: votes[1].clone(),
        witness_b: third.cosign(ts, &other, None)?,
        sth_a: audit_sth,
        sth_b: other,
    };
    let wire = to_jcs_bytes(&fork)?;
    let portable: ForkProof = serde_json::from_slice(&wire)?;
    portable.verify(&pinned, pins)?;
    println!("[PASS] Proof 6: 2-of-3 C2SP Ed25519 0x04 and ML-DSA-44 0x06 CosignedSubtree: VALID. Honest witness refused the fork; portable ForkProof verified");

    let new_keys = suite();
    let recovered = re_genesis(
        &portable,
        &pinned,
        pins,
        NEW_ORIGIN,
        &new_keys,
        &utc(SystemTime::now()),
        MemoryJournal,
    )?;
    let genesis = recovered.receipt(
        0,
        recovered.sign_sth(OPERATOR, &new_keys, &utc(SystemTime::now()))?,
    )?;
    let new_policy = VerificationPolicy {
        trusted_operator_keys: new_keys.each_ref().map(SigningKey::public_key).into(),
        operator_name: Some(OPERATOR.into()),
        ..Default::default()
    };
    valid(&genesis, &new_policy);
    let LogEntry::Recovery(event) = &genesis.entry else {
        panic!("expected sealed recovery event")
    };
    assert_eq!(genesis.sth.payload.tree_size, 1);
    assert_eq!(event.kind, RecoveryKind::ForkDetected);
    assert_eq!((event.seq, event.prev_hash.as_deref()), (1, None));
    assert_eq!(event.origin, NEW_ORIGIN);
    assert_ne!(event.origin, portable.origin);
    assert_eq!(event.new_origin.as_deref(), Some(NEW_ORIGIN));
    assert_eq!(event.reference_digest_sha384, sha384_hex(&wire));

    // Only saved receipts and the old public pins are needed. No dispatch on the new log.
    let link =
        LinkedAuthorizationProof::from_historical_receipt(approval).expect("saved authorization");
    assert_eq!(
        to_jcs_bytes(link.sth_override.as_ref().expect("historical STH"))?,
        to_jcs_bytes(&last_valid_sth)?
    );
    assert!(last_valid_sth.payload.tree_size <= terminal.inclusion.leaf_index);
    let mut historical = terminal
        .with_linked_authorization(link)
        .with_consistency(extension);
    valid(&historical, &audit);
    historical
        .linked_authorization
        .as_mut()
        .unwrap()
        .sth_override = None;
    finding(
        &historical,
        &audit,
        VerificationStatus::Invalid,
        VerificationCode::TreeSizeMismatch,
    );
    println!("[PASS] Proof 7: ForkDetected sealed at a new origin; pre-fork execution VALID via sth_override: Some(last_valid_sth), without redispatch");
    Ok(())
}
