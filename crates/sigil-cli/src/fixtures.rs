//! Public, reproducible test vectors. No fixture identity is suitable for a deployed log.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::Path;

use serde::Serialize;
use sigil_core::authority::{
    ActorKind, AuthorityTier, AuthorizationStatement, DataClass, DecisionType, LogEntry,
    SeparationPolicy, AUTHORIZATION_VERSION,
};
use sigil_core::canon::to_jcs_bytes;
use sigil_core::crypto::SigningKey;
use sigil_core::digest::sha384_hex;
use sigil_core::merkle::MerkleTree;
use sigil_core::receipt::{
    ReceiptBundle, VerificationCode, VerificationPolicy, VerificationStatus,
};
use sigil_core::witness::{PinnedLog, Witness, WitnessSigner};

use super::TrustAnchors;

const ORIGIN: &str = "public-fixtures.example/log";
const OPERATOR: &str = "operator.example";
const APPROVER: &str = "reviewer-01";
const TS: &str = "2026-01-01T00:00:00Z";
const WITNESS_TIME: u64 = 1_767_225_600;

fn json_file(value: &impl Serialize) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    if bytes
        .windows(4)
        .any(|word| word.eq_ignore_ascii_case(b"cose"))
    {
        return Err("unexpected wire-format label in public fixture".into());
    }
    Ok(bytes)
}

pub(super) fn generate(dir: &Path) -> Result<(), Box<dyn Error>> {
    let operator = SigningKey::public_fixture_suite(OPERATOR);
    let human = SigningKey::public_fixture_suite(APPROVER);
    let pins = operator.each_ref().map(SigningKey::public_key);
    let log = PinnedLog::new(ORIGIN, OPERATOR, &pins);
    let ed = SigningKey::public_fixture_ed25519("witness-01");
    let reserve = SigningKey::public_fixture_ed25519("witness-03");
    let witnesses = [
        WitnessSigner::Ed25519(&ed),
        WitnessSigner::public_fixture_ml_dsa44("witness-02"),
        WitnessSigner::Ed25519(&reserve),
    ];
    let names = ["witness-01", "witness-02", "witness-03"];
    let anchors = TrustAnchors {
        origin: ORIGIN.into(),
        operator_name: OPERATOR.into(),
        trusted_operator_keys: pins.to_vec(),
        trusted_approver_keys: BTreeMap::from([(
            APPROVER.into(),
            human.each_ref().map(SigningKey::public_key).into(),
        )]),
        trusted_witness_keys: witnesses
            .iter()
            .zip(names)
            .map(|(signer, name)| signer.public_key(name))
            .collect::<Result<_, _>>()?,
    };
    let mut files = vec![("trust_anchors.json", json_file(&anchors)?)];
    let policy = VerificationPolicy {
        require_witness_quorum: true,
        ..anchors.into()
    };

    let request = sha384_hex(&to_jcs_bytes(&["route", "queue-01"])?);
    let first = AuthorizationStatement {
        version: AUTHORIZATION_VERSION.into(),
        statement_id: "44a16bb1-14ce-46b6-89cf-6fb72775f5d1".into(),
        origin: ORIGIN.into(),
        stream_id: sha384_hex(b"public fixture stream")[..32].into(),
        seq: 1,
        prev_hash: None,
        ts_utc: TS.into(),
        proposal_id: "intake-41".into(),
        proposal_body_sha384: request.clone(),
        decision_type: DecisionType::AcceptAndSupersede,
        rendering_hash: sha384_hex(b"Route intake to queue 01"),
        authorized_request_digest: request,
        cas_object_ref: None,
        supersedes: None,
        authorization_id: "ae5d7c31-25f9-4a28-86b7-9e420bdcb4aa".into(),
        nonce: sha384_hex(b"public fixture nonce 1")[..32].into(),
        initiator_kind: ActorKind::Agent,
        initiator_id: "intake-agent".into(),
        approver_kind: ActorKind::Human,
        approver_id: APPROVER.into(),
        separation_policy: SeparationPolicy::DualControlRequired,
        consent_epoch: 1,
        kill_switch_epoch: 1,
        authority_epoch: 1,
        data_class: DataClass::Public,
        authority_tier: AuthorityTier::B,
        expiry_utc: "2026-01-02T00:00:00Z".into(),
        actor_key_id: human[1].public_key().key_id(),
    };
    let prior = LogEntry::Authorization(first.clone());
    let mut tree = MerkleTree::default();
    tree.append(&prior)?;
    let previous = tree.sign_sth(ORIGIN, OPERATOR, &operator, TS)?;
    let entry = LogEntry::Authorization(AuthorizationStatement {
        statement_id: "b9c470bc-de60-41a8-9e02-07b45d779612".into(),
        authorization_id: "330bd28a-c4ec-40ab-9d0a-073f5a1bed64".into(),
        seq: 2,
        prev_hash: Some(sha384_hex(&to_jcs_bytes(&prior)?)),
        proposal_id: "intake-42".into(),
        decision_type: DecisionType::EditAndApprove,
        rendering_hash: sha384_hex(b"Route intake to queue 02"),
        authorized_request_digest: sha384_hex(&to_jcs_bytes(&["route", "queue-02"])?),
        supersedes: Some(first.statement_id.clone()),
        nonce: sha384_hex(b"public fixture nonce 2")[..32].into(),
        ..first
    });
    let index = tree.append(&entry)?;
    let head = tree.sign_sth(ORIGIN, OPERATOR, &operator, TS)?;
    let signatures = entry.sign(&human)?;
    let inclusion = tree.inclusion_receipt(index, head.payload.tree_size)?;
    let consistency = tree.consistency_receipt(&previous, &head, OPERATOR, &pins)?;
    let mut notes = Vec::new();
    for (signer, name) in witnesses.into_iter().zip(names).take(2) {
        notes.push(Witness::bootstrap(signer, name, log)?.cosign(WITNESS_TIME, &head, None)?);
    }
    let valid = ReceiptBundle::new(head, inclusion, entry, signatures)
        .with_consistency(consistency)
        .with_witness_cosignatures(notes);

    use VerificationCode::{
        InclusionProofFailed, InsufficientWitnessQuorum, SuiteCommitmentMismatch, TreeSizeMismatch,
    };
    use VerificationStatus::{Indeterminate, Invalid, Valid};
    for (name, status, expected) in [
        ("valid_bundle.json", Valid, None),
        ("tampered_sth_size.json", Invalid, Some(TreeSizeMismatch)),
        (
            "tampered_suite_downgrade.json",
            Invalid,
            Some(SuiteCommitmentMismatch),
        ),
        (
            "tampered_statement_byte.json",
            Invalid,
            Some(InclusionProofFailed),
        ),
        (
            "missing_witness_quorum.json",
            Indeterminate,
            Some(InsufficientWitnessQuorum),
        ),
    ] {
        let mut sample = valid.clone();
        match expected {
            None => {}
            Some(TreeSizeMismatch) => sample.inclusion.tree_size += 1,
            Some(SuiteCommitmentMismatch) => {
                sample.entry_signatures.suite.remove(0);
                sample.entry_signatures.envelopes.remove(0);
            }
            Some(InclusionProofFailed) => {
                let LogEntry::Authorization(a) = &mut sample.entry else {
                    unreachable!()
                };
                a.proposal_id.replace_range(7..8, "3"); // intake-42 -> intake-32: one ASCII byte.
            }
            Some(InsufficientWitnessQuorum) => sample.witness_cosignatures.truncate(1),
            _ => unreachable!(),
        }
        let report = sample.verify(&policy);
        if report.status != status
            || expected.is_some_and(|code| !report.findings.iter().any(|f| f.code == code))
        {
            return Err(format!("unexpected verifier result for {name}: {report:?}").into());
        }
        files.push((name, json_file(&sample)?));
    }
    fs::create_dir_all(dir)?;
    for (name, bytes) in files {
        fs::write(dir.join(name), bytes)?;
    }
    Ok(())
}
