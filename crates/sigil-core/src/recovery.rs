//! Sealed recovery events and fork-triggered re-genesis.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::authority::{
    new_id, new_stream_id, signer_id, LedgerError, LedgerJournal, LocalLedger, LogEntry,
};
use crate::canon::protocol_bytes;
use crate::crypto::SigningKey;
use crate::digest::sha384_hex;
use crate::merkle::parse_ts_utc;
use crate::witness::{ForkProof, PinnedLog, TrustedWitness, WitnessError};

pub const RECOVERY_VERSION: &str = "sigil-recovery-v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RecoveryKind {
    ForkDetected,
    SuiteMigration,
    HostCompromise,
    WitnessCollusion,
    EvidenceUpgrade,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryEvent {
    pub version: String,
    pub event_id: String,
    pub origin: String,
    pub stream_id: String,
    pub seq: u64,
    pub prev_hash: Option<String>,
    pub kind: RecoveryKind,
    pub reference_digest_sha384: String,
    pub new_origin: Option<String>,
    pub ts_utc: String,
    pub actor_key_id: String,
}

#[derive(Debug, Error)]
pub enum RecoveryError {
    #[error("fork proof: {0}")]
    Fork(#[from] WitnessError),
    #[error("new genesis must use an origin distinct from the fork")]
    OriginReused,
    #[error("canonical fork proof: {0}")]
    Canon(#[from] serde_json::Error),
    #[error(transparent)]
    Ledger(#[from] LedgerError),
}

/// Do not extend either fork. Start a fresh journal whose first entry seals the
/// authenticated fork proof's digest. Keep the proof and accepted historical checkpoints
/// separately; this operation does not pick a trusted branch or reissue historical receipts.
/// Before dispatch on the new log, carry live replay state forward or revoke old tokens.
pub fn re_genesis<J: LedgerJournal>(
    fork: &ForkProof,
    previous_log: &PinnedLog<'_>,
    trusted_witnesses: &[TrustedWitness],
    new_origin: &str,
    recovery_keys: &[SigningKey],
    ts_utc: &str,
    fresh_journal: J,
) -> Result<LocalLedger<J>, RecoveryError> {
    fork.verify(previous_log, trusted_witnesses)?;
    if new_origin == previous_log.origin {
        return Err(RecoveryError::OriginReused);
    }
    parse_ts_utc(ts_utc).map_err(LedgerError::Merkle)?;
    let event = RecoveryEvent {
        version: RECOVERY_VERSION.into(),
        event_id: new_id()?,
        origin: new_origin.into(),
        stream_id: new_stream_id()?,
        seq: 1,
        prev_hash: None,
        kind: RecoveryKind::ForkDetected,
        reference_digest_sha384: sha384_hex(&protocol_bytes(fork)?),
        new_origin: Some(new_origin.into()),
        ts_utc: ts_utc.into(),
        actor_key_id: signer_id(recovery_keys).map_err(LedgerError::Crypto)?,
    };
    let mut ledger = LocalLedger::new(new_origin, fresh_journal)?;
    ledger.append_entry(LogEntry::Recovery(event), recovery_keys)?;
    Ok(ledger)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::{
        dispatch_action, DispatchOutcome, DispatchRequest, DispatchResult, MemoryJournal,
        TierBToken,
    };
    use crate::crypto::{SignatureAlg, DOM_RECOVERY};
    use crate::merkle::MerkleTree;
    use crate::receipt::test_support::*;
    use crate::receipt::{LinkedAuthorizationProof, VerificationCode, VerificationStatus};
    use crate::witness::{Witness, WitnessSigner, FORK_PROOF_VERSION};

    #[test]
    fn fork_seals_new_genesis_and_preserves_the_historical_authorization_checkpoint() {
        let old = Keys::new();
        let new = Keys::new();
        let next_origin = "recovered.example/log";
        let mut old_log = LocalLedger::new(ORIGIN, MemoryJournal).unwrap();
        let authorization = old.authorization();
        let historical = old.auth_receipt(&mut old_log, authorization.clone());
        let last_valid_sth = historical.sth.clone();

        let mut branch_b = MerkleTree::default();
        branch_b.append(&historical.entry).unwrap();
        branch_b
            .append(&LogEntry::Authorization(old.authorization()))
            .unwrap();
        let a = old.auth_receipt(&mut old_log, old.authorization()).sth;
        let b = old.head(&branch_b, ORIGIN);
        let old_pins = old.operator_pins();
        let pinned = PinnedLog::new(ORIGIN, OPERATOR, &old_pins);
        let first_key = SigningKey::generate(SignatureAlg::Ed25519).unwrap();
        let second_key = SigningKey::generate(SignatureAlg::Ed25519).unwrap();
        let first = || WitnessSigner::Ed25519(&first_key);
        let second = || WitnessSigner::Ed25519(&second_key);
        let witnesses = [
            first().public_key("first").unwrap(),
            second().public_key("second").unwrap(),
        ];
        let mut first_witness = Witness::bootstrap(first(), "first", pinned).unwrap();
        let witness_a = first_witness.cosign(1, &a, None).unwrap();
        assert!(first_witness.cosign(2, &b, None).is_err());
        let witness_b = Witness::bootstrap(second(), "second", pinned)
            .unwrap()
            .cosign(2, &b, None)
            .unwrap();
        let fork = ForkProof {
            version: FORK_PROOF_VERSION.into(),
            origin: ORIGIN.into(),
            tree_size: 2,
            sth_a: a,
            sth_b: b,
            witness_a,
            witness_b,
        };
        fork.verify(&pinned, &witnesses).unwrap();

        let mut tampered = fork.clone();
        tampered.witness_b.timestamp_unix += 1;
        assert!(matches!(
            re_genesis(
                &tampered,
                &pinned,
                &witnesses,
                next_origin,
                &new.operator,
                NOW,
                MemoryJournal
            ),
            Err(RecoveryError::Fork(_))
        ));
        assert!(matches!(
            re_genesis(
                &fork,
                &pinned,
                &witnesses,
                ORIGIN,
                &new.operator,
                NOW,
                MemoryJournal
            ),
            Err(RecoveryError::OriginReused)
        ));

        let mut recovered = re_genesis(
            &fork,
            &pinned,
            &witnesses,
            next_origin,
            &new.operator,
            NOW,
            MemoryJournal,
        )
        .unwrap();
        assert_eq!(
            old_log.tree().root_hash(),
            hex::decode(&fork.sth_a.payload.sha256_root_hex)
                .unwrap()
                .as_slice()
        );
        assert_eq!(recovered.origin(), next_origin);
        assert_eq!(recovered.tree().tree_size(), 1);
        let genesis = recovered
            .receipt(0, new.head(recovered.tree(), next_origin))
            .unwrap();
        assert_eq!(genesis.entry.domain(), DOM_RECOVERY);
        let LogEntry::Recovery(event) = &genesis.entry else {
            panic!("expected sealed recovery")
        };
        assert_eq!(event.kind, RecoveryKind::ForkDetected);
        assert_eq!(event.seq, 1);
        assert!(event.prev_hash.is_none());
        assert_eq!(event.new_origin.as_deref(), Some(next_origin));
        assert_eq!(
            event.reference_digest_sha384,
            sha384_hex(&protocol_bytes(&fork).unwrap())
        );
        assert_eq!(
            genesis.verify(&new.policy()).status,
            VerificationStatus::Valid
        );

        let mut live_policy = old.live_policy(&authorization);
        live_policy
            .trusted_operator_keys
            .extend(new.operator_pins());
        let result = dispatch_action(
            TierBToken::default(),
            &mut recovered,
            DispatchRequest {
                authorization: Some(&historical),
                policy: &live_policy,
                data_class: authorization.data_class,
                executor_keys: &new.operator,
            },
            &ACTION,
            |_| DispatchOutcome::Executed(None),
        )
        .unwrap();
        let DispatchResult::Dispatched { terminal_index, .. } = result else {
            panic!("expected confirmed authorization")
        };
        let head = new.head(recovered.tree(), next_origin);
        let mut historical_policy = live_policy;
        historical_policy.live_state = None;
        assert_eq!(
            historical.verify(&historical_policy).status,
            VerificationStatus::Valid
        );
        let linked = LinkedAuthorizationProof::from_historical_receipt(historical).unwrap();
        assert_eq!(
            linked.sth_override.as_ref().unwrap().payload,
            last_valid_sth.payload
        );
        let mut execution = recovered
            .receipt(terminal_index, head)
            .unwrap()
            .with_linked_authorization(linked);
        let report = execution.verify(&historical_policy);
        assert_eq!(report.status, VerificationStatus::Valid, "{report:?}");

        let link = execution.linked_authorization.as_mut().unwrap();
        let override_sth = link.sth_override.as_mut().unwrap();
        override_sth.c2sp_operator_sig_line.clear();
        let report = execution.verify(&historical_policy);
        assert_eq!(report.status, VerificationStatus::Invalid);
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.step == 9
                && finding.code == VerificationCode::InvalidOperatorNote));
        execution
            .linked_authorization
            .as_mut()
            .unwrap()
            .sth_override = None;
        assert_eq!(
            execution.verify(&historical_policy).status,
            VerificationStatus::Invalid
        );
    }
}
