//! In-memory encrypted CAS. An address commits to plaintext, not to ownership:
//! each subject has an independent key and index, even for identical content.

use std::collections::{hash_map::Entry, HashMap};
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::XChaCha20Poly1305;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use zeroize::{Zeroize, Zeroizing};

use crate::digest::{sha384, sha384_hex};

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectRef {
    /// Lowercase hexadecimal SHA-384 of the plaintext.
    pub address: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DestructionEvidence {
    SoftwareLog,
    OsKeystore,
    HardwareAttested,
}

/// Unsigned erasure statement for the caller to seal into the audit log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErasureTransition {
    pub version: String,
    pub statement_id: String,
    pub origin: String,
    pub stream_id: String,
    pub seq: u64,
    pub prev_hash: Option<String>,
    pub subject_id_sha384: String,
    pub destroyed_dek_id: String,
    pub destruction_evidence_level: DestructionEvidence,
    pub ts_utc: String,
    pub reason_code: String,
    pub actor_key_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    #[error("subject or object not found")]
    NotFound,
    #[error("subject is permanently tombstoned")]
    SubjectShredded,
    #[error("operating system randomness unavailable")]
    EntropyUnavailable,
    #[error("object encryption failed")]
    EncryptionFailed,
    #[error("object authentication failed")]
    AuthenticationFailed,
    #[error("plaintext does not match its content address")]
    HashMismatch,
    #[error("erasure sequence must be a positive I-JSON safe integer")]
    InvalidSequence,
    #[error("clock outside supported UTC timestamp range")]
    ClockOutOfRange,
}

struct EncryptedObject {
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}

struct Subject {
    // None is a permanent tombstone. Boxing keeps live key bytes in place on rehash.
    dek: Option<Box<Zeroizing<[u8; 32]>>>,
    objects: HashMap<ObjectRef, EncryptedObject>,
}

impl Subject {
    fn cipher(&self) -> Result<XChaCha20Poly1305, StoreError> {
        let dek = self.dek.as_ref().ok_or(StoreError::SubjectShredded)?;
        let key: &[u8; 32] = dek;
        Ok(XChaCha20Poly1305::new(key.into()))
    }
}

/// All state, including erasure tombstones, lasts for the lifetime of this store.
#[derive(Default)]
pub struct Store {
    subjects: HashMap<[u8; 48], Subject>,
}

impl Store {
    pub fn new() -> Self {
        Self::default()
    }

    /// Identical puts reuse an envelope only within the same live subject.
    pub fn put_object(&mut self, bytes: &[u8], subject_id: &str) -> Result<ObjectRef, StoreError> {
        let subject_hash = sha384(subject_id.as_bytes());
        let subject = match self.subjects.entry(subject_hash) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let mut dek = Box::new(Zeroizing::new([0u8; 32]));
                random_bytes(&mut dek[..])?;
                entry.insert(Subject {
                    dek: Some(dek),
                    objects: HashMap::new(),
                })
            }
        };
        let cipher = subject.cipher()?; // Check the tombstone even for a duplicate put.
        let obj_ref = ObjectRef {
            address: sha384_hex(bytes),
        };
        if let Entry::Vacant(entry) = subject.objects.entry(obj_ref.clone()) {
            let mut nonce = [0u8; 24];
            random_bytes(&mut nonce)?;
            let ciphertext = cipher
                .encrypt(
                    (&nonce).into(),
                    Payload {
                        msg: bytes,
                        aad: &subject_hash,
                    },
                )
                .map_err(|_| StoreError::EncryptionFailed)?;
            entry.insert(EncryptedObject { nonce, ciphertext });
        }
        Ok(obj_ref)
    }

    /// Verify the envelope and the content address before returning plaintext.
    pub fn get_object(&self, obj_ref: &ObjectRef, subject_id: &str) -> Result<Vec<u8>, StoreError> {
        let subject_hash = sha384(subject_id.as_bytes());
        let subject = self
            .subjects
            .get(&subject_hash)
            .ok_or(StoreError::NotFound)?;
        let cipher = subject.cipher()?;
        let object = subject.objects.get(obj_ref).ok_or(StoreError::NotFound)?;
        let mut bytes = cipher
            .decrypt(
                (&object.nonce).into(),
                Payload {
                    msg: &object.ciphertext,
                    aad: &subject_hash,
                },
            )
            .map_err(|_| StoreError::AuthenticationFailed)?;
        if sha384_hex(&bytes) != obj_ref.address {
            bytes.zeroize();
            return Err(StoreError::HashMismatch);
        }
        Ok(bytes)
    }

    /// Expected O(1) lookup in the number of generations. Decrypting and hashing
    /// are linear in the selected object's size. No generation is made obsolete.
    pub fn revert_o1(&self, obj_ref: &ObjectRef, subject_id: &str) -> Result<Vec<u8>, StoreError> {
        self.get_object(obj_ref, subject_id)
    }

    /// Wipe an existing DEK without changing ciphertext history.
    /// Audit metadata is copied verbatim and must not contain identifying data.
    #[allow(clippy::too_many_arguments)]
    pub fn shred_subject(
        &mut self,
        subject_id: &str,
        origin: &str,
        stream_id: &str,
        seq: u64,
        prev_hash: Option<String>,
        reason_code: &str,
        actor_key_id: &str,
    ) -> Result<ErasureTransition, StoreError> {
        let subject_hash = sha384(subject_id.as_bytes());
        let subject = self
            .subjects
            .get_mut(&subject_hash)
            .ok_or(StoreError::NotFound)?;
        let dek = subject.dek.as_mut().ok_or(StoreError::SubjectShredded)?;
        if !(1..=crate::canon::MAX_SAFE_INTEGER).contains(&seq) {
            return Err(StoreError::InvalidSequence);
        }

        // Finish fallible receipt preparation before the irreversible key wipe.
        let mut id = [0u8; 16];
        random_bytes(&mut id)?;
        let statement = ErasureTransition {
            version: "sigil-erasure-v1".to_owned(),
            statement_id: uuid::Builder::from_random_bytes(id).into_uuid().to_string(),
            origin: origin.to_owned(),
            stream_id: stream_id.to_owned(),
            seq,
            prev_hash,
            subject_id_sha384: hex::encode(subject_hash),
            destroyed_dek_id: sha384_hex(&dek[..]),
            destruction_evidence_level: DestructionEvidence::SoftwareLog,
            ts_utc: utc_timestamp(SystemTime::now())?,
            reason_code: reason_code.to_owned(),
            actor_key_id: actor_key_id.to_owned(),
        };
        dek.zeroize();
        subject.dek = None;
        Ok(statement)
    }
}

fn random_bytes(out: &mut [u8]) -> Result<(), StoreError> {
    OsRng
        .try_fill_bytes(out)
        .map_err(|_| StoreError::EntropyUnavailable)
}

pub(crate) fn utc_timestamp(time: SystemTime) -> Result<String, StoreError> {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .ok_or(StoreError::ClockOutOfRange)?;
    OffsetDateTime::from_unix_timestamp(seconds)
        .map_err(|_| StoreError::ClockOutOfRange)?
        .format(&Rfc3339)
        .map_err(|_| StoreError::ClockOutOfRange)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn shred(store: &mut Store, subject: &str) -> Result<ErasureTransition, StoreError> {
        store.shred_subject(subject, "origin", "stream", 1, None, "withdrawn", "actor")
    }

    fn dek_id(subject: &Subject) -> String {
        sha384_hex(&subject.dek.as_ref().unwrap()[..])
    }

    #[test]
    fn address_is_plaintext_sha384_but_ownership_is_subject_scoped() {
        let mut store = Store::new();
        let first = store.put_object(b"abc", "first").unwrap();
        assert_eq!(
            first.address,
            concat!(
                "cb00753f45a35e8bb5a03d699ac65007",
                "272c32ab0eded1631a8b605a43ff5bed",
                "8086072ba1e7cc2358baeca134c825a7"
            )
        );
        store.put_object(b"", "second").unwrap();
        assert_eq!(
            store.get_object(&first, "second"),
            Err(StoreError::NotFound)
        );
        assert_eq!(
            store.get_object(&first, &sha384_hex(b"first")),
            Err(StoreError::NotFound)
        );

        let second = store.put_object(b"abc", "second").unwrap();
        assert_eq!(first, second);
        for subject in ["first", "second"] {
            assert_eq!(store.get_object(&first, subject), Ok(b"abc".to_vec()));
        }
        let (first_hash, second_hash) = (sha384(b"first"), sha384(b"second"));
        let a = &store.subjects[&first_hash];
        let b = &store.subjects[&second_hash];
        assert_ne!(dek_id(a), dek_id(b));
        assert_ne!(a.objects[&first].nonce, b.objects[&second].nonce);
        assert_ne!(a.objects[&first].ciphertext, b.objects[&second].ciphertext);

        let misplaced = store.subjects.remove(&first_hash).unwrap();
        store.subjects.insert(second_hash, misplaced);
        assert_eq!(
            store.get_object(&second, "second"),
            Err(StoreError::AuthenticationFailed)
        );
    }

    #[test]
    fn random_keys_and_nonces_are_not_derived_from_subject_or_content() {
        let hash = sha384(b"subject");
        let mut store = Store::new();
        let mut independent = Store::new();
        let a = store.put_object(b"", "subject").unwrap();
        let nonce = store.subjects[&hash].objects[&a].nonce;
        let key_id = dek_id(&store.subjects[&hash]);
        let b = store.put_object(b"next", "subject").unwrap();
        assert_ne!(nonce, store.subjects[&hash].objects[&b].nonce);
        assert_eq!(a, store.put_object(b"", "subject").unwrap());
        assert_eq!(nonce, store.subjects[&hash].objects[&a].nonce);
        assert_eq!(key_id, dek_id(&store.subjects[&hash]));
        assert_eq!(store.get_object(&a, "subject"), Ok(Vec::new()));
        assert_eq!(store.subjects[&hash].objects.len(), 2);

        assert_eq!(a, independent.put_object(b"", "subject").unwrap());
        assert_ne!(key_id, dek_id(&independent.subjects[&hash]));
        assert_ne!(nonce, independent.subjects[&hash].objects[&a].nonce);
    }

    #[test]
    fn nonce_and_ciphertext_tampering_fail_authentication() {
        let mut store = Store::new();
        let a = store.put_object(b"before", "subject").unwrap();
        let b = store.put_object(b"after", "subject").unwrap();
        let subject = store.subjects.get_mut(&sha384(b"subject")).unwrap();
        let objects = &mut subject.objects;
        objects.get_mut(&a).unwrap().nonce[0] ^= 1;
        objects.get_mut(&b).unwrap().ciphertext[0] ^= 1;
        let error = StoreError::AuthenticationFailed;
        for obj_ref in [&a, &b] {
            assert_eq!(store.get_object(obj_ref, "subject"), Err(error));
            assert_eq!(store.revert_o1(obj_ref, "subject"), Err(error));
        }
    }

    #[test]
    fn authenticated_substitution_is_rejected_by_the_plaintext_self_hash() {
        let mut store = Store::new();
        let a = store.put_object(b"before", "subject").unwrap();
        let b = store.put_object(b"after", "subject").unwrap();
        let subject = store.subjects.get_mut(&sha384(b"subject")).unwrap();
        let authentic = subject.objects.remove(&b).unwrap();
        subject.objects.insert(a.clone(), authentic);
        assert_eq!(
            store.get_object(&a, "subject"),
            Err(StoreError::HashMismatch)
        );
        assert_eq!(
            store.revert_o1(&a, "subject"),
            Err(StoreError::HashMismatch)
        );
    }

    #[test]
    fn reverting_to_v1_returns_exact_bytes_and_leaves_v2_readable() {
        let mut store = Store::new();
        let (original, edited) = (b"v1\0\xff", b"v2\0\xfe");
        let v1 = store.put_object(original, "subject").unwrap();
        let v2 = store.put_object(edited, "subject").unwrap();
        assert_eq!(store.revert_o1(&v1, "subject"), Ok(original.to_vec()));
        assert_eq!(store.get_object(&v2, "subject"), Ok(edited.to_vec()));
    }

    #[test]
    fn indexed_revert_reads_every_generation_out_of_order_without_mutation() {
        let mut store = Store::new();
        let generations: Vec<_> = (0..128u32)
            .map(|n| store.put_object(&n.to_be_bytes(), "subject").unwrap())
            .collect();
        for step in 0..generations.len() {
            let index = step * 37 % generations.len();
            assert_eq!(
                store.revert_o1(&generations[index], "subject"),
                Ok((index as u32).to_be_bytes().to_vec())
            );
        }
        assert_eq!(
            store.subjects[&sha384(b"subject")].objects.len(),
            generations.len()
        );
    }

    #[test]
    fn erasure_statement_contains_the_key_fingerprint_and_no_raw_subject_id() {
        let mut store = Store::new();
        let raw = "private subject value";
        store.put_object(b"content", raw).unwrap();
        let subject_hash = sha384(raw.as_bytes());
        assert_eq!(store.subjects.len(), 1);
        let destroyed = dek_id(&store.subjects[&subject_hash]);
        let previous = sha384_hex(b"previous");
        let statement = store
            .shred_subject(
                raw,
                "origin",
                "stream",
                2,
                Some(previous.clone()),
                "withdrawn",
                "actor",
            )
            .unwrap();
        assert!(!serde_json::to_string(&statement).unwrap().contains(raw));
        assert_eq!(
            serde_json::to_value(&statement).unwrap(),
            serde_json::json!({
                "version": "sigil-erasure-v1",
                "statement_id": statement.statement_id,
                "origin": "origin",
                "stream_id": "stream",
                "seq": 2,
                "prev_hash": previous,
                "subject_id_sha384": sha384_hex(raw.as_bytes()),
                "destroyed_dek_id": destroyed,
                "destruction_evidence_level": "SoftwareLog",
                "ts_utc": statement.ts_utc,
                "reason_code": "withdrawn",
                "actor_key_id": "actor",
            })
        );
        let id = uuid::Uuid::parse_str(&statement.statement_id).unwrap();
        assert_eq!(id.get_version(), Some(uuid::Version::Random));
        assert_eq!(id.get_variant(), uuid::Variant::RFC4122);
        assert!(statement.ts_utc.ends_with('Z'));
        assert!(DestructionEvidence::SoftwareLog < DestructionEvidence::OsKeystore);
        assert!(DestructionEvidence::OsKeystore < DestructionEvidence::HardwareAttested);
    }

    #[test]
    fn wire_types_reject_an_extra_subject_id_field() {
        let mut store = Store::new();
        let obj_ref = store.put_object(b"content", "subject").unwrap();
        let statement = shred(&mut store, "subject").unwrap();
        let mut object = serde_json::to_value(obj_ref).unwrap();
        let mut erasure = serde_json::to_value(statement).unwrap();
        object["subject_id"] = "subject".into();
        erasure["subject_id"] = "subject".into();
        assert!(serde_json::from_value::<ObjectRef>(object).is_err());
        assert!(serde_json::from_value::<ErasureTransition>(erasure).is_err());
    }

    #[test]
    fn tombstone_blocks_every_generation_and_recreation_but_not_other_subjects() {
        let mut store = Store::new();
        let hash = sha384(b"subject");
        let a = store.put_object(b"before", "subject").unwrap();
        let b = store.put_object(b"after", "subject").unwrap();
        store.put_object(b"before", "other").unwrap();
        let ciphertext = store.subjects[&hash].objects[&a].ciphertext.clone();

        shred(&mut store, "subject").unwrap();
        let shredded = StoreError::SubjectShredded;
        for obj_ref in [&a, &b] {
            assert_eq!(store.get_object(obj_ref, "subject"), Err(shredded));
            assert_eq!(store.revert_o1(obj_ref, "subject"), Err(shredded));
        }
        assert_eq!(store.put_object(b"before", "subject"), Err(shredded));
        assert_eq!(store.put_object(b"new", "subject"), Err(shredded));
        assert_eq!(shred(&mut store, "subject"), Err(shredded));
        assert!(store.subjects[&hash].dek.is_none());
        assert_eq!(store.subjects[&hash].objects.len(), 2);
        assert_eq!(store.subjects[&hash].objects[&a].ciphertext, ciphertext);
        assert_eq!(store.get_object(&a, "other"), Ok(b"before".to_vec()));
    }

    #[test]
    fn shredding_an_unknown_subject_has_no_side_effects() {
        let mut store = Store::new();
        assert_eq!(shred(&mut store, "subject"), Err(StoreError::NotFound));
        assert!(store.subjects.is_empty());
        let obj_ref = store.put_object(b"new", "subject").unwrap();
        assert_eq!(store.get_object(&obj_ref, "subject"), Ok(b"new".to_vec()));
    }

    #[test]
    fn invalid_sequence_is_rejected_before_destroying_a_live_key() {
        let mut store = Store::new();
        let obj_ref = store.put_object(b"content", "subject").unwrap();
        for seq in [0, 1 << 53, u64::MAX] {
            assert_eq!(
                store.shred_subject(
                    "subject",
                    "origin",
                    "stream",
                    seq,
                    None,
                    "withdrawn",
                    "actor"
                ),
                Err(StoreError::InvalidSequence)
            );
        }
        assert_eq!(
            store.get_object(&obj_ref, "subject"),
            Ok(b"content".to_vec())
        );
    }

    #[test]
    fn utc_timestamp_uses_whole_seconds_through_year_9999() {
        let last = UNIX_EPOCH + Duration::from_secs(253_402_300_799);
        assert_eq!(
            utc_timestamp(last + Duration::from_millis(999)).unwrap(),
            "9999-12-31T23:59:59Z"
        );
        assert_eq!(
            utc_timestamp(last + Duration::from_secs(1)),
            Err(StoreError::ClockOutOfRange)
        );
    }
}
