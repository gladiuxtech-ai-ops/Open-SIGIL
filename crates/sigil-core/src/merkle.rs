//! Append-only RFC 9162 trees and operator-authenticated SIGIL receipts.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::crypto::{
    decode_note_frame, note_line, parse_note_line, sign_bundle, valid_note_name, verify_bundle,
    CryptoError, PublicKey, SignatureAlg, SignatureBundle, SigningKey, DOM_STH,
};
use crate::digest::{empty_root, leaf_hash, node_hash, roll_state};

pub(crate) const STH_VERSION: &str = "sigil-sth-v1";
pub(crate) const INCLUSION_VERSION: &str = "sigil-inclusion-v1";
pub(crate) const CONSISTENCY_VERSION: &str = "sigil-consistency-v1";
const ED25519_NOTE: u8 = 0x01;

pub(crate) type Hash = [u8; 32];

#[derive(Debug, Error)]
pub enum MerkleError {
    #[error("canonical entry: {0}")]
    Canon(#[from] serde_json::Error),
    #[error("STH signature: {0}")]
    Crypto(#[from] CryptoError),
    #[error("unsupported Merkle protocol version")]
    UnsupportedVersion,
    #[error("invalid STH root or empty-tree commitment")]
    InvalidRoot,
    #[error("invalid checkpoint origin or body")]
    SthBodyMismatch,
    #[error("ts_utc must be an RFC 3339 timestamp in UTC")]
    InvalidTimestamp,
    #[error("STH actor is not the Ed25519 envelope signer")]
    ActorKeyMismatch,
    #[error("invalid tree size or leaf index")]
    TreeSizeMismatch,
    #[error("invalid inclusion proof")]
    InclusionProofFailed,
    #[error("inconsistent heads or invalid consistency proof")]
    ConsistencyProofFailed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SthPayload {
    pub version: String,
    pub origin: String,
    pub tree_size: u64,
    pub sha256_root_hex: String,
    pub sha384_state_root_hex: String,
    pub c2sp_checkpoint_body: String,
    pub ts_utc: String,
    pub actor_key_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTreeHead {
    pub payload: SthPayload,
    pub signatures: SignatureBundle,
    pub c2sp_operator_sig_line: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InclusionReceipt {
    pub version: String,
    pub leaf_index: u64,
    pub tree_size: u64,
    pub audit_path_hex: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsistencyReceipt {
    pub version: String,
    pub first_sth: SignedTreeHead,
    pub second_sth: SignedTreeHead,
    pub proof_hashes_hex: Vec<String>,
}

fn lower_hash<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != 2 * N || s.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let mut hash = [0; N];
    hex::decode_to_slice(s, &mut hash).ok()?;
    Some(hash)
}

fn checkpoint_body(origin: &str, size: u64, root: &Hash) -> Result<String, MerkleError> {
    if !valid_note_name(origin) {
        return Err(MerkleError::SthBodyMismatch);
    }
    Ok(format!("{origin}\n{size}\n{}\n", STANDARD.encode(root)))
}

pub(crate) fn parse_ts_utc(ts_utc: &str) -> Result<impl Ord + '_, MerkleError> {
    // Require an explicit UTC designator; RFC 3339 gives -00:00 a distinct meaning.
    let local = ts_utc
        .strip_suffix(['Z', 'z'])
        .or_else(|| ts_utc.strip_suffix("+00:00"))
        .ok_or(MerkleError::InvalidTimestamp)?;
    if !matches!(local.as_bytes().get(10), Some(b'T' | b't')) {
        return Err(MerkleError::InvalidTimestamp);
    }
    let date = OffsetDateTime::parse(ts_utc, &Rfc3339)
        .map_err(|_| MerkleError::InvalidTimestamp)?
        .date();
    // UTC clock fields have fixed width. Compare the validated source digits so an expiry
    // cannot alias a leap second or a fraction finer than the parser's nanosecond resolution.
    let (whole, fraction) = local.split_once('.').unwrap_or((local, ""));
    Ok((date, &whole[11..], fraction.trim_end_matches('0')))
}

/// Complete subtrees only: `levels[h][i]` covers `2^h` leaves starting at `i * 2^h`.
#[derive(Debug)]
pub struct MerkleTree {
    levels: Vec<Vec<Hash>>,
    state: [u8; 48],
}

impl Default for MerkleTree {
    fn default() -> Self {
        Self {
            levels: Vec::new(),
            state: [0; 48],
        }
    }
}

impl MerkleTree {
    pub fn tree_size(&self) -> u64 {
        self.levels.first().map_or(0, |leaves| leaves.len() as u64)
    }

    pub fn root_hash(&self) -> [u8; 32] {
        self.subtree_root(0, self.tree_size())
    }

    pub fn state_root(&self) -> [u8; 48] {
        self.state
    }

    /// Append the canonical entry once to both commitments; return its zero-based index.
    pub fn append<T: Serialize>(&mut self, entry: &T) -> Result<u64, MerkleError> {
        Ok(self.append_bytes(&crate::canon::protocol_bytes(entry)?))
    }

    pub(crate) fn append_bytes(&mut self, bytes: &[u8]) -> u64 {
        let index = self.tree_size();
        let mut hash = leaf_hash(bytes);
        for height in 0.. {
            if height == self.levels.len() {
                self.levels.push(Vec::new());
            }
            let nodes = &mut self.levels[height];
            nodes.push(hash);
            if nodes.len() & 1 == 1 {
                break;
            }
            hash = node_hash(&nodes[nodes.len() - 2], &hash);
        }
        self.state = roll_state(&self.state, bytes);
        index
    }

    // All callers supply an aligned range within the stored prefix. Only the
    // ragged right edge ever requires hashing; complete subtrees are lookups.
    fn subtree_root(&self, start: u64, size: u64) -> Hash {
        if size == 0 {
            return empty_root();
        }
        if size.is_power_of_two() {
            return self.levels[size.trailing_zeros() as usize][(start / size) as usize];
        }
        let left = 1 << (size - 1).ilog2();
        node_hash(
            &self.subtree_root(start, left),
            &self.subtree_root(start + left, size - left),
        )
    }

    fn path_to(&self, index: u64, mut size: u64, width: u64, include_seed: bool) -> Vec<String> {
        let mut start = 0;
        let mut path = Vec::new();
        while size > width {
            let left = 1 << (size - 1).ilog2();
            let sibling = if index < start + left {
                let sibling = self.subtree_root(start + left, size - left);
                size = left;
                sibling
            } else {
                let sibling = self.subtree_root(start, left);
                start += left;
                size -= left;
                sibling
            };
            path.push(hex::encode(sibling));
        }
        if include_seed {
            path.push(hex::encode(self.subtree_root(start, width)));
        }
        path.reverse();
        path
    }

    pub fn inclusion_receipt(
        &self,
        leaf_index: u64,
        tree_size: u64,
    ) -> Result<InclusionReceipt, MerkleError> {
        if leaf_index >= tree_size || tree_size > self.tree_size() {
            return Err(MerkleError::TreeSizeMismatch);
        }
        Ok(InclusionReceipt {
            version: INCLUSION_VERSION.into(),
            leaf_index,
            tree_size,
            audit_path_hex: self.path_to(leaf_index, tree_size, 1, false),
        })
    }

    fn consistency_path(&self, first: u64, second: u64) -> Vec<String> {
        if first == 0 || first == second {
            return Vec::new();
        }
        // RFC 9162 SUBPROOF bottoms out at the rightmost perfect subtree of
        // the old prefix. Its hash is already known iff it is the whole prefix.
        let width = 1 << first.trailing_zeros();
        self.path_to(first - 1, second, width, width != first)
    }

    /// Issue a proof only for authenticated SHA-256 roots in this tree's history.
    pub fn consistency_receipt(
        &self,
        first_sth: &SignedTreeHead,
        second_sth: &SignedTreeHead,
        operator_name: &str,
        operator_keys: &[PublicKey],
    ) -> Result<ConsistencyReceipt, MerkleError> {
        let (old, new) = verified_roots(first_sth, second_sth, operator_name, operator_keys)?;
        let first = first_sth.payload.tree_size;
        let second = second_sth.payload.tree_size;
        if second > self.tree_size() {
            return Err(MerkleError::TreeSizeMismatch);
        }
        if old != self.subtree_root(0, first) || new != self.subtree_root(0, second) {
            return Err(MerkleError::ConsistencyProofFailed);
        }
        Ok(ConsistencyReceipt {
            version: CONSISTENCY_VERSION.into(),
            first_sth: first_sth.clone(),
            second_sth: second_sth.clone(),
            proof_hashes_hex: self.consistency_path(first, second),
        })
    }

    /// Sign a checkpoint with the default suite, optionally with its third SLH-DSA leg.
    pub fn sign_sth(
        &self,
        origin: &str,
        operator_name: &str,
        operator_keys: &[SigningKey],
        ts_utc: &str,
    ) -> Result<SignedTreeHead, MerkleError> {
        parse_ts_utc(ts_utc)?;
        let ed = match operator_keys {
            [_, ed, ..] if ed.alg() == SignatureAlg::Ed25519 => ed,
            _ => return Err(CryptoError::SuiteCommitmentMismatch.into()),
        };
        let public = ed.public_key();
        let tree_size = self.tree_size();
        let root = self.root_hash();
        let payload = SthPayload {
            version: STH_VERSION.into(),
            origin: origin.into(),
            tree_size,
            sha256_root_hex: hex::encode(root),
            sha384_state_root_hex: hex::encode(self.state),
            c2sp_checkpoint_body: checkpoint_body(origin, tree_size, &root)?,
            ts_utc: ts_utc.into(),
            actor_key_id: public.key_id(),
        };
        let signatures = sign_bundle(DOM_STH, &payload, operator_keys)?;
        let signature = ed.sign_raw(payload.c2sp_checkpoint_body.as_bytes())?;
        let c2sp_operator_sig_line =
            note_line(operator_name, ED25519_NOTE, &public.bytes, &signature)?;
        Ok(SignedTreeHead {
            payload,
            signatures,
            c2sp_operator_sig_line,
        })
    }
}

impl SthPayload {
    pub(crate) fn checkpoint_root(&self) -> Result<Hash, MerkleError> {
        if self.version != STH_VERSION {
            return Err(MerkleError::UnsupportedVersion);
        }
        parse_ts_utc(&self.ts_utc)?;
        let root = lower_hash(&self.sha256_root_hex).ok_or(MerkleError::InvalidRoot)?;
        let state =
            lower_hash::<48>(&self.sha384_state_root_hex).ok_or(MerkleError::InvalidRoot)?;
        if checkpoint_body(&self.origin, self.tree_size, &root)? != self.c2sp_checkpoint_body {
            return Err(MerkleError::SthBodyMismatch);
        }
        if self.tree_size == 0 && (root != empty_root() || state != [0; 48]) {
            return Err(MerkleError::InvalidRoot);
        }
        Ok(root)
    }
}

impl SignedTreeHead {
    /// The note signer name and operator trust anchors come from verifier policy, not the wire.
    /// A policy selecting one particular log must also pin `payload.origin`.
    pub fn verify(
        &self,
        operator_name: &str,
        operator_keys: &[PublicKey],
    ) -> Result<(), MerkleError> {
        self.verified_root(operator_name, operator_keys).map(|_| ())
    }

    fn verified_root(
        &self,
        operator_name: &str,
        operator_keys: &[PublicKey],
    ) -> Result<Hash, MerkleError> {
        let root = self.payload.checkpoint_root()?;
        self.verify_signatures(operator_name, operator_keys)?;
        Ok(root)
    }

    fn verify_signatures(
        &self,
        operator_name: &str,
        operator_keys: &[PublicKey],
    ) -> Result<(), MerkleError> {
        // Missing trust in one leg does not excuse a malformed or invalid operator note.
        let unresolved =
            match verify_bundle(DOM_STH, &self.payload, &self.signatures, operator_keys) {
                Ok(()) => None,
                Err(e @ (CryptoError::UnknownKey | CryptoError::AlgorithmUnavailable)) => Some(e),
                Err(e) => return Err(e.into()),
            };
        match self.verify_operator_note(operator_name, operator_keys) {
            Ok(()) => unresolved.map_or(Ok(()), |e| Err(e.into())),
            Err(MerkleError::Crypto(CryptoError::UnknownKey)) => {
                Err(unresolved.unwrap_or(CryptoError::UnknownKey).into())
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) fn verify_operator_note(
        &self,
        operator_name: &str,
        operator_keys: &[PublicKey],
    ) -> Result<(), MerkleError> {
        let p = &self.payload;
        let envelope = self
            .signatures
            .envelopes
            .iter()
            .find(|e| e.header.alg == SignatureAlg::Ed25519)
            .ok_or(MerkleError::ActorKeyMismatch)?;
        if p.actor_key_id != envelope.header.key_id {
            return Err(MerkleError::ActorKeyMismatch);
        }
        let mut candidates = operator_keys
            .iter()
            .filter(|k| k.alg == SignatureAlg::Ed25519 && k.key_id() == p.actor_key_id);
        let Some(ed) = candidates.next() else {
            let _ = decode_note_frame(operator_name, 64, &self.c2sp_operator_sig_line)?;
            return Err(CryptoError::UnknownKey.into());
        };
        if candidates.any(|other| other != ed) {
            return Err(CryptoError::InvalidKey.into());
        }
        let raw = parse_note_line(
            operator_name,
            ED25519_NOTE,
            &ed.bytes,
            &self.c2sp_operator_sig_line,
        )?;
        Ok(ed.verify_raw(p.c2sp_checkpoint_body.as_bytes(), &raw)?)
    }
}

fn verified_roots(
    first: &SignedTreeHead,
    second: &SignedTreeHead,
    operator_name: &str,
    operator_keys: &[PublicKey],
) -> Result<(Hash, Hash), MerkleError> {
    let old = first.verified_root(operator_name, operator_keys)?;
    let new = second.verified_root(operator_name, operator_keys)?;
    check_head_order(&first.payload, &second.payload)?;
    Ok((old, new))
}

fn check_head_order(a: &SthPayload, b: &SthPayload) -> Result<(), MerkleError> {
    if a.origin != b.origin
        || a.tree_size > b.tree_size
        || (a.tree_size == b.tree_size && a.sha384_state_root_hex != b.sha384_state_root_hex)
    {
        return Err(MerkleError::ConsistencyProofFailed);
    }
    Ok(())
}

// RFC 9162 sections 2.1.3.2 and 2.1.4.2 share this ascent. For consistency,
// left siblings also extend the hash of the old prefix; right siblings do not.
fn fold_path(
    mut index: u64,
    mut last: u64,
    mut root: Hash,
    path: &[String],
    mut on_left: impl FnMut(&Hash),
) -> Option<Hash> {
    if index > last {
        return None;
    }
    for encoded in path {
        if last == 0 {
            return None;
        }
        let sibling = lower_hash(encoded)?;
        if index & 1 == 1 || index == last {
            on_left(&sibling);
            root = node_hash(&sibling, &root);
            // A right-edge node is promoted past levels without a sibling.
            // Here index is odd or equals the nonzero last, so skip is < 64.
            let skip = index.trailing_zeros();
            index >>= skip;
            last >>= skip;
        } else {
            root = node_hash(&root, &sibling);
        }
        index >>= 1;
        last >>= 1;
    }
    (last == 0).then_some(root)
}

impl InclusionReceipt {
    pub fn verify<T: Serialize>(
        &self,
        entry: &T,
        sth: &SignedTreeHead,
        operator_name: &str,
        operator_keys: &[PublicKey],
    ) -> Result<(), MerkleError> {
        if self.version != INCLUSION_VERSION {
            return Err(MerkleError::UnsupportedVersion);
        }
        let root = sth.verified_root(operator_name, operator_keys)?;
        self.check_tree_size(sth.payload.tree_size)?;
        self.verify_path(entry, root)
    }

    pub(crate) fn check_tree_size(&self, signed_size: u64) -> Result<(), MerkleError> {
        if self.tree_size != signed_size || self.leaf_index >= signed_size {
            return Err(MerkleError::TreeSizeMismatch);
        }
        Ok(())
    }

    /// Called only after pinning the receipt size and index to the STH.
    pub(crate) fn verify_path<T: Serialize>(
        &self,
        entry: &T,
        root: Hash,
    ) -> Result<(), MerkleError> {
        let leaf = leaf_hash(&crate::canon::protocol_bytes(entry)?);
        if fold_path(
            self.leaf_index,
            self.tree_size - 1,
            leaf,
            &self.audit_path_hex,
            |_| {},
        ) != Some(root)
        {
            return Err(MerkleError::InclusionProofFailed);
        }
        Ok(())
    }
}

fn consistent(first: u64, second: u64, old: Hash, new: Hash, path: &[String]) -> bool {
    if first > second {
        return false;
    }
    if first == 0 {
        return path.is_empty() && old == empty_root() && (second != 0 || new == old);
    }
    if first == second {
        return path.is_empty() && old == new;
    }
    let (seed, path) = if first.is_power_of_two() {
        (old, path)
    } else {
        let Some((encoded, rest)) = path.split_first() else {
            return false;
        };
        let Some(seed) = lower_hash(encoded) else {
            return false;
        };
        (seed, rest)
    };
    let skip = first.trailing_zeros();
    let mut prefix = seed;
    let root = fold_path(
        (first - 1) >> skip,
        (second - 1) >> skip,
        seed,
        path,
        |left| prefix = node_hash(left, &prefix),
    );
    prefix == old && root == Some(new)
}

impl ConsistencyReceipt {
    /// Authenticate both heads and prove SHA-256 prefix extension. The rolling
    /// SHA-384 commitments at different sizes require the entries for a full audit.
    pub fn verify(
        &self,
        operator_name: &str,
        operator_keys: &[PublicKey],
    ) -> Result<(), MerkleError> {
        if self.version != CONSISTENCY_VERSION {
            return Err(MerkleError::UnsupportedVersion);
        }
        let old = self.first_sth.verified_root(operator_name, operator_keys)?;
        let new = self
            .second_sth
            .verified_root(operator_name, operator_keys)?;
        self.verify_path(old, new)
    }

    pub(crate) fn verify_path(&self, old: Hash, new: Hash) -> Result<(), MerkleError> {
        check_head_order(&self.first_sth.payload, &self.second_sth.payload)?;
        if !consistent(
            self.first_sth.payload.tree_size,
            self.second_sth.payload.tree_size,
            old,
            new,
            &self.proof_hashes_hex,
        ) {
            return Err(MerkleError::ConsistencyProofFailed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::DEFAULT_SUITE;

    // Independent CT vectors: LeafInputs and RootHashes in constants.go;
    // TestRefInclusionProof and TestRefConsistencyProof in reference_test.go.
    // https://github.com/transparency-dev/merkle/tree/1a05e8a571bd41516cd295e8c57ac96c632a7e94/testonly
    // CT leaves are raw bytes, not JSON strings containing their hex encoding.
    const CT_INPUTS: [&str; 8] = [
        "",
        "00",
        "10",
        "2021",
        "3031",
        "40414243",
        "5051525354555657",
        "606162636465666768696a6b6c6d6e6f",
    ];
    const CT_ROOTS: [&str; 9] = [
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
        "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
        "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
        "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
        "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
        "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
    ];
    const LEAF_1: &str = "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7";
    const LEAF_4: &str = "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b";
    const NODE_2_4: &str = "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e";
    const NODE_4_6: &str = "0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a";
    const NODE_6_8: &str = "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0";
    const NODE_4_8: &str = "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4";

    fn ct_tree() -> MerkleTree {
        let mut tree = MerkleTree::default();
        for input in CT_INPUTS {
            tree.append_bytes(&hex::decode(input).unwrap());
        }
        tree
    }

    #[test]
    fn ct_prefix_roots_live_and_historical() {
        let mut tree = MerkleTree::default();
        assert_eq!(hex::encode(tree.root_hash()), CT_ROOTS[0]);
        for (index, input) in CT_INPUTS.into_iter().enumerate() {
            assert_eq!(
                tree.append_bytes(&hex::decode(input).unwrap()),
                index as u64
            );
            assert_eq!(hex::encode(tree.root_hash()), CT_ROOTS[index + 1]);
        }
        for (size, expected) in CT_ROOTS.into_iter().enumerate() {
            assert_eq!(hex::encode(tree.subtree_root(0, size as u64)), expected);
        }
    }

    #[test]
    fn ct_inclusion_vectors_in_both_directions() {
        let tree = ct_tree();
        let cases: &[(u64, u64, &[&str])] = &[
            (0, 1, &[]),
            (0, 2, &[LEAF_1]),
            (1, 2, &[CT_ROOTS[1]]),
            (2, 3, &[CT_ROOTS[2]]),
            (1, 5, &[CT_ROOTS[1], NODE_2_4, LEAF_4]),
            (0, 8, &[LEAF_1, NODE_2_4, NODE_4_8]),
            (5, 8, &[LEAF_4, NODE_6_8, CT_ROOTS[4]]),
        ];
        for &(index, size, hashes) in cases {
            let path: Vec<String> = hashes.iter().map(|&s| s.to_owned()).collect();
            let receipt = tree.inclusion_receipt(index, size).unwrap();
            assert_eq!(receipt.audit_path_hex, path);
            let leaf = leaf_hash(&hex::decode(CT_INPUTS[index as usize]).unwrap());
            let root = lower_hash(CT_ROOTS[size as usize]).unwrap();
            assert_eq!(fold_path(index, size - 1, leaf, &path, |_| {}), Some(root));
        }
    }

    #[test]
    fn ct_consistency_vectors_in_both_directions() {
        let tree = ct_tree();
        let cases: &[(u64, u64, &[&str])] = &[
            (1, 1, &[]),
            (1, 8, &[LEAF_1, NODE_2_4, NODE_4_8]),
            (2, 5, &[NODE_2_4, LEAF_4]),
            (6, 8, &[NODE_4_6, NODE_6_8, CT_ROOTS[4]]),
        ];
        for &(first, second, hashes) in cases {
            let path: Vec<String> = hashes.iter().map(|&s| s.to_owned()).collect();
            assert_eq!(tree.consistency_path(first, second), path);
            let old = lower_hash(CT_ROOTS[first as usize]).unwrap();
            let new = lower_hash(CT_ROOTS[second as usize]).unwrap();
            assert!(consistent(first, second, old, new, &path));
        }
    }

    #[test]
    fn every_leaf_and_prefix_across_power_of_two_boundaries() {
        let mut tree = MerkleTree::default();
        let mut roots = vec![tree.root_hash()];
        for i in 0..65u64 {
            assert_eq!(tree.append(&i).unwrap(), i);
            roots.push(tree.root_hash());
        }
        for size in 0..=tree.tree_size() {
            let root = roots[size as usize];
            for index in 0..size {
                let leaf = leaf_hash(index.to_string().as_bytes());
                let proof = tree.inclusion_receipt(index, size).unwrap();
                assert_eq!(
                    fold_path(index, size - 1, leaf, &proof.audit_path_hex, |_| {}),
                    Some(root)
                );
            }
            for first in 0..=size {
                let path = tree.consistency_path(first, size);
                assert!(consistent(first, size, roots[first as usize], root, &path));
            }
        }
        for (index, size) in [(0, 0), (65, 65), (0, 66), (u64::MAX, u64::MAX)] {
            assert!(tree.inclusion_receipt(index, size).is_err());
        }
    }

    #[test]
    fn full_width_size_arithmetic_never_needs_a_larger_power_of_two() {
        let seed = leaf_hash(b"0");
        let sibling = leaf_hash(b"1");
        let paths = vec![hex::encode(sibling); 64];
        let last = u64::MAX - 1;
        let leftmost = (0..64).fold(seed, |root, _| node_hash(&root, &sibling));
        assert_eq!(fold_path(0, last, seed, &paths, |_| {}), Some(leftmost));
        let rightmost = (0..63).fold(seed, |root, _| node_hash(&sibling, &root));
        assert_eq!(
            fold_path(last, last, seed, &paths[1..], |_| {}),
            Some(rightmost)
        );
        assert!(consistent(
            1 << 63,
            u64::MAX,
            seed,
            node_hash(&seed, &sibling),
            &paths[..1]
        ));
    }

    #[test]
    fn append_commits_the_same_jcs_bytes_to_both_roots() {
        #[derive(Serialize)]
        struct Entry {
            z: u64,
            a: bool,
        }
        let mut tree = MerkleTree::default();
        let bytes = br#"{"a":true,"z":7}"#;
        tree.append(&Entry { z: 7, a: true }).unwrap();
        assert_eq!(tree.root_hash(), leaf_hash(bytes));
        let state = roll_state(&[0; 48], bytes);
        assert_eq!(tree.state_root(), state);
        tree.append(&false).unwrap();
        assert_eq!(
            tree.root_hash(),
            node_hash(&leaf_hash(bytes), &leaf_hash(b"false"))
        );
        assert_eq!(tree.state_root(), roll_state(&state, b"false"));
    }

    const ORIGIN: &str = "log.example/entries";
    const OPERATOR: &str = "operator.example";
    const TS: &str = "2026-01-01T00:00:00Z";

    #[test]
    fn utc_expiry_order_preserves_leap_seconds_and_fractional_precision() {
        let last = parse_ts_utc("2016-12-31T23:59:59.999999999Z").unwrap();
        let leap = parse_ts_utc("2016-12-31T23:59:60Z").unwrap();
        let later = parse_ts_utc("2016-12-31T23:59:60.0000000001Z").unwrap();
        assert!(
            last < leap && leap < later && later < parse_ts_utc("2017-01-01T00:00:00Z").unwrap()
        );
        assert!(later == parse_ts_utc("2016-12-31t23:59:60.000000000100+00:00").unwrap());
    }

    fn operator() -> (Vec<SigningKey>, Vec<PublicKey>) {
        let keys: Vec<_> = DEFAULT_SUITE
            .into_iter()
            .map(|alg| SigningKey::generate(alg).unwrap())
            .collect();
        let pins = keys.iter().map(SigningKey::public_key).collect();
        (keys, pins)
    }

    fn head(tree: &MerkleTree, keys: &[SigningKey]) -> SignedTreeHead {
        tree.sign_sth(ORIGIN, OPERATOR, keys, TS).unwrap()
    }

    fn operator_line(key: &SigningKey, body: &str) -> String {
        let raw = key.sign_raw(body.as_bytes()).unwrap();
        note_line(OPERATOR, ED25519_NOTE, &key.public_key().bytes, &raw).unwrap()
    }

    fn resign(sth: &mut SignedTreeHead, keys: &[SigningKey]) {
        sth.signatures = sign_bundle(DOM_STH, &sth.payload, keys).unwrap();
        sth.c2sp_operator_sig_line = operator_line(&keys[1], &sth.payload.c2sp_checkpoint_body);
    }

    #[test]
    fn append_and_inclusion_require_safe_json_integers() {
        use serde_json::json;

        let limit = (1_i64 << 53) - 1;
        let entry = json!([1, -limit, limit]);
        let mut tree = MerkleTree::default();
        tree.append(&entry).unwrap();
        let before = (tree.tree_size(), tree.root_hash(), tree.state_root());
        let (keys, pins) = operator();
        let sth = head(&tree, &keys);
        let receipt = tree.inclusion_receipt(0, 1).unwrap();
        receipt.verify(&entry, &sth, OPERATOR, &pins).unwrap();

        for invalid in [
            json!([1.0, -limit, limit]),
            json!(0.25),
            json!(limit + 1),
            json!(-limit - 1),
            json!(u64::MAX),
        ] {
            assert!(matches!(tree.append(&invalid), Err(MerkleError::Canon(_))));
            assert!(matches!(
                receipt.verify(&invalid, &sth, OPERATOR, &pins),
                Err(MerkleError::Canon(_))
            ));
        }
        assert_eq!(
            before,
            (tree.tree_size(), tree.root_hash(), tree.state_root())
        );
    }

    #[test]
    fn sth_wire_roundtrip_checks_exact_body_and_independent_operator_identity() {
        let (keys, pins) = operator();
        let tree = MerkleTree::default();
        let sth = head(&tree, &keys);
        let wire = serde_json::to_vec(&sth).unwrap();
        let restored: SignedTreeHead = serde_json::from_slice(&wire).unwrap();
        assert_eq!(restored.payload, sth.payload);
        assert_eq!(restored.payload.version, "sigil-sth-v1");
        assert_eq!(restored.payload.sha256_root_hex, CT_ROOTS[0]);
        assert_eq!(restored.payload.sha384_state_root_hex, "00".repeat(48));
        assert_eq!(restored.payload.actor_key_id, pins[1].key_id());
        assert_eq!(
            restored.payload.c2sp_checkpoint_body,
            "log.example/entries\n0\n47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n"
        );
        restored.verify(OPERATOR, &pins).unwrap();
        assert!(restored.verify(ORIGIN, &pins).is_err());
        assert!(restored.verify(OPERATOR, &pins[1..]).is_err());
        assert!(matches!(
            tree.sign_sth(ORIGIN, OPERATOR, &keys[1..], TS),
            Err(MerkleError::Crypto(CryptoError::SuiteCommitmentMismatch))
        ));
        let mut stripped = restored;
        stripped.signatures.suite.remove(0);
        stripped.signatures.envelopes.remove(0);
        assert!(stripped.verify(OPERATOR, &pins).is_err());
    }

    #[test]
    fn a_missing_envelope_key_does_not_hide_an_invalid_operator_note() {
        let (keys, pins) = operator();
        let mut sth = head(&MerkleTree::default(), &keys);
        assert!(matches!(
            sth.verify(OPERATOR, &pins[1..]),
            Err(MerkleError::Crypto(CryptoError::UnknownKey))
        ));
        sth.c2sp_operator_sig_line = operator_line(&keys[1], "other message\n");
        assert!(matches!(
            sth.verify(OPERATOR, &pins[1..]),
            Err(MerkleError::Crypto(CryptoError::InvalidSignature))
        ));
        sth.c2sp_operator_sig_line.clear();
        assert!(matches!(
            sth.verify(OPERATOR, &[]),
            Err(MerkleError::Crypto(CryptoError::InvalidNote))
        ));
    }

    #[test]
    fn sth_requires_utc_rfc3339_at_issuance_and_verification() {
        let (keys, pins) = operator();
        let tree = MerkleTree::default();
        let mut sth = tree
            .sign_sth(ORIGIN, OPERATOR, &keys, "2024-02-29T12:34:56.789+00:00")
            .unwrap();
        sth.verify(OPERATOR, &pins).unwrap();
        for invalid in [
            "not a timestamp",
            "2025-02-29T00:00:00Z",
            "2026-01-01T01:00:00+01:00",
            "2026-01-01T00:00:00-00:00",
        ] {
            assert!(matches!(
                tree.sign_sth(ORIGIN, OPERATOR, &keys, invalid),
                Err(MerkleError::InvalidTimestamp)
            ));
            sth.payload.ts_utc = invalid.into();
            resign(&mut sth, &keys);
            assert!(matches!(
                sth.verify(OPERATOR, &pins),
                Err(MerkleError::InvalidTimestamp)
            ));
        }
    }

    #[test]
    fn actor_envelope_and_note_must_use_one_pinned_ed25519_key() {
        let (keys, mut pins) = operator();
        let other = SigningKey::generate(SignatureAlg::Ed25519).unwrap();
        pins.insert(0, other.public_key());
        let mut sth = head(&MerkleTree::default(), &keys);
        sth.verify(OPERATOR, &pins).unwrap();

        // A correct key hint cannot make a signature from the other key valid.
        let other_raw = other
            .sign_raw(sth.payload.c2sp_checkpoint_body.as_bytes())
            .unwrap();
        sth.c2sp_operator_sig_line = note_line(
            OPERATOR,
            ED25519_NOTE,
            &keys[1].public_key().bytes,
            &other_raw,
        )
        .unwrap();
        assert!(sth.verify(OPERATOR, &pins).is_err());
        sth.c2sp_operator_sig_line = operator_line(&other, &sth.payload.c2sp_checkpoint_body);
        assert!(sth.verify(OPERATOR, &pins).is_err()); // Genuine line from another trusted key.
        sth.payload.actor_key_id = other.public_key().key_id();
        sth.signatures = sign_bundle(DOM_STH, &sth.payload, &keys).unwrap();
        assert!(matches!(
            sth.verify(OPERATOR, &pins),
            Err(MerkleError::ActorKeyMismatch)
        ));
    }

    #[test]
    fn even_authentic_signatures_do_not_allow_noncanonical_checkpoints() {
        let (keys, pins) = operator();
        let mut tree = MerkleTree::default();
        tree.append(&0u64).unwrap();
        let sth = head(&tree, &keys);
        let body = &sth.payload.c2sp_checkpoint_body;
        for malformed in [
            body.trim_end().to_string(),
            format!("{body}extension\n"),
            body.replace('\n', "\r\n"),
            body.replace("\n1\n", "\n01\n"),
            body.replace('=', ""),
        ] {
            let mut bad = sth.clone();
            bad.payload.c2sp_checkpoint_body = malformed;
            resign(&mut bad, &keys);
            assert!(matches!(
                bad.verify(OPERATOR, &pins),
                Err(MerkleError::SthBodyMismatch)
            ));
        }
        let too_long = "a".repeat(256);
        for invalid in ["", "a\nb", "a\rb", "a\0b", "a b", "a+b", too_long.as_str()] {
            assert!(matches!(
                tree.sign_sth(invalid, OPERATOR, &keys, TS),
                Err(MerkleError::SthBodyMismatch)
            ));
        }
        let injected_body = body.replace(ORIGIN, "log\nextra");
        let mut injected = sth;
        injected.payload.origin = "log\nextra".into();
        injected.payload.c2sp_checkpoint_body = injected_body;
        resign(&mut injected, &keys);
        assert!(injected.verify(OPERATOR, &pins).is_err());
    }

    #[test]
    fn signed_root_encodings_versions_and_empty_commitments_are_checked() {
        let (keys, pins) = operator();
        let empty = head(&MerkleTree::default(), &keys);
        let mut bad = empty.clone();
        bad.payload.sha256_root_hex = CT_ROOTS[1].into();
        bad.payload.c2sp_checkpoint_body = checkpoint_body(ORIGIN, 0, &leaf_hash(b"")).unwrap();
        resign(&mut bad, &keys);
        assert!(matches!(
            bad.verify(OPERATOR, &pins),
            Err(MerkleError::InvalidRoot)
        ));
        let mut bad = empty;
        bad.payload.sha384_state_root_hex = "01".repeat(48);
        resign(&mut bad, &keys);
        assert!(matches!(
            bad.verify(OPERATOR, &pins),
            Err(MerkleError::InvalidRoot)
        ));
        let mut tree = MerkleTree::default();
        tree.append(&true).unwrap();
        let sth = head(&tree, &keys);
        let mut unsigned_state = sth.clone();
        unsigned_state.payload.sha384_state_root_hex = "00".repeat(48);
        assert!(matches!(
            unsigned_state.verify(OPERATOR, &pins),
            Err(MerkleError::Crypto(_))
        ));
        for sha256 in [true, false] {
            let mut bad = sth.clone();
            let hash = if sha256 {
                &mut bad.payload.sha256_root_hex
            } else {
                &mut bad.payload.sha384_state_root_hex
            };
            hash.make_ascii_uppercase();
            resign(&mut bad, &keys);
            assert!(matches!(
                bad.verify(OPERATOR, &pins),
                Err(MerkleError::InvalidRoot)
            ));
        }
        let mut bad = sth;
        bad.payload.version = CONSISTENCY_VERSION.into();
        resign(&mut bad, &keys);
        assert!(matches!(
            bad.verify(OPERATOR, &pins),
            Err(MerkleError::UnsupportedVersion)
        ));
    }

    fn malformed_paths(path: &[String]) -> Vec<Vec<String>> {
        let mut extra = path.to_vec();
        extra.push(path[0].clone());
        let mut swapped = path.to_vec();
        swapped.swap(0, 1);
        let mut cases = vec![extra, swapped, path[1..].to_vec()];
        for hash in [
            path[0].to_ascii_uppercase(),
            "00".repeat(31),
            "00".repeat(33),
            "gg".repeat(32),
            "00".repeat(32),
        ] {
            let mut bad = path.to_vec();
            bad[0] = hash;
            cases.push(bad);
        }
        cases
    }

    // Keep the root and refresh the Ed25519 note, but not the hybrid envelopes.
    fn relabel_size(sth: &mut SignedTreeHead, new_size: u64, ed: &SigningKey) {
        let p = &mut sth.payload;
        p.tree_size = new_size;
        let root = lower_hash(&p.sha256_root_hex).unwrap();
        p.c2sp_checkpoint_body = checkpoint_body(&p.origin, new_size, &root).unwrap();
        sth.c2sp_operator_sig_line = operator_line(ed, &p.c2sp_checkpoint_body);
    }

    #[test]
    fn inclusion_pins_the_signed_size_index_entry_and_entire_path() {
        let (keys, pins) = operator();
        let mut tree = MerkleTree::default();
        for i in 0..3u64 {
            tree.append(&i).unwrap();
        }
        let sth = head(&tree, &keys);
        let good = tree.inclusion_receipt(0, 3).unwrap();
        assert_eq!(good.version, "sigil-inclusion-v1");
        good.verify(&0u64, &sth, OPERATOR, &pins).unwrap();
        assert!(good.verify(&1u64, &sth, OPERATOR, &pins).is_err());
        assert!(good.verify(&0u64, &sth, OPERATOR, &[]).is_err());
        for index in [1, 3, u64::MAX] {
            let mut bad = good.clone();
            bad.leaf_index = index;
            assert!(bad.verify(&0u64, &sth, OPERATOR, &pins).is_err());
        }
        let mut bad = good.clone();
        for path in malformed_paths(&good.audit_path_hex) {
            bad.audit_path_hex = path;
            assert!(matches!(
                bad.verify(&0u64, &sth, OPERATOR, &pins),
                Err(MerkleError::InclusionProofFailed)
            ));
        }
        let mut bad = good.clone();
        bad.version = STH_VERSION.into();
        assert!(bad.verify(&0u64, &sth, OPERATOR, &pins).is_err());

        // At index zero the size-3 path also hashes to the same root with size 4.
        let mut spoof = good;
        spoof.tree_size = 4;
        assert_eq!(
            fold_path(0, 3, leaf_hash(b"0"), &spoof.audit_path_hex, |_| {}),
            Some(tree.root_hash())
        );
        assert!(matches!(
            spoof.verify(&0u64, &sth, OPERATOR, &pins),
            Err(MerkleError::TreeSizeMismatch)
        ));
        let mut bad_head = sth;
        relabel_size(&mut bad_head, 4, &keys[1]);
        assert!(matches!(
            spoof.verify(&0u64, &bad_head, OPERATOR, &pins),
            Err(MerkleError::Crypto(_))
        ));
    }

    #[test]
    fn consistency_between_signed_prefix_sizes() {
        let (keys, pins) = operator();
        let mut tree = MerkleTree::default();
        let mut heads = std::collections::BTreeMap::new();
        for size in [1, 3, 4, 7, 8] {
            for entry in tree.tree_size()..size {
                tree.append(&entry).unwrap();
            }
            heads.insert(size, head(&tree, &keys));
        }
        for (first, second, nodes) in [(1, 3, 2), (3, 7, 4), (4, 8, 1), (7, 8, 4)] {
            let receipt = tree
                .consistency_receipt(&heads[&first], &heads[&second], OPERATOR, &pins)
                .unwrap();
            assert_eq!(receipt.first_sth.payload.tree_size, first);
            assert_eq!(receipt.second_sth.payload.tree_size, second);
            assert_eq!(receipt.proof_hashes_hex.len(), nodes, "{first} -> {second}");
            receipt.verify(OPERATOR, &pins).unwrap();
        }
    }

    #[test]
    fn consistency_pins_both_heads_and_consumes_each_hash() {
        let (keys, pins) = operator();
        let mut tree = MerkleTree::default();
        for i in 0..3u64 {
            tree.append(&i).unwrap();
        }
        let first = head(&tree, &keys);
        for i in 3..7u64 {
            tree.append(&i).unwrap();
        }
        let second = head(&tree, &keys);
        // Both endpoints are historical when the proof is issued.
        tree.append(&7u64).unwrap();
        let receipt = tree
            .consistency_receipt(&first, &second, OPERATOR, &pins)
            .unwrap();
        let wire = serde_json::to_vec(&receipt).unwrap();
        let good: ConsistencyReceipt = serde_json::from_slice(&wire).unwrap();
        assert_eq!(good.version, "sigil-consistency-v1");
        good.verify(OPERATOR, &pins).unwrap();
        assert!(good.verify(OPERATOR, &[]).is_err());
        for old in [true, false] {
            let mut bad = good.clone();
            let (target, other) = if old {
                (&mut bad.first_sth, &bad.second_sth)
            } else {
                (&mut bad.second_sth, &bad.first_sth)
            };
            target
                .c2sp_operator_sig_line
                .clone_from(&other.c2sp_operator_sig_line);
            assert!(bad.verify(OPERATOR, &pins).is_err());
            let mut bad = good.clone();
            let target = if old {
                &mut bad.first_sth
            } else {
                &mut bad.second_sth
            };
            let new_size = target.payload.tree_size + 1;
            relabel_size(target, new_size, &keys[1]);
            assert!(matches!(
                bad.verify(OPERATOR, &pins),
                Err(MerkleError::Crypto(_))
            ));
        }
        // Each head below is genuine and correctly sized; only the reconstructed
        // old (then new) root distinguishes it from the head the proof commits to.
        let mut fork = MerkleTree::default();
        for i in 10..13u64 {
            fork.append(&i).unwrap();
        }
        let mut bad = good.clone();
        bad.first_sth = head(&fork, &keys);
        assert!(matches!(
            bad.verify(OPERATOR, &pins),
            Err(MerkleError::ConsistencyProofFailed)
        ));
        for i in 13..17u64 {
            fork.append(&i).unwrap();
        }
        let mut bad = good.clone();
        bad.second_sth = head(&fork, &keys);
        assert!(matches!(
            bad.verify(OPERATOR, &pins),
            Err(MerkleError::ConsistencyProofFailed)
        ));
        let mut bad = good.clone();
        for path in malformed_paths(&good.proof_hashes_hex) {
            bad.proof_hashes_hex = path;
            assert!(matches!(
                bad.verify(OPERATOR, &pins),
                Err(MerkleError::ConsistencyProofFailed)
            ));
        }
        let mut reversed = good.clone();
        std::mem::swap(&mut reversed.first_sth, &mut reversed.second_sth);
        assert!(reversed.verify(OPERATOR, &pins).is_err());
        let mut bad = good;
        bad.version = STH_VERSION.into();
        assert!(bad.verify(OPERATOR, &pins).is_err());
    }

    #[test]
    fn empty_and_equal_consistency_still_authenticate_both_heads_and_origin() {
        let (keys, pins) = operator();
        let mut tree = MerkleTree::default();
        let empty = head(&tree, &keys);
        tree.append(&1u64).unwrap();
        let one = head(&tree, &keys);
        let inclusion = tree.inclusion_receipt(0, 1).unwrap();
        assert!(inclusion.audit_path_hex.is_empty());
        inclusion.verify(&1u64, &one, OPERATOR, &pins).unwrap();
        assert!(inclusion.verify(&1u64, &empty, OPERATOR, &pins).is_err());
        for (a, b) in [(&empty, &empty), (&empty, &one), (&one, &one)] {
            let mut good = tree.consistency_receipt(a, b, OPERATOR, &pins).unwrap();
            assert!(good.proof_hashes_hex.is_empty());
            good.verify(OPERATOR, &pins).unwrap();
            for first in [true, false] {
                let mut bad = good.clone();
                let head = if first {
                    &mut bad.first_sth
                } else {
                    &mut bad.second_sth
                };
                head.c2sp_operator_sig_line.clear();
                assert!(bad.verify(OPERATOR, &pins).is_err());
            }
            good.proof_hashes_hex.push(CT_ROOTS[0].into());
            assert!(good.verify(OPERATOR, &pins).is_err());
        }
        let other = tree
            .sign_sth("other-log.example", OPERATOR, &keys, TS)
            .unwrap();
        let mut bad = tree
            .consistency_receipt(&empty, &one, OPERATOR, &pins)
            .unwrap();
        bad.second_sth = other;
        assert!(bad.verify(OPERATOR, &pins).is_err());
    }

    #[test]
    fn reject_same_size_forks_and_heads_outside_local_history() {
        let (keys, pins) = operator();
        let mut tree = MerkleTree::default();
        let empty = head(&tree, &keys);
        tree.append(&1u64).unwrap();
        let one = head(&tree, &keys);
        let mut fork = MerkleTree::default();
        fork.append(&2u64).unwrap();
        let forked = head(&fork, &keys);
        assert!(tree
            .consistency_receipt(&empty, &forked, OPERATOR, &pins)
            .is_err());
        let mut bad = tree
            .consistency_receipt(&one, &one, OPERATOR, &pins)
            .unwrap();
        bad.second_sth = forked;
        // Isolate the SHA-256 fork even when the two signed rolling roots agree.
        bad.second_sth
            .payload
            .sha384_state_root_hex
            .clone_from(&one.payload.sha384_state_root_hex);
        resign(&mut bad.second_sth, &keys);
        assert!(matches!(
            bad.verify(OPERATOR, &pins),
            Err(MerkleError::ConsistencyProofFailed)
        ));
        bad.second_sth = one;
        bad.second_sth.payload.sha384_state_root_hex = hex::encode([0; 48]);
        resign(&mut bad.second_sth, &keys);
        bad.second_sth.verify(OPERATOR, &pins).unwrap();
        assert!(bad.verify(OPERATOR, &pins).is_err());
        tree.append(&2u64).unwrap();
        let two = head(&tree, &keys);
        assert!(matches!(
            fork.consistency_receipt(&empty, &two, OPERATOR, &pins),
            Err(MerkleError::TreeSizeMismatch)
        ));
    }

    #[test]
    fn receipt_sizes_and_indices_are_unsigned_integers_on_the_wire() {
        for (index, size) in [
            ("0", "1.0"),
            ("0.0", "1"),
            ("-1", "1"),
            ("0", "18446744073709551616"),
        ] {
            let wire = format!(
                r#"{{"version":"sigil-inclusion-v1","leaf_index":{index},
                     "tree_size":{size},"audit_path_hex":[]}}"#
            );
            assert!(serde_json::from_str::<InclusionReceipt>(&wire).is_err());
        }
    }
}
