//! The log's binary SHA-256 tree and the operator's independent SHA-384 history.

use sha2::{Digest, Sha256, Sha384};

pub fn empty_root() -> [u8; 32] {
    Sha256::digest([]).into()
}

pub fn leaf_hash(leaf_jcs_bytes: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update([0x00])
        .chain_update(leaf_jcs_bytes)
        .finalize()
        .into()
}

pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update([0x01])
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

pub fn sha384(bytes: &[u8]) -> [u8; 48] {
    Sha384::digest(bytes).into()
}

pub fn sha384_hex(bytes: &[u8]) -> String {
    hex::encode(sha384(bytes))
}

/// Start at `[0; 48]` and apply once for every canonical entry in append order.
pub fn roll_state(previous: &[u8; 48], entry_jcs_bytes: &[u8]) -> [u8; 48] {
    Sha384::new()
        .chain_update(previous)
        .chain_update(sha384(entry_jcs_bytes))
        .finalize()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_tree_and_empty_leaf_are_distinct() {
        assert_eq!(
            hex::encode(empty_root()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex::encode(leaf_hash(b"")),
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
        );
    }

    #[test]
    fn content_digest_hashes_the_raw_bytes() {
        assert_eq!(
            sha384_hex(b"abc"),
            concat!(
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163",
                "1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
            )
        );
    }

    #[test]
    fn rolling_state_uses_raw_digests_in_append_order() {
        let first = roll_state(&[0; 48], b"1");
        assert_eq!(
            hex::encode(first),
            "8df7cd07f85a65675e74fd2360a0fc3e0a4f786e39c2a8051ef989badbd7c8b23b1c994c08cd6a99861cdd12bf73ac6a"
        );
        assert_eq!(
            hex::encode(roll_state(&first, b"2")),
            "cee5f0d6ff54fb0f12711fbe3551e8b0f6c52e351ca5c1d04f7e1a8858949e87ecfeb49c3042f0f886b64e547e4f1b63"
        );
    }
}
