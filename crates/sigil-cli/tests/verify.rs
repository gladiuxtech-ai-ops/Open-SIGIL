#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sigil_core::authority::{new_stream_id, LogEntry};
use sigil_core::crypto::{PublicKey, SignatureAlg, SigningKey, DEFAULT_SUITE};
use sigil_core::merkle::{MerkleTree, SignedTreeHead};
use sigil_core::receipt::ReceiptBundle;
use sigil_core::witness::{
    ForkProof, PinnedLog, TrustedWitness, Witness, WitnessSigner, FORK_PROOF_VERSION,
};

const CLI: &str = env!("CARGO_BIN_EXE_sigil-verify");
const VALID: &str = "valid_bundle.json";
const SIZE: &str = "tampered_sth_size.json";
const DOWNGRADE: &str = "tampered_suite_downgrade.json";
const STATEMENT: &str = "tampered_statement_byte.json";
const QUORUM: &str = "missing_witness_quorum.json";
const TRUST: &str = "trust_anchors.json";
const FILES: [&str; 6] = [QUORUM, STATEMENT, SIZE, DOWNGRADE, TRUST, VALID];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustAnchors {
    origin: String,
    operator_name: String,
    trusted_operator_keys: Vec<PublicKey>,
    trusted_approver_keys: BTreeMap<String, Vec<PublicKey>>,
    trusted_witness_keys: Vec<TrustedWitness>,
}

fn workspace() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
}

fn fixture(name: &str) -> PathBuf {
    workspace().join("fixtures").join(name)
}

fn read_fixture<T: DeserializeOwned>(name: &str) -> T {
    let bytes = fs::read(fixture(name)).unwrap_or_else(|e| panic!("read {name}: {e}"));
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("decode {name}: {e}"))
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let target = workspace().join("target");
        fs::create_dir_all(&target).unwrap();
        let path = target.join(format!("verify-{label}-{}", new_stream_id().unwrap()));
        fs::create_dir(&path).unwrap(); // Never take ownership of an existing directory.
        Self(path)
    }

    fn json(&self, name: &str, value: &impl Serialize) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let removed = fs::remove_dir_all(&self.0);
        if !std::thread::panicking() {
            removed.expect("remove owned test directory");
        }
    }
}

fn verify(command: &str, path: &Path, trust: &Path, flags: &[&str], code: i32, tokens: &[&str]) {
    let output = Command::new(CLI)
        .arg(command)
        .arg(path)
        .arg("--trust-anchors")
        .arg(trust)
        .args(flags)
        .output()
        .unwrap();
    let report = format!(
        "{}\n{}",
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap()
    );
    let case = path.file_name().unwrap();
    assert_eq!(
        output.status.code(),
        Some(code),
        "{command} {case:?}: {report}"
    );
    let verdicts = ["VALID", "INVALID", "INDETERMINATE"];
    let words: Vec<_> = report
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
        .map(|word| word.trim_matches('.'))
        .collect();
    let verdict = words.iter().copied().find(|w| verdicts.contains(w));
    assert_eq!(
        verdict,
        Some(verdicts[code as usize]),
        "{command} {case:?}: {report}"
    );
    for token in tokens {
        assert!(
            words.contains(token),
            "{command} {case:?}: missing {token:?} in {report}"
        );
    }
}

fn standalone(command: &str, path: &Path, trust: &Path, code: i32) {
    verify(command, path, trust, &[], code, &[]);
}

#[test]
fn committed_bundles_report_the_documented_verdicts() {
    let valid: ReceiptBundle = read_fixture(VALID);
    assert!(matches!(valid.entry, LogEntry::Authorization(_)));
    assert!(valid.sth.payload.tree_size >= 2 && !valid.inclusion.audit_path_hex.is_empty());
    assert_eq!(valid.sth.signatures.suite, DEFAULT_SUITE);
    assert_eq!(valid.entry_signatures.suite, DEFAULT_SUITE);
    if let Some(proof) = &valid.consistency {
        assert!(proof.first_sth.payload.tree_size < proof.second_sth.payload.tree_size);
        assert_eq!(proof.second_sth.payload, valid.sth.payload);
    }
    let downgrade: ReceiptBundle = read_fixture(DOWNGRADE);
    let stripped = if downgrade.entry_signatures != valid.entry_signatures {
        "entry_signatures"
    } else {
        "sth.signatures"
    };
    let cases: [(&str, i32, &[&str]); 5] = [
        (VALID, 0, &[]),
        (SIZE, 1, &["L4", "inclusion.tree_size", "TreeSizeMismatch"]),
        (DOWNGRADE, 1, &["L2", stripped, "SuiteCommitmentMismatch"]),
        (
            STATEMENT,
            1,
            &["L4", "inclusion.audit_path_hex", "InclusionProofFailed"],
        ),
        (
            QUORUM,
            2,
            &["L6", "witness_cosignatures", "InsufficientWitnessQuorum"],
        ),
    ];
    for (name, code, tokens) in cases {
        verify(
            "bundle",
            &fixture(name),
            &fixture(TRUST),
            &["--require-witness-quorum"],
            code,
            tokens,
        );
    }
}

#[test]
fn bundle_policy_uses_optional_quorum_and_per_stream_floors() {
    let trust = fixture(TRUST);
    verify("bundle", &fixture(QUORUM), &trust, &[], 0, &[]);

    let path = fixture(VALID);
    let receipt: ReceiptBundle = read_fixture(VALID);
    let LogEntry::Authorization(auth) = receipt.entry else {
        panic!("expected authorization")
    };
    let below = format!("{}={}", auth.stream_id, auth.seq - 1);
    let equal = format!("{}={}", auth.stream_id, auth.seq);
    let mut other_id = auth.stream_id.clone();
    flip_hex_digit(&mut other_id);
    let unrelated = format!("{other_id}={}", auth.seq);
    verify(
        "bundle",
        &path,
        &trust,
        &["--stream-floor", &below, "--stream-floor", &unrelated],
        0,
        &[],
    );
    for (first, second) in [(&equal, &unrelated), (&unrelated, &equal)] {
        verify(
            "bundle",
            &path,
            &trust,
            &["--stream-floor", first, "--stream-floor", second],
            1,
            &["L4", "entry.seq", "StaleSequenceNumber"],
        );
    }
    verify(
        "bundle",
        &path,
        &trust,
        &["--stream-floor", &equal, "--stream-floor", &below],
        1,
        &["StaleSequenceNumber"],
    );

    let dir = Scratch::new("approver");
    let mut pins: TrustAnchors = read_fixture(TRUST);
    assert!(pins
        .trusted_approver_keys
        .remove(&auth.approver_id)
        .is_some());
    verify(
        "bundle",
        &path,
        &dir.json("pins.json", &pins),
        &[],
        2,
        &["L2", "entry_signatures", "UnknownKey"],
    );
}

#[test]
fn missing_trust_does_not_mask_corruption_or_accept_unpinned_origins() {
    let dir = Scratch::new("trust");
    let missing = dir.0.join("absent.json");
    verify(
        "bundle",
        &fixture(VALID),
        &missing,
        &[],
        2,
        &["TrustAnchorsUnavailable"],
    );
    verify(
        "bundle",
        &fixture(STATEMENT),
        &missing,
        &[],
        1,
        &["TrustAnchorsUnavailable", "InclusionProofFailed"],
    );
    verify(
        "bundle",
        &missing,
        &fixture(TRUST),
        &[],
        2,
        &["InputUnavailable"],
    );
    verify(
        "sth",
        &fixture(VALID),
        &fixture(TRUST),
        &[],
        1,
        &["InvalidSchema"],
    );

    let mut pins: TrustAnchors = read_fixture(TRUST);
    pins.origin = "another-log.example".into();
    let trust = dir.json("another-origin.json", &pins);
    let mut bundle: ReceiptBundle = read_fixture(VALID);
    let head = dir.json("head.json", &bundle.sth);
    let proof = dir.json("growth.json", bundle.consistency.as_ref().unwrap());
    for (cmd, file, field) in [
        ("bundle", fixture(VALID), "sth.payload.origin"),
        ("sth", head, "sth.payload.origin"),
        ("consistency", proof, "consistency.first_sth.payload.origin"),
    ] {
        verify(cmd, &file, &trust, &[], 1, &["L4", field, "OriginMismatch"]);
    }
    bundle.witness_cosignatures[0].c2sp_cosig_line.clear();
    verify(
        "bundle",
        &dir.json("broken-note.json", &bundle),
        &missing,
        &[],
        1,
        &["L6", "InvalidWitnessSignature"],
    );
}

fn flip_hex_digit(hex: &mut String) {
    let replacement = if hex.starts_with('0') { "1" } else { "0" };
    hex.replace_range(..1, replacement);
}

#[test]
fn standalone_sth_needs_both_operator_legs_and_an_authentic_note() {
    let dir = Scratch::new("sth");
    let mut sth = read_fixture::<ReceiptBundle>(VALID).sth;
    let head = dir.json("head.json", &sth);
    let trust = fixture(TRUST);
    standalone("sth", &head, &trust, 0);

    let mut pins: TrustAnchors = read_fixture(TRUST);
    pins.trusted_operator_keys
        .retain(|key| key.alg == SignatureAlg::Ed25519);
    let partial = dir.json("partial.json", &pins);
    standalone("sth", &head, &partial, 2);

    let mut bad_envelope = sth.clone();
    flip_hex_digit(&mut bad_envelope.signatures.envelopes[0].signature_hex);
    standalone("sth", &dir.json("envelope.json", &bad_envelope), &trust, 1);
    sth.c2sp_operator_sig_line.clear();
    let bad_note = dir.json("note.json", &sth);
    standalone("sth", &bad_note, &trust, 1);
    standalone("sth", &bad_note, &partial, 1);
}

fn operator() -> ([SigningKey; 2], TrustAnchors) {
    let keys = DEFAULT_SUITE.map(|alg| SigningKey::generate(alg).unwrap());
    let pins = TrustAnchors {
        origin: "log.example".into(),
        operator_name: "operator.example".into(),
        trusted_operator_keys: keys.iter().map(SigningKey::public_key).collect(),
        trusted_approver_keys: BTreeMap::new(),
        trusted_witness_keys: Vec::new(),
    };
    (keys, pins)
}

fn head(tree: &MerkleTree, keys: &[SigningKey], pins: &TrustAnchors) -> SignedTreeHead {
    tree.sign_sth(
        &pins.origin,
        &pins.operator_name,
        keys,
        "2026-01-01T00:00:00Z",
    )
    .unwrap()
}

#[test]
fn standalone_consistency_authenticates_both_endpoints_and_the_path() {
    let dir = Scratch::new("consistency");
    let (keys, mut pins) = operator();
    let trust = dir.json("pins.json", &pins);
    let mut tree = MerkleTree::default();
    tree.append(&1u8).unwrap();
    let first = head(&tree, &keys, &pins);
    tree.append(&2u8).unwrap();
    let second = head(&tree, &keys, &pins);
    let mut proof = tree
        .consistency_receipt(
            &first,
            &second,
            &pins.operator_name,
            &pins.trusted_operator_keys,
        )
        .unwrap();
    let path = dir.json("growth.json", &proof);
    standalone("consistency", &path, &trust, 0);
    pins.trusted_operator_keys
        .retain(|key| key.alg == SignatureAlg::Ed25519);
    standalone("consistency", &path, &dir.json("partial.json", &pins), 2);

    // Each replacement is a genuine operator note, but for the other signed size.
    for old in [true, false] {
        let mut bad = proof.clone();
        if old {
            bad.first_sth
                .c2sp_operator_sig_line
                .clone_from(&second.c2sp_operator_sig_line);
        } else {
            bad.second_sth
                .c2sp_operator_sig_line
                .clone_from(&first.c2sp_operator_sig_line);
        }
        standalone("consistency", &dir.json("endpoint.json", &bad), &trust, 1);
    }
    flip_hex_digit(&mut proof.proof_hashes_hex[0]);
    standalone("consistency", &dir.json("path.json", &proof), &trust, 1);
}

#[test]
fn standalone_fork_proof_binds_each_witness_to_a_conflicting_head() {
    let dir = Scratch::new("fork");
    let (keys, mut pins) = operator();
    let log = PinnedLog::new(
        &pins.origin,
        &pins.operator_name,
        &pins.trusted_operator_keys,
    );
    let branch = |leaf: u8, name: &str| {
        let mut tree = MerkleTree::default();
        tree.append(&leaf).unwrap();
        let sth = head(&tree, &keys, &pins);
        let key = SigningKey::generate(SignatureAlg::Ed25519).unwrap();
        let signer = WitnessSigner::Ed25519(&key);
        let pin = signer.public_key(name).unwrap();
        let mut witness = Witness::bootstrap(signer, name, log).unwrap();
        let note = witness.cosign(1, &sth, None).unwrap();
        (sth, note, pin)
    };
    let (sth_a, witness_a, pin_a) = branch(1, "witness-a.example");
    let (sth_b, witness_b, pin_b) = branch(2, "witness-b.example");
    pins.trusted_witness_keys = vec![pin_a, pin_b];
    let trust = dir.json("pins.json", &pins);
    let mut proof = ForkProof {
        version: FORK_PROOF_VERSION.into(),
        origin: pins.origin.clone(),
        tree_size: sth_a.payload.tree_size,
        sth_a,
        sth_b,
        witness_a,
        witness_b,
    };
    let path = dir.json("fork.json", &proof);
    standalone("fork-proof", &path, &trust, 0);
    pins.trusted_operator_keys
        .retain(|key| key.alg == SignatureAlg::Ed25519);
    standalone("fork-proof", &path, &dir.json("partial.json", &pins), 2);

    proof.witness_b.clone_from(&proof.witness_a);
    standalone("fork-proof", &dir.json("crossed.json", &proof), &trust, 1);
    proof.sth_b.clone_from(&proof.sth_a);
    standalone(
        "fork-proof",
        &dir.json("no-conflict.json", &proof),
        &trust,
        1,
    );
}

fn check_file_set(dir: &Path) {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        assert!(
            entry.file_type().unwrap().is_file(),
            "not a regular fixture: {:?}",
            entry.file_name()
        );
        names.push(entry.file_name().into_string().unwrap());
    }
    names.sort_unstable();
    assert_eq!(names, FILES);
}

#[test]
fn committed_fixture_json_is_public_only() {
    check_file_set(&workspace().join("fixtures"));
    for name in FILES {
        if name == TRUST {
            let pins: TrustAnchors = read_fixture(name);
            assert_eq!(pins.trusted_operator_keys.len(), 2);
            assert_eq!(pins.trusted_witness_keys.len(), 3);
            assert_eq!(
                pins.trusted_witness_keys
                    .iter()
                    .filter(|w| w.public_key.len() == 1312)
                    .count(),
                1
            );
        } else {
            let _: ReceiptBundle = read_fixture(name);
        }
        // Decode escapes first, so spelling a character as a JSON escape cannot hide it.
        let json = serde_json::to_string(&read_fixture::<serde_json::Value>(name)).unwrap();
        let folded = json.to_ascii_lowercase();
        for forbidden in [
            "cose",
            "private_key",
            "secret_key",
            "signing_key",
            "\"seed\"",
            "\"subject_id\"",
        ] {
            assert!(
                !folded.contains(forbidden),
                "{name}: forbidden marker {forbidden:?}"
            );
        }
    }
}

#[test]
fn generate_fixtures_reproduces_committed_bytes_in_two_clean_directories() {
    let dir = Scratch::new("generation");
    check_file_set(&workspace().join("fixtures"));
    let reference = FILES.map(|name| (name, fs::read(fixture(name)).unwrap()));
    for run in ["first", "second"] {
        let destination = dir.0.join(run);
        fs::create_dir(&destination).unwrap();
        let output = Command::new(CLI)
            .current_dir(&dir.0)
            .arg("generate-fixtures")
            .arg(&destination)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(0),
            "generate-fixtures: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        check_file_set(&destination);
        for (name, expected) in &reference {
            let generated = fs::read(destination.join(name)).unwrap();
            assert!(
                generated == *expected,
                "{run} generation differs from committed {name}"
            );
        }
    }
    for (name, expected) in reference {
        assert!(
            fs::read(fixture(name)).unwrap() == expected,
            "generator changed committed {name}"
        );
    }
}
