#![forbid(unsafe_code)]

mod fixtures;

use std::collections::BTreeMap;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sigil_core::crypto::PublicKey;
use sigil_core::receipt::{
    ReceiptBundle, VerificationPolicy, VerificationReport, VerificationStatus,
};
use sigil_core::witness::TrustedWitness;

#[derive(Parser)]
#[command(
    name = "sigil-verify",
    version,
    disable_help_subcommand = true,
    about = "Offline verifier for hybrid post-quantum-ready SIGIL receipts"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Input {
    path: PathBuf,
    /// Locally provisioned public pins, never keys from the artifact being verified.
    #[arg(long, value_name = "PATH")]
    trust_anchors: PathBuf,
}

#[derive(Subcommand)]
enum Command {
    /// Verify a flat receipt bundle and any linked evidence.
    Bundle {
        #[command(flatten)]
        input: Input,
        #[arg(long)]
        require_witness_quorum: bool,
        /// Require sequence > floor for this stream. Repeating a stream keeps its highest floor.
        #[arg(long, value_name = "ID=SEQ", value_parser = parse_floor)]
        stream_floor: Vec<(String, u64)>,
    },
    /// Verify a signed tree head and its operator checkpoint note.
    Sth(Input),
    /// Verify both signed heads and their append-only consistency proof.
    Consistency(Input),
    /// Verify a witnessed pair of conflicting checkpoints.
    ForkProof(Input),
    /// Generate the six reproducible public test vectors. Their keys are not production pins.
    GenerateFixtures { dir: PathBuf },
}

fn parse_floor(input: &str) -> Result<(String, u64), &'static str> {
    let (id, seq) = input.split_once('=').ok_or("expected ID=SEQ")?;
    if id.len() != 32 || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("ID must be a 128-bit lowercase hex stream identifier");
    }
    if !seq.bytes().all(|b| b.is_ascii_digit()) {
        return Err("SEQ must be an unsigned decimal integer");
    }
    Ok((id.into(), seq.parse().map_err(|_| "SEQ must fit in a u64")?))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustAnchors {
    origin: String,
    operator_name: String,
    trusted_operator_keys: Vec<PublicKey>,
    trusted_approver_keys: BTreeMap<String, Vec<PublicKey>>,
    trusted_witness_keys: Vec<TrustedWitness>,
}

impl From<TrustAnchors> for VerificationPolicy {
    fn from(anchors: TrustAnchors) -> Self {
        Self {
            origin: Some(anchors.origin),
            operator_name: Some(anchors.operator_name),
            trusted_operator_keys: anchors.trusted_operator_keys,
            trusted_approver_keys: anchors.trusted_approver_keys.into_iter().collect(),
            trusted_witness_keys: anchors.trusted_witness_keys,
            ..Self::default()
        }
    }
}

fn read_json<T: DeserializeOwned>(path: &Path) -> serde_json::Result<T> {
    serde_json::from_reader(BufReader::new(
        File::open(path).map_err(serde_json::Error::io)?,
    ))
}

fn verdict(status: VerificationStatus) -> (&'static str, ExitCode) {
    match status {
        VerificationStatus::Valid => ("VALID", ExitCode::SUCCESS),
        VerificationStatus::Invalid => ("INVALID", ExitCode::FAILURE),
        VerificationStatus::Indeterminate => ("INDETERMINATE", ExitCode::from(2)),
    }
}

fn verify<T: DeserializeOwned>(
    input: Input,
    field: &str,
    check: impl FnOnce(&T, &mut VerificationPolicy) -> VerificationReport,
) -> ExitCode {
    use VerificationStatus::{Indeterminate, Invalid};
    let artifact = match read_json(&input.path) {
        Ok(artifact) => artifact,
        Err(error) => {
            let (status, token) = if error.is_io() {
                (Indeterminate, "InputUnavailable")
            } else {
                (Invalid, "InvalidSchema")
            };
            let (label, code) = verdict(status);
            println!("{label}\nL1 {field} {token}: {error}");
            return code;
        }
    };
    // Still diagnose invalid structure/proofs if local trust could not be loaded.
    let (mut policy, trust_error) = match read_json::<TrustAnchors>(&input.trust_anchors) {
        Ok(anchors) => (anchors.into(), None),
        Err(error) => (VerificationPolicy::default(), Some(error)),
    };
    let report = check(&artifact, &mut policy);
    let (label, code) = verdict(if trust_error.is_some() && report.status != Invalid {
        Indeterminate
    } else {
        report.status
    });
    println!("{label}");
    if let Some(error) = trust_error {
        println!("L2 trust_anchors TrustAnchorsUnavailable: {error}");
    }
    for finding in report.findings {
        println!(
            "{:?} {} {:?} (step {}, {}): {}",
            finding.layer,
            finding.field,
            finding.code,
            finding.step,
            verdict(finding.status).0,
            finding.reason
        );
    }
    code
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) if !error.use_stderr() => {
            let _ = error.print();
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            eprintln!("INDETERMINATE\nL1 arguments InvalidArguments: {error}");
            return ExitCode::from(2);
        }
    };
    match cli.command {
        Command::Bundle {
            input,
            require_witness_quorum,
            stream_floor,
        } => verify(input, "bundle", |bundle: &ReceiptBundle, policy| {
            policy.require_witness_quorum = require_witness_quorum;
            for (id, seq) in stream_floor {
                let floor = policy.stream_floors.entry(id).or_default();
                *floor = (*floor).max(seq);
            }
            bundle.verify(policy)
        }),
        Command::Sth(input) => verify(input, "sth", |head, policy| policy.verify_sth(head)),
        Command::Consistency(input) => verify(input, "consistency", |proof, policy| {
            policy.verify_consistency(proof)
        }),
        Command::ForkProof(input) => verify(input, "fork_proof", |proof, policy| {
            policy.verify_fork_proof(proof)
        }),
        Command::GenerateFixtures { dir } => match fixtures::generate(&dir) {
            Ok(()) => {
                println!("Generated six public test fixtures.");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("Fixture generation failed: {error}");
                ExitCode::FAILURE
            }
        },
    }
}
