\# open-sigil

&#x20;

\*\*Constitutional Memory: a local-first Rust contestability substrate that can prove, undo, and forget in the same audit trail.\*\*

&#x20;

\[!\[License: MPL-2.0](https://img.shields.io/badge/License-MPL--2.0-blue.svg)](LICENSE)

&#x20;

Every conventional record-keeping system traps resource-constrained and regulated organisations inside an impossible triad when running local AI over sensitive human records:

&#x20;

\- \*\*Immutable append-only audit logs\*\* can \*prove\* history, but cannot \*forget\* when a person withdraws consent and cannot cleanly \*undo\* erroneous AI-influenced state.

\- \*\*Standard databases and AI tools\*\* can \*undo\* and \*forget\*, but cannot \*prove\* anything once an administrator or model silently rewrites them.

\- \*\*Classical single-algorithm hash chains\*\* fail all three under privileged local rewrites, linear O(N) verification scans, and quantum-era signature deprecation.

&#x20;

`open-sigil` composes published cryptographic and transparency standards into a single pure-Rust, zero-C-dependency library and offline CLI verifier (`sigil-verify`) that resolves all three tensions in one portable receipt bundle — verifiable offline in seconds without trusting the software vendor.

&#x20;

> \*\*Honest positioning:\*\* `open-sigil` does not claim to invent transparency logs, crypto-shredding, or human-authorization receipts. Its contribution is the first vendor-neutral, local-first Rust implementation composing SCITT-aligned transparency (`RFC 9943`), STH-pinned `RFC 9162` Merkle proofs (closing `RFC 9942` Errata 9316 and 9317), downgrade-proof hybrid post-quantum-ready signature suites (`FIPS 204 ML-DSA-65 + Ed25519`), two-phase four-hash action binding, first-class refusal capsules, C2SP-conformant witness cosigning (`0x04` and `0x06`), O(1) content-addressed rollback, and memory-zeroized per-subject crypto-shredding.

&#x20;

\---

&#x20;

\## Seven-Layer Contestability Stack (`v0.1.0`)

&#x20;

| Layer | Responsibility | Normative v0.1.0 Mechanism | Honest Boundary |

| --- | --- | --- | --- |

| \*\*L1 · SEAL\*\* | Deterministic byte integrity | RFC 9162 Merkle leaf `SHA-256(0x00 || JCS(entry))` \& node `SHA-256(0x01 || L || R)`; `SHA-384` content digests; RFC 8785 JCS; string domain prefixes strictly on signed envelopes. | Proves byte integrity, not confidentiality or factual truth. |

| \*\*L2 · SIGN\*\* | Downgrade-proof hybrid authority | Multi-envelope `SignatureBundle` (`\["ML-DSA-65", "Ed25519"]`, all-of). Every envelope signs a protected header committing to the full ordered suite and index. Optional `SLH-DSA` (`FIPS 205`) behind `--features slh-dsa`. | Proves key authorization, not absence of coercion or an uncompromised OS. |

| \*\*L3 · STORE\*\* | O(1) rollback \& lawful erasure | Envelope-encrypted CAS (`XChaCha20-Poly1305`, per-subject `Zeroizing` DEK) addressed by `SHA-384(plaintext)`. `revert\_o1()` restores prior generations in O(1); `shred\_subject()` zeroizes DEK and emits `ErasureTransition`. | `SoftwareLog` erasure proves logged intent and key removal from app storage, not physical RAM/SSD annihilation. |

| \*\*L4 · BOUND\*\* | Tamper-evident ordering \& O(log N) proofs | RFC 9162 append-only tree + operator rolling `SHA-384` state commitment; `SignedTreeHead` pinning C2SP 3-line checkpoint; Errata 9316/9317 size-pinned inclusion \& dual-STH consistency proofs; policy-checked stream floors. | Inclusion proves membership at a signed size, not global completeness or freshness without witnesses. |

| \*\*L5 · AUTHORITY\*\* | Two-phase causal human authority | Phase 1 `AuthorizationStatement` (`rendering\_hash` + `authorized\_request\_digest`, separation of duties, epochs, one-time token) -> Write-Ahead Intent (`Deferred`/`NotApplicable`) -> Phase 2 `ExecutionCapsule` (every verdict including refusals). Tier-C execution is compile-time unrepresentable. | `rendering\_hash` makes UI-vs-action divergence detectable post hoc; one-time consumption is locally enforced. |

| \*\*L6 · WITNESS\*\* | Zero-PII non-equivocation | Pure 3-line C2SP `tlog-checkpoint` (`0x01` operator) + 2-of-3 distinct witness cosignatures supporting `0x04` (Ed25519) and `0x06` (ML-DSA-44, 1,312-byte key). Portable `ForkProof` on conflicting roots. | Detects silent rewrite only while witness quorum stays independent; not BFT against full collusion. |

| \*\*L7 · RECOVERY\*\* | Antifragile sealed failure response | Typed `RecoveryEvent` entries (`ForkDetected`, `SuiteMigration`, `HostCompromise`, `WitnessCollusion`, `EvidenceUpgrade`) sealed into the log; re-genesis preserves historical receipt verifiability. | Strengthens ecosystem verifiers only when fork/recovery artifacts are shared honestly. |

&#x20;

\---

&#x20;

\## Quickstart (3 Commands)

&#x20;

```bash

\# 1. Run the full test suite (includes RFC 8785, RFC 9162 vectors, and Tier-C compile\_fail proof)

cargo test --workspace

&#x20;

\# 2. Run the 7-proof synthetic public-interest demo (<3 seconds, zero PII)

cargo run --release -p sigil-core --example clinic\_audit

&#x20;

\# 3. Verify the golden fixtures offline (exit codes: 0 = VALID, 1 = INVALID, 2 = INDETERMINATE)

cargo run -p sigil-cli -- bundle fixtures/valid\_bundle.json \\

&#x20; --trust-anchors fixtures/trust\_anchors.json --require-witness-quorum

```

&#x20;

Test the fail-closed adversarial regression fixtures directly:

&#x20;

```bash

\# Erratum 9316 tree-size spoofing -> Exit 1 (INVALID: TreeSizeMismatch)

cargo run -p sigil-cli -- bundle fixtures/tampered\_sth\_size.json \\

&#x20; --trust-anchors fixtures/trust\_anchors.json --require-witness-quorum

&#x20;

\# Post-quantum stripping downgrade -> Exit 1 (INVALID: SuiteCommitmentMismatch)

cargo run -p sigil-cli -- bundle fixtures/tampered\_suite\_downgrade.json \\

&#x20; --trust-anchors fixtures/trust\_anchors.json --require-witness-quorum

&#x20;

\# 1-byte statement tamper -> Exit 1 (INVALID: InclusionProofFailed)

cargo run -p sigil-cli -- bundle fixtures/tampered\_statement\_byte.json \\

&#x20; --trust-anchors fixtures/trust\_anchors.json --require-witness-quorum

&#x20;

\# Valid signatures without required witness quorum -> Exit 2 (INDETERMINATE: InsufficientWitnessQuorum)

cargo run -p sigil-cli -- bundle fixtures/missing\_witness\_quorum.json \\

&#x20; --trust-anchors fixtures/trust\_anchors.json --require-witness-quorum

```

&#x20;

\---

&#x20;

\## Wire Format \& Terminology Honesty

&#x20;

\- \*\*`sigil-local-json-v1` (v0.1.0):\*\* Deterministic RFC 8785 JCS-JSON SCITT-aligned Receipt Bundle. It is \*\*not\*\* a binary COSE Receipt (`RFC 9052` is CBOR); binary COSE/CBOR encoding (`sigil-cose-v1`) is a Q1 `v0.2.0` deliverable.

\- \*\*Hybrid Post-Quantum-Ready:\*\* v0.1.0 requires \*both\* `ML-DSA-65` (`FIPS 204`) and `Ed25519` (`RFC 8032`) to verify. v0.1.0 does \*\*not\*\* claim NSA CNSA 2.0 compliance (`ML-DSA-87` + `SHA-384/512` throughout is scoped to the Q2 `sigil-cnsa-v1` profile).

&#x20;

\---

&#x20;

\## Documentation \& Governance

&#x20;

\- \[`RECEIPT\_SPEC.md`](RECEIPT\_SPEC.md) — Normative `sigil-local-json-v1` profile and 12-step three-valued verifier specification.

\- \[`THREAT\_MODEL.md`](THREAT\_MODEL.md) — Explicit security boundaries, residual risks, and Layer 7 antifragility cycle.

\- \[`SEEDS.md`](SEEDS.md) — Committed vs. roadmap derivative milestones and ecosystem adoption path.

\- \*\*License \& Contributions:\*\* Licensed permanently under \[MPL-2.0](LICENSE). Contributions use DCO sign-off (no CLA / no copyright assignment). The `sigil-core` protocol crate carries zero client data and zero telemetry.

\- \*\*Reference Adopter #1:\*\* \*\*Cortex Desktop\*\* (developed by GladiuxTech Pty Ltd) is planned as the first downstream application adopter consuming `sigil-core` through thin backend adapters while keeping verification 100% open and independently checkable via `sigil-verify`.



