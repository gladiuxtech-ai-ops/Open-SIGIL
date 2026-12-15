# THREAT_MODEL.md

**Open-SIGIL v0.1.0 · Honest Security Boundaries · MPL-2.0**

`Open-SIGIL` protects decision provenance, human authorization boundaries, O(1) rollback integrity, and lawful erasure transitions for local-first AI systems. Technical reviewers and adopters should evaluate this crate strictly against what it stops and what remains explicitly out of scope.

---

## 1. What `Open-SIGIL` v0.1.0 Stops

- **Silent tampering with sealed statements or content:** Enforced by multi-envelope hybrid signatures (`ML-DSA-65 + Ed25519`), `RFC 9162` Merkle inclusion proofs, and signed `SignedTreeHead` commitments.
- **Post-quantum downgrade attacks:** Stripping `ML-DSA-65` from a `SignatureBundle` invalidates the remaining `Ed25519` envelope's signed `ProtectedEnvelopeHeader.suite` commitment (`SuiteCommitmentMismatch`).
- **RFC 9942 Errata 9316 & 9317 tree-size / leaf-index spoofing:** Inclusion verification requires `inclusion.tree_size == sth.payload.tree_size`; consistency verification embeds and verifies both signed `SignedTreeHead`s.
- **Unconsented processing after consent withdrawal:** Receipt-gated executors fail closed on `consent_epoch` mismatch and emit a signed `Denied`/`Blocked` refusal capsule.
- **Autonomous Tier-C execution:** Structurally unrepresentable in Rust's type system (`TierCDraftOnly` does not implement the sealed `ExecutableTier` trait; verified by a `compile_fail` doctest).
- **Agent self-approval and replay (within local ledger / policy floor):** Agents are unconditionally barred from self-approving (`approver_kind` MUST be `Human`); one-time `authorization_id`, >= 128-bit `nonce`, `kill_switch_epoch`, `expiry_utc`, and policy-supplied `stream_floors` block stale or replayed authorizations.
- **Mid-dispatch crash ambiguity:** Write-ahead consumption records an explicit `Deferred` / `NotApplicable` intent capsule atomically with token consumption so crashes leave an honest unresolved intent instead of silently replaying an effect.
- **Silent local history rewrite (while witness quorum remains independent):** 2-of-3 distinct C2SP witness cosignatures (`0x04` Ed25519 / `0x06` ML-DSA-44) refuse inconsistent extensions and expose equivocation via portable `ForkProof`s.
- **Readable subject retention after erasure:** `shred_subject()` overwrites per-subject `Zeroizing` DEKs in RAM and removes them from local storage while preserving full Merkle chain validity via a signed `ErasureTransition`.

---

## 2. What `Open-SIGIL` v0.1.0 Does NOT Stop (Honest Residual Risks)

- **Compromised host + colluding witness quorum:** If an adversary controls the local database, operator private keys, *and* the witness quorum, they can fabricate a consistent alternative history. Witness cosigning detects local rewrites only while witnesses remain independent; it is not Byzantine fault tolerant against full collusion.
- **Compromised display / rooted UI ("what you see is not what you sign"):** `rendering_hash` makes a mismatch between displayed bytes and executed bytes *detectable post hoc* once inspected, not impossible on an already-rooted operating system.
- **Offline global one-time consumption:** One-time `authorization_id` consumption is enforced by the operator's local ledger. An offline verifier inspecting a single `ReceiptBundle` proves single consumption only within the evidence and policy state presented — not across unseen logs without shared state or witnesses.
- **Offline equivocation or freshness without witnesses:** Offline verification of a bare bundle without witness cosignatures proves issuer authenticity, not that the issuer never signed a conflicting tree elsewhere or when the bundle was minted.
- **Physical key annihilation under `SoftwareLog` erasure:** Wrapping DEKs in `zeroize::Zeroizing` prevents trivial heap persistence, and `ErasureTransition` records logged process intent, but `SoftwareLog` does **not** prove physical RAM, swap, SSD wear-leveling, or external backup erasure. Hardware-attested key destruction (`OsKeystore` / `HardwareAttested` via TPM/HSM) is a future profile.
- **Factual accuracy or absence of human coercion:** A valid receipt proves *which key signed which bytes under which policy state* — never that the human's decision was factually accurate or uncoerced.
- **Confidentiality of log metadata:** `SEAL` and `SIGN` prove integrity and authorship, not secrecy. Subject payloads live encrypted in L3 `STORE`, and `ErasureTransition` stores only `SHA-384(subject_id)`, but plaintext log metadata must still sit inside appropriately protected local storage.

---

## 3. Explicit Non-Claims

- We do **not** call v0.1.0 *"post-quantum"* without the hybrid qualifier; v0.1.0 is **hybrid post-quantum-ready** (`ML-DSA-65 + Ed25519`), retaining classical security against early ML-DSA implementation defects and quantum resistance against future classical breaks.
- We do **not** claim NSA CNSA 2.0 compliance in v0.1.0 (`ML-DSA-87` + `SHA-384/512` throughout is a Q2 roadmap profile).
- We do **not** label `.json` bundles as binary COSE Receipts (`RFC 9052` CBOR encoding is Q1 `v0.2.0`).
- We do **not** claim legal or regulatory certification from running a verifier; receipts supply verifiable technical evidence, not legal counsel.

---

## 4. Layer 7 Antifragility Cycle

Rather than hiding failures, `Open-SIGIL` seals failure events (`RecoveryEvent`) into portable public artifacts that harden downstream verifiers:

| Failure Mode | Sealed Recovery Artifact | Ecosystem Hardening Effect |
| --- | --- | --- |
| Equivocation / rollback | `ForkProof` + `RecoveryEvent::ForkDetected` | Exposes compromised operator; triggers re-genesis while keeping pre-fork witness-cosigned receipts verifiable. |
| Algorithm / library flaw | `RecoveryEvent::SuiteMigration` | Records key-epoch rotation to stronger suites while keeping historical suites verifiable for their valid window. |
| Witness diversity failure | `RecoveryEvent::WitnessCollusion` | Flags overlapping operator/jurisdiction keys in verifier witness policies. |
| Erasure assurance upgrade | `RecoveryEvent::EvidenceUpgrade` | Tracks migration from `SoftwareLog` to `OsKeystore` / `HardwareAttested` roots of trust. |

---

## 5. Verified Standards Referenced

- **NIST FIPS 204** — ML-DSA (`ML-DSA-65` default hybrid leg; `ML-DSA-44` for C2SP `0x06`)
- **NIST FIPS 205** — SLH-DSA (optional `--features slh-dsa` cold-checkpoint foundation)
- **RFC 8032** — Ed25519
- **RFC 8785** — JSON Canonicalization Scheme (`JCS`)
- **RFC 9052** — COSE (Q1 binary CBOR roadmap)
- **RFC 9162** — Certificate Transparency v2.0 Merkle tree (`§2.1.2` `0x00`/`0x01`, `§2.1.3` inclusion, `§2.1.4` consistency)
- **RFC 9942** (June 2026) — COSE Receipts + **Errata 9316 / 9317** (reported 18 November 2026)
- **RFC 9943** (June 2026) — SCITT Architecture
- **RFC 10073** (November 2026) — Composite ML-DSA hybrid security rationale
- **C2SP `tlog-checkpoint` & `tlog-cosignature` v1.1.0** — `0x01`, `0x04`, `0x06` checkpoint and cosignature formats
- **NSA CNSA 2.0** — Q2 `sigil-cnsa-v1` roadmap reference
