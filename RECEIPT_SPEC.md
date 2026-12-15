# RECEIPT_SPEC.md — `sigil-local-json-v1`

**Open-SIGIL v0.1.0 · Normative Profile · MPL-2.0**

> **No-theatre rule:** Every normative requirement in this specification maps directly to an executable test in `sigil-core`, a golden fixture in `fixtures/`, or a proof step in `crates/sigil-core/examples/clinic_audit.rs`.

---

## 1. Scope & Wire Format

`sigil-local-json-v1` is a deterministic, self-contained JSON Receipt Bundle for offline, SCITT-aligned transparency verification (`RFC 9943`). It composes a Signed Tree Head (`STH`), an `RFC 9162` inclusion proof, an optional dual-STH consistency proof, a signed `LogEntry`, an optional flat sibling `LinkedAuthorizationProof`, and C2SP witness cosignatures.

**Explicit wire-format boundary:** COSE (`RFC 9052`) and COSE Receipts (`RFC 9942`) are binary CBOR formats. `sigil-local-json-v1` is **JCS-JSON** (`RFC 8785`), not COSE. Binary COSE/CBOR wire encoding (`sigil-cose-v1`) is scheduled for Q1 `v0.2.0`.

---

## 2. Canonicalization & Hashing Discipline

- **Canonical JSON:** All hashed and signed payloads MUST be serialized with RFC 8785 JSON Canonicalization Scheme (`JCS`). Floating-point types (`f32`/`f64`) are prohibited in protocol structures.
- **RFC 9162 Merkle Hashing (§2.1.2):**
  - Leaf: `SHA-256(0x00 || JCS(LogEntry))`
  - Interior node: `SHA-256(0x01 || left_32 || right_32)`
  - String domain prefixes MUST NOT be used inside Merkle tree hashing.
- **Content Digests:** Raw payloads, displayed renderings, approved actions, and subject identifiers are committed with `SHA-384` (96 lowercase hex characters).
- **Operator Rolling `SHA-384` State Root:** `H_0 = 0x00^48`, `H_i = SHA-384(H_{i-1} || SHA-384(JCS(entry_i)))`. Authenticated inside `SthPayload.sha384_state_root_hex` for full-log O(N) auditors; NOT recomputed during single-bundle O(log N) inclusion verification.
- **Three-Witness Cross-Reference:** Every sealed entry is independently bound across (1) canonical entry bytes, (2) its `RFC 9162` Merkle inclusion path under a signed STH, and (3) its multi-envelope hybrid signature bundle.

---

## 3. Downgrade-Proof Multi-Envelope Signature Suite

Every signed artifact carries a `SignatureBundle`:

```json
{
  "suite": ["MlDsa65", "Ed25519"],
  "envelopes": [
    {
      "header": {
        "domain": "sigil:auth:v1",
        "suite": ["MlDsa65", "Ed25519"],
        "alg": "MlDsa65",
        "index": 0,
        "key_id": "0123456789abcdef"
      },
      "signature_hex": "..."
    },
    {
      "header": {
        "domain": "sigil:auth:v1",
        "suite": ["MlDsa65", "Ed25519"],
        "alg": "Ed25519",
        "index": 1,
        "key_id": "fedcba9876543210"
      },
      "signature_hex": "..."
    }
  ]
}
```

- **Preimage (normative):** `header.domain || 0x00 || JCS(header) || 0x00 || JCS(payload)`.
- **Domain prefixes (envelopes only):** `sigil:sth:v1`, `sigil:auth:v1`, `sigil:capsule:v1`, `sigil:erasure:v1`, `sigil:recovery:v1`, `sigil:fork:v1`.
- **All-of Verification:** Every envelope in `suite` MUST verify, and every envelope's signed `header.suite` MUST equal `bundle.suite` and `header.index` MUST match its ordinal position. Stripping `MlDsa65` fails with `SuiteCommitmentMismatch`.
- **Profiles:**
  - `sigil-local-json-v1` (v0.1.0 default): `["MlDsa65", "Ed25519"]` (hybrid post-quantum-ready).
  - `SlhDsaSha2_128s` (`FIPS 205`, 7,856-byte signatures): cold checkpoints and high-assurance human decisions only, behind `--features slh-dsa`.
  - `sigil-cnsa-v1` (`ML-DSA-87` + `SHA-384` throughout): Q2 roadmap; NOT claimed in v0.1.0.

---

## 4. STH Pinning (Errata 9316 & 9317) & C2SP Checkpoints

`RFC 9942` Errata 9316 (§5.2.1 inclusion) and 9317 (§5.3.1 consistency), reported 18 November 2026, note that `tree-size` and `leaf-index` carried in unprotected headers are not covered by the inclusion signature. `sigil-local-json-v1` closes both ambiguities:

1. **Inclusion Pinning (Erratum 9316):** `SthPayload` signs `(origin, tree_size, sha256_root_hex, sha384_state_root_hex, c2sp_checkpoint_body, ts_utc, actor_key_id)`. Verifiers MUST assert `inclusion.tree_size == sth.payload.tree_size` and `inclusion.leaf_index < sth.payload.tree_size` before recomputing the Merkle path.
2. **Consistency Pinning (Erratum 9317):** `ConsistencyReceipt` embeds **both** `first_sth` and `second_sth` so both tree sizes are cryptographically signed before verifying the `RFC 9162` consistency path.
3. **Pure 3-Line C2SP Checkpoint (`tlog-checkpoint` & `tlog-cosignature` v1.1.0):**
   - Body: `<origin>\n<tree_size>\n<base64(sha256_root)>\n` (no extension lines).
   - Operator line: C2SP type `0x01` (`Ed25519`).
   - Witness cosignatures: accept C2SP type `0x04` (`Ed25519` default) and `0x06` (`ML-DSA-44`, 1,312-byte public key over binary `CosignedSubtree` — MUST NOT accept `ML-DSA-65` under `0x06`).
   - Hybrid `[ML-DSA-65, Ed25519]` STH authenticity is enforced by `SignedTreeHead.signatures`.

---

## 5. Two-Phase Causal Authority & Receipt-as-Transfer-Unit

- **Phase 1 (`AuthorizationStatement`):** Human-signed *before* dispatch. Binds `rendering_hash`, `authorized_request_digest`, `cas_object_ref`, `supersedes`, one-time `authorization_id`, `nonce` (>= 128 bits), `initiator_kind`/`approver_kind` (`Agent` never self-approves; `Human -> Human` defaults to `DualControlRequired` with auditable `SoloHumanOverride`), `consent_epoch`, `kill_switch_epoch`, `authority_epoch`, `data_class`, `authority_tier` (`C` is compile-time non-executable), and `expiry_utc`.
- **Phase 2 (`ExecutionCapsule`):** Runtime-signed *after* pre-dispatch refusal, write-ahead intent, or terminal outcome.
  - Refusal: `verdict: Blocked | Denied`, `effect_mode: NotApplicable`, mandatory `refusal_reason`.
  - Write-Ahead Intent (atomically paired with local `authorization_id` consumption): `verdict: Deferred`, `effect_mode: NotApplicable`, `dispatched_request_digest: None`.
  - Terminal Outcome: links `intent_capsule_id`, `verdict: Executed | Errored | TimedOut`, `dispatched_request_digest: Some(...)`, and `effect_mode: Confirmed` (mandatory `confirmed_effect_digest`) or `DispatchedUnconfirmed`.
- **Transferable Acceptance:** A `ReceiptBundle` is self-contained and verifiable offline without contacting the producer. Verification produces no side effect on producer state and yields a three-valued outcome.

---

## 6. Normative 12-Step Three-Valued Verification Order

Verifiers MUST return `Valid` (CLI exit `0`), `Invalid` (exit `1`), or `Indeterminate` (exit `2`):

1. **Profile, Schema & Presence Invariant:** Assert `profile == "sigil-local-json-v1"`. Enforce `linked_authorization`: `None` for `Authorization`/`Erasure`/`Recovery`; `Some` for `ExecutionCapsule` when `verdict` is `Executed`/`Deferred` OR `authorization_statement_id.is_some()`; `None` + mandatory `refusal_reason` for pre-authorization `Blocked`/`Denied` refusals.
2. **STH C2SP Body Match:** Recompute 3-line C2SP body from `SthPayload` and assert byte equality (`Invalid: SthBodyMismatch`).
3. **STH Multi-Envelope & Operator Check:** Verify all `sth.signatures` (`sigil:sth:v1`) and `c2sp_operator_sig_line` (`0x01`). Unknown key / disabled alg -> `Indeterminate`; bad sig / suite mismatch -> `Invalid`.
4. **Erratum 9316 Guard:** Assert `inclusion.tree_size == sth.payload.tree_size` and `leaf_index < tree_size` (`Invalid: TreeSizeMismatch`).
5. **RFC 9162 Inclusion Proof:** Compute `SHA-256(0x00 || JCS(entry))` and verify `audit_path_hex` against `sth.payload.sha256_root_hex` (`Invalid: InclusionProofFailed`).
6. **Erratum 9317 Guard (if `consistency` present):** Verify both `first_sth` and `second_sth` via Steps 2–3, assert `first_size <= second_size`, and verify the `RFC 9162` consistency proof (`Invalid: ConsistencyProofFailed`).
7. **Entry Multi-Envelope Check:** Verify `entry_signatures` using the variant's exact domain prefix (`sigil:auth:v1`, `sigil:capsule:v1`, `sigil:erasure:v1`, `sigil:recovery:v1`).
8. **Controls, Separation & Sequence Floor:** For `Authorization`: `approver_kind == Human`, enforce separation rule, `nonce >= 32` hex chars. For all entries: `seq >= 1`; if `policy.stream_floors` contains `stream_id`, assert `seq > floor` (`Invalid: StaleSequenceNumber`); if floor required and missing -> `Indeterminate: MissingStreamFloor`. Verify `live_state` epochs/expiry/consumption when supplied.
9. **Flat Causal Chain & STH Binding (`ExecutionCapsule`):** Enforce `human_disposed => approver_id.is_some()`, `Confirmed => confirmed_effect_digest.is_some()`, `Deferred => effect_mode == NotApplicable`. When `linked_authorization` is `Some`: select `auth_sth = sth_override.as_ref().unwrap_or(&bundle.sth)` (verifying `sth_override` via Steps 2–3 if `Some`), verify inclusion against `auth_sth.payload.tree_size` and `sha256_root_hex`, verify hybrid sigs + Step 8 controls once (zero recursion); if `sth_override` is `None`, assert `linked.inclusion.leaf_index < bundle.inclusion.leaf_index`. Assert ID/digest match and require `divergence_reason` if `dispatched_request_digest != Some(authorized_request_digest)`.
10. **C2SP Witness Quorum:** Verify each `WitnessCosignature` against distinct pinned witness keys (distinct from operator key). Enforce `0x04` <-> Ed25519 and `0x06` <-> 1,312-byte ML-DSA-44 (`Invalid` on bad sig or key mismatch; `Indeterminate: InsufficientWitnessQuorum` if valid count < threshold).
11. **Erasure Policy (`ErasureTransition`):** Assert `subject_id_sha384` is 96 lowercase hex chars (zero raw PII) and `destruction_evidence_level >= policy.min_erasure_evidence` (`Indeterminate` if below policy).
12. **Verdict Aggregation:** Any `Invalid` -> `Invalid`; else any `Indeterminate` -> `Indeterminate`; else `Valid`.
