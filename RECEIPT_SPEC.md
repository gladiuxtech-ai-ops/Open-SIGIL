\# RECEIPT\_SPEC.md — `sigil-local-json-v1`

&#x20;

\*\*open-sigil v0.1.0 · Normative Profile · MPL-2.0\*\*

&#x20;

> \*\*No-theatre rule:\*\* Every normative requirement in this specification maps directly to an executable test in `sigil-core`, a golden fixture in `fixtures/`, or a proof step in `crates/sigil-core/examples/clinic\_audit.rs`.

&#x20;

\---

&#x20;

\## 1. Scope \& Wire Format

&#x20;

`sigil-local-json-v1` is a deterministic, self-contained JSON Receipt Bundle for offline, SCITT-aligned transparency verification (`RFC 9943`). It composes a Signed Tree Head (`STH`), an `RFC 9162` inclusion proof, an optional dual-STH consistency proof, a signed `LogEntry`, an optional flat sibling `LinkedAuthorizationProof`, and C2SP witness cosignatures.

&#x20;

\*\*Explicit wire-format boundary:\*\* COSE (`RFC 9052`) and COSE Receipts (`RFC 9942`) are binary CBOR formats. `sigil-local-json-v1` is \*\*JCS-JSON\*\* (`RFC 8785`), not COSE. Binary COSE/CBOR wire encoding (`sigil-cose-v1`) is scheduled for Q1 `v0.2.0`.

&#x20;

\---

&#x20;

\## 2. Canonicalization \& Hashing Discipline

&#x20;

\- \*\*Canonical JSON:\*\* All hashed and signed payloads MUST be serialized with RFC 8785 JSON Canonicalization Scheme (`JCS`). Floating-point types (`f32`/`f64`) are prohibited in protocol structures.

\- \*\*RFC 9162 Merkle Hashing (§2.1.2):\*\*

&#x20; - Leaf: `SHA-256(0x00 || JCS(LogEntry))`

&#x20; - Interior node: `SHA-256(0x01 || left\_32 || right\_32)`

&#x20; - String domain prefixes MUST NOT be used inside Merkle tree hashing.

\- \*\*Content Digests:\*\* Raw payloads, displayed renderings, approved actions, and subject identifiers are committed with `SHA-384` (96 lowercase hex characters).

\- \*\*Operator Rolling `SHA-384` State Root:\*\* `H\_0 = 0x00^48`, `H\_i = SHA-384(H\_{i-1} || SHA-384(JCS(entry\_i)))`. Authenticated inside `SthPayload.sha384\_state\_root\_hex` for full-log O(N) auditors; NOT recomputed during single-bundle O(log N) inclusion verification.

\- \*\*Three-Witness Cross-Reference:\*\* Every sealed entry is independently bound across (1) canonical entry bytes, (2) its `RFC 9162` Merkle inclusion path under a signed STH, and (3) its multi-envelope hybrid signature bundle.

&#x20;

\---

&#x20;

\## 3. Downgrade-Proof Multi-Envelope Signature Suite

&#x20;

Every signed artifact carries a `SignatureBundle`:

&#x20;

```json

{

&#x20; "suite": \["MlDsa65", "Ed25519"],

&#x20; "envelopes": \[

&#x20;   {

&#x20;     "header": {

&#x20;       "domain": "sigil:auth:v1",

&#x20;       "suite": \["MlDsa65", "Ed25519"],

&#x20;       "alg": "MlDsa65",

&#x20;       "index": 0,

&#x20;       "key\_id": "0123456789abcdef"

&#x20;     },

&#x20;     "signature\_hex": "..."

&#x20;   },

&#x20;   {

&#x20;     "header": {

&#x20;       "domain": "sigil:auth:v1",

&#x20;       "suite": \["MlDsa65", "Ed25519"],

&#x20;       "alg": "Ed25519",

&#x20;       "index": 1,

&#x20;       "key\_id": "fedcba9876543210"

&#x20;     },

&#x20;     "signature\_hex": "..."

&#x20;   }

&#x20; ]

}

```

&#x20;

\- \*\*Preimage (normative):\*\* `header.domain || 0x00 || JCS(header) || 0x00 || JCS(payload)`.

\- \*\*Domain prefixes (envelopes only):\*\* `sigil:sth:v1`, `sigil:auth:v1`, `sigil:capsule:v1`, `sigil:erasure:v1`, `sigil:recovery:v1`, `sigil:fork:v1`.

\- \*\*All-of Verification:\*\* Every envelope in `suite` MUST verify, and every envelope's signed `header.suite` MUST equal `bundle.suite` and `header.index` MUST match its ordinal position. Stripping `MlDsa65` fails with `SuiteCommitmentMismatch`.

\- \*\*Profiles:\*\*

&#x20; - `sigil-local-json-v1` (v0.1.0 default): `\["MlDsa65", "Ed25519"]` (hybrid post-quantum-ready).

&#x20; - `SlhDsaSha2\_128s` (`FIPS 205`, 7,856-byte signatures): cold checkpoints and high-assurance human decisions only, behind `--features slh-dsa`.

&#x20; - `sigil-cnsa-v1` (`ML-DSA-87` + `SHA-384` throughout): Q2 roadmap; NOT claimed in v0.1.0.

&#x20;

\---

&#x20;

\## 4. STH Pinning (Errata 9316 \& 9317) \& C2SP Checkpoints

&#x20;

`RFC 9942` Errata 9316 (§5.2.1 inclusion) and 9317 (§5.3.1 consistency), reported 18 November 2026, note that `tree-size` and `leaf-index` carried in unprotected headers are not covered by the inclusion signature. `sigil-local-json-v1` closes both ambiguities:

&#x20;

1\. \*\*Inclusion Pinning (Erratum 9316):\*\* `SthPayload` signs `(origin, tree\_size, sha256\_root\_hex, sha384\_state\_root\_hex, c2sp\_checkpoint\_body, ts\_utc, actor\_key\_id)`. Verifiers MUST assert `inclusion.tree\_size == sth.payload.tree\_size` and `inclusion.leaf\_index < sth.payload.tree\_size` before recomputing the Merkle path.

2\. \*\*Consistency Pinning (Erratum 9317):\*\* `ConsistencyReceipt` embeds \*\*both\*\* `first\_sth` and `second\_sth` so both tree sizes are cryptographically signed before verifying the `RFC 9162` consistency path.

3\. \*\*Pure 3-Line C2SP Checkpoint (`tlog-checkpoint` v1.1.0):\*\*

&#x20;  - Body: `<origin>\\n<tree\_size>\\n<base64(sha256\_root)>\\n` (no extension lines).

&#x20;  - Operator line: C2SP type `0x01` (`Ed25519`).

&#x20;  - Witness cosignatures: accept C2SP type `0x04` (`Ed25519` default) and `0x06` (`ML-DSA-44`, 1,312-byte public key — MUST NOT accept `ML-DSA-65` under `0x06`).

&#x20;  - Hybrid `\[ML-DSA-65, Ed25519]` STH authenticity is enforced by `SignedTreeHead.signatures`.

&#x20;

\---

&#x20;

\## 5. Two-Phase Causal Authority \& Receipt-as-Transfer-Unit

&#x20;

\- \*\*Phase 1 (`AuthorizationStatement`):\*\* Human-signed \*before\* dispatch. Binds `rendering\_hash`, `authorized\_request\_digest`, `cas\_object\_ref`, `supersedes`, one-time `authorization\_id`, `nonce` (>= 128 bits), `initiator\_kind`/`approver\_kind` (`Agent` never self-approves; `Human -> Human` defaults to `DualControlRequired` with auditable `SoloHumanOverride`), `consent\_epoch`, `kill\_switch\_epoch`, `authority\_epoch`, `data\_class`, `authority\_tier` (`C` is compile-time non-executable), and `expiry\_utc`.

\- \*\*Phase 2 (`ExecutionCapsule`):\*\* Runtime-signed \*after\* pre-dispatch refusal, write-ahead intent, or terminal outcome.

&#x20; - Refusal: `verdict: Blocked | Denied`, `effect\_mode: NotApplicable`, mandatory `refusal\_reason`.

&#x20; - Write-Ahead Intent (atomically paired with local `authorization\_id` consumption): `verdict: Deferred`, `effect\_mode: NotApplicable`, `dispatched\_request\_digest: None`.

&#x20; - Terminal Outcome: links `intent\_capsule\_id`, `verdict: Executed | Errored | TimedOut`, `dispatched\_request\_digest: Some(...)`, and `effect\_mode: Confirmed` (mandatory `confirmed\_effect\_digest`) or `DispatchedUnconfirmed`.

\- \*\*Transferable Acceptance:\*\* A `ReceiptBundle` is self-contained and verifiable offline without contacting the producer. Verification produces no side effect on producer state and yields a three-valued outcome.

&#x20;

\---

&#x20;

\## 6. Normative 12-Step Three-Valued Verification Order

&#x20;

Verifiers MUST return `Valid` (CLI exit `0`), `Invalid` (exit `1`), or `Indeterminate` (exit `2`):

&#x20;

1\. \*\*Profile, Schema \& Presence Invariant:\*\* Assert `profile == "sigil-local-json-v1"`. Enforce `linked\_authorization`: `None` for `Authorization`/`Erasure`/`Recovery`; `Some` for `ExecutionCapsule` when `verdict` is `Executed`/`Deferred` OR `authorization\_statement\_id.is\_some()`; `None` + mandatory `refusal\_reason` for pre-authorization `Blocked`/`Denied` refusals.

2\. \*\*STH C2SP Body Match:\*\* Recompute 3-line C2SP body from `SthPayload` and assert byte equality (`Invalid: SthBodyMismatch`).

3\. \*\*STH Multi-Envelope \& Operator Check:\*\* Verify all `sth.signatures` (`sigil:sth:v1`) and `c2sp\_operator\_sig\_line` (`0x01`). Unknown key / disabled alg -> `Indeterminate`; bad sig / suite mismatch -> `Invalid`.

4\. \*\*Erratum 9316 Guard:\*\* Assert `inclusion.tree\_size == sth.payload.tree\_size` and `leaf\_index < tree\_size` (`Invalid: TreeSizeMismatch`).

5\. \*\*RFC 9162 Inclusion Proof:\*\* Compute `SHA-256(0x00 || JCS(entry))` and verify `audit\_path\_hex` against `sth.payload.sha256\_root\_hex` (`Invalid: InclusionProofFailed`).

6\. \*\*Erratum 9317 Guard (if `consistency` present):\*\* Verify both `first\_sth` and `second\_sth` via Steps 2–3, assert `first\_size <= second\_size`, and verify the `RFC 9162` consistency proof (`Invalid: ConsistencyProofFailed`).

7\. \*\*Entry Multi-Envelope Check:\*\* Verify `entry\_signatures` using the variant's exact domain prefix (`sigil:auth:v1`, `sigil:capsule:v1`, `sigil:erasure:v1`, `sigil:recovery:v1`).

8\. \*\*Controls, Separation \& Sequence Floor:\*\* For `Authorization`: `approver\_kind == Human`, enforce separation rule, `nonce >= 32` hex chars. For all entries: `seq >= 1`; if `policy.stream\_floors` contains `stream\_id`, assert `seq > floor` (`Invalid: StaleSequenceNumber`); if floor required and missing -> `Indeterminate: MissingStreamFloor`. Verify `live\_state` epochs/expiry/consumption when supplied.

9\. \*\*Flat Causal Chain \& STH Binding (`ExecutionCapsule`):\*\* Enforce `human\_disposed => approver\_id.is\_some()`, `Confirmed => confirmed\_effect\_digest.is\_some()`, `Deferred => effect\_mode == NotApplicable`. When `linked\_authorization` is `Some`: select `auth\_sth = sth\_override.as\_ref().unwrap\_or(\&bundle.sth)` (verifying `sth\_override` via Steps 2–3 if `Some`), verify inclusion against `auth\_sth.payload.tree\_size` and `sha256\_root\_hex`, verify hybrid sigs + Step 8 controls once (zero recursion); if `sth\_override` is `None`, assert `linked.inclusion.leaf\_index < bundle.inclusion.leaf\_index`. Assert ID/digest match and require `divergence\_reason` if `dispatched\_request\_digest != Some(authorized\_request\_digest)`.

10\. \*\*C2SP Witness Quorum:\*\* Verify each `WitnessCosignature` against distinct pinned witness keys (distinct from operator key). Enforce `0x04` <-> Ed25519 and `0x06` <-> 1,312-byte ML-DSA-44 (`Invalid` on bad sig or key mismatch; `Indeterminate: InsufficientWitnessQuorum` if valid count < threshold).

11\. \*\*Erasure Policy (`ErasureTransition`):\*\* Assert `subject\_id\_sha384` is 96 lowercase hex chars (zero raw PII) and `destruction\_evidence\_level >= policy.min\_erasure\_evidence` (`Indeterminate` if below policy).

12\. \*\*Verdict Aggregation:\*\* Any `Invalid` -> `Invalid`; else any `Indeterminate` -> `Indeterminate`; else `Valid`.



