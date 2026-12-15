\# SEEDS.md — Committed Deliverables \& Roadmap

&#x20;

\*\*open-sigil v0.1.0 · MPL-2.0\*\*

&#x20;

This ledger distinguishes \*\*committed\*\* artifacts (verified by code, tests, or active integration contracts) from \*\*roadmap\*\* milestones so reviewers and adopters can audit real scope without speculation.

&#x20;

| Artifact / Milestone | Type | Dependency | Status | Target Window |

| --- | --- | --- | --- | --- |

| `open-sigil` v0.1.0 (`sigil-core` + `sigil-cli` + 7-proof `clinic\_audit`) | Pure-Rust workspace | Verified standards baseline | \*\*Committed\*\* | Dec 2026 |

| `sigil-local-json-v1` golden fixtures \& 12-step three-valued verifier | Test vectors + CLI | `sigil-core` v0.1.0 | \*\*Committed\*\* | Dec 2026 |

| Reference Adopter #1 integration (`Cortex Desktop` backend adapters) | Downstream adoption | `sigil-core` v0.1.0 | \*\*Committed\*\* | Post-v0.1.0 (Dec 2026–Q1 2027) |

| `sigil-cose-v1` binary COSE/CBOR wire encoding (`RFC 9052` / `RFC 9942`) | Crate upgrade (`v0.2.0`) | `sigil-core` v0.1.0 | \*\*Committed\*\* | Q1 2027 |

| Browser WASM offline verifier (`sigil-verify-wasm`) | Static web tool | `sigil-core` `wasm32` build | Roadmap | Q1 2027 |

| `sigil-foundation-v1` (`SLH-DSA-SHA2-128s` third envelope) | Feature profile | `fips205` + `v0.2.0` | Roadmap | Q1–Q2 2027 |

| `sigil-cnsa-v1` (`ML-DSA-87` + `SHA-384` throughout) | Feature profile | `v0.2.0` | Roadmap | Q2 2027 |

| `sigil-witness-daemon` (lightweight C2SP cooperative NGO witness) | Standalone binary | C2SP `0x04`/`0x06` core | Roadmap | Q2 2027 |

| `OsKeystore` \& `HardwareAttested` (TPM/HSM) erasure adapters | Platform adapters | L3 `STORE` trait | Roadmap | Q2–Q3 2027 |

| Community \& regulated-team field pilots (2–3 Australian orgs) | Open evaluation | `v0.2.0` + witness daemon | Roadmap | Q3 2027 |

| `open-sigil` v1.0 on crates.io + Regulatory Evidence Playbook | Stable release + guide | Field pilot findings | Roadmap | Q4 2027 |

&#x20;

\## Sustainability \& Governance

&#x20;

\- \*\*Permanent Public Core:\*\* `sigil-core`, `sigil-cli`, and the `RECEIPT\_SPEC.md` profile stay permanently free and open source under \*\*MPL-2.0\*\* with DCO sign-off.

\- \*\*Open-Core Sustainability:\*\* Downstream adopters — beginning with \*\*Cortex Desktop\*\* (GladiuxTech Pty Ltd) — build commercial desktop UX, local inference runtimes, and team sync around `sigil-core` without ever paywalling or closing the core verification layer.

\- \*\*Maintainer Continuity:\*\* Target minimum two independent maintainers for `sigil-core` and `sigil-cli` alongside an open witness-directory independence policy.



