# Linux Ed25519 evidence and application-source composition

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `docs/linux-a2a-key-evidence.md:28`
- `docs/linux-application-source.md:1`

## 2. Terminology and numbered rule inventory

- VW-LINUX-EVIDENCE-001 [decided]: Linux subject MUST be Ed25519 with exact purpose5 service-root attestation and six-field current active binding; authenticated full MXID MUST index independently protected key/UID/registration pins. Display names/registry responses MUST NOT appoint trust roots.

- VW-LINUX-EVIDENCE-002 [decided]: Evidence MUST fetch exact original attestation by content ID, refresh current generation per invocation, preserve copied original bytes, both pinned scoped snapshots, qualified clock/history and independent exact-request A2 assurance. Identity A1 MUST NOT synthesize A2.

- VW-LINUX-EVIDENCE-003 [decided]: All four application-source bindings MUST be explicit; missing/nil/zero source MUST refuse. No endpoint/clock/signer/default evidence fallback or forever cache MUST exist; final sampling MUST remain under receiver admission lock.

- VW-LINUX-EVIDENCE-004 [open]: Authenticated read/disclosure principal, original-byte source/revision, independent currentness/high-water/restart recovery, snapshot rollback custody, qualified time/A2 and finite transport deadlines must be accepted before protected adapter activation. Keymaker registration/enrollment does not supply purpose4 author or grant authority. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- By-ID mismatch, all six binding fields, 86400s attestation boundary, unavailable/stale/conflict generation, A1-only/final-generation change and zero reservation/effect refusal neighbors.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
