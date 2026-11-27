# Conformance, confinement, native qualification and release hygiene

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `README.md:20`
- `docs/lab-testing.md:1`
- `docs/keyvault-ssh-new-keys.md:347`
- `LOGBOOK.md:6`

## 2. Terminology and numbered rule inventory

- VW-QUALIFICATION-CI-001 [decided]: Mac fake/software tests MUST inherit exec-level confinement before native startup; real Keychain/biometrics MUST require separate attended lane. Native canary MUST establish actual denied nonexistent-item lookup, never silent missing-gate pass.

- VW-QUALIFICATION-CI-002 [decided]: Full suite MUST run race/count1/static checks with six independently pinned offline fixture binaries; missing fixtures MUST report NOT RUN/nonzero, never skip/package exclusion as green. Native code-identity lane MUST run serially under account lock, healthy host-watch and finite retained-tree cleanup rules.

- VW-QUALIFICATION-CI-003 [decided]: Exact signed source/artifacts/runtime checks MUST precede adoption claims. Native root qualification builder MUST reject ambient GOROOT/relative tools/wrong exact go1.26.10 target; native archive/header receipts MUST remain matched. Uncompiled Swift or skipped native case MUST remain unverified.

- VW-QUALIFICATION-CI-004 [decided]: Transient artifacts/caches/logs MUST live outside repository; signed commits and strict graph validation MUST evidence landing. Existing installed trusted paths/ACLs MUST never be repointed automatically.

- VW-QUALIFICATION-CI-005 [open]: LOGBOOK native Swift test compile/source adjustments and trimpath tool discovery are historical prepared/pending evidence, not final runtime acceptance. Native/live qualification cannot be inferred from portable or race fixtures. Implementations MUST refuse the affected operation until its stated gates pass.

- VW-QUALIFICATION-CI-006 [open]: Historical build examples and native archive generation still use repository .temp staging. External scratch is the required direction; the native receipt-bound staging implementation needs its own reviewed change before those paths can be relocated. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Linux full package race+vet with supervisor aggregate timeout/owned-tree cleanup and >=72 vectors; native compile/run verdict per lane, exact artifact/source pins and strict board 0errors/0warnings.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
