# One-year owner authority design on Matrix cross-signing master identity

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `TASK-261104-l2fkt1 README; dated owner 2026-11-04`
- `PRIMARY-GOAL-261031-z1h9ch revisions 8,9`

## 2. Terminology and numbered rule inventory

- VW-MATRIX-MASTER-OWNER-ROOT-001 [decided]: The future owner-root design MUST use the selected Matrix cross-signing master-key identity rather than silently create a new root.

- VW-MATRIX-MASTER-OWNER-ROOT-002 [decided]: The requested interval MUST be one year and scope MUST separately describe host, organization and project authority without implying blanket destructive rights.

- VW-MATRIX-MASTER-OWNER-ROOT-003 [decided]: Verified device projections, expiry/revocation/master-reset behavior and exact typed review MUST be explicit.

- VW-MATRIX-MASTER-OWNER-ROOT-004 [decided]: Corporate client/employer names and content MUST remain separate local private custody outside public product artifacts.

- VW-MATRIX-MASTER-OWNER-ROOT-005 [open]: Accepted exact master-key identity proof, device-chain projection, scope, reset and revocation contracts remain required; this is design after G2, not issued authority. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Positive authentic master/device chain and exact scope; wrong device/master, reset, stale evidence, expired/revoked or broader request refuses without effect.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
