# Application-key a2a original-event verification and execution

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `README.md:725`
- `agents/skills/swarma-keyvault/references/a2a.md`

## 2. Terminology and numbered rule inventory

- VW-A2A-MEDIATION-001 [decided]: a2a profile MUST remain distinct: full MXID/P-256 pin, fixed private CREATE, once, <=30-minute grant, <=5-minute request, no DELETE. Closed canonical request/action bytes and domain digest MUST remain unchanged.

- VW-A2A-MEDIATION-002 [decided]: Original event MUST come from successful bounded pinned own-identity projection process; exact event/room/thread/topic/wrapper/mentions MUST match without trimming/repair. File/stdin bypass MUST NOT authorize.

- VW-A2A-MEDIATION-003 [decided]: Protected config MUST independently pin owner/registry/executable/receiver/state epoch. Explicit state-init MUST remain separate; execute MUST open existing state only and reverify before state, under lock and final dispatch. Nonce/use MUST be independent of registry digest.

- VW-A2A-MEDIATION-004 [open]: Live projection/native presence/provider effects remain unqualified. Same-UID executable replacement and state rollback remain outside metadata checks. Endpoint-only room evidence MUST remain weaker. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Fake homeserver formatter/projection neighbors, original argv/config root, bad wrapper/context/signature, process timeout/pipe bounds, concurrent nonce/use and persistent UNKNOWN without initialization/repair.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
