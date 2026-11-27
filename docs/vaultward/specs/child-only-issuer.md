# Dedicated child-rights issuer under separate macOS user

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `.task-board/.resources/TASK-261115-jr1rmx/CHILD-SIGNER-OWNER-DECISION-ADDENDUM-r1-122.md; d451 dated 2026-11-17`
- `.temp/TASK-261117-a1ea8y/child-signer-answer-122.md`

## 2. Terminology and numbered rule inventory

- VW-CHILD-ONLY-ISSUER-001 [decided]: The child-rights issuer MUST be our own child-only Keyvault service under a separate macOS user with a dedicated delegation key and authoritative issuer journal.

- VW-CHILD-ONLY-ISSUER-002 [decided]: It MUST NOT share owner/root/request-channel custody or control owner/name-owner, seal/child-seal, operator row-coin, funding or fee keys.

- VW-CHILD-ONLY-ISSUER-003 [decided]: The current build route MUST verify author-signed source, build locally and Apple-sign produced artifacts; source signature and native code identity are separate checks.

- VW-CHILD-ONLY-ISSUER-004 [decided]: Keymaker MUST NOT become a prerequisite or fallback for this selected child-signer unit.

- VW-CHILD-ONLY-ISSUER-005 [decided]: Actual trusted RUN/origin/delegate-list authority MUST precede reserve/private use; copied K3 signatures, caller IDs/UIDs or labels are insufficient.

- VW-CHILD-ONLY-ISSUER-006 [decided]: Durable ledger/Repeat/replay/UNKNOWN rules MUST retain held state and prohibit fresh-genesis recovery or extra private calls.

- VW-CHILD-ONLY-ISSUER-007 [open]: d451 product/account decision is relayed owner evidence; successor addendum integration/final review remains proposed. Implementations MUST refuse the affected operation until its stated gates pass.

- VW-CHILD-ONLY-ISSUER-008 [open]: Exact IPC/authentication, account admission, protected key/journal continuity, code identity, run-origin binding, finite management authority and installation/native qualification remain required. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Valid dedicated-user issuer/current origin and durable ledger vs shared owner custody, wrong/missing RUN, caller-selected identities, wrong code/helper, unsigned source, torn/lost journal; no fallback or extra signing.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
