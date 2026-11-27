# Open child-grant v4 source and host/custody integration register

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `.temp/TASK-261115-jr1rmx/checks/source-contract-proposals-D1-D3.md; proposed 2026-11-17 baseline 0.1.57`

## 2. Terminology and numbered rule inventory

- VW-CHILD-SOURCE-INTEGRATION-001 [decided]: Open H1,T1, action-profile and O1-O8 clauses MUST remain fail-closed pending acceptance by their source owners.

- VW-CHILD-SOURCE-INTEGRATION-002 [decided]: Identity metadata latch MUST have its owning single writer, exact repeat/conflict and two-record recovery semantics; no guessed home, process selector or automatic Matrix identity.

- VW-CHILD-SOURCE-INTEGRATION-003 [decided]: Enrollment MUST separately admit current protected authority before reservation/network submission and before native key creation, preserve UNKNOWN remote/native/publication outcomes, and prohibit automatic retry/new account/key/operation fallback.

- VW-CHILD-SOURCE-INTEGRATION-004 [decided]: v4 identifiers, salts, canonical contract grammar, term mirror, party assent, invocation members, codes/order and limit arithmetic MUST derive from accepted owning contracts.

- VW-CHILD-SOURCE-INTEGRATION-005 [decided]: A Linux service/public verifier, source landing or two-reader agreement MUST NOT be reported as macOS native custody qualification.

- VW-CHILD-SOURCE-INTEGRATION-006 [open]: H1 identity latch; T1 contract profile; concrete action/kind mapping; O1 seal order; O2 authentication; O3 invocation order; O4 profile/mirror; O5 closure journal; O6 validated spend; O7 whole-parent admission; O8 ISSUE freshness; remaining R8/Q2 proposals. Implementations MUST refuse the affected operation until its stated gates pass.

- VW-CHILD-SOURCE-INTEGRATION-007 [open]: Proposed refusal names, 3600s ISSUE class assignment and parent-global admission are not accepted simply by recording them. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Independent whole-profile signed both-mode vectors plus actual observation/node/clock evidence and native custody qualification; controls cover lost continuity, wrong origin, authority, bytes, assent, replay/UNKNOWN and zero extra effects.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
