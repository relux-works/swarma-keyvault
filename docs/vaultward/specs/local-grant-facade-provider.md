# Always-local grant store, agent facade, sync provider and audit architecture

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `PRIMARY-GOAL-261031-z1h9ch revisions 1,8,9`
- `.temp/startup-261031/matrix-grants-meta-concept-r1.md`
- `README founder requirements 2026-10-31`

## 2. Terminology and numbered rule inventory

- VW-LOCAL-GRANT-FACADE-PROVIDER-001 [decided]: Certificates/grants/revocations MUST always have local storage; configurable provider import/export MUST preserve local custody and never create issuer trust or extend expiry/freshness.

- VW-LOCAL-GRANT-FACADE-PROVIDER-002 [decided]: The stable agent facade MUST support listing/showing/checking proposed action, with issue/reissue/revoke through owner signing.

- VW-LOCAL-GRANT-FACADE-PROVIDER-003 [decided]: A certificate MAY contain multiple grants; explicit start/end MUST obey ten-calendar-year maximum, narrowed by any per-grant/parent profile ceiling.

- VW-LOCAL-GRANT-FACADE-PROVIDER-004 [decided]: Reissue/expansion MUST require a new owner signature, immutable history and explicit supersession/revocation; an older broader certificate MUST NOT remain usable after accepted replacement.

- VW-LOCAL-GRANT-FACADE-PROVIDER-005 [decided]: Custody, model, verifier, local store, provider, facade and audit MUST remain narrow modules using approved existing seams; no invented general plugin framework.

- VW-LOCAL-GRANT-FACADE-PROVIDER-006 [decided]: Audit MUST record stable IDs/digests, actor/subject fingerprints, target/time/reason and real outcome, while excluding secrets and unnecessary message bodies.

- VW-LOCAL-GRANT-FACADE-PROVIDER-007 [open]: Stable public agent facade and complete configurable sync provider implementation are aspirations unless separately demonstrated; current internal signer client does not satisfy public SDK. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Offline local operation; sync failure/untrusted record/over-ceiling/reissue/supersession negative cases; I/O fault handling and audit checks without native-authority inflation.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
