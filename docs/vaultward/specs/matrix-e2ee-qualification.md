# Encrypted Matrix sender proof and Claude/Codex effect qualification

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `PRIMARY-GOAL-261031-z1h9ch revisions 1,8,9`
- `.temp/startup-261031/matrix-grants-meta-concept-r1.md`

## 2. Terminology and numbered rule inventory

- VW-MATRIX-E2EE-QUALIFICATION-001 [decided]: Protected effects MUST be enforced by the operation owner against exact typed scope before side effects; model cooperation is not enforcement.

- VW-MATRIX-E2EE-QUALIFICATION-002 [decided]: Encrypted DM and encrypted group requests MUST establish authenticated sender/session/device binding and exact message/context/replay proof; public key discovery and event display fields are insufficient.

- VW-MATRIX-E2EE-QUALIFICATION-003 [decided]: The original bounded CREATE/DELETE repository scenario MUST be qualified through both actual Claude and Codex adapters, preserving exact signed scope and forbidden-path controls.

- VW-MATRIX-E2EE-QUALIFICATION-004 [decided]: Certificates and revocations MUST remain local even with configurable remote synchronization; sync MUST NOT create issuer trust.

- VW-MATRIX-E2EE-QUALIFICATION-005 [open]: Actual supported E2EE sender evidence and adapter mediation boundaries remain separate integration/adoption gates; no current proof of complete encrypted DM/group/all-runtime success. Implementations MUST refuse the affected operation until its stated gates pass.

- VW-MATRIX-E2EE-QUALIFICATION-006 [open]: Original device-key proposal was superseded for frozen G2 by application-key/full-sender enrollment; do not invent new G2 fields. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Actual encrypted DM/group valid requests reach exactly admitted effect; wrong sender/key/signature/content/resource/action/audience/time/revocation/replay suppress every forbidden effect.
- Exercise alternate invocation bypasses in both actual runtime adapters; software verification alone is insufficient.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
