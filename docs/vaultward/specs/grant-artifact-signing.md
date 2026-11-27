# Deferred owner-grant artifact signing after child issuer

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `TASK-261117-wu1a3x README; owner 2026-11-17 12:4xZ`
- `CHILD-SIGNER-OWNER-DECISION-ADDENDUM-r1-122 section Separate subsequent unit`

## 2. Terminology and numbered rule inventory

- VW-GRANT-ARTIFACT-SIGNING-001 [decided]: The later grant-key build-signing unit MUST wait for the exact accepted child-signer landing predecessor and its own accepted reviewed contract.

- VW-GRANT-ARTIFACT-SIGNING-002 [decided]: That contract MUST define exact signed artifact bytes/digest/domain, grant type/scope/issuer/trust pins, validity/revocation, source/build provenance and update/rollback policy.

- VW-GRANT-ARTIFACT-SIGNING-003 [decided]: Apple signing MUST remain until a supported replacement resolves macOS code identity, Gatekeeper, helper pairing, runtime hardening and Keychain designated requirements.

- VW-GRANT-ARTIFACT-SIGNING-004 [decided]: A grant signature MUST NOT be equated with native platform acceptance or used as arbitrary signing authority.

- VW-GRANT-ARTIFACT-SIGNING-005 [open]: Backlog/unassigned; no delivery estimate, implementation, issuer or finite signing authority accepted. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Valid authorized artifact and grant vs altered artifact, unrelated signature, expired/revoked/wrong-purpose grant, unauthorized caller and unsatisfied native identity; no premature certificate retirement.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
