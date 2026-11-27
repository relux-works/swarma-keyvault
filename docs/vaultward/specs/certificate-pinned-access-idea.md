# Parked certificate-pinned key-access idea

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `TASK-261112-m6nxv0 README; owner 2026-11-11 decision d313`

## 2. Terminology and numbered rule inventory

- VW-CERTIFICATE-PINNED-ACCESS-IDEA-001 [decided]: The generic certificate-hash-pinned key-access idea MUST remain parked until the owner discusses and authorizes its own scope; the earlier draft ETA is withdrawn.

- VW-CERTIFICATE-PINNED-ACCESS-IDEA-002 [decided]: Any future accepted contract MUST define leaf-vs-anchor pins, trusted pin storage, native per-use identity/expiry/revocation, rotation, migration/rollback and owner-visible setup before implementation.

- VW-CERTIFICATE-PINNED-ACCESS-IDEA-003 [decided]: No idea record MUST widen existing ACLs, live custody or generic signing authority.

- VW-CERTIFICATE-PINNED-ACCESS-IDEA-004 [open]: Explicit backlog idea, not an accepted implementation requirement or current generic interface. Existing finite native code-admission rules remain separate. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- If reopened, valid exact pin vs unsigned/ad-hoc/wrong pin/Team-only/expired/untrusted chain, plus finite owner-led migration/rollback qualification.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
