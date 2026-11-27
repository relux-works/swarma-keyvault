# Local repository mediation, durable holds and provider observations

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `README.md:532`
- `docs/local-provider-attempts.md:1`

## 2. Terminology and numbered rule inventory

- VW-LOCAL-MEDIATION-001 [decided]: Local formats MUST remain distinct, bind declared two-field subject to separate P-256 requester pin, and MUST NOT claim Matrix device/E2EE. Stateless verify MUST access no state/provider/private key.

- VW-LOCAL-MEDIATION-002 [decided]: Execute MUST admit exact protected enrollment/provider and signatures/scope/time, lock/replay bounded journal, sync reservation then intent before exactly one fixed private CREATE. Success MUST require complete validated receipt durably recorded.

- VW-LOCAL-MEDIATION-003 [decided]: UNKNOWN/output failure MUST retain use and journal; no retry, adoption, DELETE, reset, truncation or new-request refill. Config-byte changes MUST change epoch without automatic migration.

- VW-LOCAL-MEDIATION-004 [decided]: Attempt diagnostics MUST expose only finite unauthenticated classifications, supported numeric HTTP status/admitted request ID and fixed codes; MUST omit credentials/raw output/paths/errors. Malformed/overflow header output MUST remain UNKNOWN.

- VW-LOCAL-MEDIATION-005 [open]: Host clock/cooperating-user files are boundary; protected clock, Matrix receiver, same-UID isolation and complete revocation/reissue remain absent. HTTP metadata is not provider attestation or proof of send. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Locked concurrent use, start/deadline/cancel/receipt/write failures, malformed headers/overflow/leak sentinels; verified holds after reopen and stateless verify accepted/expiry neighbors.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
