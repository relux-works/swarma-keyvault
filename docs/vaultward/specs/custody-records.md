# P-256 custody, records and generation-bound signer

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `README.md:1`
- `agents/skills/swarma-keyvault/references/cli.md`
- `agents/skills/swarma-keyvault/references/signer-1.md`

## 2. Terminology and numbered rule inventory

- VW-CUSTODY-RECORDS-001 [decided]: Records MUST retain schema 2, semantic service/purpose addresses and existing labels/generations/store compatibility. Enclave and login-Keychain policy MUST NOT substitute for one another.

- VW-CUSTODY-RECORDS-002 [decided]: Private operations MUST recheck primitive, usage, expiry and record policy; reviewed operations MUST use exact public pin and positive generation. signer contract 1 MUST pin the hello generation through EOF and reject duplicate/unknown/inapplicable fields and mismatched responses.

- VW-CUSTODY-RECORDS-003 [decided]: Owner-presence operations MUST use the selected OWNER-SITTING; denial/unavailability MUST terminate the attempt without retries, fallback or ACL edits. Public-file verify MUST avoid vault construction.

- VW-CUSTODY-RECORDS-004 [open]: External signer SDK, generic ECDH, private export and plugin registry are not provided. Source extraction MUST NOT replace installed binaries or migrate stores. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Strict signer/client fixture controls, signature/fingerprint checks, native matched-artifact and installed-store qualification remain distinct.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
