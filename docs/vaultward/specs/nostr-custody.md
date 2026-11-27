# Legacy Nostr BIP-340 custody and public verification

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `docs/nostr.md:1`
- `agents/skills/swarma-keyvault/references/nostr.md:80`

## 2. Terminology and numbered rule inventory

- VW-NOSTR-CUSTODY-001 [decided]: Legacy random secp256k1 scalar MUST use OS randomness and sole-signed-vault login-Keychain ACL, atomic no-overwrite add, UI-disabled refusal and explicit storage=keychain-acl/presence=false/private_export=false.

- VW-NOSTR-CUSTODY-002 [decided]: Signing MUST accept exactly a 32-byte event ID, use BIP-340 auxiliary randomness, bind derived key to strict canonical metadata and verify signature before output. No private import/export/nsec or fallback MUST exist.

- VW-NOSTR-CUSTODY-003 [decided]: Legacy and recovery wrapped records MUST remain explicitly distinct. Deletion MUST require exact generation and retained public pin; paired recovery projections MUST NOT be deleted alone.

- VW-NOSTR-CUSTODY-004 [open]: Software scalar custody MUST NOT claim hardware nonextractability, constant time or complete memory erasure. Changed executable trust needs owner adoption and native ACL/persistence qualification. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- All 19 official BIP-340 fixtures including digest-only refusal of variable-length rows, malformed/entropy/metadata/duplicate/output controls; dedicated native create/sign/foreign/locked/readback gate.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
