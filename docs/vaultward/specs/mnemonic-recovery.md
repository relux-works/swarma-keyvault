# Attended dual-purpose mnemonic recovery and seed release

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `docs/recovery.md:1`
- `docs/recovery.md:62`
- `docs/recovery.md:201`

## 2. Terminology and numbered rule inventory

- VW-MNEMONIC-RECOVERY-001 [decided]: One 24-word English BIP-39 mnemonic with empty passphrase MUST derive fixed NIP-06 leaf and Namecoin account 0; only those separately device-wrapped authorities MUST persist in one atomic paired item. Master/seed/common ancestor MUST NOT persist.

- VW-MNEMONIC-RECOVERY-002 [decided]: Mnemonic I/O MUST use unrecorded foreground tty, hidden input, two backups and random-position confirmation. Restore MUST match all public pins before wrapping/storage. Namecoin MUST use fresh Touch ID without password fallback; Nostr wrap has no presence.

- VW-MNEMONIC-RECOVERY-003 [decided]: Both purpose identities MUST be explicit/retyped before lock effects; advisory plan MUST not reserve/create prerequisites. Collision MUST refuse without generation substitution. V1/V2 records MUST retain exact binding domains without automatic migration.

- VW-MNEMONIC-RECOVERY-004 [decided]: Pair delete MUST confirm exact identities/generation/group pin and MUST refuse attached root-grants pairs. Unknown mutation/output MUST preserve unconfirmed reference and MUST NOT retry/delete. Seed release MUST install only a new pinned private directory.

- VW-MNEMONIC-RECOVERY-005 [open]: Recoverable secp256k1 remains software material; same-Mac blob+login attacker residual and runtime-copy erasure limits MUST be stated. Native pair custody/Touch ID and adoption require attended qualification. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Independent derivation/reference vectors, swapped purpose/key/tag/pin, tty/cancel/leak controls, duplicate/attached pair, first-user no-write planning, native device and foreign-code qualification.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
