# Namecoin protected journal, exclusion and sole-principal adoption

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `docs/namecoin-journal.md:14`
- `docs/namecoin-native.md:27`
- `docs/namecoin-native.md:96`
- `docs/namecoin-native.md:336`

## 2. Terminology and numbered rule inventory

- VW-NAMECOIN-JOURNAL-ADOPTION-001 [decided]: Each actual private/reconciliation helper MUST own fixed 127.0.0.1:47739 kernel gate with reuse disabled; no alternate lock/address/retry. Gate MUST remain through private cleanup/readback. Journal MUST use OS-account home, held no-follow directories and exact private regular single-link files; no repair/truncate/chmod/overwrite.

- VW-NAMECOIN-JOURNAL-ADOPTION-002 [decided]: Account integrity key/token MUST remain secret native storage/same-process buffers; fresh account derivation MUST authenticate anchor before ECDSA/reconciliation. Durable DISPATCHED+protected update/readback MUST precede ECDSA; verified result+SIGNED+protected update/readback MUST precede success. Different request IDs MUST NOT release outpoint fence.

- VW-NAMECOIN-JOURNAL-ADOPTION-003 [decided]: Selected-pair adoption MUST preserve exact bytes/identities/pins/all unrelated ACL structure and replace only sole-old decrypt principal with independently qualified sole-new principal, one shot under gate/owner review; mixed auth/wildcards MUST refuse. Any attempted write/readback uncertainty MUST remain UNKNOWN without rollback/retry.

- VW-NAMECOIN-JOURNAL-ADOPTION-004 [open]: Native storage update/delete/recreate/change-ACL, first-sitting initialization, exact old/new identity transitions and full owner execution/custody flow remain unqualified; Keychain readback is not CAS and public receipt is not protected anchor. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Independent KDF/MAC/frame vectors, real gate processes, symlink/hardlink/permission/partial-write/reopen tests; enabled native constructor test, disposable native ACL/adoption/powerloss ordering witnesses.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
