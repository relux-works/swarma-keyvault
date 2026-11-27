# Root-grants storage ACL allowlist and qualification

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `docs/root-storage-acl-policy.md:10`
- `UNRESOLVED_QUESTIONS.md:3`

## 2. Terminology and numbered rule inventory

- VW-ROOT-STORAGE-ACL-001 [decided]: Intended and stored ACLs MUST use separate exact positive allowlists from attended evidence; no production learning or union form. Unknown form MUST refuse. Owner, authorization multiset, prompts/descriptions, partition and sole-vault release requirement MUST match.

- VW-ROOT-STORAGE-ACL-002 [decided]: Public-marker qualification MUST use fixed namespace/account, exclusive pending/receipt files, independently reviewed receipt digests and no retry after uncertain add/delete. Marker evidence MUST NOT authorize production root storage.

- VW-ROOT-STORAGE-ACL-003 [open]: Production-descriptor stored ACL, per-item Integrity pattern stability, other macOS versions and native write/overwrite/delete controls remain unobserved. Encrypt NULL list establishes only release boundary; empty change list is no preauthorized writer, not absolute no-change proof. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Observed marker frame digests, forbidden-form mutation matrix, no-Keychain in-memory intended descriptor check; disposable production rehearsal and native writer controls before owner-key storage.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
