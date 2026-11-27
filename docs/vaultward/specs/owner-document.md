# Exact UTF-8 owner-document review and signing

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `docs/owner-document-signing.md:1`

## 2. Terminology and numbered rule inventory

- VW-OWNER-DOCUMENT-001 [decided]: Document MUST be unchanged UTF-8, regular no-follow input <=16384 bytes/256 lines/160 scalars per line, restricted display alphabet and exact spacing; controls/framing impersonation MUST refuse without normalization.

- VW-OWNER-DOCUMENT-002 [decided]: Verification MUST require independently enrolled exact address-to-SPKI hash association. Signature MUST be detached low-S P-256 SHA256 of exact bytes; MUST NOT confer platform authority.

- VW-OWNER-DOCUMENT-003 [decided]: Typed helper MUST independently validate immutable document/key/reason, display complete plain text with glyph/layout checks, require end reached plus unchecked consent plus explicit button, compare complete confirmation/final-dispatch bytes and only then fresh presence. Refusal/change/cancel MUST prevent private dispatch; outcome after admission MUST conservatively remain unknown without retry.

- VW-OWNER-DOCUMENT-004 [open]: Exact native pair independent review, full English/Russian glyph/layout/screens/consent/cancel/timeout/presence and existing-owner-profile qualification remain open; Linux fixtures do not establish visibility/consent. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Toy-key/store/process ordering, tampered bytes/pin/reason, final custody/source change, output failure and native full-display/presence gate.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
