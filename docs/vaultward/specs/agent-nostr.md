# Manager-issued agent Nostr identity enrollment

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `agents/skills/swarma-keyvault/references/nostr.md:3`

## 2. Terminology and numbered rule inventory

- VW-AGENT-NOSTR-001 [decided]: Only admitted issuing manager MUST generate/list namespace, establish external canonical enrollment or reconcile incomplete first issuance. One-time owner/delegation authorization MUST precede unattended issuance.

- VW-AGENT-NOSTR-002 [decided]: Enrolled agent MAY sign/reconcile only its own exact full identity, service, explicit generation and independent enrollment pin. CLI identity/receipt path MUST NOT authenticate caller or supply enrollment.

- VW-AGENT-NOSTR-003 [decided]: Changed generation/mapping MUST require explicit manager-recorded enrollment; missing first-issuance receipt MUST remain unresolved without replacement. No implicit newest, rotate/delete, export, trust edit, other command family or arbitrary helper access MUST follow.

- VW-AGENT-NOSTR-004 [open]: Trusted-actor shared-user policy is not hostile same-user isolation; matched-pair native qualification and exact canonical skill runtime adoption remain REQUIRED_NOT_RUN until separately admitted gates. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Full identity/service/generation/pin mismatch, unresolved issuance and no-fallback controls; exact runtime skill readback and native pair qualification.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
