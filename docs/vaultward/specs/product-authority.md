# Founder product scope and authority boundaries

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `README.md:343`
- `docs/keyvault-ssh-new-keys.md:3`
- `agents/skills/swarma-keyvault/references/nostr.md:65`
- `interop/multi-use-grants/CONTRACT.md:5`

## 2. Terminology and numbered rule inventory

- VW-PRODUCT-AUTHORITY-001 [decided]: Certificates and grants MUST remain stored locally, expose an agent-facing API and support configurable provider synchronization. A certificate MAY contain multiple grants; finite certificate validity MUST NOT exceed ten calendar years; expansion/reissue MUST receive a fresh owner signature.

- VW-PRODUCT-AUTHORITY-002 [decided]: Only new SSH keys MUST enter Vaultward; existing keys, registrations, host/Git settings and corporate infrastructure MUST remain unchanged.

- VW-PRODUCT-AUTHORITY-003 [decided]: Mac owner grants MUST interoperate with Linux; admitted manager issuance MUST establish each agent its own exact-identity key enrollment. Public preparation, signature verification, enrollment, installation and effect authority MUST remain separate.

- VW-PRODUCT-AUTHORITY-004 [open]: General certificate API, complete certificate lifecycle, configurable provider synchronization/plugin selection and release-signing services remain unimplemented; narrow PoCs MUST NOT be represented as those services. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Trace each owner-attributed decision to its dated source; profile-specific limits MUST remain narrower than the general product ceiling.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
