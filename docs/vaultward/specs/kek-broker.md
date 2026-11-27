# kek-1 broker, code identity and service custody

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `docs/kek.md:1`
- `docs/kek.md:78`
- `docs/kek.md:152`

## 2. Terminology and numbered rule inventory

- VW-KEK-BROKER-001 [decided]: Separate broker MUST retain nonextractable P-256 key and strict kek-1 nested schemas. Sealed and clear address/generation/fingerprint/KCV MUST agree; owned secret buffers MUST clear.

- VW-KEK-BROKER-002 [decided]: Broker MUST authenticate actual audit-token peer code, hardening/library validation/no debug entitlement, reidentify after decrypt, enforce exact CDHash or leaf-certificate plus identifier binding, and sync audit before response.

- VW-KEK-BROKER-003 [decided]: Preflight MUST be metadata-only, require existing private absolute socket directory and <=103-byte socket path. Cancellation/deadlines MUST return no KEK; child group cleanup MUST remain bounded.

- VW-KEK-BROKER-004 [decided]: Rebind MUST preserve KEK and binding mode; certificate mode MUST refuse rebind. Service MUST stop on unwrap/protocol/store error, MUST NOT create a new empty store or expose KEK via alternate flags.

- VW-KEK-BROKER-005 [open]: Same-user rewriting of envelope+broker requires authenticated store check; whole audit rewrite requires external checkpoint. Certificate acceptance requires unavailable-positive-native coverage to pass; installed adoption is separate. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Tamper, foreign key, strict parser, KCV, code/hardening mismatch, preserved-socket exec, audit failures, no-rebind certificate mode, native public-certificate positive/refusal and attended real-key decrypt gates.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
