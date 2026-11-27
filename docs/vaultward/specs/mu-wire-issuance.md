# Multi-use grant wire and cross-platform issuance r8.2

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `interop/multi-use-grants/CONTRACT.md:31`
- `interop/multi-use-grants/CONTRACT.md:57`
- `agents/skills/swarma-keyvault/references/multi-use.md`

## 2. Terminology and numbered rule inventory

- VW-MU-WIRE-ISSUANCE-001 [decided]: Pinned swarm-envelope/2 MUST use exact CCJ-1 domains/content IDs/raw low-S signatures; incompatible local/a2a records MUST refuse. Owner root MUST remain P-256 presence; Mac agent/publisher and Linux Ed25519 roles MUST remain distinct.

- VW-MU-WIRE-ISSUANCE-002 [decided]: Grant MUST depth=0,parent=null, closed vocabulary/target grammar, owner-chosen <=one-calendar-year interval, caveats/v2 once or until_expiry, and no delegation/widening. Local once acceptance MUST contain exactly one action and target.

- VW-MU-WIRE-ISSUANCE-003 [decided]: Mac grantee and appointed publisher attestations MUST cover grant interval; Linux issuer MUST verify current Keymaker identity and show exact registry MXID. CLI prepares/assembles MUST NOT imply signing/enrollment/publication. Ed25519 MUST sign preimage rather than P-256 digest.

- VW-MU-WIRE-ISSUANCE-004 [open]: Cross-host/live adoption and protected custody/time/session providers remain separate. Historical multi-right once vector bytes remain preserved with stricter refusal expectations, not invented bilateral revision. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Agreed 89-case/109-step canonical roster, exact algorithm/domain/raw signature controls and issuance currentness/window/role/once limits.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
