# Reusable per-purpose seed utility and explicitly configured grant owner

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `TASK-261110-tjevti README; owner 2026-11-10`
- `TASK-261110-qip5wm README`
- `PRIMARY-GOAL-261031-z1h9ch revision 8`

## 2. Terminology and numbered rule inventory

- VW-GENERIC-SEED-OWNER-CONFIG-001 [decided]: Reusable recovery tooling MUST accept two explicit required Nostr and Namecoin identities, permitting equal values while preserving distinct purposes and independent explicit/next-free generations.

- VW-GENERIC-SEED-OWNER-CONFIG-002 [decided]: Paths MUST derive from running OS user; product code MUST NOT embed human/home/host identities or fallback grant-owner names.

- VW-GENERIC-SEED-OWNER-CONFIG-003 [decided]: Before any write or Touch ID, tooling MUST print both identities, exact records and install paths and require retyping both identities.

- VW-GENERIC-SEED-OWNER-CONFIG-004 [decided]: Grant-owner principal and exact key address MUST come from explicit trusted config or argument, independently enrolled public pin and typed full review/digest/reason binding.

- VW-GENERIC-SEED-OWNER-CONFIG-005 [decided]: Existing records MUST remain unchanged without overwrite/migration/ACL widening; retirement remains separate explicit REMOVE/KEEP with default KEEP.

- VW-GENERIC-SEED-OWNER-CONFIG-006 [open]: Exact available implementation/release/native adoption MUST be reported from current evidence; historical owner-sitting lines are not reusable current authorization. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Planted literal detection; second user/path isolation; missing/invalid/swapped/reused identities, wrong confirmation, collision and owner mismatch refuse before write/use; valid configured second identity issues/verifies independently.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
