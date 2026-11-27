# Multi-use receiver, revocation continuity and replay accounting

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `interop/multi-use-grants/CONTRACT.md:117`
- `interop/multi-use-grants/CONTRACT.md:144`
- `docs/linux-receiver.md:1`

## 2. Terminology and numbered rule inventory

- VW-MU-RECEIVER-REVOCATION-001 [decided]: Requests MUST bind exact authenticated sender/author attestation, room/recipient/text, lifetime <=120 whole seconds and shared <=4096-byte admissible UTF-8 text rule. Structural grant selection MUST select exactly one applicable grant.

- VW-MU-RECEIVER-REVOCATION-002 [decided]: Receiver MUST record each verified snapshot before request judgment, maintain per-signer durable monotone union/high-water marks, retain future entries without future marks and refuse dropped/older history. Snapshot admit freshness MUST be <=60 seconds, no future/grace. Owner-root revocations MUST win at any age through protected out-of-band config.

- VW-MU-RECEIVER-REVOCATION-003 [decided]: Under lock receiver MUST repeat identity/time/scope checks, apply step8 owner-scope/widening refusals before step9 revocation/rollback, then durable reserve→intent→effect→outcome. Nonce and once allowance MUST never refill; UNKNOWN MUST retain holds.

- VW-MU-RECEIVER-REVOCATION-004 [decided]: Publisher rotation/restore MUST use new epoch and reapply owner-root revocations. Linux MUST use mu.journal only, refuse legacy sidecar presence and preserve finite snapshot/union/revocation capacity refusal semantics.

- VW-MU-RECEIVER-REVOCATION-005 [open]: No live Linux transport/clock/A2/signing/effect provider; coherent same-UID old-epoch rollback is not detected. Configured Mac effect map provides work.assign only, not every vocabulary action. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Both verifier and durable receiver MUST exercise full canonical roster and reopen accounting/signer state; malformed batches, future/stale/drop, refusal precedence, capacity partial-prefix, restored epoch and UNKNOWN controls.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
