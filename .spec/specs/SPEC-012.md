<!-- axiloom-spec-sync: key=SPEC-012 type=spec state=accepted rev_no=3 rev_id=rev_piwnn2jew5i43jl6kattvalwqe -->

> **Key:** `SPEC-012` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_piwnn2jew5i43jl6kattvalwqe`)
> **Grounded On:** [SPEC-001](./SPEC-001.md), [SPEC-003](./SPEC-003.md)

# SPEC-012: Always-local grant store, agent facade, sync provider and audit architecture

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's local-first grant storage, modular authority separation, agent-facing facade, abstract sync-provider boundary, and secret-free audit architecture over the canonical codecs in `SPEC-003`.

**Out of Scope (Abstract Subsystem Boundaries):** The **External Sync Provider** (remote transport/replication backend — MUST interact strictly as an import/export byte carrier and NEVER mint issuer trust or extend freshness), **External Protected Clock / Rollback Witness**, **Public Agent Facade SDK** (unimplemented), and **Owner Custody Signer** are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-LOCAL-GRANT-FACADE-PROVIDER-001` [decided]: Certificates, grants, and revocations MUST always be persisted locally on the enforcing host. Any configurable external sync provider import/export MUST preserve local custody and MUST NEVER create issuer trust, bypass local pins, or extend expiry/freshness.
- `VW-LOCAL-GRANT-FACADE-PROVIDER-002` [decided]: A stable agent facade MUST support listing, inspecting, and checking proposed actions, while issue, reissue, and revoke MUST flow exclusively through owner-signed custody.
- `VW-LOCAL-GRANT-FACADE-PROVIDER-003` [decided]: A certificate MAY contain multiple grant entries; explicit `[not_before, expires_at)` MUST obey the `10`-calendar-year ceiling (whole UTC seconds, years `0001..9999`, Feb 29 clamping to Feb 28), narrowed by profile ceilings (`1` calendar year for multi-use `SPEC-016`, `30m` for a2a `SPEC-018`).
- `VW-LOCAL-GRANT-FACADE-PROVIDER-004` [decided]: Scope expansion or reissue MUST require a fresh owner signature, preserve immutable history, and explicitly supersede or revoke predecessors so broader prior certificates cannot remain usable after replacement.
- `VW-LOCAL-GRANT-FACADE-PROVIDER-005` [decided]: Custody, domain model, verifier, local store, sync provider, agent facade, and audit MUST remain narrow modules across typed seams with zero generic plugin framework.
- `VW-LOCAL-GRANT-FACADE-PROVIDER-006` [decided]: Audit records MUST capture stable IDs, digests, actor/subject fingerprints, target, timestamp, reason, and real outcome (`refused|reserved|blocked|succeeded|failed|unknown`) while strictly excluding secrets, credentials, and unnecessary message bodies.
- `VW-LOCAL-GRANT-FACADE-PROVIDER-007` [open]: Stable public agent facade SDK (`list/show/check/reissue/revoke`) and complete configurable sync provider remain unimplemented; internal `signerclient` (`SPEC-002`) does NOT satisfy the public SDK. Implementations MUST refuse unimplemented sync/facade routes fail-closed.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Local Store Lifecycle FSM (`SWGRJNL1`, `<= 64 MiB`):** `UNINITIALIZED` -> `ACTIVE` (signed activation frame `1`, superseding `<= 16` predecessors and carrying `<= 1024` disjoint held uses) -> `RESERVED` (frame `2`, keyed by `(certificate_id, entry_id, operation_use_id)`) -> `DISPATCH_INTENT` (frame `3`) -> `SUCCEEDED` (frame `4`) | `UNKNOWN` (permanently held, zero retry/reset) | `REVOKED` (frame `5`, irreversible, refuses future `effective_at > observed_at`) | `SUPERSEDED` (irreversible).
- **Replay & Collision Invariants (`public_lifecycle.go`):** Disjoint `certificate_id` and `revocation_id` namespaces; exact raw envelope + payload byte equality required for idempotent repeat; any distinct signature under an existing ID refuses as `certificate-id-collision` or `revocation-id-collision`.

## 4. Wire, CLI, Config & Registry Contract

- Inherits canonical ASCII JSON (`SPEC-003`), digest domains (`swarma-grants/{certificate,revocation,request,result}/1`), and profile size bounds (`certificate <= 65536` B, `signed-certificate <= 98304` B, `revocation <= 4096` B, `signed-revocation/request/result <= 8192` B).
- Implemented CLI subset (`cmd/swarma-keyvault`): `grants prepare` and `grants issue` (`SPEC-008`). Unimplemented facade/sync verbs refuse fail-closed.
- Deterministic refusal codes: `bad-encoding`, `input-limit-exceeded`, `bad-schema`, `signature-invalid`, `issuer-untrusted`, `bad-lifecycle-reference`, `subject-mismatch`, `audience-mismatch`, `schedule-mismatch`, `resource-mismatch`, `certificate-id-collision`, `revocation-id-collision`, `required-state-unavailable`, `future-revocation-unsupported`.

## 5. Honest Threat Model, Security & Access Control Invariants

- Portable codecs and local files do NOT establish issuer trust, protected time, receiver authenticity, or rollback defense against an empty/truncated stream without an external rollback witness; same-UID processes can mutate local files/locks.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-004` (`internal/grants/testdata/*_vectors.json` + `./internal/grants` lifecycle/journal/validity tests), executed by `TOOL-002` (`-race -count=1`).
- **Maturity:** `prose` (underlying codecs & journal frames are at `vectors` under `SPEC-003`; public facade & sync provider remain `open`).
