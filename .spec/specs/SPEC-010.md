<!-- axiloom-spec-sync: key=SPEC-010 type=spec state=accepted rev_no=3 rev_id=rev_3xfan2l5n42i7qoxo35hk6yexm -->

> **Key:** `SPEC-010` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_3xfan2l5n42i7qoxo35hk6yexm`)
> **Grounded On:** [SPEC-001](./SPEC-001.md), [SPEC-002](./SPEC-002.md)
> **Supports:** [SPEC-037](./SPEC-037.md)

# SPEC-010: Future repository-bound reproducible release signer

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification records the architectural requirements projection for a future repository-bound reproducible release signer. It defines NO active wire schema, CLI entrypoint, or signing authority.

**Out of Scope (Abstract Subsystem Boundaries):** External Git hosting and review-provenance services, isolated unprivileged build hosts/accounts and toolchain distribution, OS developer-certificate signing/notarization/Gatekeeper infrastructures, external append-only transparency/audit checkpoint sinks, and separate-user child-issuer grant-artifact signing (`SPEC-033`, `SPEC-037`) are **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-TYPED-RELEASE-SIGNER-001` [decided]: A future release signer MUST accept only an allowlisted repository and exact commit SHA (never caller-supplied binary bytes), verify owner commit signature, default-branch landing, and independent exact-head review, build via a pinned reproducible route, and sign exclusively the build-bound output.
- `VW-TYPED-RELEASE-SIGNER-002` [decided]: Admitted `(repository, artifact_identifier)` pairs MUST be positively allowlisted; every issued release signature MUST be recorded in an append-only log with posted audit before signature emission (audit failure MUST yield zero signature).
- `VW-TYPED-RELEASE-SIGNER-003` [decided]: Per-tool classification MUST identify tools that hold or bind secrets; releases of such tools MUST require fresh owner presence explicitly bound to `(repository, commit_sha, artifact_identifier, actual_output_sha256)`.
- `VW-TYPED-RELEASE-SIGNER-004` [decided]: Reproducible builds MUST execute outside the keyholding OS account with zero access to signer home or Keychain, using a pinned local toolchain, readonly module cache, `-trimpath`, verified checksums, and zero `go generate` execution.
- `VW-TYPED-RELEASE-SIGNER-005` [open]: Requirements projection only — concrete wire schema, digest domain, versioning, replay defense, output framing, audit-entry schema, and native certificate adoption remain unspecified. Implementations MUST refuse any release-signing invocation fail-closed until accepted.
- `VW-TYPED-RELEASE-SIGNER-006` [open]: Remains strictly distinct from implemented `kek-1` (`SPEC-006`) and deferred child-issuer owner-grant artifact signing (`SPEC-037`); neither provides generic `sign(bytes)`.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

Required future pipeline FSM (currently closed/unimplemented; all invocations MUST `Refuse`):

| Stage | Required Gate | Failure Verdict |
|---|---|---|
| 1. `AdmitInput` | `(repo, exact_commit, artifact_id)` in positive allowlist; reject caller binary bytes. | `Refuse` (0 build, 0 sign) |
| 2. `VerifyProvenance` | Verify owner commit signature, default-branch landing, independent exact-head review. | `Refuse` (0 build, 0 sign) |
| 3. `IsolatedBuild` | Unprivileged non-keyholder build, local pinned toolchain, `-mod=readonly`, `-trimpath`, verified sums, no `go generate`. | `Refuse` / `Close` (0 sign) |
| 4. `PresenceGate` | Secret-holding tool class requires fresh owner Touch ID bound to `(repo, commit, id, output_sha256)`. | `Refuse` (0 sign) |
| 5. `SignAndAudit` | Sign build-bound hash -> durable append-only log + posted audit -> emit signature. | Post-sign failure -> `UNKNOWN` (no retry) |

## 4. Wire, CLI, Config & Registry Contract

- Zero CLI verbs, flags, wire formats, or configuration keys are implemented or admitted under this specification.
- Every request claiming release-signing capability MUST fail closed until a superseding revision specifies closed schemas, digest domains, replay/audit contracts, and deterministic refusal codes.

## 5. Honest Threat Model, Security & Access Control Invariants

- Blocks supply-chain substitution via caller-supplied binaries, unreviewed or unsigned commits, build-time Keychain exfiltration, toolchain/module drift, `go generate` arbitrary code execution, stale-approval output mismatch, missing presence on secret-bearing tools, and unaudited release signing.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Planned Negative Controls (required before promotion from `prose`):** unadmitted repo, unsigned/non-default/unreviewed head, wrong identifier, caller-supplied binary input, signer-custody read attempt during build, altered build output under prior approval, missing required presence, and audit-sink failure yielding zero signature.
- **Maturity:** `prose` (unimplemented future projection; fail-closed).
