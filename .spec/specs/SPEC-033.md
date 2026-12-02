<!-- axiloom-spec-sync: key=SPEC-033 type=spec state=accepted rev_no=3 rev_id=rev_ytsrjlxq63h2ypk2btqdqxnamq -->

> **Key:** `SPEC-033` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_ytsrjlxq63h2ypk2btqdqxnamq`)
> **Grounded On:** [SPEC-001](./SPEC-001.md), [SPEC-029](./SPEC-029.md)
> **Supports:** [SPEC-036](./SPEC-036.md), [SPEC-037](./SPEC-037.md)

# SPEC-033: Dedicated child-rights issuer under separate macOS user

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines the OS-user-isolated architectural boundary for a future dedicated child-rights issuer service running under a separate macOS OS account with its own delegation key and authoritative issuer journal.

**Out of Scope (Abstract Subsystem Boundaries):** The **External Key-Provisioning / Keymaker Service** (explicitly prohibited as a prerequisite or fallback for this unit), **External Request / Messaging Channel**, **External Chain & Notary Observers**, and **macOS OS User, Keychain, Code-Signing & Launchd Enforcement** are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-CHILD-ONLY-ISSUER-001` [decided]: The child-rights issuer MUST operate as a dedicated child-only VaultWard service under a separate macOS OS user account holding solely its dedicated child-delegation key and authoritative issuer journal.
- `VW-CHILD-ONLY-ISSUER-002` [decided]: The child issuer MUST NOT share custody with the owner/root user or with the request-channel account, and MUST NEVER control owner, name-owner, seal, child-seal, operator row-coin, funding, or fee keys.
- `VW-CHILD-ONLY-ISSUER-003` [decided]: Its build and delivery pipeline MUST independently verify author-signed Git source, build locally, and Apple-sign produced artifacts; source signature verification and native macOS code-identity/DR verification MUST remain separate gates.
- `VW-CHILD-ONLY-ISSUER-004` [decided]: An external key-provisioning subsystem (e.g. a Linux keymaker) MUST NOT become a prerequisite or fallback for this dedicated child-signer unit.
- `VW-CHILD-ONLY-ISSUER-005` [decided]: Authentic trusted RUN, origin, and delegate-list authority MUST be verified BEFORE durable reservation and private signing; copied K3 signatures, caller process IDs, OS UIDs, or display labels are insufficient.
- `VW-CHILD-ONLY-ISSUER-006` [decided]: Authoritative durable ledger, exact idempotent replay (returning prior result with zero extra private calls), and `UNKNOWN` post-entry rules MUST retain held state and strictly prohibit fresh-genesis reset or duplicate signing.
- `VW-CHILD-ONLY-ISSUER-007` [open]: Product/account owner decision evidence and successor addendum integration remain proposed; implementations MUST fail closed until formally accepted.
- `VW-CHILD-ONLY-ISSUER-008` [open]: Exact IPC authentication, OS-account admission, protected key/journal continuity, native code identity, RUN/origin binding, finite management authority, and native installation qualification remain open prerequisites.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

| Stage | Required Gate | Failure / Uncertainty Verdict |
|---|---|---|
| 1. `AdmitAuthority` | Trusted RUN + origin + delegate-list + native code identity | `Refuse` (0 ledger write, 0 private sign) |
| 2. `LedgerCheck` | Open authoritative issuer journal; exact repeat returns prior result (0 private calls); conflict/torn/missing ledger refuses | `Refuse` (zero fresh-genesis recovery) |
| 3. `Reserve` | Durable reservation before private signing | `Refuse` / `Close` |
| 4. `SignAndCommit` | Single private delegation sign -> durable commit | Post-entry uncertainty -> `UNKNOWN` (held forever, 0 retry) |

## 4. Wire, CLI, Config & Registry Contract

- Zero CLI commands, IPC protocols, or wire schemas are implemented or admitted in this revision (`VW-CHILD-ONLY-ISSUER-007`, `008` open).
- All child-issuer operations MUST refuse fail-closed until its concrete IPC, ledger, and native qualification contracts pass acceptance.

## 5. Honest Threat Model, Security & Access Control Invariants

- Same-UID processes cannot isolate hostile principals; isolating the child issuer in its own dedicated macOS user account prevents a compromised request channel or child service from pivoting to owner, root, seal, or funding custody.
- Copied signatures, UIDs, or labels do not prove current RUN/origin authority.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Promotion Gate (prose -> vectors):** Dedicated-user issuer positive flow paired with shared-owner-custody, wrong/missing RUN, caller-selected identity, wrong helper/code identity, unsigned source, and torn/lost journal negative controls proving zero fallback and zero extra private calls.
- **Maturity:** `prose` (fail-closed architectural specification).
