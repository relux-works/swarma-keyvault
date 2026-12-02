<!-- axiloom-spec-sync: key=SPEC-011 type=spec state=accepted rev_no=3 rev_id=rev_7oxxk3j24gfindnwkxs6zc6n74 -->

> **Key:** `SPEC-011` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_7oxxk3j24gfindnwkxs6zc6n74`)
> **Grounded On:** [SPEC-002](./SPEC-002.md)

# SPEC-011: Parked certificate-pinned key-access idea

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification records owner decision `d313` parking the generic certificate-hash-pinned key-access concept. It defines NO active wire format, CLI surface, or ACL modification, and remains strictly separate from VaultWard's finite 4-role release code-signing policy (`internal/codesignpolicy`, `SPEC-017`).

**Out of Scope (Abstract Subsystem Boundaries):** OS code-signing and trust-evaluation frameworks (`SecCode`/`SecRequirement`), external PKI/CA certificate revocation infrastructures, and future owner-authorized migration tooling are **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-CERTIFICATE-PINNED-ACCESS-IDEA-001` [decided]: Generic certificate-hash-pinned key access MUST remain PARKED (`d313`); all prior tentative ETAs are withdrawn, and zero contract authoring or implementation MAY proceed without explicit owner reopening authorization.
- `VW-CERTIFICATE-PINNED-ACCESS-IDEA-002` [decided]: Any future reopened contract MUST explicitly specify leaf-versus-anchor pin semantics, trusted pin storage, native per-use code-identity/expiry/revocation enforcement, key/certificate rotation, finite migration and rollback procedures, and owner-visible setup before any implementation.
- `VW-CERTIFICATE-PINNED-ACCESS-IDEA-003` [decided]: Recording this parked idea MUST NOT widen existing Keychain ACLs, alter live custody, or expand generic signing authority.
- `VW-CERTIFICATE-PINNED-ACCESS-IDEA-004` [open]: Backlog-only parked concept; existing finite code-signing policy (`internal/codesignpolicy` with 4 fixed roles `Vault`, `Helper`, `Seed`, `Qualification`) MUST remain strictly separate and MUST NOT be exposed as a generic certificate-pinned access interface. Implementations MUST refuse any generic cert-pin operation fail-closed.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

| State / Attempt | Gate | Verdict |
|---|---|---|
| Current lifecycle state | `PARKED` (`d313`) | Unconditional `Refuse` before custody/ACL access |
| Team-only / wildcard / ad-hoc / unsigned fallback | Forbidden | `Refuse` (zero ACL edit) |
| Future owner reopening authorization | Requires new accepted SPEC + migration/rollback contract | Remains `PARKED` until accepted |

## 4. Wire, CLI, Config & Registry Contract

- Zero CLI flags, wire schemas, or configuration properties are admitted or reserved.
- Existing `internal/codesignpolicy` defines only a closed 4-role release verification policy (`Vault`, `Helper`, `Seed`, `Qualification`) with pinned leaf SHA-1/SHA-256, Team ID, hardened runtime `0x10000`, and empty entitlements — NOT a generic key-access ACL framework.

## 5. Honest Threat Model, Security & Access Control Invariants

- Unreviewed certificate-pinning designs risk conflating leaf vs CA anchor pins, admitting overly broad Team-only or wildcard requirements, accepting expired/revoked chains, or silently widening existing Keychain ACLs.
- Same-UID local files, sockets, and process labels provide no hostile-principal isolation.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Separation Guard:** `./internal/codesignpolicy` (`policy_test.go`) enforces the closed 4-role release policy only (`TOOL-002`).
- **Reopening Gate (if ever unparked):** positive exact leaf pin vs unsigned, ad-hoc, wrong-pin, Team-only, expired, and untrusted-chain negative controls plus attended native migration/rollback qualification.
- **Maturity:** `prose` (parked; fail-closed).
