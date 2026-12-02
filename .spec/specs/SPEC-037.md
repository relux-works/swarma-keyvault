<!-- axiloom-spec-sync: key=SPEC-037 type=spec state=accepted rev_no=3 rev_id=rev_lazac7wy6teexzcz6oezkzkh2y -->

> **Key:** `SPEC-037` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_lazac7wy6teexzcz6oezkzkh2y`)
> **Grounded On:** [SPEC-010](./SPEC-010.md), [SPEC-033](./SPEC-033.md)

# SPEC-037: Deferred owner-grant artifact signing after child issuer

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification records the deferred sequencing constraint and mandatory future contract elements for owner-grant-key build/artifact signing, strictly gated behind the landing of the dedicated child-rights issuer (`SPEC-033`) and retention of Apple code signing.

**Out of Scope (Abstract Subsystem Boundaries):** macOS code signing, Gatekeeper, Keychain Designated Requirements (DRs), and Launchd platform enforcement; the dedicated child-only issuer (`SPEC-033`); and the separate repository-bound reproducible release signer (`SPEC-010`) are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-GRANT-ARTIFACT-SIGNING-001` [decided]: Grant-key build and artifact signing MUST wait for BOTH the accepted landing of the dedicated child-rights issuer predecessor (`SPEC-033`) AND its own separately authored, reviewed, and accepted technical specification.
- `VW-GRANT-ARTIFACT-SIGNING-002` [decided]: That future specification MUST explicitly define exact signed artifact byte framing, digest algorithm and domain separator, grant type/scope/issuer/trust pins, validity and revocation rules, source/build provenance binding, and update/rollback policy.
- `VW-GRANT-ARTIFACT-SIGNING-003` [decided]: Apple code signing MUST remain mandatory until a supported replacement cleanly resolves macOS code identity, Gatekeeper execution policy, helper CDHash pairing, hardened runtime, and Keychain Designated Requirements (DRs).
- `VW-GRANT-ARTIFACT-SIGNING-004` [decided]: A VaultWard grant signature MUST NEVER be equated with native OS platform acceptance or exposed as arbitrary byte-signing authority.
- `VW-GRANT-ARTIFACT-SIGNING-005` [open]: Unassigned backlog item with zero delivery estimate, implementation, issuer, or signing authority accepted; implementations MUST refuse any grant-key artifact signing fail-closed.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

| Gate / Attempt | Condition | Verdict |
|---|---|---|
| Current status | Predecessor `SPEC-033` open + contract `VW-GRANT-ARTIFACT-SIGNING-005` open | `Refuse` (Apple code signing retained) |
| Future `Admit` | `SPEC-033` landed + accepted contract + exact artifact bytes/digest/domain + valid non-revoked grant + authorized caller + satisfied native identity | `Admit` |
| Altered artifact, unrelated sig, expired/revoked/wrong-purpose grant, unauthorized caller, missing native identity | Any failure | `Refuse` (zero effect) |
| Uncertain post-signing publication | Ambiguous receipt | `UNKNOWN` (retains held state, zero retry) |

## 4. Wire, CLI, Config & Registry Contract

- Zero CLI commands, wire schemas, digest domains, or configuration options are admitted under this specification.
- Existing Apple code signing policies (`internal/codesignpolicy`, `SPEC-017`, `SPEC-038`) remain authoritative and untouched.

## 5. Honest Threat Model, Security & Access Control Invariants

- Prematurely retiring Apple code signing or equating custom grant signatures with OS platform identity would weaken macOS Gatekeeper enforcement, helper CDHash verification, hardened runtime, and Keychain item DR/ACL isolation.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Promotion Gate (prose -> vectors):** Valid authorized artifact + grant positive vector paired with altered-artifact, unrelated-signature, expired/revoked/wrong-purpose grant, unauthorized caller, and unsatisfied native-identity negative controls, proving zero premature retirement of Apple code signing.
- **Maturity:** `prose` (deferred backlog; fail-closed).
