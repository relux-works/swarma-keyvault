<!-- axiloom-spec-sync: key=SPEC-032 type=spec state=accepted rev_no=3 rev_id=rev_m3yh2qr5chzlgjpbu4xi2fa46y -->

> **Key:** `SPEC-032` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_m3yh2qr5chzlgjpbu4xi2fa46y`)
> **Grounded On:** [SPEC-027](./SPEC-027.md)

# SPEC-032: One-year owner authority design on external cross-signing master identity

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines the post-G2 architectural design constraints for a 1-year owner authority root anchored to the owner's selected external cross-signing messaging master identity rather than silently minting a separate root.

**Out of Scope (Abstract Subsystem Boundaries):** The **External Federated E2EE Cross-Signing Identity-Root Subsystem** (homeservers, cross-signing master/self-signing/user-signing keys, and device-verification protocol; e.g., a Matrix cross-signing identity root) and **Local Private / Corporate Custody Stores** are explicitly **out of scope** and interact with VaultWard strictly across an abstract identity-proof, verified device-chain projection, and reset/revocation-event interface.

## 2. Terminology & Numbered Rule Inventory

- `VW-MATRIX-MASTER-OWNER-ROOT-001` [decided]: A future cross-signing owner-root profile MUST bind the owner's explicitly selected external cross-signing master-key identity rather than silently generating a replacement root. A federated user identifier is ONLY an index into independently pinned public keys (zero TOFU).
- `VW-MATRIX-MASTER-OWNER-ROOT-002` [decided]: The requested validity interval MUST be bounded to `1` year (distinct from the `10`-year certificate ceiling and shorter grant windows), and scope MUST explicitly segregate `host`, `organization`, and `project` authority with positive action allowlists; blanket destructive permissions are FORBIDDEN.
- `VW-MATRIX-MASTER-OWNER-ROOT-003` [decided]: Verified device-chain projections binding signing devices to the pinned master identity, expiry, explicit revocation, master-key reset detection, and exact typed owner review MUST all be explicit closed contracts.
- `VW-MATRIX-MASTER-OWNER-ROOT-004` [decided]: Private/employer/client/organization names and private custody content MUST stay in separate local private storage outside all public product code, specs, tests, and board artifacts.
- `VW-MATRIX-MASTER-OWNER-ROOT-005` [open]: Exact master-key identity proof format, device-chain projection schema, segregated scope grammar, master-reset invalidation, and revocation contracts remain open design items (not issued authority). Implementations MUST fail closed and refuse any master-root issuance or verification until accepted.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

| Gate / Event | Condition | Verdict |
|---|---|---|
| Current status | Post-G2 unimplemented design (`VW-MATRIX-MASTER-OWNER-ROOT-005`) | `Refuse` (zero issuance/verification) |
| Future `Admit` | Pinned master proof + verified device-chain projection + non-reset state + `<= 1y` validity + exact `{host, organization, project}` allowlist + non-revoked | `Admit` |
| Wrong master/device, master reset, stale chain, expired/revoked, broader/wildcard scope | Any failure | `Refuse` (zero side effect) |
| Uncertain external effect | Ambiguous receipt | `UNKNOWN` (retains journal & held allowance, zero retry/reset) |

## 4. Wire, CLI, Config & Registry Contract

- Zero CLI commands, wire schemas, or configuration keys are implemented or authorized under this specification.
- Existing installed `GrantRoot` SPKI custody (`SPEC-016`/`SPEC-035`) is a static SPKI pin and MUST NOT be represented as implementing an external cross-signing master-key chain.

## 5. Honest Threat Model, Security & Access Control Invariants

- Mitigates silent root substitution, unverified leaf-device spoofing, replay of stale device chains after a master-key reset, implicit wildcard destructive scope escalation, and leakage of private/organizational metadata into public artifacts.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Promotion Gate (prose -> vectors):** Positive authentic master + verified device-chain + exact `{host, organization, project}` scope vectors paired with negative wrong-master, wrong-device, post-reset stale chain, expired, revoked, and over-broad scope controls yielding zero effect.
- **Maturity:** `prose` (post-G2 design; fail-closed).
