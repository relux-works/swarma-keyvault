<!-- axiloom-spec-sync: key=SPEC-020 type=spec state=accepted rev_no=3 rev_id=rev_ydgcizj54aadqau7ncuskkzfhm -->

> **Key:** `SPEC-020` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_ydgcizj54aadqau7ncuskkzfhm`)
> **Grounded On:** [SPEC-001](./SPEC-001.md), [SPEC-002](./SPEC-002.md), [SPEC-013](./SPEC-013.md)
> **Supports:** [SPEC-036](./SPEC-036.md)

# SPEC-020: Owner-authorized agent registration and request-key enrollment proposal

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines the proposed `agent-enrollment/1` contract for owner-authorized per-identity secp256k1 BIP-340 request-key creation paired with authenticated in-process homeserver account registration and direct account-token custody.

**Out of Scope (Abstract Subsystem Boundaries):** The **External Authoritative Card & Identity-Reservation Authority** (identity naming/card resolver), **External H1 Identity Latch Authority** (read-only consumed by VaultWard), **External Homeserver Administrative Create-Only Route & B2 Route-Authorization Service**, **External Enrollment IPC Hook Client**, **External Governance Decision Ledger**, and **Post-Enrollment Token Use/Release Contract** are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-AGENT-ENROLLMENT-001` [decided]: Only the owner MUST create a logical agent identity. Proposed `agent-enrollment/1` per-identity secp256k1 BIP-340 request-key enrollment (distinct from standalone Nostr, owner, child-issuer, Namecoin, and E2EE keys) MUST bind an authoritative accepted identity card revision/reservation, byte-exact full (`<role-code>-<star>.<project>.<product>.<zone>`) and compact (`@<project>.<role-code>-<star>:<zone>`) names, selected homeserver, and explicit non-synthetic H1 origin/consumer (refusing `syn1:<hex>`); local views or CLI names MUST NOT prove acceptance.
- `VW-AGENT-ENROLLMENT-002` [decided]: The matched VaultWard custody executable itself MUST execute authenticated TLS create-only/admin registration and store the resulting account token directly in-process; local or remote relay processes MUST refuse. Account tokens, route credentials, and private keys MUST NEVER enter agent processes, IPC, argv, env, prompts, rooms, logs, public records, journals, external files, client caches, password stores, crash reports, or public hash preimages; administrative credentials MUST stay at the route.
- `VW-AGENT-ENROLLMENT-003` [decided]: Four admission predicates — (1) passing native code admission, (2) finite owner-issued `KEY-MAP K3` authority bound to exact operation/identity/homeserver/destination/session-policy/write-set, (3) exact match with current accepted card/reservation/H1, and (4) present satisfied explicit session policy — PLUS unused local slot and finite public write set MUST ALL pass before writing any reservation/journal, and MUST be rechecked immediately before remote submission, before token custody, and before native key creation. Remote freshness MUST come from an authenticated created-account response, NEVER local absence.
- `VW-AGENT-ENROLLMENT-004` [decided]: Only an authenticated complete committed receipt for the exact original operation permits returning the finite public write set (`selection`, `identity`, `revision`, x-only `public_key`); exact replay returns retained public metadata with zero extra effects. Unknown registration, lost token, interrupted create, or uncertain write leaves the destination `BLOCKED`; ONLY a recorded owner act (`OWNER-SITTING` or owner-signed verified against protected owner pin) MAY reconcile/close it (zero retry, adoption, rotation, or replacement).
- `VW-AGENT-ENROLLMENT-005` [open]: Contract `agent-enrollment/1` remains **PROPOSED** — authoritative card/resolver/reservation schema, immutable custody governance record, B2 route-authorization mechanism, native code admission, session policy, token storage, implementation, and post-enrollment token-use contract are all absent. Implementations MUST refuse live registration before reservation and network submission.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

| Stage | Gate / Action | Failure Verdict |
|---|---|---|
| `PRE_RESERVATION_ADMIT` | 4-part predicate + H1 exact byte join + unused slot + zero inbound hook secret + exact write set | `REFUSED` (0 writes, 0 network) |
| `RESERVED` | Durable non-secret reservation (`operation_id`, H1, destination) | `REFUSED` / `BLOCKED` |
| `PRE_SUBMIT_RECHECK` | Recheck 4-part predicate + H1/peer/caps/write-set | `BLOCKED` (0 network) |
| `REMOTE_REGISTER` | In-process TLS create-only/admin route under B2 auth | Existing account -> `BLOCKED`; inconclusive -> `UNKNOWN` + `BLOCKED` |
| `PRE_CUSTODY_RECHECK -> TOKEN_CUSTODY` | Recheck 4-part + bindings -> in-process protected Keychain ACL write | `BLOCKED` / `UNKNOWN` |
| `PRE_CREATE_RECHECK -> NATIVE_KEY_CREATE` | Recheck 4-part + bindings -> create secp256k1 request key -> committed receipt -> publish finite public write set | `BLOCKED` / `UNKNOWN` (reconciled ONLY by owner act) |

## 4. Wire, CLI, Config & Registry Contract

- Zero implemented CLI verbs, wire frames, or Go structs (`PROPOSED` only). Scoped strictly to the single deployment named in the pinned governance decision (`7fb0ee4ef2c78a07a6e3165b3d8d6c7d9496d1f252d2735094a2f03e68fec1af`). All invocations MUST fail closed until `VW-AGENT-ENROLLMENT-005` prerequisites are accepted.

## 5. Honest Threat Model, Security & Access Control Invariants

- Shared-user policy makes zero hostile same-UID isolation claim. Relay processes or login-or-create endpoints without authenticated `created` statements break token secrecy and fresh-account invariants. Outgoing token/credential leak post-reservation triggers `UNKNOWN` + `BLOCKED`.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Planned Matrix (`docs/agent-enrollment.md`, 15 controls):** K3 authority, card/reservation freshness, own vs prior reservation, H1 exact join, code admission, session policy, TLS/B2/no-relay, create-only vs `UNKNOWN`, all 3 pre-step recheck barriers, committed receipt replay, and owner-only reconciliation.
- **Maturity:** `prose` (proposed, fail-closed).
