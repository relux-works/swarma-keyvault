<!-- axiloom-spec-sync: key=SPEC-021 type=spec state=accepted rev_no=3 rev_id=rev_rkuav3ws7xsfdokxcddudcnatq -->

> **Key:** `SPEC-021` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_rkuav3ws7xsfdokxcddudcnatq`)
> **Grounded On:** [SPEC-013](./SPEC-013.md), [SPEC-016](./SPEC-016.md)
> **Supports:** [SPEC-028](./SPEC-028.md)

# SPEC-021: Protected Nostr delegation contract and receiver seam

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's architectural seam for protected owner-to-agent Nostr signing delegation built over `swarm-envelope/2` and `grant/1` (`SPEC-016`), isolating delegated Nostr signing from generic no-presence digest signing.

**Out of Scope (Abstract Subsystem Boundaries):** The **External Keeper Interaction Host**, **External Nostr Relay & Client Counterpart**, and **Native Secure Enclave / Presence Backend** are explicitly **out of scope** and interact strictly across typed delegation envelope boundaries.

## 2. Terminology & Numbered Rule Inventory

- `VW-NOSTR-DELEGATION-001` [decided]: Any protected Nostr delegation MUST bind an admitted grantee identity, exact x-only secp256k1 (BIP-340) Nostr key, closed allowed Nostr event-kind set, finite validity interval, and explicit use policy (`once` or `until_expiry`) with revocation and expiry enforcement.
- `VW-NOSTR-DELEGATION-002` [decided]: A strict typed caller and key-role boundary MUST prevent generic no-presence owner digest signing (`mac-keyvault nostr sign --digest` or `mac-keyvault sign --digest`) from bypassing delegation presence or minting delegated Nostr signatures.
- `VW-NOSTR-DELEGATION-003` [decided]: Protected Nostr delegation MUST reuse admitted `grant/1` (`swarma-waggle grant/1` CCJ-1 tag) and `swarm-envelope/2` (`{body, id, signatures, version}`) contracts without inventing an ad-hoc wire envelope. A valid transport key or request signature MUST NOT supply owner delegation authority.
- `VW-NOSTR-DELEGATION-004` [open]: Exact keeper interaction profiles, allowed event-kind registries, and relay/client counterpart verification contracts remain open pending owning acceptance; implementations MUST refuse protected Nostr delegation operations fail-closed with zero generic-signing shortcut.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Delegation Binding Tuple (over `swarm-envelope/2` + `grant/1`):** `(owner_grant_root, admitted_grantee_principal, nostr_xonly_pubkey_64hex, allowed_event_kinds[], [not_before, expires_at), use_policy: once|until_expiry, revocation_state)`.
- **Verdict Discipline:**
  - `Admit`: Only when exact owner grant signature, grantee binding, event-kind membership, non-expired window, non-revoked state, and use allowance all pass.
  - `Refuse`: Any mismatch, disallowed event kind, generic digest attempt, expired/revoked grant, or unaccepted profile terminates immediately with zero private signing.
  - `Close` / `UNKNOWN`: Post-entry signing/publication uncertainty retains journal and held allowance without retry or reset.

## 4. Wire, CLI, Config & Registry Contract

- Zero new CLI subcommands, wire profiles, or implicit operational defaults are admitted in this revision (`VW-NOSTR-DELEGATION-004` open).
- Existing `mac-keyvault nostr sign` (`SPEC-007`) and `mac-keyvault agent-nostr sign` (`SPEC-013`) remain strictly isolated from delegated owner Nostr authority.

## 5. Honest Threat Model, Security & Access Control Invariants

- Prevents privilege escalation where an automated caller routes a Nostr event hash through generic no-presence owner signing (`mac-keyvault nostr sign --digest`), or confuses a valid transport/request signature with owner delegation authority.
- Same-UID local files, sockets, and CLI labels do not substitute for typed owner presence or independent receiver enrollment pins.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Adjacent Isolation Controls:** `./cmd/mac-keyvault` (`nostr_test.go`, `agent_nostr_test.go`, `sign_test.go`) and `./internal/mugrant` (`envelope_test.go`), executed by `TOOL-002` (`-race -count=1`).
- **Promotion Gate:** Requires accepted event-kind registry, keeper interaction profile, and positive/negative delegation vector suite before moving from `prose` to `vectors`.
- **Maturity:** `prose` (fail-closed pending `VW-NOSTR-DELEGATION-004`).
