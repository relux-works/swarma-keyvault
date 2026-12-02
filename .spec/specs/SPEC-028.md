<!-- axiloom-spec-sync: key=SPEC-028 type=spec state=accepted rev_no=3 rev_id=rev_j5luedbqktpx253bmwt7ai6mpu -->

> **Key:** `SPEC-028` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_j5luedbqktpx253bmwt7ai6mpu`)
> **Grounded On:** [SPEC-002](./SPEC-002.md), [SPEC-021](./SPEC-021.md)

# SPEC-028: Touch-ID-only P-256 protected grant root successor

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines the requirements for a future Touch-ID-only (`privateKeyUsage` + `biometryAny`) Secure Enclave P-256 grant-root successor (`grants-owner-v2`), strictly separating biometric-only delegation roots from legacy `userPresence` (`grants-owner-v1`) and mnemonic-derived secp256k1 `root-grants` (`SPEC-029`).

**Out of Scope (Abstract Subsystem Boundaries):** The macOS Secure Enclave & LocalAuthentication biometry subsystem, immutable release packaging, and external receiver re-enrollment infrastructures are **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-BIOMETRIC-GRANT-ROOT-V2-001` [decided]: Protected agent-delegation root signing under this successor MUST use a qualified Secure Enclave P-256 `Signing` key (never `KeyAgreement`) protected by `privateKeyUsage + biometryAny` with fresh owner presence; login password, companion watch, and software fallbacks MUST NOT admit.
- `VW-BIOMETRIC-GRANT-ROOT-V2-002` [decided]: Existing `grants-owner-v1` custody and historical records MUST remain intact without silent mutation. A record's generic `user_presence=true` flag or `userPresence` ACL is INSUFFICIENT evidence for biometric-only policy.
- `VW-BIOMETRIC-GRANT-ROOT-V2-003` [decided]: Absent independently qualified public custody evidence for an existing key, protected v2 issuance MUST target a distinct, explicitly enrolled `grants-owner-v2` purpose/root rather than relabeling a v1 generation.
- `VW-BIOMETRIC-GRANT-ROOT-V2-004` [decided]: Every consuming verifier/receiver MUST independently enroll the exact new P-256 root SPKI pin and explicit compatible attestation/publisher bindings before admitting v2-issued grants.
- `VW-BIOMETRIC-GRANT-ROOT-V2-005` [open]: This P-256 biometric delegation root (`grants-owner-v2`) is strictly distinct from the mnemonic-derived secp256k1 `root-grants` leaf (`namecoin-landlord-root/1`, `SPEC-029`); profiles MUST NEVER silently substitute one root for the other.
- `VW-BIOMETRIC-GRANT-ROOT-V2-006` [open]: Attended native biometric-positive and passcode-fallback-negative qualification plus immutable signed binary adoption remain open prerequisites; implementations MUST refuse `grants-owner-v2` issuance fail-closed until qualified.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

| Key Purpose / Policy | Current Admission State | Verdict |
|---|---|---|
| `<service>/grants-owner-v1` (`userPresence`) | Active v1 (`ownerkey.GrantPurpose`) | Admitted under `SPEC-008`/`SPEC-016` only; never treated as biometric-only |
| `<service>/grants-owner-v2` (`privateKeyUsage+biometryAny`) | Unqualified / Open (`VW-BIOMETRIC-GRANT-ROOT-V2-006`) | `Refuse` (`ownerkey.ErrAddress` / `owneridentity.ErrConfig`, exit `2`/`1`) |
| `KeyAgreement` or password-fallback ACL | Permanently forbidden for v2 | `Refuse` |
| Mnemonic secp256k1 `root-grants` (`SPEC-029`) | Distinct profile | `Refuse` cross-substitution |

## 4. Wire, CLI, Config & Registry Contract

- `ownerkey.ValidateAddress` and `owneridentity.New` currently admit ONLY `purpose == "grants-owner-v1"` and refuse `grants-owner-v2` fail-closed.
- Passing `--owner-key <service>/grants-owner-v2` to `swarma-keyvault grants ...` exits `2` (`ownerkey.ErrAddress`) or `1` (`owneridentity.ErrConfig`) with zero custody access.

## 5. Honest Threat Model, Security & Access Control Invariants

- `userPresence` allows macOS login password or Apple Watch fallback, weakening hardware-biometric owner confirmation; `biometryAny` removes password/watch fallback.
- Software test backends cannot verify Secure Enclave `SecAccessControlCreateFlags` or OS LocalAuthentication fallback rejection.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Current Fail-Closed Controls:** `./internal/ownerkey` (`address_test.go`), `./internal/owneridentity` (`config_test.go`), `./cmd/swarma-keyvault` (`owner_flags_test.go`, `mu_owner_pin_test.go`, `mu_issue_test.go`), executed by `TOOL-002` (`-race -count=1`).
- **Promotion Gate:** Attended native macOS positive biometric + negative passcode-fallback, denied/unavailable presence, `KeyAgreement`, `userPresence`, and v1/wrong-pin refusal controls.
- **Maturity:** `prose` (fail-closed pending native qualification).
