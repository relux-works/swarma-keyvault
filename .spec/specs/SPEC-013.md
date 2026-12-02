<!-- axiloom-spec-sync: key=SPEC-013 type=spec state=accepted rev_no=3 rev_id=rev_3xo4wrfs34uzpyb3fbyg5jjvqm -->

> **Key:** `SPEC-013` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_3xo4wrfs34uzpyb3fbyg5jjvqm`)
> **Grounded On:** [SPEC-007](./SPEC-007.md)
> **Supports:** [CONF-009](./CONF-009.md), [SPEC-020](./SPEC-020.md), [SPEC-021](./SPEC-021.md)

# SPEC-013: Manager-issued agent Nostr identity enrollment

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's `mac-keyvault agent-nostr` custody family for manager-issued, Enclave-wrapped per-agent BIP-340 secp256k1 Nostr signing keys bound to an external enrollment receipt.

**Out of Scope (Abstract Subsystem Boundaries):** The **External Issuing-Manager Custody & Assignment Channel** (authoritative identity source and external receipt storage), **Owner One-Time Delegation Authorization Workflow**, and **Native macOS Keychain/Enclave Helper Qualification** are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-AGENT-NOSTR-001` [decided]: Only an admitted issuing manager MUST invoke `generate` or `list`, persist external canonical `agent-nostr-enrollment/1` receipts, or reconcile incomplete first issuance. Prior one-time owner/delegation authorization MUST exist before unattended issuance.
- `VW-AGENT-NOSTR-002` [decided]: An enrolled agent MAY invoke `sign` (and limited `describe`/`pub`) ONLY for its own exact full identity (`@local:domain`, `4..1024` UTF-8 bytes), `service` (`^agent-[a-z0-9][a-z0-9-]{0,33}$`, `1..40` chars), explicit `--version` (`1..2147483647`, no default), and independently stored enrollment receipt pin (`0600`/`&0022==0` regular no-follow file). CLI `--identity` and `--enrollment-receipt` are consistency inputs and MUST NOT authenticate callers or create enrollment.
- `VW-AGENT-NOSTR-003` [decided]: Any changed generation or identity mapping MUST require explicit manager-recorded enrollment; missing first-issuance receipts MUST remain unresolved without replacement. Implicit newest, `rotate`, `delete`, private export, trust edits, and arbitrary helper access are FORBIDDEN.
- `VW-AGENT-NOSTR-004` [open]: Trusted-actor shared-user operating policy is NOT hostile same-UID isolation; matched-pair native qualification and runtime adoption remain `REQUIRED_NOT_RUN` until natively executed.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Storage:** Keychain service `works.relux.mac-keyvault.agent-nostr.v1`, account `<service>/nostr@<version>`. Output cap `1 MiB` (`1048576` B).
- **Closed Canonical JSON Schemas (exact re-marshal byte equality enforced):**
  - `agent-nostr-key/1` (`<= 8192` B): `{schema, namespace, service, purpose:"nostr", version, algorithm:"secp256k1-bip340", storage:"enclave-wrapped-keychain", presence:false, private_export:false, created(UTC RFC3339s), public_key(hex64), npub(bech32), wrapping_point(stdB64 65B), wrapping_fingerprint(sha256hex)}`.
  - `agent-nostr-enrollment/1` (`<= 8192` B): `{schema, owner_mxid, service, purpose:"nostr", version, public_key(hex64), key_sha256(sha256hex(pub32)), record_fingerprint(sha256hex(canonical_metadata))}`.
  - `keyvault-agent-nostr-envelope/1` (`<= 32768` B): `{schema, algorithm:"kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM", enclave_blob(stdB64 1..16384B), point(stdB64 65B), fingerprint(hex64), ciphertext(stdB64 150B)}`.
- **ECIES & Plaintext Layout:** 69-byte plaintext `"KVAN1" (5B) || SHA256(canonical_metadata) (32B) || secp256k1_scalar (32B, 1 <= s < n checked constant-time before reduction)` -> 150-byte ciphertext `ephP256(65B) || AES-128-GCM(key=KDF[0:16], iv16=KDF[16:32], pt=69B, aad=nil)` with `KDF = SHA256(ECDH_z || 0x00000001 || eph_point)`.
- **Helper Pipe Protocol:** Request `<= 32768` B (`create-wrap` or `unwrap-agent-nostr`); Response `[status:u8][len:u32BE][payload]` + exact EOF + exit == `status` (`0` ok `<= 24576` B / 69 B; `1` closed ASCII error `<= 64` B in `{bad_request, invalid_blob, policy_refused, presence_required, auth_refused, enclave_unavailable, parent_not_admitted}`).
- **FSM (`Generate` & `Sign`):** `Generate`: validate -> lock -> dup check -> CSPRNG scalar -> helper `create-wrap (policy:"none", silent_refused:false)` -> seal -> atomic `AddAgentNostr` -> byte-equal readback -> `SUCCEEDED` | `UNKNOWN` (exit `1`, `agent_nostr_unknown`, retaining candidate pins). `Sign`: validate + receipt precheck -> lock -> `SelectAgentNostr` -> exact receipt match -> `LoadEnvelope` -> helper `unwrap-agent-nostr` -> 5 ordered guards (`domain KVAN1/69B`, `metadata-binding`, `scalar-range`, `private-scalar`, `public-key-match`) -> BIP-340 sign (32B aux) -> self-verify -> return 128-hex sig.

## 4. Wire, CLI, Config & Registry Contract

- `mac-keyvault [--json] agent-nostr generate --service agent-NAME --version N`
- `mac-keyvault [--json] agent-nostr list`
- `mac-keyvault [--json] agent-nostr describe|pub agent-NAME/nostr --version N [--format x-only-hex|npub]`
- `mac-keyvault [--json] agent-nostr sign agent-NAME/nostr --version N --identity FULL_MXID --enrollment-receipt PATH --digest HEX64`
- **Exit & Refusal Codes:** `0` ok; `2` `agent_nostr_invalid_input`; `3` `agent_nostr_{invalid_enrollment,enrollment_mismatch,duplicate,not_found,corrupt_record,untrusted}`; `1` `agent_nostr_unknown`, `agent_nostr_unavailable`.

## 5. Honest Threat Model, Security & Access Control Invariants

- Shared-user operating policy only (no hostile same-UID isolation, no Touch ID presence). Derived secp256k1 scalar transiently enters vault memory; device wrap prevents off-Mac decryption, not same-Mac blob+login extraction.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-009` (`internal/keyvault/testdata/agent-nostr/` 10 positive/mutant fixtures covering `KVAN1`, metadata binding, scalar `0`/`n`/`n+3`/key-mismatch + `./tools/agentnostrfixture`), executed by `TOOL-002` (`-race -count=1`).
- **Maturity:** `vectors` (native matched-pair qualification remains `open`).
