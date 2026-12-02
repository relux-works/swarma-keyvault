<!-- axiloom-spec-sync: key=SPEC-014 type=spec state=accepted rev_no=3 rev_id=rev_4lrj6yhgntqynxwvmb7u7swu3m -->

> **Key:** `SPEC-014` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_4lrj6yhgntqynxwvmb7u7swu3m`)
> **Grounded On:** [SPEC-007](./SPEC-007.md)
> **Supports:** [CONF-006](./CONF-006.md), [SPEC-017](./SPEC-017.md), [SPEC-019](./SPEC-019.md), [SPEC-022](./SPEC-022.md), [SPEC-029](./SPEC-029.md)

# SPEC-014: Attended dual-purpose mnemonic recovery and seed release

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's attended 24-word BIP-39 dual-purpose recovery workflow (`mac-keyvault recovery`), pairing NIP-06 Nostr and Namecoin BIP-84 account-0 custody inside one atomic Enclave-wrapped Keychain record, together with the pinned `keyvault-seed` installer.

**Out of Scope (Abstract Subsystem Boundaries):** Offline human paper/metal backup custody, OS Security/CryptoKit/LocalAuthentication runtimes, Namecoin PSBT transaction signing (`SPEC-019`), and the third `root-grants` leaf (`SPEC-029`) are **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-MNEMONIC-RECOVERY-001` [decided]: One 24-word English BIP-39 mnemonic (256-bit OS CSPRNG entropy, empty passphrase only, SHA-256 pinned wordlist `2f5eed53...dbda`) MUST derive exclusively NIP-06 Nostr leaf `m/44'/1237'/0'/0/0` (32B scalar, `presence:"none"`) and Namecoin account 0 `m/84'/7'/0'` (64B `scalar||chaincode`, `presence:"biometry-any"`, mainnet `xpub` `0488B21E`, `origin "[<hash160_4B>/84h/7h/0h]"`). Only those two separately Enclave-wrapped authorities MUST persist in one atomic paired Keychain item (`works.relux.mac-keyvault.nostr.v1`, `<nostr_svc>/recovery@<G>`); master seed, xprv, and common ancestors MUST NEVER persist.
- `VW-MNEMONIC-RECOVERY-002` [decided]: Mnemonic I/O MUST use unrecorded foreground `/dev/tty`, hidden input, two offline backup acknowledgments, and 3 random-position word confirmations. `restore` MUST verify all 3 public pins (`--expected-npub`, `--expected-namecoin-xpub`, `--expected-origin`) before wrapping or storage. Namecoin wrap MUST require fresh Touch ID (`biometryAny` + `privateKeyUsage`, no password fallback, verified via silent-auth refusal + ECDH qualification).
- `VW-MNEMONIC-RECOVERY-003` [decided]: Both Nostr and Namecoin identities (`^[a-z0-9-]{1,40}$`, explicit generations `1..2147483647`) MUST be retyped on controlling TTY before lock creation; advisory `recovery plan` MUST use read-only locking without creating locks. Collisions MUST refuse without generation substitution; `keyvault-recovery/1` and `keyvault-recovery/2` MUST keep distinct binding domains without automatic migration.
- `VW-MNEMONIC-RECOVERY-004` [decided]: `recovery delete` MUST confirm exact identities, generation, and 32-hex `group_id` pin, and MUST refuse pairs with an attached root-grants record (`attachment_exists`, exit `3`). Post-mutation or output uncertainty MUST return `recovery_outcome_unknown` (exit `1`) retaining unconfirmed references without retry or delete. `keyvault-seed` MUST install only into a new private `0700` directory under `<os-user-home>/Library/Application Support/swarma-keyvault/bin/`.
- `VW-MNEMONIC-RECOVERY-005` [open]: Derived secp256k1 keys transiently inhabit software memory; same-Mac blob+login theft and runtime GC erasure limits remain residual threats. Native Touch ID, Keychain ACL, and release adoption require attended qualification.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Closed Canonical Schemas:** `keyvault-recovery/1` & `keyvault-recovery/2` (`<= 32768` B) and matching `keyvault-recovery-ciphertext/1` & `/2` (`<= 65536` B, containing distinct P-256 Enclave `keyvault-enclave/1` ECIES envelopes: 149B Nostr ciphertext / 181B Namecoin ciphertext).
- **Plaintext & Binding Domain:** Plaintext `"KVN1" (4B) || binding[32] || secret (32B|64B)` where `binding = SHA256("works.relux.mac-keyvault.recovery-envelope.v{1|2}\0" || "works.relux.mac-keyvault.<purpose>-wrap.v1\0" || physical_account || "\0" || purpose || "\0" || logical_account || "\0" || canonical_metadata || "\0" || wrapping_point65)`.
- **Helper Pipe Protocol:** Parent verifies build-pinned `recoveryHelperCDHash` (20/32B hex) on live blocked child PID (`mac-keyvault-enclave --recovery-private`, `2m` timeout, fixed `PATH`, stderr discarded) BEFORE sending `[u32BE len][JSON <= 32768B]`; response `[status:u8][u32BE len][payload]` + exact EOF.
- **FSM:** `plan` (read-only) | `generate`/`restore` (`Validate -> TTY Retype -> Lock -> Preflight -> Mnemonic+3Word/PinCheck -> CreateWrap(nostr)+CreateWrap(namecoin)+Qualify -> Seal -> RePreflight -> AtomicSecItemAdd -> SUCCEEDED | RecoveryNotApplied | RecoveryOutcomeUnknown`) | `delete` (`Describe+Pin -> CheckNoRootAttachment -> TTY Retype -> Lock -> ByteEqualReDescribe -> RecheckNoRootAttachment -> Delete`).

## 4. Wire, CLI, Config & Registry Contract

- `mac-keyvault [--json] recovery plan|generate|restore|pub|delete ...` (`--nostr-identity`, `--namecoin-identity`, `--version`, `--nostr-version`, `--namecoin-version`, `--expected-npub`, `--expected-namecoin-xpub`, `--expected-origin`, `--expected-group-id`).
- `keyvault-seed --nostr-identity A --namecoin-identity B [--version G --nostr-version N --namecoin-version M] [--artifact-dir ABS]`.
- **Exit & Refusal Codes:** `0` ok, `2` usage, `3` policy refusal (`attachment_exists`, `recovery_duplicate`, `recovery_public_pin_mismatch`, `recovery_wrapping_policy_refused`, `recovery_helper_not_admitted`, `recovery_code_not_admitted`, etc.), `1` operational/`recovery_outcome_unknown`.

## 5. Honest Threat Model, Security & Access Control Invariants

- Enclave wrapping keys are hardware-bound, preventing off-Mac ciphertext decryption; derived secp256k1 scalars remain transient software material during signing/setup, and Nostr wrap has no biometric presence.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-006` (`internal/keyvault/testdata/recovery/{bip32-vectors.json,reference-public.json,v1-public-record.json,v1-public-ciphertext.json}` + standalone oracle `./tools/recoveryreference`), executed by `TOOL-002` (`-race -count=1`) & `TOOL-004` (`tools/recoverybuild`).
- **Maturity:** `vectors` (native Touch ID & ACL qualification remain attended).
