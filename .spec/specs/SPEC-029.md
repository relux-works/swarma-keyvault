<!-- axiloom-spec-sync: key=SPEC-029 type=spec state=accepted rev_no=3 rev_id=rev_iyckdnhmkhfv2l6ylaaphul3nq -->

> **Key:** `SPEC-029` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_iyckdnhmkhfv2l6ylaaphul3nq`)
> **Grounded On:** [SPEC-014](./SPEC-014.md), [SPEC-017](./SPEC-017.md)
> **Supports:** [CONF-006](./CONF-006.md), [SPEC-033](./SPEC-033.md), [SPEC-034](./SPEC-034.md)

# SPEC-029: Same-mnemonic third root-grants leaf and typed private operations

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines owner decision `d315`: deriving a third personal secp256k1 `root-grants` authority (`namecoin-landlord-root/1`) from the same 24-word BIP-39 recovery phrase used by `SPEC-014`, attaching it into its own Keychain namespace with `KVG1` Enclave-wrapped custody, exporting public identity pins (`root-grants-pub`), and executing typed `review-sign-grant-v3` operations.

**Out of Scope (Abstract Subsystem Boundaries):** Offline mnemonic backup custody, macOS Secure Enclave / Keychain ACL / Touch ID runtime execution, external Namecoin ledger publication (`OP_NAME_UPDATE`), external consent-event relays, and the pending `authority/2` trust-contract countersign successor (`SPEC-034`) are **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-RECOVERY-ROOT-GRANTS-LEAF-001` [decided]: The third personal `root-grants` authority MUST derive from the SAME numbered 24-word English BIP-39 recovery phrase (empty passphrase only) alongside retained Nostr and Namecoin custody; existing paired records MUST remain untouched.
- `VW-RECOVERY-ROOT-GRANTS-LEAF-002` [decided]: Fixed profile `namecoin-landlord-root/1` MUST derive via `bip85-hdseed-wif/1` at permanent path `m/83696968h/2h/7h` (first 32 entropy bytes, normalized to even-Y secp256k1 point `K` for BIP-340 Schnorr and ECDSA seal `02||K` / P2PKH script). Caller path/index selection, WIF serialization, private export, and generic digest signing are FORBIDDEN.
- `VW-RECOVERY-ROOT-GRANTS-LEAF-003` [decided]: Before any randomness, sealing, or Keychain write, `attach-root-grants` MUST rederive and match BOTH retained Nostr (`npub`, x-only pubkey) and Namecoin (`xpub`, `origin`) pins AND the complete canonical paired metadata SHA-256 (supporting both `keyvault-recovery/1` inheritance and `keyvault-recovery/2` split/equal identities); any mismatch MUST refuse with zero mutation.
- `VW-RECOVERY-ROOT-GRANTS-LEAF-004` [decided]: Explicit root identity and positive generation MUST select `keyvault-root-grants/1` under its fixed dedicated root namespace binding canonical metadata, pair metadata hash, `K`, seal point `02||K`, and P2PKH script — zero implicit latest, overwrite, adoption, or migration.
- `VW-RECOVERY-ROOT-GRANTS-LEAF-005` [decided]: Sealed `keyvault-root-grants-ciphertext/1` MUST bind 68-byte plaintext `"KVG1" || SHA256("keyvault-root-grants/plaintext/1\0" || canonical_metadata) || normalized_scalar32`, using fresh qualified Secure Enclave ECIES wrapping (`kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM`, 149B ciphertext), sole-owning signed vault ACL (`SPEC-017`), and `biometry-any` per signature with zero password or export fallback.
- `VW-RECOVERY-ROOT-GRANTS-LEAF-006` [decided]: Numbered `1..24` word input + `END` MUST use controlling foreground `/dev/tty`, owned zeroed buffers, original `900s` deadline, bounded cleanup, and zero argv/env/file/stdin/IPC secret carriers.
- `VW-RECOVERY-ROOT-GRANTS-LEAF-007` [decided]: A single mutation guard MUST span preflight, attended derivation/sealing, and atomic create-only Keychain add; verified public readback AND unchanged retained pair MUST precede a `stored` receipt. Uncertain add, readback, or pair change MUST return `UNKNOWN` with zero retry, new generation, rollback, or delete.
- `VW-RECOVERY-ROOT-GRANTS-LEAF-008` [decided]: Typed `attach-root-grants`, `root-grants-pub`, and `review-sign-grant-v3` (`SHA256("swarma-grant-v3" || canonical_unsigned_grant_v3)`, `<= 65536` B) MUST enforce exact operation, profile, record, authority, digest, review, and native admission gates; public `id-value` contains ONLY validated Nostr + root pins and grants zero enrollment, publication, or effect authority.
- `VW-RECOVERY-ROOT-GRANTS-LEAF-009` [open]: Live native sealing/wrapping/sole-vault ACL, archive/helper/TTY docking, fresh all-3 creation/restore, live typed signing, and release adoption remain separate attended qualification gates.
- `VW-RECOVERY-ROOT-GRANTS-LEAF-010` [open]: This mnemonic-derived secp256k1 root MUST NOT be conflated with `grants-owner-v2` (`SPEC-028`) or `owner-document` (`SPEC-009`).

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Cryptographic Derivation Anchors:** BIP-39 (256-bit English, empty passphrase) -> BIP-32 master -> BIP-85 `m/83696968h/2h/7h` -> `HMAC-SHA512("bip-entropy-from-k", child_priv)` -> first 32B scalar `s` (`1 <= s < n`), normalized `s' = n - s` if `Y` is odd -> even-Y x-only `K` (64 lowerhex) + compressed seal `02||K` + P2PKH script. Attach retains NO chaincode.
- **Schemas:** `keyvault-root-grants/1` (closed 16-key canonical metadata, `<= 32768` B) + `keyvault-root-grants-ciphertext/1` (149B ECIES ciphertext over 68B `KVG1` plaintext).
- **Attach & Sign FSM:** `Preflight & PairPinVerify -> GuardLock -> TTY 1..24 Words (900s) -> RederivePair & MatchAllPinsAndPairHash -> DeriveBIP85Leaf -> FreshEnclaveWrap(biometry-any) -> AtomicCreateOnlyAdd -> PublicReadback & PairUnchanged -> stored | UNKNOWN`.

## 4. Wire, CLI, Config & Registry Contract

- `mac-keyvault [--json] recovery attach-root-grants|root-grants-pub|review-sign-grant-v3 ...` (`cmd/mac-keyvault/recovery_root_grants*.go`); exits `0` ok, `2` usage, `3` refusal, `1` `unknown`/failure.
- Closed refusal & helper status codes align with `SPEC-014` and `SPEC-034` (`1..24`: `invalid_arguments`, `terminal_required`, `retained_record_mismatch`, `public_pin_mismatch`, `wrapping_policy_refused`, `invalid_envelope`, `binding_mismatch`, `code_not_admitted`, `acl_refused`, `lock_unavailable`, `inventory_changed`, `outcome_unknown`).

## 5. Honest Threat Model, Security & Access Control Invariants

- Owned scalar/phrase/seed/entropy handles share one zeroed buffer (`Clear` invalidates all copies; JSON marshaling refuses), while Go runtime/crypto/kernel copies cannot be guaranteed erased. Software structural parsing never substitutes for attended native biometry & ACL proof.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-006` (`internal/keyvault/testdata/recovery/{root-grants-vectors.md,reference-root-grants.json,bip32-vectors.json}`, official BIP-85 v2.1.0, BIP-39, BIP-32, NIP-06, BIP-340 row 0 + independent oracle `./tools/recoveryreference/rootgrants`), executed by `TOOL-002` (`-race -count=1`).
- **Maturity:** `vectors` (live native Touch ID & sole-vault ACL remain `open`).
