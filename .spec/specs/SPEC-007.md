<!-- axiloom-spec-sync: key=SPEC-007 type=spec state=accepted rev_no=3 rev_id=rev_f7vgdcxbam3ozbhqhn5w754fky -->

> **Key:** `SPEC-007` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_f7vgdcxbam3ozbhqhn5w754fky`)
> **Grounded On:** [SPEC-002](./SPEC-002.md)
> **Supports:** [CONF-009](./CONF-009.md), [SPEC-013](./SPEC-013.md), [SPEC-014](./SPEC-014.md)

# SPEC-007: Legacy Nostr BIP-340 custody and public verification

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's legacy standalone secp256k1 BIP-340 Schnorr custody command family (`mac-keyvault nostr`), including login-Keychain ACL storage, canonical `nostr-key/1` metadata, 32-byte digest-only signing, offline verification, and public-pin-gated deletion.

**Out of Scope (Abstract Subsystem Boundaries):** External Nostr relays, NIP-01 event serialization/publishing clients, paired mnemonic recovery (`SPEC-014`), manager-issued agent Nostr enrollment (`SPEC-013`), and macOS Keychain ACL adoption are **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-NOSTR-CUSTODY-001` [decided]: Legacy standalone secp256k1 scalars MUST be generated from OS CSPRNG (`crypto/rand`, nonzero `< n`, max 128 attempts), stored in the explicitly-pathed login Keychain under service `works.relux.mac-keyvault.nostr.v1` and account `<service>/<purpose>@<version>` with sole-signed-vault ACL, atomic no-overwrite `SecItemAdd`, UI-disabled refusal, and explicit `storage:"keychain-acl"`, `presence:false`, `private_export:false`.
- `VW-NOSTR-CUSTODY-002` [decided]: `nostr sign` MUST accept ONLY an exact 32-byte (`64` hex) event digest (no rehashing), derive x-only pubkey from the loaded scalar and constant-time compare against `rec.public_key` (`nostr_key_mismatch`), sign with 32-byte OS auxiliary randomness (`BIP-340`), self-verify before emission, and zero owned scalar/aux buffers. Private import, private export, `nsec` output, and fallback MUST NOT exist.
- `VW-NOSTR-CUSTODY-003` [decided]: Legacy `storage:"keychain-acl"` records and paired recovery `storage:"enclave-wrapped-keychain"` projections MUST remain explicitly distinct. `nostr delete` MUST require explicit `--version` and `--expected-npub` pin (`nostr_public_pin_mismatch` on diff) and MUST refuse paired recovery projections (`nostr_paired_group_requires_group_delete`).
- `VW-NOSTR-CUSTODY-004` [open]: Software scalar custody MUST NOT claim hardware non-extractability, constant-time execution across third-party libraries, or complete OS/GC memory erasure. Executable trust changes require attended owner adoption and native ACL qualification.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Canonical Record (`nostr-key/1`):** `{schema:"nostr-key/1", service(^[a-z0-9-]{1,40}$), purpose(^[a-z0-9-]{1,40}$), version(1..2147483647), algorithm:"secp256k1-bip340", storage:"keychain-acl"|"enclave-wrapped-keychain", presence:false, private_export:false, created:<RFC3339 UTC whole seconds>, public_key:<64 lower hex x-only>, npub:<NIP-19 bech32 (not bech32m)>}`.
- **Generation & Collision Guard:** Under vault lock, generation checks both physical and logical recovery reservations before atomic `SecItemAdd` (`-25299` -> `nostr_duplicate`). Default `--version` is `1` on `generate`/`describe`/`pub`/`sign` (NO implicit newest/rotation); mandatory explicit `--version` on `delete`.
- **Read/Verify Isolation:** `list`, `describe`, and `pub` read Keychain attributes only (never secret payloads). `verify` is 100% offline and constructs no vault.

## 4. Wire, CLI, Config & Registry Contract

- **Closed CLI (`mac-keyvault [--json] nostr ...`; no `--stdin`, `--data-file`, `--out`, import/export/`nsec`/store flags):**
  - `nostr generate --service S --purpose P [--version N]`
  - `nostr list`
  - `nostr describe S/P [--version N]`
  - `nostr pub S/P [--version N] [--format x-only-hex|npub]`
  - `nostr sign S/P [--version N] --digest <64hex>`
  - `nostr verify --pub <64hex> --digest <64hex> --sig <128hex>`
  - `nostr delete S/P --version N --expected-npub <npub>`
- **Exit Codes:** `0` ok, `1` operational/OSStatus failure, `2` usage, `3` refusal.
- **Refusal Codes:** `nostr_invalid_address`, `nostr_invalid_record`, `nostr_invalid_public_key`, `nostr_invalid_digest`, `nostr_invalid_signature`, `nostr_invalid_secret`, `nostr_sign_failed`, `nostr_key_mismatch`, `nostr_random_unavailable`, `nostr_public_pin_required`, `nostr_public_pin_mismatch`, `nostr_delete_unavailable`, `nostr_lock_unavailable`, `nostr_paired_group_requires_group_delete`, `nostr_store_unavailable`, `nostr_duplicate`, `not_found`, `security`.

## 5. Honest Threat Model, Security & Access Control Invariants

- Software secp256k1 scalar transiently resides in vault process RAM; neither hardware non-extractability nor universal GC/kernel erasure is claimed.
- Lack of Touch ID on legacy `nostr` does NOT authorize autonomous agent execution (`nostr` remains `OWNER-SITTING`; autonomous agent Nostr is strictly separated under `SPEC-013`).

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-009` (`internal/keyvault/testdata/nostr/bip340.csv` [all 19 official BIP-340 rows: 0–14 verified, 15–18 variable-length explicitly refused by 32-byte digest-only API] + `public-points.json` [32 reference x-only points]), executed by `TOOL-002` (`scripts/keyvault-test-confined.sh -race -count=1 ./internal/keyvault ./cmd/mac-keyvault`).
- **Maturity:** `vectors`.
