<!-- axiloom-spec-sync: key=CONF-006 type=conformance state=accepted rev_no=2 rev_id=rev_x2frqr4vi542bjioqtyzfglnnq -->

> **Key:** `CONF-006` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r2` (`rev_x2frqr4vi542bjioqtyzfglnnq`)
> **Grounded On:** [SPEC-014](./SPEC-014.md), [SPEC-022](./SPEC-022.md), [SPEC-029](./SPEC-029.md)

# CONF-006: Dual-Purpose Mnemonic Recovery, Seed & Root-Grants Leaf Vectors

- **Governing SPECs:** `SPEC-014`, `SPEC-022`, `SPEC-029`
- **Vector Path:** `internal/keyvault/testdata/recovery/{bip32-vectors.json,reference-public.json,reference-root-grants.json,v1-public-record.json,v1-public-ciphertext.json}`
- **Runner Tools:** `TOOL-002` (`scripts/keyvault-test-confined.sh -race -count=1 ./internal/keyvault ./internal/seedsetup ./internal/owneridentity ./internal/ownerkey ./cmd/keyvault-seed ./cmd/mac-keyvault`) & standalone `./tools/recoveryreference`

## Coverage Matrix
1. Official BIP-39 24-word wordlist SHA-256 pin, BIP-32 17 xpub/path vectors, NIP-06 `m/44'/1237'/0'/0/0`, Namecoin BIP-84 `m/84'/7'/0'`, and BIP-85 v2.1.0 `m/83696968h/2h/7h` even-Y normalization cross-checked against independent `tools/recoveryreference` oracle.
2. `keyvault-recovery/1` & `/2` binding domains, `KVN1`/`KVG1` plaintext framing, `attachment_exists` deletion guard, and `recovery_outcome_unknown` discipline.
3. Reusable `keyvault-seed` pin/install/TTY confirmation workflow and `owneridentity` planted-literal source guard.
