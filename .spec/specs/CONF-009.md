<!-- axiloom-spec-sync: key=CONF-009 type=conformance state=accepted rev_no=2 rev_id=rev_5ntj6obrvsfng2qpsb5k3glntu -->

> **Key:** `CONF-009` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r2` (`rev_5ntj6obrvsfng2qpsb5k3glntu`)
> **Grounded On:** [SPEC-007](./SPEC-007.md), [SPEC-013](./SPEC-013.md)

# CONF-009: Nostr BIP-340 & Agent-Nostr Enrollment Conformance Suite

- **Governing SPECs:** `SPEC-007`, `SPEC-013`
- **Vector Path:** `internal/keyvault/testdata/nostr/bip340.csv` (19 official BIP-340 rows) + `public-points.json` (32 points) + `internal/keyvault/testdata/agent-nostr/` (10 positive/mutant fixtures)
- **Runner Tool:** `TOOL-002` (`scripts/keyvault-test-confined.sh -race -count=1 ./internal/keyvault ./cmd/mac-keyvault ./tools/agentnostrfixture`)

## Coverage Matrix
1. All 19 official BIP-340 Schnorr rows (0–14 positive/negative verified; 15–18 variable-length explicitly refused by 32-byte digest-only API) and 32 x-only / `npub` encoding vectors.
2. Legacy `keychain-acl` vs recovery `enclave-wrapped-keychain` separation and `--expected-npub` deletion guard.
3. `agent-nostr` `KVAN1` 69B plaintext & 150B ECIES mutant vectors (`kvax1` domain, metadata binding mismatch, scalar `0`/`n`/`n+3`, key mismatch) and strict enrollment receipt verification.
