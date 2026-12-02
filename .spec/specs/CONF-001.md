<!-- axiloom-spec-sync: key=CONF-001 type=conformance state=accepted rev_no=2 rev_id=rev_nbmtezzbzvjza6rlfmpf7f7geu -->

> **Key:** `CONF-001` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r2` (`rev_nbmtezzbzvjza6rlfmpf7f7geu`)
> **Grounded On:** [SPEC-039](./SPEC-039.md)

# CONF-001: VaultWard seallink-auth-challenge/1 Conformance Vectors

- **Governing SPEC:** `SPEC-039`
- **Vector Path:** `internal/seallinkauth/testdata/vectors.json`
- **Runner Tool:** `TOOL-002` (`scripts/keyvault-test-confined.sh -race -count=1 ./internal/owneridentity ./internal/seallinkauth ./cmd/mac-keyvault`)
- **Repository:** `swarma-keyvault`
- **Maturity:** `dual-impl`

## Positive & Negative Coverage Matrix
1. **Upstream Golden Vector (`d13-c2-auth-salted-p256-admit`):** Restricted RFC 8785 JCS canonicalization, BIP-340 `H_tag("seallink-auth-challenge/1", JCS(payload))`, compressed 66-hex `p256` pubkey, and raw 64-byte low-S `r || s` signature verification.
2. **Ephemeral P-256 Round-Trip:** Named (`id/example-owner`), provisional (omitted `name`), `audience`, `channel_binding`, and both `02`/`03` point parities.
3. **Key-Role Isolation Refusals (`seallink_role_refused`, exit 3, 0 store calls):** Rejects `grant`, `grants-owner-v1`, `root-grants`, `owner-presence`, `name_owner`, `nostr`, `device`, `recovery`, `store-kek`, `publisher`, unlabeled, extractable, and TOCTOU-mutated keys.
4. **Identity & Pubkey Pin Mismatches:** `seallink_identity_mismatch` and `seallink_pubkey_mismatch`.
5. **Wire, JCS, TTL & Signature Boundaries:** `TTL=0`, `TTL=121`, `now >= expires_at`, forbidden `rp_id`, `null`, duplicate keys, non-canonical whitespace/order, high-S twin, flipped bit, wrong key, `> 16384` B.
