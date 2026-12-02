<!-- axiloom-spec-sync: key=CONF-002 type=conformance state=accepted rev_no=2 rev_id=rev_itkr3wlylwu72vd32vgiq2asi4 -->

> **Key:** `CONF-002` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r2` (`rev_itkr3wlylwu72vd32vgiq2asi4`)
> **Grounded On:** [SPEC-040](./SPEC-040.md)

# CONF-002: VaultWard seallink-invite/1 WYSIWYS Conformance Vectors

- **Governing SPEC:** `SPEC-040`
- **Vector Path:** `internal/seallinkauth/testdata/invite_vectors.json`
- **Runner Tool:** `TOOL-002` (`scripts/keyvault-test-confined.sh -race -count=1 ./internal/owneridentity ./internal/seallinkauth ./internal/keyvault ./cmd/mac-keyvault`)
- **Repository:** `swarma-keyvault`
- **Maturity:** `dual-impl`

## Positive & Negative Coverage Matrix
1. **Golden P-256 Compact JWS Vector (`vw-seallink-invite-p256-targeted-write`):** 3-segment unpadded base64url, Restricted JCS header (`alg:"p256"`, `typ:"seallink-invite/1"`) and payload, `H_tag("seallink-invite/1", ASCII(header_b64 + "." + payload_b64))`, raw 64-byte low-S `r || s`, and WYSIWYS prompt rendering.
2. **Named Role Presets (`^[a-z][a-z0-9_-]{0,31}$`):** Positive round-trips for `viewer`, `contributor`, `project_maintainer`, `read`, `write`, `admin`, `user`, 1-char and 32-char boundary slugs; `[<level>+<role>]` prompt rendering for non-`user` roles within 200 runes.
3. **Superadmin Default-Closed & Guest Unconditional Refusals:** Signed negative vectors `role-superadmin` and `level-superadmin` refuse (`seallink_challenge_invalid`, exit 3, 0 store calls) by default and verify with `--allow-superadmin`; `role-guest` refuses even with `--allow-superadmin`.
4. **28 Signed Negative Vectors:** `single-use-false`, `single-use-missing`, `level-bad-slug`, `role-bad-slug`, `role-superadmin`, `level-superadmin`, `role-guest`, `role-missing`, empty/unsorted/duplicate `dimensions`, extra/null/duplicate/non-canonical members, wrong `alg`/`typ`, off-curve `kid`, padding/trailing-bits/4-segment framing, `ttl-zero`/`inverted`/`over-max`, `high-s-twin`, `flipped-bit`, `wrong-key`, 63B/65B signatures.
5. **Dual-Impl Bidirectional Interop:** Cross-verified bidirectionally against external SSO verifier golden P-256 vector (`38fa44fa...9098`) and preset/`--allow-superadmin` flows.
