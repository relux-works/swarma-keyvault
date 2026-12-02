<!-- axiloom-spec-sync: key=CONF-010 type=conformance state=accepted rev_no=2 rev_id=rev_bzgs24fc73d7vlgrl5jlohpcsu -->

> **Key:** `CONF-010` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r2` (`rev_bzgs24fc73d7vlgrl5jlohpcsu`)
> **Grounded On:** [SPEC-017](./SPEC-017.md)

# CONF-010: Root-Grants Storage ACL Allowlist & KVQP1 Qualification Suite

- **Governing SPEC:** `SPEC-017`
- **Vector Path:** `internal/rootqualification/testdata/observed/h4-frames.json` (intended 1437B & stored 2199B `KVQP1` baselines)
- **Runner Tools:** `TOOL-002` (`./internal/rootqualification`, `./internal/codesignpolicy`, `./internal/keyvault -tags kvqfault`), `TOOL-004` (`tools/recoverybuild --root-storage-qualification-only`), & `TOOL-006`

## Coverage Matrix
1. Exact positive multiset matching of all 5 admitted macOS Keychain ACL shapes (`encrypt`, `change`, `release`, `partition`, `integrity`) and refusal of nil policy, extra apps, wildcard DRs, or unexpected prompt bits.
2. Closed 4-role release code-signing policy (`Vault`, `Helper`, `Seed`, `Qualification`) with pinned leaf SHA-1/SHA-256, Team ID, hardened runtime `0x10000`, and empty entitlements.
3. Exclusive `created-item.pending`/`created-item.json` & `cleanup.pending`/`cleanup.json` receipt FSM, `KVQP1` binary framing, and closed diagnostic `Stage` codes.
