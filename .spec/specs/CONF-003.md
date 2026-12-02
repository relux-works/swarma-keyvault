<!-- axiloom-spec-sync: key=CONF-003 type=conformance state=accepted rev_no=3 rev_id=rev_zcquo7puf765rj5pskmilyqcr4 -->

> **Key:** `CONF-003` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_zcquo7puf765rj5pskmilyqcr4`)
> **Grounded On:** [SPEC-002](./SPEC-002.md), [SPEC-005](./SPEC-005.md)

# CONF-003: P-256 Custody, signer-1 Protocol & SSH Agent Conformance Suite

- **Governing SPECs:** `SPEC-002`, `SPEC-005`
- **Vector Path:** `internal/keyvault/testdata/signer-v1/` (93 JSON fixtures) & `internal/keyvault/testdata/ssh-agent/message.sig`
- **Runner Tool:** `TOOL-002` (`scripts/keyvault-test-confined.sh -race -count=1 ./internal/keyvault/... ./cmd/mac-keyvault`)

## Coverage Matrix
1. Schema-2 record validation, address/label grammar, duplicate/escaped-duplicate JSON key rejection, and closed 40-code error registry.
2. `signer` contract-1 startup hello generation pinning through EOF, rotation invariance, strict per-op closed request frames, and protocol-error process reaping (`93` golden fixtures).
3. `ssh-agent` peer UID gate, 16-client/32-identity/256 KiB caps, `SSHSIG` namespace parser (`message.sig`), wall-clock unlock expiry, confirmation hook validation, and `fsync` audit-poison refusal.
