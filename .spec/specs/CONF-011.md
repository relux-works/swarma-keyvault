<!-- axiloom-spec-sync: key=CONF-011 type=conformance state=accepted rev_no=2 rev_id=rev_6jwb5vat7zb5mh6kmsdcl32f7y -->

> **Key:** `CONF-011` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r2` (`rev_6jwb5vat7zb5mh6kmsdcl32f7y`)
> **Grounded On:** [SPEC-034](./SPEC-034.md)

# CONF-011: Root Trust-Contract v2 Countersign Carrier Conformance Suite

- **Governing SPEC:** `SPEC-034`
- **Vector Path:** `internal/keyvault/testdata/vectors/{CONTRACT-27-CONTROLS.json,SHARED-CARRIER-VECTORS-22.json,VECTORS-19-r3.json,root-grants-sign-request-v2.json}` (mirrored in `cmd/mac-keyvault-enclave/testdata/`)
- **Runner Tools:** `TOOL-002` (Go `-race -count=1 ./internal/keyvault ./cmd/mac-keyvault-namecoin-archive`) & `TOOL-005` (Swift `RootGrantsTrustContractV2Tests.swift`, `RootGrantsTrustContractCountersignTests.swift`)

## Coverage Matrix
1. Exact 9-rule ordered parser refusal taxonomy (`R1 CONTRACT_ENCODING` through `R9 DELEGATE_NO_NOTARY` / `CONTRACT_DELEGATE`) across Go and Swift mirrored vectors (`CONTRACT-27-CONTROLS.json`).
2. `SHARED-CARRIER-VECTORS-22.json` and `VECTORS-19-r3.json` verifying raw countersign `SHA256` vs prefixed `swarma-grant-v3` digest separation, inclusive signing windows, and scope-text binding.
3. Two-recheck (`KVR3`/`KVR4`) C1 helper wire protocol, 36-byte `KVG2` completion ACK, closed helper status codes `1..24`, and `Outcome:"unknown"` preservation.
