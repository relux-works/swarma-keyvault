<!-- axiloom-spec-sync: key=CONF-004 type=conformance state=accepted rev_no=2 rev_id=rev_h33wj544foj6efxsvxq56dwura -->

> **Key:** `CONF-004` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r2` (`rev_h33wj544foj6efxsvxq56dwura`)
> **Grounded On:** [SPEC-003](./SPEC-003.md), [SPEC-008](./SPEC-008.md), [SPEC-015](./SPEC-015.md), [SPEC-018](./SPEC-018.md)

# CONF-004: Certificate Codecs, Local Mediation & a2a G2 Conformance Suite

- **Governing SPECs:** `SPEC-003`, `SPEC-008`, `SPEC-015`, `SPEC-018`
- **Vector Path:** `internal/grants/testdata/{domain,lexical,payload,envelope_payload,result}_vectors.json`, `certificate-exact-{65536,65537}.json`, `a2a-post-*.json`
- **Runner Tool:** `TOOL-002` (`CGO_ENABLED=0` & `scripts/keyvault-test-confined.sh -race -count=1 ./internal/grants ./internal/grantissuer ./internal/grantrequester ./cmd/swarma-keyvault`)

## Coverage Matrix
1. Canonical ASCII JSON parser limits, 10-calendar-year interval bounds, domain-separated SHA-256 digests, paired CREATE/DELETE cycle binding, and `SWGRJNL1` binary journal scanning.
2. Local mediation `LCR1`/`LCI1`/`LCO1` durable holds, sanitized `provider_attempt` diagnostics, and `UNKNOWN` post-intent preservation.
3. Frozen G2 a2a closed schemas, `G2A1`/`G2R1`/`G2I1`/`G2O1` journal replay, registry-independent nonce/use indexes, and fail-closed rejection of unknown/weak-identity fields (`SPEC-004`).
