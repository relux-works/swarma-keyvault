<!-- axiloom-spec-sync: key=CONF-005 type=conformance state=accepted rev_no=2 rev_id=rev_7ikm3yoicc5fsvowtc2fme7n5y -->

> **Key:** `CONF-005` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r2` (`rev_7ikm3yoicc5fsvowtc2fme7n5y`)
> **Grounded On:** [SPEC-006](./SPEC-006.md)

# CONF-005: kek-1 Broker Envelope, Audit Chain & Code-Identity Suite

- **Governing SPEC:** `SPEC-006`
- **Vector Path:** `internal/keyvault/kek/testdata/codesignclient/main.go`
- **Runner Tools:** `TOOL-002` (confined `-race -count=1 ./pkg/kekclient ./internal/keyvault/kek ./cmd/mac-keyvault-kek`) & `TOOL-006` (`tools/codesigntest` opt-in macOS native code-identity lane)

## Coverage Matrix
1. Closed strict `kek-1` envelope/payload parsing, ECIES unwrap + `KCV` HMAC verification, zero-copy buffer clearing, and 10 closed wire error codes.
2. Hash-chained `audit.jsonl` torn-tail detection and pre-response `fsync`.
3. `pkg/kekclient` metadata-only `Preflight` (`<= 103` B socket path), process-group kill/reap on cancel, and macOS audit-token code-identity / hardened-runtime / library-validation inspection.
