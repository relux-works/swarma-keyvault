<!-- axiloom-spec-sync: key=SPEC-026 type=spec state=accepted rev_no=3 rev_id=rev_f5tqk5aoplsnpgdyfmzhpngzx4 -->

> **Key:** `SPEC-026` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_f5tqk5aoplsnpgdyfmzhpngzx4`)
> **Grounded On:** [SPEC-003](./SPEC-003.md), [SPEC-019](./SPEC-019.md)
> **Supports:** [CONF-008](./CONF-008.md), [SPEC-034](./SPEC-034.md)

# SPEC-026: Namecoin lab exact JSON projections and trust-contract receipt windows

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines exact case- and Unicode-fold-rejecting JSON projections for Namecoin Core RPC observations (`lab/namecoinwrapper`, `lab/sealwatch`), seal-watch state transitions, and inclusive signing-window time resampling for trust-contract countersign receipts.

**Out of Scope (Abstract Subsystem Boundaries):** The **External Full-Validating Namecoin Core Node & Own-Node Read Broker** (`tools/labownnode`), **External Identity Registration CLI** (`swarma-identity`), and **Native Helper Conformance Lane** are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-NAMECOIN-LAB-PROJECTIONS-001` [decided]: Trust countersign receipts MUST report the signed `swarma-trust-contract/2` interval within the `namecoin-root-grants-authority/2` window (`contract.not_before >= authority.not_before`, `contract.not_after <= authority.not_after`, `contract.not_after - contract.not_before <= max_grant_seconds`). Both parent and helper final signing checks MUST resample current Unix time AFTER blocking reads; authority start/end and contract end are inclusive (signing prior to `contract.not_before` is allowed), and expiry MUST refuse with `binding_mismatch` without emitting a receipt or signature.
- `VW-NAMECOIN-LAB-PROJECTIONS-002` [decided]: Namecoin RPC evidence MUST require exact Core spelling for every consumed member and MUST reject duplicate or Unicode `SimpleFold`-equal alias keys (including Kelvin sign / long-s / case aliases, even for optional known members) at every nesting depth (`<= 24`). Unknown non-conflicting extension members MAY remain. Malformed seal evidence MUST remain `UNKNOWN/RPC_UNAVAILABLE_OR_MALFORMED` rather than fabricating a positive spend/revocation verdict.
- `VW-NAMECOIN-LAB-PROJECTIONS-003` [decided]: Lab name-value `swarma`/`keyvault`/`seal` projections (`<= 520` B printable ASCII `0x20..0x7F`: `swarma.keyvault_owner_spki`, `swarma.keyvault_requester_spki`, `swarma.keyvault_certificate_sha256`, `swarma.keyvault_seal`) MUST reject alias-only known members, preserve unknown non-aliases, and MUST NOT re-canonicalize member order or whitespace. Malformed RPC replies MUST preserve existing owner-private refusal latch state (`closed-<cert-sha256>`).
- `VW-NAMECOIN-LAB-PROJECTIONS-004` [open]: Public and synthetic lab node fixtures establish JSON-projection and signing-boundary behavior only — NOT live transport, native presence, protected custody, or external provider effects.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Network Policy:** Default `regtest` (`0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206`); explicit `main` requires `000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770`.
- **Closed RPC Allowlists:** `lab/namecoinwrapper`: `{getblockchaininfo, getblockhash, getblockheader, name_show(allowExpired:false, nameEncoding:"ascii", valueEncoding:"ascii"), getrawtransaction, gettxout}` (`name_show <= 4096` B, others `<= 65536` B, tx outputs `<= 128`, observation timeout `<= 10s`). `lab/sealwatch`: `{getblockchaininfo, getblockhash, getrawtransaction, getrawmempool, gettxout, getblock}`.
- **`lab/sealwatch` FSM & Caps:** States `UNSPENT` | `SUSPEND` | `FINALREVOKED` | `UNKNOWN` | `STOP`. Hard caps: `Polls 1..64` (default `6`), `Interval 100ms..30s` (`1s`), `Duration <= 1500s` (`10s`), `CallTimeout <= 10s` (`2s`), `Calls 1..4096` (`256`), `ResponseBytes <= 8 MiB`, `TotalBytes <= 64 MiB`, `MempoolTransactions <= 1024`, `BlockTransactions <= 100000`; `30m` no-new-block -> `STOP`.
- **Refusal Latch:** Owner-private `closed-<cert-sha256>` persists across restarts on confirmed replacement, spend, unknown seal, anchor reorg, or tip change; malformed replies never clear or advance the latch.

## 4. Wire, CLI, Config & Registry Contract

- Invokes pinned unchanged `swarma-keyvault grants verify --config ... --certificate ... --request ... [--at RFC3339] [--owner-mxid ...]` (exits `0`/`1`/`2`) and `tools/labcompose [--owned-protocol] INPUT`.
- **Refusal Codes:** `binding_mismatch`, `JSON_PROJECTION`, `UNKNOWN/RPC_UNAVAILABLE_OR_MALFORMED`, `INVALID_INPUT`, `CONCURRENT_OPERATION`, `PRIOR_BINDING`, `RPC_METHOD_DENIED`, `CALL_BOUND`, `EXPIRED_PROOF`, `DEADLINE_OR_CANCEL`, `NO_NEW_BLOCK_30_MIN`, `SIX_SUCCESSOR_STOP`.

## 5. Honest Threat Model, Security & Access Control Invariants

- Eliminates Go `encoding/json` case-folding/Unicode-folding key-shadowing attacks (`Kelvin`/`long-s`) and blocking-read expiry TOCTOU. Cannot detect an isolated or lagging RPC node serving internally consistent historical blocks; simulated lab actors share one UID.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-008` (`internal/keyvault/testdata/vectors/SHARED-CARRIER-VECTORS-22.json`, `./lab/namecoinwrapper` `TestW7*`, `./lab/sealwatch`, `./interop/namecoin-registration`), executed by `TOOL-002` & `TOOL-008` (`-race -count=1`).
- **Maturity:** `vectors` (live node & native custody remain `open`).
