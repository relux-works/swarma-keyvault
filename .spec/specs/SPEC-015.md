<!-- axiloom-spec-sync: key=SPEC-015 type=spec state=accepted rev_no=3 rev_id=rev_pkfvzmjtoa6x44hhrehsr5gahe -->

> **Key:** `SPEC-015` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_pkfvzmjtoa6x44hhrehsr5gahe`)
> **Grounded On:** [SPEC-008](./SPEC-008.md)
> **Supports:** [CONF-004](./CONF-004.md), [SPEC-018](./SPEC-018.md)

# SPEC-015: Local repository mediation, durable holds and provider observations

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's local repository mediation profile (`grants local-*`, `grants verify`, `grants execute`), its 2-field subject + distinct P-256 requester pin, `SWGRJNL1` durable journal holds (`LCR1`/`LCI1`/`LCO1`), and sanitized single-shot repository provider attempt observations.

**Out of Scope (Abstract Subsystem Boundaries):** The **External GitHub/Forge Provider CLI** (abstract single-shot effect adapter invoked with pre-existing ambient credentials; credential custody out of scope), **External Protected Clock**, **External Encrypted Messaging Receiver**, and **Owner Key Custody Signer** are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-LOCAL-MEDIATION-001` [decided]: Local wire types (`grants-local-certificate-1`, `grants-signed-local-certificate-1`, `grants-local-operation-1`, `grants-local-request-2`, `grants-local-enrollment-2`) MUST remain distinct from messaging/a2a/multi-use profiles, bind a declared 2-field subject (`{account_mxid, device_id}`) to a separate P-256 `requester_spki_sha256` pin (`!= owner_spki`), and MUST NOT claim messaging device or E2EE authentication. Stateless `grants verify` MUST touch no state directory, provider, or private key.
- `VW-LOCAL-MEDIATION-002` [decided]: `grants execute` MUST verify the owner-private (`0600`, `O_NOFOLLOW`, UID-owned) enrollment config, both owner and requester low-S P-256 signatures, fixed scope (`relux-works/matrix-grants-poc-261031`, private `repository.create` only; signed paired DELETE is never dispatched), and host-clock validity; acquire exclusive `local.lock` (`45s` wait cap) and replay `local.journal` (`<= 64 MiB`, `<= 256` held uses); durably `fsync` reservation (`LCR1`) then dispatch intent (`LCI1`) BEFORE invoking one single-shot create call (`30s` deadline); and record a validated receipt (`LCO1`) before reporting `succeeded`.
- `VW-LOCAL-MEDIATION-003` [decided]: Any post-intent failure (start error, HTTP `>= 300`, malformed/overflow headers, invalid receipt, timeout, cancel, or journal write/stdout error) MUST remain `unknown`, retaining the held use and journal with zero retry, adoption, DELETE, reset, truncation, or new-request refill. Any config byte change MUST change the journal epoch (`SHA256("swarma-grants/local-state/2\n" || exact_enrollment_bytes)`) without automatic migration.
- `VW-LOCAL-MEDIATION-004` [decided]: `provider_attempt` diagnostics MUST emit ONLY closed classifications (`process-start-failure|http-response|transport-or-unknown`), validated HTTP status (`200..599`), bounded `X-GitHub-Request-Id` (4–5 colon-separated hex groups, `<= 128` B), and closed diagnostic codes; credentials, cookies, arbitrary headers, raw bodies, paths, and raw stderr MUST be omitted.
- `VW-LOCAL-MEDIATION-005` [open]: Host clock and cooperating same-UID files are the enforcement boundary; protected clock, authenticated messaging receiver, hostile same-UID isolation, and full revocation/reissue remain absent. HTTP metadata is unauthenticated subprocess output, never provider attestation.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Digest Domains:** Cert `SHA256("swarma-grants/local-certificate/1\n" || cert)`; Request `SHA256("swarma-grants/local-request/2\n" || op)`; Correlation `SHA256("swarma-grants/local-operation/1\n" || op)`; Epoch `SHA256("swarma-grants/local-state/2\n" || enrollment)`.
- **Journal Frames (`SWGRJNL1`):** `LCR1` (`observedAt[20] || corr[32] || u32BE certLen || cert(<=98304) || u32BE reqLen || req(<=12288)`); `LCI1` (`reservationSeq u64BE`, 12B); `LCO1` (`reservationSeq u64BE || u32BE receiptLen(<=65536) || rawReceipt`).
- **Provider Bounds:** HTTP headers `<= 16384` B (`<= 128` lines, `<= 1024` B/line, `HTTP/1.0|1.1|2.0`), stdout `<= 80 KiB`, stderr `<= 8192` B; receipt JSON requires `id > 0`, `node_id` (`1..1024` `[A-Za-z0-9_-/+=]`), `full_name == "relux-works/matrix-grants-poc-261031"`, `private == true`, zero duplicate keys.
- **Execute FSM:** `Preflight -> LockAndReplay -> CollisionAndCapCheck -> RecheckTimeAndProvider -> Sync(LCR1) -> Sync(LCI1) -> PostIntentRecheck -> Dispatch(1x) -> ValidateReceipt -> Sync(LCO1) -> succeeded` (any post-`LCI1` fault -> `unknown` with held use).

## 4. Wire, CLI, Config & Registry Contract

- `swarma-keyvault grants request --payload FILE|- --requester-spki-der FILE`
- `swarma-keyvault grants verify --config FILE --certificate FILE --request FILE|- [--owner-mxid MXID] [--at RFC3339]`
- `swarma-keyvault grants execute --config FILE --certificate FILE --request FILE|-`
- **Exit Codes & Refusals:** `0` accepted/succeeded/`--help`, `2` usage, `1` refused/unknown/IO (`required-state-unavailable`, `use-already-reserved`, `request-id-collision`, `certificate-id-collision`, `requester-key-mismatch`, `local dispatch outcome unknown; use remains held`, `local provider executable unavailable`).

## 5. Honest Threat Model, Security & Access Control Invariants

- Cooperating same-UID boundary only; same-UID actors can rewrite config/journal, swap the provider binary between `Lstat` and `exec`, or call the provider directly. `provider_attempt` never proves network transmission.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-004` + `./internal/grants` (`local_*_test.go`, `state_lock_test.go`, `bounded_wait_test.go`) + `./internal/grantrequester` + `./cmd/swarma-keyvault` (`local*_test.go`), executed by `TOOL-002` (`-race -count=1`).
- **Maturity:** `vectors` (live provider & protected clock remain `open`).
