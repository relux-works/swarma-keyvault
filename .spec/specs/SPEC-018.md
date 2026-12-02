<!-- axiloom-spec-sync: key=SPEC-018 type=spec state=accepted rev_no=3 rev_id=rev_cdiyqodh24neosgowht7ir4qvy -->

> **Key:** `SPEC-018` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_cdiyqodh24neosgowht7ir4qvy`)
> **Grounded On:** [SPEC-008](./SPEC-008.md), [SPEC-015](./SPEC-015.md)
> **Supports:** [CONF-004](./CONF-004.md), [SPEC-023](./SPEC-023.md), [SPEC-024](./SPEC-024.md), [SPEC-027](./SPEC-027.md)

# SPEC-018: Application-key a2a original-event verification and execution

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines the frozen G2 application-key a2a grant profile (`grants-a2a-*`), original-event observation via a SHA-256-pinned external event-projection executable, independent registry-digest-free nonce and use holds in `a2a.journal`, and single-shot repository execution.

**Out of Scope (Abstract Subsystem Boundaries):** The **External a2a Event Projection CLI & Messaging Homeserver** (`a2a.event-verification-input/1`), **External GitHub/Forge Provider CLI**, **Out-of-Band Key/Grant Registry Custodian**, and **Encrypted Messaging E2EE Qualification** (`SPEC-027`) are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-A2A-MEDIATION-001` [decided]: Frozen G2 `grants-a2a-*` schemas MUST bind full sender account ID + P-256 `spki_sha256` pin, fixed private `repository.create` (`relux-works/matrix-grants-g2-261104`, `use_count:"1"`, zero DELETE), `<= 30m` certificate validity, and `<= 5m` request validity. Closed canonical request/action bytes and digest domains MUST remain immutable.
- `VW-A2A-MEDIATION-002` [decided]: Original event intake MUST come exclusively from one bounded invocation of the SHA-256-pinned own-identity external projection binary (`a2a.event-verification-input/1`, exact 1 JSON line `<= 98304` B); exact event/room/thread/topic/wrapper/mentions MUST match verbatim without trimming or repair. File or stdin intake bypass MUST NOT authorize execution.
- `VW-A2A-MEDIATION-003` [decided]: Protected `grants-a2a-executor-config-1` (`<= 196608` B, regular non-symlink, owner/root, `&0o7022==0`) MUST independently pin owner SPKI, key/grant registries + SHA-256s, executable paths + SHA-256s (`<= 64 MiB`), receiver coordinates, and nonzero `state_epoch`. Explicit `a2a-state-init` (writing `G2A1`) MUST remain separate from `a2a-execute` (opens existing state only, reverifying before state, under lock, and before dispatch). Nonce and grant-use state keys MUST NOT depend on registry digests.
- `VW-A2A-MEDIATION-004` [open]: Live projection binary, native Touch ID presence, and real provider effects remain unqualified. Same-UID executable swaps and state rollback lie outside metadata checks. `authenticated-room-scoped-endpoint` (absent `returned_room_id`) MUST remain explicitly weaker than `returned-room-and-original-endpoint`.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Closed Schemas (`strictA2AJSON`: depth `<= 16`, tokens `<= 16384`, zero duplicate/surrogate/invalid-UTF8):**
  - `grants-a2a-certificate-1` (`<= 4096` B) / `grants-a2a-signed-certificate-1` (`<= 8192` B); Touch ID reason (`<= 200` scalars, unclipped): `"1× CREATE private relux-works/matrix-grants-g2-261104 → <account> key <first16hex>; <MSK interval>; SHA256 <last12hex>"`.
  - `grants-a2a-request-1` (`<= 4096` B, 12 closed sorted strings: `{action,audience,expires_at,grant_registry_sha256,issued_at,nonce(64hex),request_sha256,resource,room_id,sender_mxid,topic,version}`); Action payload (`<= 1024` B); `grants-a2a-envelope-1` (`<= 8192` B).
  - `grants-a2a-key-registry-1` (`<= 16384` B, distinct from owner key); `grants-a2a-grants-registry-1` (`<= 98304` B, `<= 4` grants/account, `<= 64` unique revocations); `grants-a2a-executor-config-1` (23 closed string fields).
- **Digest & State Key Domains:** Cert `SHA256("swarma-grants/a2a-certificate/1\n" || cert)`; Request `SHA256("swarma-grants/a2a-request/1\n" || req)`; State keys (`SHA256(domain || '\n' || LP32(...)...)`): Use `swarma-grants/a2a-use/1` `(ownerHash, certID, entryID)`; Nonce `swarma-grants/a2a-nonce/1` `(subjectHash, nonce, audience)`; CertID `swarma-grants/a2a-certificate-id/1` `(ownerHash, certID)`.
- **Journal (`a2a.journal` under `a2a.lock`, `0600`, `nlink==1`, `<= 64 MiB`, `<= 256` uses):** `G2A1` (init only) -> `G2R1` (164B reservation) -> `G2I1` (12B intent) -> `G2O1` (outcome + receipt).
- **Execute FSM:** `PinProvider -> ObserveEvent(pinned projection, 30s) -> RePinProvider -> StatelessCheck -> LockAndReplay(G2A1..tail) -> RecheckUnderLock -> Collision/Use/Nonce/CapCheck -> Sync(G2R1) -> Sync(G2I1) -> PostIntentRecheck -> RePinAndDispatch(1x, 30s) -> Sync(G2O1) -> succeeded` (any post-`G2I1` fault -> `unknown`, use & nonce held forever).

## 4. Wire, CLI, Config & Registry Contract

- `swarma-keyvault grants a2a-{prepare,issue,request-prepare,request-pack,verify,state-init,execute} ...` (exits `0`/`1`/`2`).
- **Refusal Codes:** `a2a-prompt-not-displayable`, `a2a-term-mismatch`, `a2a-registry-pin-mismatch`, `a2a-full-sender-unavailable`, `a2a-no-applicable-grant`, `a2a-ambiguous-grant`, `a2a-context-mismatch`, `a2a-trust-configuration-file-refused`, `a2a-executor-config-invalid`, `a2a-event-projection-unavailable`, `a2a-required-state-unavailable`, `a2a-grant-use-already-held`, `a2a-request-nonce-already-held`, `a2a-certificate-identity-collision`, `a2a-dispatch-outcome-unknown-use-held`.

## 5. Honest Threat Model, Security & Access Control Invariants

- Operates on unencrypted `m.room.message` observations without Matrix E2EE or device authentication. Executable SHA-256 pins detect static drift, not hostile same-UID TOCTOU swap races or journal rollback.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-004` (`internal/grants/testdata/a2a-post-*.json` + `./internal/grants` `a2a*_test.go` + `./cmd/swarma-keyvault` `a2a*_test.go`), executed by `TOOL-002` (`-race -count=1`).
- **Maturity:** `vectors` (live projection, Touch ID, and provider effects remain `open`).
