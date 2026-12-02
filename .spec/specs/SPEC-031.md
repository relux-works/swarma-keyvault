<!-- axiloom-spec-sync: key=SPEC-031 type=spec state=accepted rev_no=3 rev_id=rev_jnf22d7fl7rkzcatrqpn5vjzcu -->

> **Key:** `SPEC-031` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_jnf22d7fl7rkzcatrqpn5vjzcu`)
> **Grounded On:** [SPEC-002](./SPEC-002.md), [SPEC-023](./SPEC-023.md)

# SPEC-031: Publisher original-message admission and private-entry fence

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's `internal/keyvault/publishergate` original-message admission, exclusive per-key private-entry fence, durable replay/slot reservation, and typed `PublishCurrent` revocation snapshot publication contract (`publisher-call/1`), alongside the separate legacy `mu-revocation-publish` CLI publisher.

**Out of Scope (Abstract Subsystem Boundaries):** The OS per-message peer/code-requirement/exec/forwarding/attachment-exclusion IPC transport (e.g. macOS XPC), exclusive native key custody excluding generic/legacy/blob routes, independently protected policy/entries/replay/qualified-time authority, and durable native fence crash reconciliation are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-PUBLISHER-ADMISSION-001` [decided]: `publisher-call/1` requests MUST be flat closed UTF-8 JSON (`<= 1024` B, zero nested values, duplicates, escaped aliases, unknown members, or trailing tokens) carrying exact 5 fields (`version:"publisher-call/1"`, `op:"publish-current"`, `scope_id` `1..64` printable ASCII `0x21..0x7E`, positive `uint64` `policy_epoch`, 43-char canonical unpadded base64url 32-byte `request_nonce`) bound to an immutable original received-message witness (`AdmittedRequest` has no public constructor). Claimed PID, path, hash, or nonce MUST NEVER supply native sender identity.
- `VW-PUBLISHER-ADMISSION-002` [decided]: Typed `PublishCurrent(ctx)` MUST derive the canonical `revocation/1` snapshot (`<= 64` sorted deduplicated entries, `entries <= 65536` B matching `entriesHash`), wall time (`notBefore <= now < expires`), cadence slot (`issued.Unix() / cadenceSeconds`, `cadenceSeconds` in `1..60`), and signing digest internally; hold an exclusive non-queuing per-key revoke/private-entry fence; durably reserve BEFORE resolving the single held key object (`presence:false`, exact `publisherKeyPin` match, zero fallback); revalidate the original witness, current policy, fence, slot, and key facts BEFORE one silent signature (`requestBudget=5s`, `privateBudget=15s`); and durably commit & atomically publish the verified envelope (`PublicationReceipt{contentID, duplicate}`, never returning raw signatures).
- `VW-PUBLISHER-ADMISSION-003` [decided]: Production code MUST NOT fabricate a key capability or IPC adapter; `publishergate.NewReceiver()` MUST unconditionally return `native_unavailable` until all native prerequisites exist. Every post-`signSilent`-entry error, invalid signature, cancellation, or commit failure MUST retain the durable reservation and return `private_outcome_unknown` with zero retry; an exact completed replay (matching `request_nonce` and `messageHash`) MAY return the retained public receipt with `duplicate:true` and zero private calls.
- `VW-PUBLISHER-ADMISSION-004` [open]: OS per-message sender/exec/forwarding/attachment enforcement, exclusive existing-key custody excluding generic/legacy paths, independently protected policy/entries/replay/clock stores, durable native fence, and deployment policy remain open; implementations MUST fail closed (`native_unavailable`).

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Replay State Caps:** `replayState.healthy == true` (authenticated state including explicit genesis, never inferred from missing file), `encodedBytes 1..16 MiB`, `records <= 65536` (all `complete==true`, unique `nonce`, strictly increasing `slot`, `now >= lastTime`).
- **6-Stage `PublishCurrent` FSM:** (1) Nil/unwired -> `native_unavailable`; (2) `Admit(ctx)` (read policy + time -> authenticate/copy raw message -> decode 5-field request -> check scope/epoch/ctx -> re-read exact policy & time); (3) `tryBegin` exclusive non-queuing fence + validate policy/pin/entries/replay; (4) Completed nonce match -> verify exact `messageHash` (else `replay_refused`), revalidate fence + original witness -> return `{contentID, duplicate:true}`; (5) New slot (`slot > lastSlot`, `< 65536` records) -> durable `reserve(intent)` -> `resolve(keyPin)` -> verify `facts()==pin` -> revalidate fence/witness/slot/facts -> single `signSilent` -> `mugrant.AssembleNative` -> durable `commit` -> `PublicationReceipt`; (6) Any post-`signSilent` fault -> `private_outcome_unknown` (reservation retained, zero retry).

## 4. Wire, CLI, Config & Registry Contract

- **Closed `publishergate.Code` Enum (11 codes, zero native/policy error leakage):** `caller_refused`, `operation_refused`, `policy_unavailable`, `policy_stale`, `clock_refused`, `resource_limit`, `native_unavailable`, `key_mismatch`, `replay_refused`, `state_unavailable`, `private_outcome_unknown`.
- **Separate Legacy Publisher CLI (not wired to `publishergate`):** `swarma-keyvault grants mu-revocation-publish --publisher p256:... --signer S/P --keyvault PATH --keyvault-sha256 HEX --entries FILE --out ABS --interval 1s..60s [--once]` (atomic `0600` temp+fsync+rename, `20s` sign timeout, exits `0`/`1`/`2`).

## 5. Honest Threat Model, Security & Access Control Invariants

- Connect-time identities and request fields never prove sender identity; same-UID files/locks/sockets provide no hostile-principal isolation. Synthetic tests prove Go codec and state-ordering invariants only, never native OS IPC authentication.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `./internal/keyvault/publishergate` (`request_test.go` incl. fuzz, `admission_test.go`, `publication_test.go`) + `./cmd/swarma-keyvault` (`mu_publish_test.go`), executed by `TOOL-002` (`-race -count=1`).
- **Maturity:** `vectors` (Go codec/fence verified under `-race` + fuzz; native IPC transport remains `open`).
