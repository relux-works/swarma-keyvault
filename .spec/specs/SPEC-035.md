<!-- axiloom-spec-sync: key=SPEC-035 type=spec state=accepted rev_no=3 rev_id=rev_zldnvgfbtgftftuf7iemiztygi -->

> **Key:** `SPEC-035` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_zldnvgfbtgftftuf7iemiztygi`)
> **Grounded On:** [SPEC-023](./SPEC-023.md), [SPEC-030](./SPEC-030.md)
> **Supports:** [CONF-007](./CONF-007.md), [SPEC-038](./SPEC-038.md)

# SPEC-035: Bounded verification view, atomic plans and final admission fence

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines the Linux verification-view memory/time bounds (`1 MiB`, `128` records, `4096` ID bindings, `2s` staging), single-frame atomic `MUP1` verification-plan + nonce/use commit in `mu.journal`, and the in-process `LinuxAdmissionDomain` final exclusion fence (`100ms` budget).

**Out of Scope (Abstract Subsystem Boundaries):** The **External Event / Transport Source**, **External Protected Clock, Attestation & Registry Providers**, **External Cross-Process Restore Fence**, **Production Effect Executors**, and **Pinned `swarma-envelope/verifier` Engine** are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-VERIFICATION-VIEW-001` [decided]: Immutable `linuxProviderView` MUST enforce pre-copy/pre-parse caps of `1 MiB` (`1<<20` B, including overhead + domain extras), `128` records/reads, `4096` ID bindings (wire `<= 65536` B, signed evidence `<= 8192` B, event text `<= 4096` B), `2s` staging from original monotonic `ObservedAt`, and static private diagnostics `<= 1024` B (zero backend/payload text). It MUST preserve `nil` vs empty `IDJournal`, monotonic `ObservedAt` + earliest-expiry deadline narrowing, and refuse missing history or opaque assurance (only explicit `A1/presence:false` stageable; `A2`/`A3` never synthesized).
- `VW-VERIFICATION-VIEW-002` [decided]: Qualified time, watermark, and exact content-ID plans MUST commit atomically with nonce and `once` allowance in one `MUP1` reservation frame (`159..276,784` B) inside existing `mu.journal` (`<= 64 MiB`, `<= 65536` reservations) with zero second authority journal, chunking, or eviction. Once `MUP1` is present (`verificationIDs != nil`), legacy `MUR1` reservations and downgrade MUST refuse (`ErrMUState`). Single-right `use:"once"` (`len(actions)==1 && len(targets)==1`) MUST enforce after platform signature/interval/revocation/assurance checks.
- `VW-VERIFICATION-VIEW-003` [decided]: `LinuxAdmissionDomain` (`LinuxDomainPrerequisites{Clock:true, Continuity:true, 0 < StorageReturnBound <= 100ms}`) MUST exclude source replacement through real final reverify and synchronous effect entry under one absolute `100ms` deadline created BEFORE lock contention and journal open. Late pre-dispatch MUST wait for synchronous storage to complete before returning a private-tagged deadline refusal with zero detached writes or post-deadline effects; `UNKNOWN` retains full history and holds.
- `VW-VERIFICATION-VIEW-004` [open]: Protected-source identity, read admission, qualified clock, cross-process restore fence, and kernel fsync SLA remain absent; production provider effects stay disabled. Installed `GrantRoot` SPKI custody is an explicit installation premise, not an external cross-signing chain or inferred consent.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **`MUP1` Binary Frame Body (`SWGRJNL1` kind `2`, `159..276,784` B):** `"MUP1"(4) || MUR1[4:133](129) || now(u64BE Unix s, 1..253402300799) || authorityUntil(u64BE) || watermark(u64BE, now<=wm<authorityUntil) || count(u16BE, 1..4096) || count * [u16BE len(id) || strictly-sorted contentID || u32BE len(wire) || wire(1..65536B)]`. Failed/short write or `fsync` poisons the open handle (`failed=true`); reopen reconciles complete frames or refuses partial frames.
- **`LinuxAdmissionDomain` FSM:** `NewLinuxAdmissionDomain (rev=1)` -> `Replace(ctx, expectedRev, update)` (CAS `rev++`, immutable roots/pins/journal, monotonic `ObservedAt`/`Now`/`Watermark`, union of `IDJournal`/roots/observations within `1 MiB`/`128`/`4096` caps; equal `ObservedAt` cannot extend `deadline`) -> `Invalidate(ctx)` (irreversible `disabled=true`, drains active `Handle`). `Handle(ctx, e)`: start `100ms` deadline -> prerequisites -> advisory check -> real `VerifyAdmission` -> `reserveVerifiedUntil (MUP1)` -> `markIntent (MUI1)` -> synchronous effect (`< deadline`) -> `recordOutcome (MUO1)`.

## 4. Wire, CLI, Config & Registry Contract

- Portable Go library (`internal/grants`, zero new CLI or wire error grammar; package-private clock seam only — public constructors always bind `linuxRealClock`).
- **Sentinels & Codes:** `ErrMUState`, `ErrMUUseHeld`, `ErrMUNonceHeld`, `ErrMUUnknown`, `ErrMURevoked`, `ErrMUProjection`, `ErrMUPaused`, `ErrMURollback`, `ErrMUPlatform` (`time_unavailable`, `grant_assurance_insufficient`, `grant_assurance_unavailable`, `mu-request-text-refused`), plus private deadline wrapper preserving exact error text/`errors.Is`/`errors.As`.

## 5. Honest Threat Model, Security & Access Control Invariants

- In-process exclusion does not supply cross-process restore fencing, protected-source authentication, qualified wall clocks, or OS disk fsync SLAs (`StorageReturnBound` is custodian-declared). A grant never supplies request `A2` session assurance.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-007` (`internal/grants/testdata/mu-legacy-c0146d26/`, `internal/grants/testdata/linux-coverage/unknown.json`, `./internal/grants` `linux_*_test.go`, `mu_verification_commit_test.go`, `verifier_*_test.go`), plus hosted non-race real-time latency gate `TestLinuxRealVerifierP95` (40 fresh attempts, 0 retries: advisory 40/40, rank-38 p95 `<= 80ms`, max `< 100ms`), executed by `TOOL-002` & `TOOL-009`.
- **Maturity:** `vectors` (live protected clock/restore fence/effect providers remain `open`).
