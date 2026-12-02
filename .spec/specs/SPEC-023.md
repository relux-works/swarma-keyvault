<!-- axiloom-spec-sync: key=SPEC-023 type=spec state=accepted rev_no=3 rev_id=rev_sq7p4z57y3jmyo3d5ger3agszq -->

> **Key:** `SPEC-023` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_sq7p4z57y3jmyo3d5ger3agszq`)
> **Grounded On:** [SPEC-016](./SPEC-016.md), [SPEC-018](./SPEC-018.md)
> **Supports:** [CONF-007](./CONF-007.md), [SPEC-030](./SPEC-030.md), [SPEC-031](./SPEC-031.md), [SPEC-035](./SPEC-035.md)

# SPEC-023: Multi-use receiver, revocation continuity and replay accounting

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines the multi-use grant receiver verification pipeline (`r8.2`), durable per-signer revocation continuity and high-water marks in `mu.journal`, deterministic refusal precedence, and replay/once-allowance accounting across macOS and Linux (`CGO_ENABLED=0`) consumers.

**Out of Scope (Abstract Subsystem Boundaries):** The **External Event Transport Projection CLI** (`a2a.event-envelope-input/1`), **External Platform Envelope & Verifier Library** (`swarma-envelope/2`), **External Linux Key-Provisioning & Registry Evidence Service**, **External Protected Clock & A2 Assurance Provider**, and **External Effect Execution Providers** are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-MU-RECEIVER-REVOCATION-001` [decided]: Requests (`message/1`, `0 < exp - iat <= 120` whole seconds, `<= 16` arguments) MUST bind exact authenticated sender/author attestation, room, recipient, and shared `<= 4096` B admissible UTF-8 text (non-blank, no control except LF/TAB, no `U+FFFD`, no bidi). Structural grant selection MUST select exact `1` applicable grant (`0` -> `mu-no-applicable-grant`; `> 1` -> `mu-ambiguous-grant`) regardless of validity.
- `VW-MU-RECEIVER-REVOCATION-002` [decided]: Receiver MUST record every verified `revocation/1` snapshot (`<= 8192` B, `<= 64` entries/snapshot, `<= 64` snapshots/batch) BEFORE request judgment, maintain per-signer durable monotonic revocation unions (`<= 64` signers, `<= 4096` cumulative entries, non-rollback on capacity refusal) and non-future high-water marks, retain future-dated entries without advancing future marks, and refuse dropped or older history (`mu-revocation-snapshot-rollback`). Snapshot freshness MUST be `0 <= now - issued_at <= 60s` (zero grace). Owner-root revocations (`MUOwnerRootSigner="owner-root"`) MUST win at any age via out-of-band protected config without a snapshot mark.
- `VW-MU-RECEIVER-REVOCATION-003` [decided]: Under exclusive `mu.lock`, receiver MUST repeat identity, time, and scope checks, enforce step-8 local refusals (audience/root, expiry, local pause, widening, action-target, owner scope) strictly BEFORE step-9 revocation/rollback (`M-N-out-of-scope-and-revoked`), then run durable `reserve -> intent -> effect -> outcome`. Nonce `(requester, nonce, audience)` and `once` allowance `(grantRoot, grantID, action, targetKind, targetID)` MUST NEVER refill; `UNKNOWN` retains holds forever.
- `VW-MU-RECEIVER-REVOCATION-004` [decided]: Publisher rotation or backup restore MUST use a new state epoch and reapply owner-root revocations. Linux MUST persist strictly in `mu.journal` and refuse any `linux-revocations.journal` legacy sidecar (`LRA1` forbidden), preserving deterministic capacity refusals.
- `VW-MU-RECEIVER-REVOCATION-005` [open]: Live Linux transport, protected clock, A2 session assurance, signing, and effect providers remain unattached; coherent same-UID rollback to an old epoch is undetectable locally; Mac configured effect mapping currently provides `work.assign` only.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Durable Journal (`mu.journal`, `SWGRJNL1` v1, `<= 64 MiB`):** Kind `1` activation `MUA1` (`<= 108739` B); Kind `2` reservation `MUR1` (`133` B, `<= 65536` reservations; upgraded to `MUP1` under `SPEC-035`); Kind `3` intent `MUI1` (`12` B); Kind `4` outcome `MUO1` (`16 B + <= 8192` B receipt); Kind `7` per-signer snapshot high-water mark (`<= 300` B, monotonic non-future whole-second Unix); Kind `8` per-signer revocation union (`<= 18800` B, synced BEFORE kind `7`).
- **10-Step Receiver Pipeline FSM:** (1) Parse `a2a.event-envelope-input/1` (9 closed strings, unpadded b64url envelope `1..65536` B, text `1..32768` B) -> (2) Sender registry lookup -> (3) Text admissibility -> (4) Load snapshots + Linux registry evidence -> (5) `VerifyMessage` -> (6) Structural grant selection -> (7) `Authorize` -> (8) Local checks (audience/root -> expiry -> pause -> widening -> action-target -> owner scope) -> (9) Under `mu.lock`, re-run steps 2..8, record verified snapshots before refusal, enforce step 8 before step 9 -> (10) `reserve -> intent -> effect -> outcome`.

## 4. Wire, CLI, Config & Registry Contract

- `swarma-keyvault grants mu-state-init --config FILE` -> `{"type":"mu-state-initialized-1"}`.
- `swarma-keyvault grants mu-execute --config FILE --event '$EVENT'` -> `{"type":"mu-execute-result-1","state":"succeeded|refused|unknown",...}` (exits `0` ok/`--help`, `1` refusal/failure, `2` usage).
- **Receiver Refusal Codes:** `mu-envelope-projection-refused`, `mu-sender-not-attested`, `mu-request-text-refused`, `mu-no-applicable-grant`, `mu-ambiguous-grant`, `mu-audience-mismatch`, `mu-grant-locally-paused`, `mu-request-widens-authority`, `mu-request-out-of-owner-scope`, `mu-grant-revoked`, `mu-revocation-snapshot-rollback`, `mu-request-nonce-already-held`, `mu-grant-use-already-held`, `mu-required-state-unavailable`, `mu-effect-refused`, `mu-receiver-config-refused`, `mu-dispatch-outcome-unknown-use-held`.

## 5. Honest Threat Model, Security & Access Control Invariants

- Recording entries of future-dated snapshots without advancing future marks prevents future-timestamp DoS lockouts while preserving revocation monotonicity. Coherent same-UID rollback of the whole journal to an older epoch requires an external rollback witness.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-007` (`interop/multi-use-grants/cases/*.json` — 89 canonical cases / 109 steps + 7 `linuxConstructionRefusals`, `TestLinuxInteropVectors`, `TestMUInteropVectors`), executed by `TOOL-002` & `TOOL-007` (`-race -count=1`).
- **Maturity:** `dual-impl` (live transport/clock/A2 providers remain `open`).
