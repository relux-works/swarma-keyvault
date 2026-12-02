<!-- axiloom-spec-sync: key=SPEC-016 type=spec state=accepted rev_no=3 rev_id=rev_zdjmo3donr4fxkir2ynmjxho3q -->

> **Key:** `SPEC-016` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_zdjmo3donr4fxkir2ynmjxho3q`)
> **Grounded On:** [SPEC-008](./SPEC-008.md)
> **Supports:** [CONF-007](./CONF-007.md), [SPEC-021](./SPEC-021.md), [SPEC-023](./SPEC-023.md), [SPEC-024](./SPEC-024.md), [SPEC-030](./SPEC-030.md)

# SPEC-016: Multi-use grant wire and cross-platform issuance r8.2

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines the cross-platform multi-use grant wire contract (`swarm-envelope/2`, r8.2), closed vocabulary-v2 actions/targets, owner-signed `grant/1` and `attestation/1` issuance, `revocation/1` snapshot construction, and deterministic canonical interop vectors across macOS P-256 and Linux Ed25519 actors.

**Out of Scope (Abstract Subsystem Boundaries):** The **External Platform Envelope & Verifier Module** (`swarma-envelope/2` pinned library), **External Event Transport Projection CLI** (`a2a.event-envelope-input/1`), **External Linux Key-Provisioning & Registry Evidence Service** (e.g. a Linux keymaker/owner-registry host), **External Protected Clock / Rollback Witness**, and **External Effect Providers** are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-MU-WIRE-ISSUANCE-001` [decided]: `swarm-envelope/2` records (`<= 65536` B, CCJ-1 depth `<= 16`) MUST use exact domain tags, content IDs (`sha256:<hex(SHA256(tag || 0x0A || CCJ-1(body)))>`), and raw 64-byte low-S signatures (ASN.1 DER inside wire envelopes MUST refuse). Local/a2a certificate profiles MUST refuse. Owner P-256 presence root, Mac P-256 agent/publisher, and Linux Ed25519 roles MUST remain strictly distinct (publisher key MUST differ from grant root, operator root, `service_root`, `agent_revocation_root`, commit-signing key, and enrollment publisher).
- `VW-MU-WIRE-ISSUANCE-002` [decided]: `grant/1` (closed 15 body members) MUST enforce `depth=0`, `parent=null`, closed vocabulary-v2 (`product`: `work.{assign,require,contract,prioritize,land-order,accept}`; `account-scope`: `account.manage` with `owner:` qualifier; `room-scope`: `room.membership`), WYSIWYS cross-product completeness (`1..64` pairs), owner-chosen `0 < expires - not_before <= 1` calendar year, `caveats/v2` with `use` in `{once, until_expiry}`, and zero delegation/widening. Local `use:"once"` admission MUST restrict to exact `1` action and `1` target.
- `VW-MU-WIRE-ISSUANCE-003` [decided]: Mac grantee (`mac-se-1`, `<= 366d`) and appointed publisher (`grant-revocation-1` P-256 / `grant-revocation-2` Ed25519, `<= 366d`) attestations MUST cover the full grant interval; Linux issuance MUST verify current Keymaker attestation (`<= 86400s`) and registry identity and display exact registry MXID. CLI `prepare`/`assemble` helpers MUST NOT imply signing, enrollment, or publication. Ed25519 MUST sign `Preimage()` directly without pre-hashing.
- `VW-MU-WIRE-ISSUANCE-004` [open]: Cross-host live adoption and protected custody/time/session providers remain separate qualification gates. Historical multi-right `once` interop vector `M-N-use-refill` retains signed bytes with stricter `mu-required-state-unavailable` refusal semantics.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Envelope (`swarm-envelope/2`):** `{body, id, signatures:[{key, role:"author", sig:b64url(64B)}], version:"swarm-envelope/2"}`; keys `p256:<b64url(33B)>` or `ed25519:<b64url(32B)>`. Preimage `tag || 0x0A || CCJ-1({body,key,role,version})` (P-256 signs `SHA256(preimage)`, DER converted to low-S raw64; Ed25519 signs `preimage` directly).
- **Domain Tags:** `grant/1` -> `"swarma-waggle grant/1"`; `message/1` -> `"swarma-msg/2"`; `attestation/1` -> `"swarma-attestation attestation/1"`; `revocation/1` -> `"swarma-attestation revocation/1"`.
- **`message/1` (13 members):** `0 < exp - iat <= 120s`, `arguments <= 16` (`k <= 64` printable, `v <= 512` UTF-8), text `<= 4096` B valid non-blank UTF-8 without control (except LF/TAB), `U+FFFD`, or bidi controls.
- **`revocation/1` (`<= 8192` B):** `{complete:true, entries:[{kind:"record"|"key", id, from}] (<= 64 sorted unique), issued_at, issuer, type:"revocation/1"}`; freshness `0 <= now - issued_at <= 60s` (no grace); owner-root revocations win at any age.
- **Touch ID Reason (`<= 200` scalars, unclipped):** `"<1×|до срока> · <grantee_mxid> · <MSK interval> · <short Russian labels> · SHA256 <last12hex>"`.

## 4. Wire, CLI, Config & Registry Contract

- **CLI (`swarma-keyvault grants ...`; spec `<= 16384` B, SPKI `<= 512` B, DER `<= 72` B; exits `0`/`1`/`2`):** `mu-key-id`, `mu-attestation-prepare`, `mu-grant-prepare`, `mu-request-prepare`, `mu-root-revocation-prepare`, `mu-assemble`, `mu-issue --kind grant|mac-agent|publisher|publisher-ed25519`, `mu-revocation-publish`, `mu-state-init`, `mu-execute`. Vector generator: `cmd/mu-interop-vectors`.
- **Refusal Codes:** Builder `mugrant-{plan,assembly,grant-spec,grant-interval,attestation-spec,attestation,request-spec,snapshot-spec,keymaker-attestation}-invalid`, `mugrant-reason-not-displayable`, `mu-owner-key-mismatch`; Platform `envelope_{signature_invalid,malformed}`, `audience_mismatch`, `message_{room,recipient,text}_mismatch`, `expired`, `revoked`, `key_binding_{unavailable,invalid}`, `revocation_{unavailable,invalid}`, `grant_use_missing`; Receiver `mu-*` (`SPEC-023`).

## 5. Honest Threat Model, Security & Access Control Invariants

- Enforcing raw 64B low-S signatures and domain-separated CCJ-1 content IDs eliminates malleability and cross-type replay. Local files/locks do not resist coherent same-UID rollback or restore-from-backup missing revocations (requires new epoch + re-applying owner-root revocations).

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-007` (`interop/multi-use-grants/cases/*.json` — 89 canonical cross-platform cases / 109 steps + `cmd/mu-interop-vectors` + `./internal/mugrant`, `./internal/grants`), executed by `TOOL-002` & `TOOL-007` (`-race -count=1`).
- **Maturity:** `dual-impl` (independently verified against pinned external `swarma-envelope/2` verifier across 89 canonical interop cases).
