<!-- axiloom-spec-sync: key=SPEC-003 type=spec state=accepted rev_no=3 rev_id=rev_upfmfdosstxvnsc6l7wb4oehy4 -->

> **Key:** `SPEC-003` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_upfmfdosstxvnsc6l7wb4oehy4`)
> **Grounded On:** [SPEC-001](./SPEC-001.md)
> **Supports:** [CONF-004](./CONF-004.md), [SPEC-008](./SPEC-008.md), [SPEC-012](./SPEC-012.md), [SPEC-026](./SPEC-026.md)

# SPEC-003: Certificate canonical representation and local lifecycle primitives

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's portable (`CGO_ENABLED=0`) canonical ASCII JSON grammar, closed certificate/request/revocation/result schemas, domain-separated SHA-256 digest functions, logical use identity, and binary physical journal framing (`SWGRJNL1`) for local grant lifecycle verification.

**Out of Scope (Abstract Subsystem Boundaries):** Trusted issuer enrollment stores, authenticated external messaging receivers, protected clock and rollback-witness services, durable journal/state execution engines, and external repository providers are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-CERTIFICATE-CODECS-001` [decided]: Canonical bounded payloads MUST bind explicit issuer, subject, audience, cycle, use, and repository targets plus half-open `[not_before, expires_at)` validity (`<= 10` calendar years); exact owner P-256 SPKI MUST verify low-S ECDSA signatures. Every `repository.delete` entry MUST match a paired `repository.create` entry (`visibility: "private"`, same org/name) with an exact 1-to-1 `cycle_id` match.
- `VW-CERTIFICATE-CODECS-002` [decided]: Logical uses MUST be keyed by the separate 3-tuple `(certificate_id, entry_id, operation_use_id)` without delimiter concatenation; `request_id` and cycles MUST NOT refill allowance. A second distinct signed envelope or signature sharing an existing `certificate_id` or `revocation_id` MUST refuse as a collision. Revocations MUST match retained issuer authority and target `certificate_id`, and MUST refuse future-effective scheduling (`effective_at > observed_at`).
- `VW-CERTIFICATE-CODECS-003` [decided]: Physical journal scanning (`SWGRJNL1`) MUST validate the genesis-to-EOF hash chain and `64 MiB` scan budget, returning no partial summary on malformed or truncated tails and performing zero silent repair or truncation. Activation frame codecs MUST preserve exact signed envelope bytes without implying activation, trust, or durability.
- `VW-CERTIFICATE-CODECS-004` [open]: Native activation, full `RESERVED` reconciliation, complete clock/revocation/reissue lifecycle, protected rollback witnesses, and configurable sync remain separate gates; an empty physical stream is NOT authenticated genesis.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Canonical JSON Grammar:** Printable ASCII (`0x20..0x7E`) only; escapes limited strictly to `\"` and `\\` (no `\uXXXX`, no non-ASCII, no whitespace, no trailing LF, no floats/negatives/leading zeros, byte-sorted keys, zero duplicate keys); depth `<= 12`, tokens `<= 4096`, total members `<= 2048`, object members `<= 16`, default string `<= 1024` B.
- **Profile Byte Caps:** `grants-certificate-1` / `grants-local-certificate-1`: `65,536` B; signed certificate envelopes: `98,304` B (`payload` b64url `<= 87,382`, `signature` b64url `<= 96` / `8..72` B strict ASN.1 DER P-256 low-S `s <= n/2`); `grants-revocation-1`: `4,096` B; signed revocation / request / local-operation / result / error: `8,192` B; `grants-local-request-2`: `12,288` B.
- **Field Grammars:** `opaque_id`: `^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`; `wire_digest`: `[0-9a-f]{64}`; `wire_time`: exact 20B UTC `YYYY-MM-DDTHH:MM:SSZ` (years `0001..9999`, Feb 29 clamps to Feb 28 on +10y); `issuer_spki_der`: `1..1024` B P-256 PKIX DER; `device_ed25519`: 43-char canonical unpadded base64url (32 B).
- **Certificate Bounds:** `supersedes <= 16` (no self-ref/dups); `cycles 1..16` (unique `cycle_id`, closed external-agent-runtime adapter slug & encrypted channel enum, every cycle referenced by `>= 1` entry); `entries 1..16` (`repository.create | repository.delete`); `uses 1..16`/entry (`<= 256` total). `request.expires_at <= certificate.expires_at`.
- **Digest Domains (`SHA256(prefix || 0x0A || exact_bytes)`):** `swarma-grants/certificate/1`, `swarma-grants/revocation/1`, `swarma-grants/request/1`, `swarma-grants/result/1`, `swarma-grants/local-certificate/1`, `swarma-grants/local-operation/1`, `swarma-grants/local-request/2`, `swarma-grants/a2a-certificate/1`, `swarma-grants/a2a-request/1`.
- **Physical Journal (`SWGRJNL1`, `<= 64 MiB` scan):** 88-byte header (`SWGRJNL1` 8B | `ver=1` u16BE | `kind` u8 `1..8` | `flags=0` u8 | `total` u32BE | `seq` u64BE `>=1` | `prev` 32B zero iff `seq==1` | `epoch` 32B) || body (`1..kind_limit` B: Activation `108739`, Reservation `276784`, DispatchIntent `1259`, Outcome `270425`, Revocation `18476`, Blocked `71`, SnapshotMark `300`, SignerRevocation `18800`) || 32-byte `SHA256(header || body)`. Activation body binds 20B UTC `observed_at`, nonzero u64 `audit`, exact envelope (`1..98304` B), `<= 16` predecessors, and `<= 1024` strictly ascending disjoint `held_uses` (`0` when `pred_count==0`).
- **Result States (`grants-result-1`):** `refused` | `reserved` | `blocked` | `succeeded` | `failed` (`provider-refused-no-effect`) | `unknown` (`dispatch-outcome-unknown|required-audit-unknown|cleanup-unknown`). Error object (`grants-error-1`): `clock|receiver|issuer|store|provider|result-boundary-unavailable`.

## 4. Wire, CLI, Config & Registry Contract

- Portable pure-Go library (`internal/grants`, zero CLI entrypoints of its own; consumed by `cmd/swarma-keyvault`).
- **Closed 31-Code Wire Refusal Vocabulary:** `bad-encoding`, `bad-schema`, `issuer-untrusted`, `signature-invalid`, `subject-mismatch`, `receiver-unavailable`, `receiver-unverified`, `audience-mismatch`, `schedule-mismatch`, `resource-mismatch`, `not-yet-valid`, `expired`, `lifetime-exceeded`, `certificate-revoked`, `certificate-superseded`, `request-id-collision`, `use-already-reserved`, `paired-create-unavailable`, `instance-mismatch`, `provider-instance-capability-unavailable`, `required-state-unavailable`, `clock-unavailable`, `certificate-id-collision`, `revocation-id-collision`, `predecessor-unavailable`, `predecessor-authority-mismatch`, `bad-lifecycle-reference`, `lifecycle-reference-limit`, `predecessor-obligations-unsettled`, `input-limit-exceeded`, `state-capacity-exceeded` (plus internal `future-revocation-unsupported`).

## 5. Honest Threat Model, Security & Access Control Invariants

- Codecs verify representation, bounds, and pure public cryptographic math only; they do NOT authenticate issuer enrollment, transport senders, DELETE receipts, wall clocks, or empty-journal rollback without an external witness.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-004` (`internal/grants/testdata/{domain,lexical,payload,envelope_payload,result}_vectors.json` + exact `65536`/`65537` byte boundary fixtures), executed by `TOOL-002` (`CGO_ENABLED=0` and `scripts/keyvault-test-confined.sh -race -count=1 ./internal/grants`).
- **Maturity:** `vectors`.
