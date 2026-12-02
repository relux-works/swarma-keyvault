<!-- axiloom-spec-sync: key=SPEC-024 type=spec state=accepted rev_no=3 rev_id=rev_uv6jn2va6lbkwkbmvmn7joezra -->

> **Key:** `SPEC-024` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_uv6jn2va6lbkwkbmvmn7joezra`)
> **Grounded On:** [SPEC-008](./SPEC-008.md), [SPEC-016](./SPEC-016.md), [SPEC-018](./SPEC-018.md)

# SPEC-024: Reviewed signing session and authenticated transport handoff

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's package-private `internal/reviewedsession` reviewed signing session framing, Russian semantic review trailer and Touch ID cue alignment, and authenticated publication-receipt verification bindings across four grant profiles.

**Out of Scope (Abstract Subsystem Boundaries):** The **External Escalation Script & Authenticated Messaging Transport Adapter** (open inputs OI-03..OI-05), **Protected Admission Policy Store** (OI-06), **Native Enclave/Presence Dispatch Backend** (OI-07), **Independently Admitted `Europe/Moscow` TZif Bundle** (OI-08), and **External Codec/Verifier Dependency Qualification** (OI-09) are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-REVIEWED-SESSION-001` [decided]: Admitted profiles MUST remain strictly the closed 4-profile enum `{repository-1, local-repository-1, a2a-certificate-1, mu-grant-mac-1}`. Full Russian semantic review MUST preserve exact subject MXID, accurate 8-char public fingerprint tail (compared on full bytes against an independently supplied pin), pinned Moscow instants, and the identical leading-8-byte digest cue (`xxxx xxxx xxxx xxxx`) in both posted review and Touch ID prompt; every machine binding check MUST compare all `32` bytes.
- `VW-REVIEWED-SESSION-002` [decided]: Bounded closed protocol and 4-byte BE length-prefixed frame parsers (`input <= 16 KiB`, `ready <= 1 MiB`, `commit <= 128 KiB`, `cancel <= 1 KiB`, `snapshot <= 512 KiB`, `review <= 24,576` B; ASCII-only strict JSON depth `<= 16`, nodes `<= 16384`, rejecting escaped-duplicate keys, floats, `-0`, `+`) MUST reject aliases, duplicates, non-canonical base64url, and unknown members. Owned comparisons MUST bind immutable preimage, snapshot, review, session nonce, full body+trailer, publication receipt, and current-send coordinates.
- `VW-REVIEWED-SESSION-003` [decided]: Current components in `internal/reviewedsession` MUST remain package-private with `workflowAvailability()` unconditionally refusing live execution (`reviewed-session-unavailable`); syntax rendering, tree disclosure, and receipt parsing MUST NOT imply a frozen typed plan, authenticated source, live session, owner consent, or signing dispatch.
- `VW-REVIEWED-SESSION-004` [open]: Open inputs OI-03..OI-09, live FD/deadline/permit/backend wiring, full semantic renderer, and final assembly remain unimplemented. Implementations MUST fail closed until every open input is admitted and qualified.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Control Schemas:**
  - `kv-reviewed-input/1`: `{schema, profile, inputs}` (`payload_path` for non-MU; `{spec_path, subject_attestation_path, publisher_attestation_path}` for `mu-grant-mac-1`; `"-"` refused).
  - `kv-review-cancel/1` (`<= 1 KiB`): `{type, session_nonce(64hex)}`.
  - `kv-review-commit/1` (`<= 128 KiB`): `{type, session_nonce, plan_snapshot_sha256, review_body_sha256, signing_digest_sha256, publication_receipt}`.
  - `kv-publication-receipt/1` (closed 19 members): `schema, session_nonce, sender_mxid, receiver_mxid?, requested/returned_room_id, requested/returned_event_id, event_type, message_subtype, kind, body_base64(<=24576B UTF-8), body_bytes, event_state("original_unedited_unredacted_plain"), send_transaction_id, send_sequence(>=1), read_sequence(>send_sequence), script_artifact_sha256, transport_artifact_sha256`.
- **Review Trailer & Prompt Binding:** Exact suffix `\nplan_snapshot_sha256=<64hex>\nsession_nonce=<64hex>\nshort_signing_digest=<cue>\nsigning_digest_sha256=<64hex>\n` (each label count==1 case-insensitive; exact single `[ХЕШ-ПОДПИСИ <cue>]`). Touch ID reason (`<= 200` runes, printable ASCII + closed Cyrillic template alphabet + `…`): `"mac-keyvault: <title> | [ХЕШ-ПОДПИСИ <cue>] with <service>/grants-owner-v1 v<N>"`.
- **Fingerprint Formats:** `repository-1` (`raw-ed25519-device` 32B SHA-256 hex), `local-repository-1` / `a2a-certificate-1` (P-256 SPKI SHA-256 hex), `mu-grant-mac-1` (compressed `p256:` lifted to SPKI DER unpadded b64url).
- **Availability FSM:** `workflowAvailability() -> Refuse(reviewed-session-unavailable)` until OI-03..OI-09 close.

## 4. Wire, CLI, Config & Registry Contract

- Zero exported API or CLI commands in current revision.
- Package-private refusal classes: `reviewed-session-schema`, `reviewed-session-frame`, `reviewed-session-display`, `reviewed-session-binding`, `reviewed-session-unavailable`.

## 5. Honest Threat Model, Security & Access Control Invariants

- Leading 8-byte cue (`~2^32` chosen-pair collision work) is human-visual correlation only; full 32-byte digest comparison prevents second-preimage substitution. Self-asserted `event_state` or host TZ drift without an independently admitted TZif bundle cannot establish authentic escalation.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `./internal/reviewedsession` (`protocol_test.go`, `control_test.go`, `display_test.go`, `fingerprint_test.go`, `tree_test.go`, fuzz targets `FuzzControlParser`, `FuzzInputParser`), executed by `TOOL-002` (`-race -count=1`). Full 107-negative / 12-positive E2E matrix awaits OI-03..OI-09.
- **Maturity:** `prose` (codec/parser unit tests pass; live session remains `open`).
