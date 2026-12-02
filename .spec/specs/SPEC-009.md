<!-- axiloom-spec-sync: key=SPEC-009 type=spec state=accepted rev_no=3 rev_id=rev_a3kg5ebcuaz6xx2tvnhbcdwq3u -->

> **Key:** `SPEC-009` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_a3kg5ebcuaz6xx2tvnhbcdwq3u`)
> **Grounded On:** [SPEC-002](./SPEC-002.md)

# SPEC-009: Exact UTF-8 owner-document review and signing

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's exact-bytes UTF-8 owner-document review, detached P-256 low-S signing (`swarma-keyvault owner-document`), two-stage native AppKit review helper protocol (`review-document`), and enrolled-pin offline verification.

**Out of Scope (Abstract Subsystem Boundaries):** Trusted owner-key-pin enrollment registries, macOS AppKit/CoreText/TextKit/LocalAuthentication/CryptoKit display runtimes, and independent native code-signing/adoption qualification are **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-OWNER-DOCUMENT-001` [decided]: Input documents MUST be regular no-follow files (checked pre- and post-read for identical `(dev, ino, size, mtime)`) containing unchanged valid UTF-8 (`1..16,384` B, `<= 256` lines, `<= 160` scalars/line, `>= 1` visible character) restricted strictly to printable ASCII (`0x21..0x7E`), Russian Cyrillic (`А..я`, `Ё`, `ё`), punctuation `«»–—‘’“”…№`, ASCII space, and LF. Control/CR/TAB/ESC/bidi/zero-width/combining/non-ASCII-space/leading-trailing-repeated spaces and framing-impersonation strings (`"BEGIN DOCUMENT"`, `"END DOCUMENT"`, `"UNSIGNED exact UTF-8 document;"`) MUST refuse without normalization.
- `VW-OWNER-DOCUMENT-002` [decided]: `verify` MUST require an independently enrolled `--owner-key-pin` file (`<= 192` B, exact ASCII `key/<SERVICE>/grants-owner-v1@<N> sha256:<64hex>\n`) matching `--owner-spki-der` (`<= 1,024` B canonical P-256 DER, PEM refused). Signature MUST be detached strict low-S P-256 DER (`<= 80` B) over raw `SHA-256(exact_document_bytes)` (no prefix/envelope) and confers zero platform/grant authority.
- `VW-OWNER-DOCUMENT-003` [decided]: The Enclave-only native helper (`64 KiB` frame cap, `5m` interactive timeout, zero Keychain fallback, `cleanHelperEnv`) MUST independently validate document/key/reason, render complete unclipped plain text with Core Text glyph & TextKit layout overflow checks, require scroll-to-end + unchecked consent + explicit button press, return `phase:"confirmed"` for a single Go post-consent recheck (unchanged file, Enclave blob, expiry, context), receive `phase:"dispatch"`, verify `presenceEnforced(blob)`, and acquire fresh `LAContext` before signing. Any post-admission or stdout error MUST wrap `ErrOutcomeUnknown` with zero retry.
- `VW-OWNER-DOCUMENT-004` [open]: Independent native pair review, full English/Russian AppKit glyph/layout/multi-screen/cancel/timeout/presence tests, and live owner-profile qualification remain open; Linux/synthetic peer tests do not establish visual rendering or human consent.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **DocumentBinding:** `{document(b64), digest(b64), point(b64), spki(b64), label, reason}` where `reason = "mac-keyvault: sign exact UTF-8 document SHA256 " + hex(digest) + " with <service>/grants-owner-v1 v<N>"` (`< 200` scalars, unclipped).
- **Two-Stage Helper FSM:**
  1. Go -> Swift: `{op:"review-document", blob, presence:"required", review:DocumentBinding}`.
  2. Swift validates immutable `DocumentPlan`, renders AppKit review, verifies bottom+checkbox+button+buffer -> Swift -> Go: `{phase:"confirmed", ...DocumentBinding}`.
  3. Go rechecks exact `DocumentBinding`, Enclave file (`tag,point,blob`), `CheckSource` (re-read file byte-equal), `ctx.Err()`, `Manager.authorize(OperationSign)` -> Go -> Swift: `{phase:"dispatch", ...DocumentBinding}` + close stdin.
  4. Swift compares dispatch to `DocumentPlan`, verifies `presenceEnforced(blob)`, runs fresh `LAContext(plan.reason)`, signs & self-verifies -> returns `{der, point}` + EOF.
  5. Go rechecks source & `ctx.Err()`, normalizes/verifies low-S DER against original SPKI pin -> emits detached DER (`ErrOutcomeUnknown` on any post-admission error).

## 4. Wire, CLI, Config & Registry Contract

- `swarma-keyvault owner-document review --document FILE --owner-spki-der FILE --owner-key S/grants-owner-v1 --owner-key-version N`
- `swarma-keyvault owner-document verify --document FILE --owner-spki-der FILE --owner-key S/grants-owner-v1 --owner-key-version N --signature FILE --owner-key-pin FILE`
- `swarma-keyvault owner-document sign --document FILE --owner-spki-der FILE --owner-key S/grants-owner-v1 --owner-key-version N` (refuses non-macOS before custody; no repeated flags, no stdin `-`).
- **Exit Codes:** `0` ok/`--help`, `2` usage, `1` refusal/failure.
- **Refusal Codes:** Go `owner-document-{input,display,public-key,changed,native-unavailable,signature-invalid,owner-pin,outcome-unknown}`; Swift helper `bad_request`, `invalid_blob`, `user_canceled`, `presence_not_enforced`, `security`.

## 5. Honest Threat Model, Security & Access Control Invariants

- `O_NOFOLLOW` + stat rechecks do not isolate hostile same-UID file races or binary replacement. Scroll-to-end ensures text availability, not human comprehension. Detached document signatures grant zero platform or repository rights.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `./internal/ownerdocument`, `./internal/keyvault` (`owner_document*_test.go`, synthetic peer `internal/keyvault/testdata/documentpeer/main.go`), `./cmd/swarma-keyvault` (`owner_document_test.go`), Swift `cmd/mac-keyvault-enclave/NativeHelperProtocolTests.swift`, executed via `TOOL-002` (`-race -count=1`) & `TOOL-005`.
- **Maturity:** `vectors` (native AppKit/Touch ID visual qualification remains `open`).
