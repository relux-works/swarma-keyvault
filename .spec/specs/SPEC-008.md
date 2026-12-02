<!-- axiloom-spec-sync: key=SPEC-008 type=spec state=accepted rev_no=3 rev_id=rev_m6deecmvculu76eipvreqnkymy -->

> **Key:** `SPEC-008` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_m6deecmvculu76eipvreqnkymy`)
> **Grounded On:** [SPEC-002](./SPEC-002.md), [SPEC-003](./SPEC-003.md)
> **Supports:** [CONF-004](./CONF-004.md), [SPEC-015](./SPEC-015.md), [SPEC-016](./SPEC-016.md), [SPEC-018](./SPEC-018.md), [SPEC-024](./SPEC-024.md)

# SPEC-008: Typed repository owner issuance and exact review

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's typed repository grant preparation (`prepare`, `local-prepare`) and owner-reviewed Secure Enclave issuance (`issue`, `local-issue`) workflows under `cmd/swarma-keyvault` and `internal/grantissuer`.

**Out of Scope (Abstract Subsystem Boundaries):** Owner/requester enrollment registries, External Encrypted Messaging Transport device authentication, grant activation/persistence/reservation mediators (`SPEC-015`/`SPEC-018`), External Git Hosting Providers, and native OS build/code-signing qualification are **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-TYPED-ISSUANCE-001` [decided]: Unsigned preparation (`prepare`, `local-prepare`) MUST assemble all explicit canonical fields and SPKI pins (`<= 1,024` B regular no-follow DER files, never stdin) without touching custody or activating rights. Issuance MUST use explicitly configured `--owner-mxid`, exact `<service>/grants-owner-v1` address and explicit positive `--owner-key-version` (`1..2147483647`), independent `--owner-spki-der` pin, and Secure Enclave key policy (`store=enclave`, `user_presence=true`, `extraction=none`).
- `VW-TYPED-ISSUANCE-002` [decided]: Full same-payload Russian review plus `Owner key pin: key/<service>/grants-owner-v1@<N> sha256:<64hex>` MUST complete cleanly on stderr inside `Manager.SignIfKey` immediately before the single private call; write error or short write MUST prevent signing. Output signature MUST be independently verified against the owner SPKI before writing canonical envelope stdout (no trailing LF). Scope MUST remain first-issue (`supersedes:[]`, 1 cycle, 2 entries: private `repository.create` + paired `repository.delete` on fixed PoC target `relux-works/matrix-grants-poc-261031`) with zero generic digest escape.
- `VW-TYPED-ISSUANCE-003` [open]: Issuance does NOT enroll owner or requester keys, activate/persist/reserve certificates, authenticate messaging devices, or execute provider effects. Matched native pair/key/prompt qualification and attended operator approval remain prerequisites.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Authoring Draft (`<= 65,536` B canonical ASCII JSON, 8 closed fields):** `{audience, certificate_id, cycles, expires_at, name, not_before, organization, subject}` (3-field messaging subject for `prepare`; 2-field `{account_mxid, device_id}` + distinct `--requester-spki-der` for `local-prepare`).
- **Presence Reason Gate (`ownerkey.CheckPresenceReason`):** `"mac-keyvault: " + desc + " with <service>/grants-owner-v1 v<N>"` MUST be valid UTF-8 `<= 200` runes with zero control/`Cf`/`Zl`/`Zp`/non-ASCII-space runes (`desc`: `"grant [local ]repository.create relux-works/matrix-grants-poc-261031 sha256 <first12hex>"`).
- **Issuance Pipeline FSM:** `ValidateFlags (no repeated/extra)` -> `ParsePayload & ScopeCheck` -> `CheckOwnerPin & RequesterDistinct` -> `CheckPresenceReason` -> `SignIfKey (recheck Address, StoreEnclave, UserPresence, ExtractionNone, bytes.Equal(SPKI, pin))` -> `WriteFullReviewStderr` -> `SinglePrivateSign` -> `EncodeLowSDER & PackEnvelope` -> `IndependentSelfVerify` -> `WriteStdoutNoLF` (zero retry, zero key creation, zero store fallback).

## 4. Wire, CLI, Config & Registry Contract

- `swarma-keyvault grants prepare --plan FILE|- --issuer-spki-der FILE --owner-mxid MXID --owner-key S/grants-owner-v1 --owner-key-version N`
- `swarma-keyvault grants local-prepare --plan FILE|- --issuer-spki-der FILE --requester-spki-der FILE --owner-mxid MXID --owner-key S/grants-owner-v1 --owner-key-version N`
- `swarma-keyvault grants issue --payload FILE|- --owner-spki-der FILE --owner-mxid MXID --owner-key S/grants-owner-v1 --owner-key-version N`
- `swarma-keyvault grants local-issue --payload FILE|- --owner-spki-der FILE --requester-spki-der FILE --owner-mxid MXID --owner-key S/grants-owner-v1 --owner-key-version N`
- **Exit Codes & Refusals:** `0` ok/`--help`, `2` usage/bad owner flags (`owneridentity.ErrConfig`, `ownerkey.ErrAddress`, `ownerkey.ErrPresenceReason`), `1` refusal/failure (`grantissuer.ErrOwnerKeyMismatch`, `bad-encoding`, `bad-schema`, `input-limit-exceeded`, `issuer-untrusted`, `schedule-mismatch`, `resource-mismatch`, `requester-key-mismatch`). Raw helper stderr and store paths are withheld.

## 5. Honest Threat Model, Security & Access Control Invariants

- Supplying public SPKI DER files confers no enrollment or receiver trust. Local profile `encrypted-dm` is a declared label only (not E2EE authentication). Stderr review is not a tamper-proof terminal; post-sign stdout write loss leaves the issued envelope uncaptured without retry.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-004` + `./internal/grantissuer`, `./internal/owneridentity`, `./internal/ownerkey`, `./cmd/swarma-keyvault` (`issue_test.go`, `local_issue_test.go`, `owner_flags_test.go`), inert triplet `agents/skills/swarma-keyvault/assets/local-verify/{certificate,enrollment,request}.json`, executed by `TOOL-002` (`-race -count=1`).
- **Maturity:** `vectors` (native Touch ID prompt remains attended).
