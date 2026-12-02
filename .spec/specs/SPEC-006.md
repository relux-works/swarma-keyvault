<!-- axiloom-spec-sync: key=SPEC-006 type=spec state=accepted rev_no=3 rev_id=rev_2j56t3luwke4cqwoncwjr2epwm -->

> **Key:** `SPEC-006` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_2j56t3luwke4cqwoncwjr2epwm`)
> **Grounded On:** [SPEC-002](./SPEC-002.md)
> **Supports:** [CONF-005](./CONF-005.md)

# SPEC-006: kek-1 broker, code identity and service custody

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines the dedicated `mac-keyvault-kek` single-shot UNIX-socket key-encryption-key broker (`kek-1` contract), its ECIES envelope and KCV verification, macOS audit-token code-identity inspection, chained `fsync` audit log, and `pkg/kekclient` preflight and bounded subprocess client.

**Out of Scope (Abstract Subsystem Boundaries):** Consuming service daemons and their authenticated encrypted stores, build/release signing ceremonies, external audit head-checkpoint stores, and OS Keychain/trustd/codesign daemons are **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-KEK-BROKER-001` [decided]: `mac-keyvault-kek` MUST remain a separate binary holding sole Keychain ACL trust for its non-extractable schema-2 P-256 `decrypt` key and enforcing strict nested `kek-1` schemas (`<= 16 KiB` envelope/payload). Clear and sealed `{address, generation, fingerprint, kcv}` MUST match; `KCV = HMAC-SHA256(kek, "mac-keyvault-kek kcv 1")` MUST pass constant-time; owned secret buffers MUST be zeroed.
- `VW-KEK-BROKER-002` [decided]: The broker MUST authenticate the actual peer audit token (`LOCAL_PEERTOKEN` -> `SecCodeCopyGuestWithAttributes` -> `SecCodeCheckValidity` strict+no-network), require `CS_VALID`, `Runtime (0x10000)`, `LibraryValidation (0x2000)`, `!CS_DEBUGGED`, `!GetTaskAllow`, zero runtime exceptions, re-inspect the peer AFTER decrypt, enforce exact CDHash or leaf-certificate+identifier requirement, and `fsync` the hash-chained audit entry BEFORE transmitting the response.
- `VW-KEK-BROKER-003` [decided]: `kekclient.Preflight` MUST be metadata-only (zero side effects), require an existing private absolute real socket directory (`&0077==0`, owned by UID) and generated `kek-<16hex>.sock` path `<= 103` UTF-8 bytes (`ErrSocketPathTooLong`). Cancellation or deadlines MUST return no KEK and synchronously kill/reap the broker process group.
- `VW-KEK-BROKER-004` [decided]: `rebind` MUST preserve the KEK and binding mode, inspect the regular non-symlink target binary (`SecStaticCodeCheckValidity` all-archs), refuse certificate mode and unchanged CDHash (`rebind_refused`), and never return KEK bytes. Consuming services MUST stop on unwrap/protocol/store error without creating an empty store or exposing KEK via alternate flags.
- `VW-KEK-BROKER-005` [open]: Same-user rewriting of both broker and envelope requires consumer authenticated store verification; whole audit rewrite requires an external head checkpoint. Certificate-mode native positive coverage and installed adoption remain separate attended qualification gates.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Envelope (`mac-keyvault-kek-envelope`, `v:1`, `<= 16 KiB`):** `{format, v:1, address(^[a-z0-9][a-z0-9-]{0,62}$/<purpose>), generation(>=1), fingerprint(b64url SHA256(SPKI)), kcv(32B b64), ecies(b64)}` using Security.framework `kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM` (65B ephemeral point || AES-128-GCM ciphertext+tag).
- **Sealed Payload (`<= 16 KiB`):** `{v:1, address, generation, fingerprint, requirement, install_path(clean abs, no control), kcv, kek(32B b64)}`.
- **Closed Requirement Allowlist:** `^cdhash H"([0-9a-f]{40})"$` OR `^certificate leaf = H"([0-9a-f]{40})" and identifier "([A-Za-z0-9][A-Za-z0-9._-]{0,254})"$`.
- **Audit Log (`<app-support>/mac-keyvault-kek/audit.jsonl`, `0600`, `O_NOFOLLOW`, `<= 64 KiB`/line):** `{time, op, address, generation?, caller?, verdict("answered"|"refused"), code?, requirement?, prev(SHA256 of prior line without LF; genesis=64 zeros)}`, torn tails refused.
- **8-Step Broker FSM (single request, `serveTimeout=10s`, `DisableKeychainUI` first):** `InspectPeer` -> `ReadRequest (<= 64 KiB)` -> `Vault.Decrypt` -> `VerifyFingerprint & ParsePayload & KCV` -> `ReInspectPeer (exact equality + matches requirement)` -> (`unwrap`: clone KEK | `rebind`: inspect target file & re-seal same KEK) -> `Audit.Append + fsync` -> `Write 1 JSON line, zero buffers, Exit`.

## 4. Wire, CLI, Config & Registry Contract

- **CLI (`mac-keyvault-kek`):** `create --address S/P [--title T] [--not-after RFC3339]`, `pub --address S/P [--version N]`, `unwrap --address S/P --socket PATH`, `rebind --address S/P --socket PATH`, `audit-verify`. Exits: `0` ok, `1` failure, `2` usage.
- **Wire (`kek-1`):** Request `{contract:"kek-1", op:"unwrap"|"rebind", address, envelope}`; Response `{contract:"kek-1", ok:true, result:{address, generation, fingerprint, kek? | envelope?}}` OR `{contract:"kek-1", ok:false, error:{code, message}}`.
- **Closed Wire Error Codes (10):** `bad_request`, `caller_refused`, `envelope_invalid`, `not_found`, `expired`, `usage_refused`, `metadata_unknown`, `rebind_refused`, `unsupported_primitive`, `security`. Client sentinels: `ErrProtocol`, `ErrSocketPathTooLong`.

## 5. Honest Threat Model, Security & Access Control Invariants

- Same-user boundary only: does not isolate hostile multi-user/root attackers. Same-user attacker rewriting both broker and envelope is caught only by the consumer's authenticated store check; whole-log rewrite requires an external audit checkpoint.
- Post-decrypt re-inspection narrows `exec` races without claiming atomic kernel locking after final check; owned Go buffers are zeroed while runtime/kernel copies remain outside Go's control.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-005` (`internal/keyvault/kek/testdata/codesignclient/main.go` + `./pkg/kekclient`, `./internal/keyvault/kek`, `./cmd/mac-keyvault-kek`), executed by `TOOL-002` (confined `-race -count=1`) and `TOOL-006` (`tools/codesigntest` opt-in native macOS code-identity lane).
- **Maturity:** `vectors` (native certificate-mode positive lane & installation remain attended).
