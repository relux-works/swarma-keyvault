<!-- axiloom-spec-sync: key=SPEC-017 type=spec state=accepted rev_no=3 rev_id=rev_wwhwsfr4i566ncymcgf3wo5c5m -->

> **Key:** `SPEC-017` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_wwhwsfr4i566ncymcgf3wo5c5m`)
> **Grounded On:** [SPEC-014](./SPEC-014.md)
> **Supports:** [CONF-010](./CONF-010.md), [SPEC-029](./SPEC-029.md), [SPEC-038](./SPEC-038.md)

# SPEC-017: Root-grants storage ACL allowlist and qualification

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's exact positive macOS Keychain ACL allowlist (`internal/rootqualification`), closed 4-role code-signing policy (`internal/codesignpolicy`), binary `KVQP1` ACL projection, and public-marker storage qualification protocol (`mac-keyvault root-grants qualify-storage`).

**Out of Scope (Abstract Subsystem Boundaries):** The macOS legacy file-Keychain / CSSM ACL runtime, Apple code-signing CA & provisioning ceremony, and production `root-grants` attach/sign custody (`SPEC-029`) are **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-ROOT-STORAGE-ACL-001` [decided]: Intended (in-memory) and stored (Keychain readback) ACLs MUST be judged by separate exact positive allowlists (`AdmitIntended`, `AdmitStored`) grounded in attended native evidence — zero runtime learning, zero union acceptance, and fail-closed refusal on nil policy or any unknown shape. Owner triple (`0,0,0`), authorization multisets (names + numeric IDs), descriptions, prompt fields (`PromptBits=0`, `RawPromptVersion=257`, `RawPromptFlags=0`), Team partition plist, and sole-vault release Designated Requirement (DR) MUST match exactly.
- `VW-ROOT-STORAGE-ACL-002` [decided]: Public-marker qualification MUST use fixed namespace `works.relux.mac-keyvault.root-acl-qualification.v1`, account `public-marker@1`, marker `keyvault-root-acl-qualification/1`, exclusive receipt files (`created-item.pending`/`created-item.json`, `cleanup.pending`/`cleanup.json`), independently reviewed `--receipt-sha256`, and zero retry after uncertain add/delete. Public-marker evidence MUST NOT authorize production root-grants storage.
- `VW-ROOT-STORAGE-ACL-003` [open]: Production descriptor (`"Root grants key"`) stored ACLs, per-item Integrity 64-hex description stability, untested macOS releases, and native write/overwrite/delete controls remain unobserved. Encrypt `NULL` app list proves secret-release restriction only (not sole-writer integrity); empty ChangeACL list means zero preauthorized writers (not absolute immutability). Implementations MUST fail closed until observed and reviewed.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **5 Admitted ACL Shapes (exact multiset comparison):**
  1. `encrypt` (`intended=1, stored=1`): `{ACLAuthorizationEncrypt (35)}`, apps=`null`, desc=`descriptor` (`1..128` printable ASCII).
  2. `change` (`intended=1, stored=1`): `{ACLAuthorizationChangeACL (65536)}`, apps=`present (len 0)`, desc=`descriptor`.
  3. `release` (`intended=1, stored=1`): `{Decrypt(24), Derive(28), ExportClear(37), ExportWrapped(38), MAC(59), Sign(115)}`, apps=`present (len 1)` matching exact 116B compiled binary DR + text for sole identifier `works.relux.keyvault` pinned to leaf SHA-1 `d71190abe54185f908169ee9ca538d4066942c0f`, desc=`descriptor`.
  4. `partition` (`intended=1, stored=2`): `{ACLAuthorizationPartitionID (65538)}`, apps=`null`, desc=hex Apple XML plist containing solely `<string>teamid:262RZ595FP</string>`.
  5. `integrity` (`intended=0, stored=1`): `{ACLAuthorizationIntegrity (65539)}`, apps=`null`, desc=64 lowercase hex.
- **Closed 4-Role Code-Signing Policy (`internal/codesignpolicy`):** `Vault` (`works.relux.keyvault`), `Helper` (`works.relux.keyvault.enclave`), `Seed` (`works.relux.keyvault.seed`), `Qualification` (`works.relux.keyvault.qualification-foreign`); leaf SHA-1/SHA-256 + Team `262RZ595FP` + hardened runtime `0x10000` + empty entitlements plist (`<= 65536` B).
- **Wire & Binary Projection (`KVQP1`, `<= 1 MiB`):** Child pipe `[u32BE len][JSON <= 32768 B]` + EOF (`keyvault-root-acl-qualification/1`), reply `<= 256` B + LF (`access-refused | unexpected-access | unqualified`). Creation receipt (`created-item.json`, `0600`, `<= 1 MiB`): `state` in `{created, refused, unknown}` binding candidate `{vault, helper, foreign}` `{sha256, cdhash}`, `before`/`after` `KVQP1` hashes. Failed `create-project` emits closed diagnostic `Stage` ID JSON on stderr.
- **Qualification FSM:** `create-project` (`ReservePending -> OneShotConsume -> NativeCreate+Readback -> PublishCreated|Refused|Unknown`) -> `read-project | foreign-read | helper-read` (require `--receipt-sha256` + `state==created`) -> `cleanup-created` (`ReserveCleanupPending -> Delete -> PublishCleanup`, retains creation files, zero retry on `unknown`).

## 4. Wire, CLI, Config & Registry Contract

- `mac-keyvault --json root-grants qualify-storage --case create-project` (forbids `--receipt-sha256`)
- `mac-keyvault --json root-grants qualify-storage --case read-project|foreign-read|helper-read|cleanup-created --receipt-sha256 HEX64`
- Helper: `mac-keyvault-enclave --root-grants-qualification-read`; Builder: `go run ./tools/recoverybuild --root-storage-qualification-only --out ABS_NEW_DIR` (exact `go1.26.10`, empty `GOROOT`).
- **Exit & Refusal Codes:** `0` passed/`created`, `3` refused (`PolicyReason`: `unavailable`, `owner`, `authorizations`, `contents`, `description`, `partition`, `prompt`, `applications`, `requirement`, `multiplicity`), `1` `unknown`/operational.

## 5. Honest Threat Model, Security & Access Control Invariants

- Dirfd/`O_NOFOLLOW` receipt checks do not inspect macOS extended ACLs or prevent hostile same-UID file replacement. Software/`kvqfault` tests exercise no live Keychain and never substitute for native OS ACL evidence.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-010` (`internal/rootqualification/testdata/observed/h4-frames.json` [intended 1437B / stored 2199B baselines] + `./internal/rootqualification`, `./internal/codesignpolicy`, `./internal/keyvault` `-tags kvqfault`, `./cmd/mac-keyvault` `root_qualification_*_test.go`), executed by `TOOL-002` & `TOOL-004`.
- **Maturity:** `vectors` (live production-descriptor ACL & write/overwrite controls remain `open`).
