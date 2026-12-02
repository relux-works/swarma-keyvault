<!-- axiloom-spec-sync: key=SPEC-025 type=spec state=accepted rev_no=3 rev_id=rev_yyywlqewxnmycjzsyov5hdih74 -->

> **Key:** `SPEC-025` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_yyywlqewxnmycjzsyov5hdih74`)
> **Grounded On:** [SPEC-019](./SPEC-019.md)
> **Supports:** [CONF-008](./CONF-008.md), [SPEC-038](./SPEC-038.md)

# SPEC-025: Namecoin protected journal, exclusion and sole-principal adoption

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's Namecoin single-host kernel exclusion gate (`127.0.0.1:47739`), account-key-authenticated protected journal (`KVNA1`/`KVJF1`/`KVNS1`/`KVNT2`/`KVNT1`), no-follow private file framing, and one-shot sole-principal Keychain ACL adoption (`KVAD1`).

**Out of Scope (Abstract Subsystem Boundaries):** Native macOS Security.framework / Keychain / AppKit / LocalAuthentication custody execution (`NamecoinJournalStorage.swift`, `NamecoinJournalOperations.swift`) and external Namecoin broadcast networks are **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-NAMECOIN-JOURNAL-ADOPTION-001` [decided]: Every private or reconciliation helper MUST own the fixed kernel exclusion gate `AF_INET` TCP `127.0.0.1:47739` (`listen(fd,1)`, `SO_REUSEADDR=0`, `SO_REUSEPORT=0` verified before+after bind, `FD_CLOEXEC`, zero accepted connections/data, no alternate lock/retry), held through final private cleanup and readback. Journal directories (`<os-user-home>/Library/Application Support/mac-keyvault/namecoin-journal/v1/<locator>`, never `HOME` or request path) MUST use held `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC` descriptors (`0700`) and single-link regular `0600` (`Nlink==1`) files with exact dev/ino verification, `fsync` + readback, and permanent damage latch (zero repair/truncate/chmod/overwrite).
- `VW-NAMECOIN-JOURNAL-ADOPTION-002` [decided]: The 32-byte journal integrity key (`HKDF-SHA256` from Namecoin account `scalar32 || chaincode32` with domain salt) and anchor (`KVNA1\0`, Keychain service `works.relux.mac-keyvault.namecoin-journal.v1`) MUST stay inside native secret storage and in-process zeroed buffers; fresh account derivation MUST authenticate the anchor BEFORE any ECDSA signing or reconciliation. Durable `DISPATCHED` (`KVNT2\0`, outpoint-fenced across distinct `request_id`s) + anchor update/readback MUST precede ECDSA; verified result + adjacent `SIGNED` (`KVNT1\0`) + anchor update/readback MUST precede success.
- `VW-NAMECOIN-JOURNAL-ADOPTION-003` [decided]: Selected-pair Keychain adoption (`KVAD1`, `<= 1 MiB`) MUST preserve exact sealed bytes, identities, pins, and all unrelated ACL entries, replacing ONLY the sole-old decrypt principal with an independently qualified sole-new principal (`0x10002`, empty entitlements, exact CDHash/DR) in one shot under gate + owner review (`SecKeychainItemSetAccess`); mixed authorizations or wildcards MUST refuse. Any post-write or readback uncertainty MUST remain `UNKNOWN` without rollback or retry.
- `VW-NAMECOIN-JOURNAL-ADOPTION-004` [open]: Native Keychain update/delete/recreate/change-ACL, first-sitting initialization, live old-to-new identity transition, and full owner custody flow remain unqualified; Keychain readback is NOT atomic CAS and public receipts are NOT protected anchors.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Cryptographic Domains (`LP(x) = u32BE(len(x)) || x`):**
  - `Locator = hex(SHA256(LP(group) || LP(account)))`.
  - `Genesis = SHA256("keyvault/namecoin-journal-genesis/1\0" || LP(group) || LP(account) || pin32 || LP(policy))`.
  - `Integrity KDF`: HKDF-SHA256 with `IKM = scalar32||chaincode32`, `salt = SHA256("keyvault/namecoin-journal-salt/1\0" || LP(group) || LP(account) || pin32)`, `info = "keyvault/namecoin-journal-anchor/1\0\x01"` -> `key32`.
  - `HeadToken = HMAC-SHA256(key32, "keyvault/namecoin-journal-head/1\0" || bindingBytes || u64BE(seq) || head32)`.
- **Storage Files & Caps:** `sidecar` (`KVNS1\0`, `<= 640` B), `records` (`KVJF1\0`, `<= 64 MiB`, `<= 65536` frames, `MaxBody = 256 KiB`), `attempt-<id>` (`<= 12 MiB`), `result-<id>` (`<= 8 MiB`), `KVNA1\0` secret anchor (`<= 512` B), `KVNT2\0` (`1..4096` outpoints).
- **Spend Lifecycle FSM:** `AcquireGate(47739) -> LoadAnchorAndChain -> BiometricUnsealAndVerifyAccount -> AppendSync(DISPATCHED, seq) -> UpdateReadback(Anchor) -> ECDSA -> VerifyResult -> PutResult -> AppendSync(SIGNED, seq+1) -> UpdateReadback(Anchor) -> ReleaseGate`. Any post-`DISPATCHED` uncertainty -> `UNKNOWN`.

## 4. Wire, CLI, Config & Registry Contract

- `mac-keyvault [--json] namecoin sign-psbt|reconcile|initialize-journal ...` (`reconcile` returns `outcome_unknown` exit `1`; `initialize-journal` returns `helper_not_admitted` exit `3` in current tranche).
- **Refusal Codes:** `account_busy`, `local_gate_unavailable`, `namecoin_file_unavailable`, `journal_invalid`, `journal_unknown`, `journal_input_fenced`, `journal_missing`, `invalid_request`, `auth_refused`, `helper_not_admitted`, `outcome_unknown`.

## 5. Honest Threat Model, Security & Access Control Invariants

- Fresh account-key rederivation detects substituted Keychain anchors; outpoint fencing blocks double-spend across distinct `request_id`s; port-squatter DoS fails closed without alternate lock fallback. Keychain readback is not CAS, and OS/hostile-root/memory-erasure boundaries remain outside Go/Swift guarantees.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-008` + `./internal/namecoinlocalgate`, `./internal/namecoinfiles`, `./internal/namecoinjournal`, `./internal/keyvault` (`recovery_adoption_test.go`), Swift `cmd/mac-keyvault-enclave/NamecoinJournalStorageTests.swift` (`KEYVAULT_NATIVE_JOURNAL_TESTS=1`), executed by `TOOL-002` & `TOOL-005` (`-race -count=1`).
- **Maturity:** `vectors` (live native Keychain ACL & first-sitting init remain `open`).
