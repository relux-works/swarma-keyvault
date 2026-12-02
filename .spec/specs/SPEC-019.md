<!-- axiloom-spec-sync: key=SPEC-019 type=spec state=accepted rev_no=3 rev_id=rev_3bpyacm7iq2vxvla3bmbkvf4fq -->

> **Key:** `SPEC-019` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_3bpyacm7iq2vxvla3bmbkvf4fq`)
> **Grounded On:** [SPEC-002](./SPEC-002.md), [SPEC-014](./SPEC-014.md)
> **Supports:** [CONF-008](./CONF-008.md), [SPEC-025](./SPEC-025.md), [SPEC-026](./SPEC-026.md)

# SPEC-019: Namecoin process2 paired custody and native transaction review

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's `--process-contract 2` Namecoin PSBT transaction signing protocol (`mac-keyvault namecoin sign-psbt`), its `fd5` Namecoin-only selected-pair custody handoff (`KVCY1`), immutable native transaction review facts, `fd4` 2-frame status-r3 protocol (`KVNS`), and strict `UNKNOWN` post-launch discipline.

**Out of Scope (Abstract Subsystem Boundaries):** The **External Identity/Plan Builder CLI** (`swarma-identity`), **External Namecoin Core Node & P2P Broadcast Network**, **Native AppKit/CryptoKit/LocalAuthentication Helper Runtime**, and **Protected Journal / Exclusion / Adoption Lifecycle** (`SPEC-025`) are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-NAMECOIN-SIGNING-001` [decided]: Explicit `--process-contract 2` MUST enable `sign-psbt` ONLY (absent selector retains contract 1). Vault MUST verify the retained live blocked child PID against its build-pinned helper CDHash BEFORE releasing one bounded `fd5` Namecoin-only custody frame (`KVCY1`, `<= 51,502` B = `KVMD1` + `KVNE1`). The helper MUST NOT read the paired Keychain item directly or ever receive the Nostr envelope.
- `VW-NAMECOIN-SIGNING-002` [decided]: Native AppKit review MUST render complete immutable parsed transaction facts (`ReviewDocument`: `<= 2048` facts, `<= 1 MiB` total, semantic names/values printable ASCII `32..126` or `display_refused` — covering accounts/pins/lineage, network/genesis, tx version `0x7100`/locktime, every input outpoint/amount/script/path/sequence, every output value/script/path, complete `name_new`/`name_firstupdate` opening/value, fees, policy/release, exact unsigned bytes) BEFORE fresh Touch ID (`LAContext`, zero password fallback). Caller summaries MUST NOT replace parsed facts.
- `VW-NAMECOIN-SIGNING-003` [decided]: Same retained child writer, all `11` owned descriptor closes, exact 2-frame `fd4` status-r3 transcript (`160` B + EOF: `Process2EffectStarted` then `Process2NativeCompleted`), stdout ACK (`<= 256` B + EOF), `0`-byte stderr + EOF, `fd3` exclusive output readback + public low-S ECDSA (`sighash:ALL`) signature verification, serialized `WNOHANG` child reap (`exit==0`), and re-checked original deadline MUST ALL pass before `SIGNED` (exit `0`). Any post-start uncertainty forces `UNKNOWN` (`outcome_unknown`, exit `1`), retaining output with zero result publication, retry, or pin override.
- `VW-NAMECOIN-SIGNING-004` [open]: Positive native signing, code identity, pair custody, biometric AppKit review, protected durability, and installed adoption remain separate unqualified gates; process/2 does NOT enable `initialize-journal` (`helper_not_admitted`, exit `3`) or `reconcile` (`outcome_unknown`, exit `1`).

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Wire Schemas & Caps (`internal/namecoinwire`):** Request `<= 8 MiB`, Manifest `<= 1 MiB`, PSBT/Tx `<= 4 MiB`, Result `<= 8 MiB`, `<= 128` inputs/outputs, AccountPin/RevealPin `<= 16384` B, ReconcileQuery `<= 4096` B. `keyvault-namecoin-psbt/2` binds `request_id`/`sitting_id` (64 hex), `slot` (`A|B` `name_new`, `C|D` `name_firstupdate`), `network` (`namecoin-mainnet|namecoin-regtest`), `expires_at` (`0 < expires_at - now <= 600s`), `plan_manifest_utf8`, `plan_sha256`, `reservation_plan_sha256`, `intent`. Policy: `per_tx_fee_cap <= 100000` atoms, `total_fee_cap <= 400000` atoms, Core28 min name output `1,000,000` atoms, `release_not_after - created_at <= 86400s`, path `m/84h/7h/0h/{0,1}/<0..2^31-1>`.
- **Digest Domains:** Plan `SHA256("swarma-identity/namecoin-registration-plan/2\0" || LP32(manifest))`; Review `SHA256("keyvault/namecoin-psbt-review/2\0" || ...)`; Attempt `SHA256("keyvault-namecoin-process-observation/1\0" || LP32(mode) || LP32(group) || LP32(account) || LP32(profileSHA256) || LP32(inputSHA256))`.
- **Binary Framing & FDs (`cmd.Env=[]`, `cmd.Dir="/"`):** `KVNE1\0` (`blob[1..16384]`, `point[65]`, `ct[181]`, `binding[32]`) + `KVMD1\0` (`54..34816` B) -> `KVCY1\0` on `fd5`; `KVNS` 80B status-r3 frames on `fd4`; exclusive output on `fd3`; ACK `keyvault-namecoin-psbt-ack/2` on `stdout`; `stderr` empty.
- **Process/2 Runner FSM:** `PreStartValidate -> AllocateFDs -> StartChild -> AdmitLiveChildCDHash -> CloseStdin -> WriteAndCloseFD5(KVCY1) -> Wait4Reap -> Drain3Readers -> ReadbackFD3AndClose11FDs -> VerifyStatusAckSigs -> FinalDeadlineCheck -> SIGNED (0) | UNKNOWN (1)`.

## 4. Wire, CLI, Config & Registry Contract

- `mac-keyvault [--json] namecoin sign-psbt --process-contract 2 --group ID --account ID --profile ABS --profile-sha256 HEX64 --account-pin ABS --request ABS --request-sha256 HEX64 --output NEW_ABS --timeout-seconds 1..3600 [--reveal-values-pin ABS]`
- **21 Closed Refusal Codes:** Exit `2`: `invalid_request`, `unsupported_psbt`, `unsupported_script`. Exit `1`: `account_busy`, `presence_unavailable`, `outcome_unknown` (`UNKNOWN`), `journal_unavailable`, `output_unavailable`. Exit `3`: `display_refused`, `account_mismatch`, `path_refused`, `prevout_mismatch`, `intent_mismatch`, `sighash_refused`, `fee_refused`, `request_expired`, `replay_refused`, `auth_refused`, `adoption_required`, `helper_not_admitted`, `policy_refused`.

## 5. Honest Threat Model, Security & Access Control Invariants

- Helper isolation prevents Nostr ciphertext exposure and verifies child CDHash before `KVCY1` release; exported signatures are bearer-submittable (no broadcast revocation). Software process2 fixtures do not qualify native Keychain ACLs, Touch ID, or AppKit rendering.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-008` (`internal/namecoinwire/testdata/`, `internal/namecoinpsbt/testdata/`, `internal/namecoinprocess/testdata/`, `internal/keyvault/testdata/recovery/process2/`, `interop/namecoin-registration/`), executed by `TOOL-002` (`-race -count=1`).
- **Maturity:** `vectors` (native AppKit/Touch ID signing remains `open`).
