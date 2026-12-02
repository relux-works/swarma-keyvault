<!-- axiloom-spec-sync: key=SPEC-022 type=spec state=accepted rev_no=3 rev_id=rev_urilqhcs4kvsq65mkcwcwcxdvq -->

> **Key:** `SPEC-022` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_urilqhcs4kvsq65mkcwcwcxdvq`)
> **Grounded On:** [SPEC-014](./SPEC-014.md)
> **Supports:** [CONF-006](./CONF-006.md)

# SPEC-022: Reusable per-purpose seed utility and explicitly configured grant owner

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines the reusable `keyvault-seed` attended setup/qualification utility (`cmd/keyvault-seed`, `internal/seedsetup`) and the explicit zero-hardcoded-owner configuration contract (`internal/ownerkey`, `internal/owneridentity`, `cmd/swarma-keyvault/owner_flags.go`).

**Out of Scope (Abstract Subsystem Boundaries):** External Release Packagers & OS Codesigning Infrastructures (`/usr/bin/codesign`, Apple certificate chains) and OS Keychain / Touch ID GUI dialogs are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-GENERIC-SEED-OWNER-CONFIG-001` [decided]: `keyvault-seed` MUST require two explicit identities (`--nostr-identity`, `--namecoin-identity`, `^[a-z0-9-]{1,40}$`; equal values allowed) while keeping distinct purposes and independent explicit or next-free generations (`1..2147483647`). Auto-derived qualification identities (`<id>-qualification-<16hex>`, trimmed with `-<6hex>` to `<= 40` chars) MUST never collide with actual identities or collapse distinct actual identities.
- `VW-GENERIC-SEED-OWNER-CONFIG-002` [decided]: Storage and install paths MUST derive from the running unprivileged OS user (`UID==EUID`, `user.Current`, clean abs UTF-8 `<= 2048` B, no control/`Cf`); product source code MUST NEVER embed personal usernames, hostnames, home paths, or default/fallback grant-owner identifiers.
- `VW-GENERIC-SEED-OWNER-CONFIG-003` [decided]: Before any disk write, Keychain add, or Touch ID prompt, `keyvault-seed` MUST print both identities, exact actual + qualification record addresses, Keychain service (`works.relux.mac-keyvault.nostr.v1`), and install paths, and require retyping both identities verbatim on TTY.
- `VW-GENERIC-SEED-OWNER-CONFIG-004` [decided]: Grant-owner principal (`--owner-mxid`) and key address (`--owner-key <service>/grants-owner-v1 --owner-key-version N`) MUST come solely from explicit trusted config/CLI flags, verified against an independently enrolled public SPKI pin (`<kind>/<service>/<purpose>@<version> sha256:<64hex>\n`) and a validated presence reason `<= 200` UTF-8 runes (`ownerkey.CheckPresenceReason`).
- `VW-GENERIC-SEED-OWNER-CONFIG-005` [decided]: Existing Keychain records and installed directories MUST remain untouched (zero overwrite, migration, or ACL widening; `O_CREAT|O_EXCL` exclusive install); retirement remains an explicit separate `REMOVE`/`KEEP` decision defaulting to `KEEP`.
- `VW-GENERIC-SEED-OWNER-CONFIG-006` [open]: Current implementation, release pins, and native adoption MUST be proven from current evidence; historical owner-sitting receipts are never reusable authorizations.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Release Pin Contract (`seedsetup.Release`):** `Version` (`^v[0-9]+\.[0-9]+\.[0-9]+$`), `Source == PlannerSource` (40 lowerhex), `ManifestSHA` (64 hex), distinct non-colliding `Vault`/`Helper`/`Foreign` `ArtifactPin{SHA256(64hex), CDHash(40hex)}`. Missing pins refuse before custody (no unsigned dev mode). Max asset size `128 MiB`; child JSON replies `<= 32768` B, depth `<= 32`, closed structs.
- **OS-User Paths (`UserPaths`):** `<os-user-home>/Library/Application Support/swarma-keyvault/bin/<version>-<source>` (`0700`) and `<os-user-home>/Library/Application Support/mac-infra/keyvault/init.lock` (`0600`).
- **Setup FSM (`seedsetup.execute`):** `Preflight (release pins, UID==EUID, symlink-free self & dest chain, SHA-256 + codesign/CDHash/empty entitlements/DR/cert/same-inode)` -> `Plan(actual)` -> `Plan(qualification @1/1/1)` -> `TTY Confirm (retype both identities)` -> `Exclusive Install (O_CREAT|O_EXCL 0600 -> fsync -> rehash -> chmod 0700/0600 -> re-verify codesign)` -> `Qualify (fixture restore -> ACL-ONE -> BIP-340 sign 0x00*32 -> wrong-key -> foreign -25293 refusal -> dup exit 3 -> bad digest/nsec exit 2 -> recovery pub readback)` -> `CreateActual (recovery generate 20m budget -> non-fixture guard -> ACL-ONE -> pub readback -> CREATED PUBLIC IDENTITY)`.

## 4. Wire, CLI, Config & Registry Contract

- `keyvault-seed --nostr-identity NAME --namecoin-identity NAME [--version N --nostr-version N --namecoin-version N] [--qualification-nostr-identity NAME --qualification-namecoin-identity NAME] [--artifact-dir DIR]` (exits: `0` ok/`-h`/`--help`, `1` refusal/failure, `2` usage).
- `swarma-keyvault` owner flags (`owner_flags.go`): `--owner-key SERVICE/grants-owner-v1 --owner-key-version N` (`+ --owner-mxid`, `+ --owner-spki-der`).
- **Refusal Codes:** `invalid_arguments`, `duplicate_parameter`, `invalid_generation`, `both_identities_required`, `both_qualification_identities_required`, `qualification_identity_collision`, `invalid_artifact_directory`, `release_planner_source_mismatch`, `release_manifest_pin_missing`, `release_artifact_pin_missing`, `release_artifact_pins_collide`, `current_unprivileged_user_required`, `current_os_home_required`, `self_path_unsafe`, `directory_chain_unsafe`, `install_destination_already_exists`, `release_artifact_{hash,signature,code_identity,certificate,changed}`, `identity_confirmation_refused`, `acl_confirmation_missing_keep_do_not_retry`, `recovery_duplicate_no_change`, `recovery_outcome_unknown_reconcile_do_not_retry_or_delete`, `ownerkey.ErrAddress`, `ownerkey.ErrPresenceReason`, `owneridentity.ErrConfig`.

## 5. Honest Threat Model, Security & Access Control Invariants

- Prevents silent hardcoded personal/host defaults, TOCTOU binary swap during install, accidental overwrite/ACL widening, and blind retry on `recovery_outcome_unknown`. Same-UID files/locks do not provide hostile-principal isolation.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-006` + `./internal/seedsetup` (`internal/seedsetup/testdata/`), `./cmd/keyvault-seed`, `./internal/ownerkey`, `./internal/owneridentity` (`source_guard_test.go` planted-literal guard), `./cmd/swarma-keyvault` (`owner_flags_test.go`), executed by `TOOL-002` (`-race -count=1`).
- **Maturity:** `vectors` (live attended qualification remains `open`).
