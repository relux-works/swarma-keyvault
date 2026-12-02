<!-- axiloom-spec-sync: key=SPEC-002 type=spec state=accepted rev_no=3 rev_id=rev_zeptxg2xcykbk43qaghabjde5i -->

> **Key:** `SPEC-002` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_zeptxg2xcykbk43qaghabjde5i`)
> **Grounded On:** [SPEC-001](./SPEC-001.md)
> **Supports:** [CONF-003](./CONF-003.md), [SPEC-005](./SPEC-005.md), [SPEC-006](./SPEC-006.md), [SPEC-007](./SPEC-007.md), [SPEC-008](./SPEC-008.md), [SPEC-009](./SPEC-009.md), [SPEC-010](./SPEC-010.md), [SPEC-011](./SPEC-011.md), [SPEC-019](./SPEC-019.md), [SPEC-020](./SPEC-020.md), [SPEC-028](./SPEC-028.md), [SPEC-031](./SPEC-031.md), [SPEC-038](./SPEC-038.md), [SPEC-039](./SPEC-039.md)

# SPEC-002: P-256 custody, records and generation-bound signer

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's schema-2 key custody record format, semantic addressing, P-256 hardware/Keychain primitive registry, Secure Enclave helper bridge, and the `signer` contract-1 generation-pinned NDJSON protocol.

**Out of Scope (Abstract Subsystem Boundaries):** External consumer daemons vendoring the signer client SDK, macOS Keychain/Secure Enclave OS daemons and provisioning profiles, and host binary installation/adoption workflows are **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-CUSTODY-RECORDS-001` [decided]: Key records MUST use schema `2`, semantic `<service>/<purpose>` addresses (`^[a-z0-9-]{1,40}$`), and canonical labels `works.relux.mac-keyvault.<kind>.<service>.<purpose>.v<N>` (`N >= 1`). Enclave (`enclave`) and login-Keychain (`keychain`) policies MUST NOT substitute for one another.
- `VW-CUSTODY-RECORDS-002` [decided]: Every private operation MUST recheck primitive, usage, validity (`now < not_after`), and record policy immediately before signing; reviewed operations MUST bind an exact public pin (`fingerprint` = `base64url_nopad(SHA256(DER(SPKI)))`) and positive generation. `signer` contract 1 MUST pin the `hello` generation through EOF and reject duplicate, escaped-duplicate, unknown, or inapplicable members and mismatched responses.
- `VW-CUSTODY-RECORDS-003` [decided]: Owner-presence operations (`user_presence: true`) MUST use the selected attended sitting; denial or unavailability MUST terminate the attempt without retry, fallback, or Keychain ACL mutation. Offline `verify --spki FILE` MUST NOT construct a vault or acquire a lock.
- `VW-CUSTODY-RECORDS-004` [open]: Generic external signer SDK plugins, arbitrary ECDH, private-key export (`via: reserved`), and plugin registries are not provided; implementations MUST refuse them fail-closed. Source extraction MUST NOT migrate stores or replace installed binaries.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

**Schema-2 Record (closed JSON; duplicate/escaped-duplicate keys rejected at any depth):**
- `schema`: integer `2` (legacy `mac-keyvault/1` decodes as `1`, absent as `0`; never silently upgraded).
- `kind`: `key | public-key | certificate | secret` (creation admits `key` only; others refuse `unsupported_kind`).
- `service`, `purpose`: `^[a-z0-9-]{1,40}$` (`service=="test"` reserved for confined tests); `version`: integer `>= 1`.
- `title`: `<= 80` Unicode runes; `description`: string.
- `algorithm`: `ec-p256` (keys); `aes-256-gcm | opaque` (secrets only); `ec-p384 | rsa-3072 | ed25519` refuse `unsupported_algorithm`.
- `store`: `keychain | enclave` (`unknown` refuses).
- `extraction`: `none | human | agent` (default `none`; `enclave` MUST be `none`).
- `usages`: non-empty duplicate-free subset of `[sign, verify, wrap, encrypt, decrypt, attest]` in canonical order.
- `format`: `{public?, signature?, envelope?}` (`public`: `spki-der|spki-pem|jwk`; `signature`: `ecdsa-der-low-s|ecdsa-raw`).
- `created`: RFC3339 UTC whole seconds; `origin`: `{user, host, tool, source}` (`generated` or `^imported:[0-9a-f]{64}$`).
- `issuer`: `null` for non-certificates; `validity`: `{not_before, not_after}` (`not_before` `null` for non-certificates; expired iff `now >= not_after`).
- `meta`: flat `map[string](string|bool|number)` excluding 23 reserved record/view field names; `user_presence`: optional `bool`.

**Enclave Storage & Helper Contract:**
- Format `mac-keyvault-enclave/1` (`<= 65536` B): `{format, label, tag, point, blob}`. Helper invocation strips `DYLD_*`/`LD_*` env vars and exchanges closed JSON `{op, presence?, blob?, digest?, reason?, interaction?, review?}`.
- Signatures: P-256 over 32-byte digest (`ecdsa-der-low-s` strict X9.62 DER or `ecdsa-raw` 64-byte `r||s`, `1 <= r,s < n`, `s <= n/2`); high-S normalized on sign (`normalized:true`), refused on verify unless `--allow-high-s`. Every signature is self-verified before emission.

**`signer` Contract-1 FSM:**
`Init -> HelloOK` (pins `version >= 1` for stream lifetime; concurrent key rotation does NOT rebind) | `Init -> HelloFail` (nonzero exit) -> `Loop` (sequential NDJSON requests `<= 1 MiB`; per-request errors keep stream open; protocol mismatch kills/reaps subprocess) -> `EOF (Exit 0)`.

## 4. Wire, CLI, Config & Registry Contract

- **CLI (`mac-keyvault [--json]`):** `init`, `list`, `describe`, `pub`, `sign`, `verify`, `rotate`, `delete --confirm`, `meta get|set|unset`, `signer serve --address <S>/<P> [--kind K] [--version N]`, `version`. File caps: `--digest`/`--sig` `@FILE` `<= 4 KiB`, `--spki` `<= 16 KiB`, `--meta-json` `<= 64 KiB`; `--out` created `O_CREAT|O_EXCL|O_NOFOLLOW` mode `0600`.
- **`signer` Contract-1 Wire:**
  - Hello: `{"contract":1,"ok":true,"result":{"tool":"mac-keyvault","tool_version":...,"address":...,"kind":...,"version":N,"label":...,"fingerprint":...,"ops":["describe","pub","sign","verify"]}}`.
  - Request `{id:<string|number>, op, ...}` with strict per-op closed keys: `describe` `{}`, `pub` `{format?}`, `sign` `{format?, digest(64hex)}`, `verify` `{format?, digest, signature, allow_high_s?}`. Inapplicable zero-value fields -> `bad_request`.
  - Response `{id, ok, result?, error?:{code,message,hint,os_status?}}` (partial `result` on error ONLY for `signature_invalid` and `high_s_refused`).
- **Closed Error Registry (40 codes):**
  - Exit `2`: `usage`.
  - Exit `1`: `failure`, `not_found`, `missing_entitlement` (`OSStatus -34018`), `security`, `unsupported_primitive`, `signature_invalid`, `recovery_outcome_unknown`.
  - Exit `3` (streamable): `foreign_label`, `invalid_service`, `invalid_purpose`, `invalid_kind`, `metadata_unknown`, `invalid_digest`, `invalid_signature`, `high_s_refused`, `usage_refused`, `expired`, `invalid_public_key`, `bad_request`, `missing_id`, `unknown_op`.
  - Exit `3` (non-stream): `duplicate`, `confirmation_required`, `unsupported_store`, `invalid_schema`, `invalid_version`, `invalid_created`, `invalid_origin`, `unsupported_kind`, `invalid_algorithm`, `unsupported_algorithm`, `invalid_usages`, `invalid_format`, `invalid_extraction`, `invalid_generate`, `invalid_meta`, `invalid_title`, `invalid_issuer`, `invalid_validity`.

## 5. Honest Threat Model, Security & Access Control Invariants

- `signerclient` does NOT embed a trusted pin; callers MUST compare `Hello().Fingerprint` to an independently enrolled pin before requesting private operations.
- Generic P-256 signing confers zero grant, identity, or release authority.
- Software test backends do NOT qualify macOS Keychain ACLs, Secure Enclave non-extractability, or signed helper CDHash enforcement.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-003` (`internal/keyvault/testdata/signer-v1/`, 93 golden positive/negative fixtures), executed by `TOOL-002` (`scripts/keyvault-test-confined.sh -race -count=1 ./internal/keyvault/... ./cmd/mac-keyvault`).
- **Maturity:** `vectors` (live Secure Enclave & Keychain ACL adoption remain attended native gates).
