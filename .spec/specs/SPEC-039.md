<!-- axiloom-spec-sync: key=SPEC-039 type=spec state=accepted rev_no=2 rev_id=rev_2nlnaia7yjlluoix476lmsszwe -->

> **Key:** `SPEC-039` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r2` (`rev_2nlnaia7yjlluoix476lmsszwe`)
> **Grounded On:** [SPEC-001](./SPEC-001.md), [SPEC-002](./SPEC-002.md)
> **Supports:** [CONF-001](./CONF-001.md), [SPEC-040](./SPEC-040.md)

# SPEC-039: SealLink auth-challenge/1 dedicated auth-key signing and role isolation

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's typed `seallink-auth-challenge/1` signing, compressed P-256 public-key export, and offline envelope verification contract conforming to the SealLink authentication wire profile (`alg = "p256"` only).

**Out of Scope (Abstract Subsystem Boundaries):** The **External Identity & SSO Service** (challenge issuance, nonce consumption/anti-replay storage, identity/name manifest resolution, session issuance; e.g., an external SealLink SSO server), **External Ledger / Name Registry** (`OP_NAME_UPDATE` manifest publication), and **External Agent Session Host** are explicitly **out of scope** and interact with VaultWard solely via the closed `seallink-auth-challenge/1` wire format and `mac-keyvault seallink-auth` CLI.

**Non-Goals:** Does not authorize live Secure Enclave key creation, live Keychain mutation, blind digest signing, or non-`p256` signature algorithms (`bip340`, `ed25519`, `ssh-ed25519`, `fido2-*`).

## 2. Terminology & Numbered Rule Inventory

- `VW-SEALLINK-AUTH-001` [decided]: VaultWard MUST sign `seallink-auth-challenge/1` ONLY with a dedicated `ec-p256` key (`schema=2`, `kind=key`, `extraction=none`, `usages` contains both `sign` and `verify`, valid `not_before`/`not_after`) whose `purpose` matches `^seallink-auth(-[a-z0-9][a-z0-9-]{0,25})?$` AND whose `meta.seallink_role == "auth"`. Any other key — including `name_owner`, `grant`, `grants-owner-v1`, `root-grants`, `owner-presence`, `nostr`, `recovery`, `store-kek`, `signing`, `publisher`, `device`, `cred`, `notary`, `release`, or unlabeled keys — MUST refuse fail-closed with `seallink_role_refused` (exit `3`) before any presence prompt or `Backend.Sign` call. Checks MUST run twice (describe + final generation-pinned `SignIfKey` TOCTOU gate).
- `VW-SEALLINK-AUTH-002` [decided]: If `meta.seallink_name` is present on the key record, it MUST match SealLink `NameStr` (`^[a-z0-9][a-z0-9./_-]{0,254}$`). When set, signing MUST require `payload.name == meta.seallink_name` and refuse missing or differing `payload.name` with `seallink_identity_mismatch` (exit `3`).
- `VW-SEALLINK-AUTH-003` [decided]: Challenge payloads MUST satisfy Restricted RFC 8785 JCS: `<= 16384` bytes, nesting depth `<= 16`, valid UTF-8 without BOM, zero duplicate keys, zero `null` values, no control chars (`U+0000..U+001F`, `U+007F..U+009F`), exact `uint53` integers (`0..2^53-1`), closed member set `{type, network, genesis, service_id, audience?, channel_binding?, name?, nonce, issued_at, expires_at, auth_alg, auth_pubkey}`, `type == "seallink-auth-challenge/1"`, `auth_alg == "p256"`, `rp_id` forbidden, `issued_at < expires_at <= issued_at + 120`, UTF-16 key ordering, no HTML escaping, no whitespace.
- `VW-SEALLINK-AUTH-004` [decided]: Signing MUST derive `auth_pubkey` as the 66-lowercase-hex compressed SEC 1 P-256 point (`02`/`03` + 32B X) directly from the key's SPKI. If draft input includes `auth_pubkey`, it MUST equal the derived key (`seallink_pubkey_mismatch`, exit `3`). Digest MUST be BIP-340 tagged hash `H_tag("seallink-auth-challenge/1", canonical_JCS(payload)) = SHA256(SHA256(tag) || SHA256(tag) || canonical_JCS(payload))`.
- `VW-SEALLINK-AUTH-005` [decided]: Signing MUST produce a canonical 64-byte low-S raw `r || s` P-256 signature (`1 <= r,s < n`, `s <= n/2`, no double hash) self-verified against key SPKI before output, wrapped in a canonical Restricted JCS envelope (`<= 16384` B): `{"payload":{...},"signatures":{"policy":{"alg":"p256","m":1,"pks":[auth_pubkey]},"sigs":[{"pk":auth_pubkey,"sig":sig128hex}]}}`.
- `VW-SEALLINK-AUTH-006` [decided]: Presence-gated Secure Enclave signing MUST bind a human-readable prompt (`seallink-auth <service_id> (<name|provisional>) <nonce[:8]>`, `<= 200` runes, control/format/bidi-stripped) to the exact computed signing digest and clear the binding immediately after the call.
- `VW-SEALLINK-AUTH-007` [decided]: `seallink-auth pub` MUST export the 66-hex compressed P-256 pubkey only for keys passing `VW-SEALLINK-AUTH-001`. `seallink-auth verify` MUST validate canonical JCS, closed schema, `p256` low-S signature, and optional `--expected-pubkey`/`--expected-service-id`/`--expected-name`/`--now` completely offline without opening the vault or lock.
- `VW-SEALLINK-AUTH-008` [open]: Attended hardware Secure Enclave key enrollment (`sets.auth`), external ledger manifest publication, and live hardware Touch ID biometric qualification remain attended operator actions outside automated confined CI.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

| Verdict | Condition | Exit |
|---|---|---|
| `Admit` | Role + pin + schema + JCS + TTL (`1..120s`, `now < expires_at`) + TOCTOU generation pin + self-verified low-S signature pass; canonical envelope `<= 16384` B emitted. | `0` |
| `Refuse` | Any role (`seallink_role_refused`), identity (`seallink_identity_mismatch`), pubkey (`seallink_pubkey_mismatch`), schema/JCS (`seallink_challenge_invalid`), TTL/clock (`seallink_challenge_expired`), or signature (`seallink_signature_invalid`) gate fails before side effect. | `3` |
| `Close` | Operational, backend, IO, or self-verify security failure (`security`) aborts without emitting partial/unverified output. | `1` |

## 4. Wire, CLI, Config & Registry Contract

- `mac-keyvault [--json] seallink-auth pub <service>/<purpose> [--version N]`
- `mac-keyvault [--json] seallink-auth sign <service>/<purpose> (--challenge FILE | --stdin | --network N --genesis HEX64 --service-id S --nonce HEX64 --issued-at UNIX --expires-at UNIX [--audience AUD] [--channel-binding HEX64]) [--name NAME] [--version N] [--out FILE]`
- `mac-keyvault [--json] seallink-auth verify (--envelope FILE | --stdin) [--expected-pubkey HEX66] [--expected-service-id S] [--expected-name NAME] [--now UNIX]`
- Field bounds: `network` (`main|regtest|<slug>:<net>`, `4..64` chars), `genesis`/`nonce`/`channel_binding` (`64` lowercase hex), `service_id` (`1..255` chars), `audience` (`1..512` chars), `name` (`NameStr`, `1..255` chars), `auth_pubkey` (`66` lowercase hex on-curve P-256). `--out` uses exclusive `0600` creation checked before prompt.

## 5. Honest Threat Model, Security & Access Control Invariants

- Strict role isolation prevents phishing foreign services from tricking an operator into signing challenges with `grant`, `name_owner`, `nostr`, or `device` authority keys.
- Clients MUST derive `service_id` from an authenticated transport channel, not untrusted server input. Nonce consumption and replay prevention belong to the out-of-scope External Identity & SSO Service.
- Confined ephemeral tests prove wire/JCS/crypto/role/TOCTOU/prompt-binding logic; they do NOT prove physical Secure Enclave isolation or Touch ID OS dialog rendering.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-001` (`internal/seallinkauth/testdata/vectors.json`, including upstream golden `d13-c2-auth-salted-p256-admit`), executed by `TOOL-002` (`scripts/keyvault-test-confined.sh -race -count=1 ./internal/owneridentity ./internal/seallinkauth ./internal/keyvault ./cmd/mac-keyvault`).
- **Maturity:** `dual-impl` (independently verified against upstream SealLink reference golden vector and external SSO wire verifier under `-race`).
