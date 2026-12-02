<!-- axiloom-spec-sync: key=SPEC-040 type=spec state=accepted rev_no=2 rev_id=rev_p3lrpi3o4iuybnoon24i3edce4 -->

> **Key:** `SPEC-040` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r2` (`rev_p3lrpi3o4iuybnoon24i3edce4`)
> **Grounded On:** [SPEC-039](./SPEC-039.md)
> **Supports:** [CONF-002](./CONF-002.md)

# SPEC-040: SealLink WYSIWYS Touch ID single-use invite signing (seallink-invite/1)

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification extends `SPEC-039` to define VaultWard's typed `seallink-invite/1` WYSIWYS Touch ID single-use invite signing (`mac-keyvault seallink-auth sign-invite`) and offline verification (`mac-keyvault seallink-auth verify-invite`), including declarative Named Role Presets and default-closed `superadmin` gating.

**Out of Scope (Abstract Subsystem Boundaries):** The **External Identity & SSO Service** (issuer authorization policy, declarative preset-to-permission mapping, atomic `jti` anti-replay redemption, pre-redemption revocation, target caller authentication; e.g., an external SealLink SSO server) and **External Agent Session Host** (CLI delegation wrapper) are explicitly **out of scope** and interact with VaultWard solely through the closed `seallink-invite/1` compact token wire format and `mac-keyvault seallink-auth` CLI.

## 2. Terminology & Numbered Rule Inventory

- `VW-SEALLINK-INVITE-001` [decided]: `sign-invite` MUST enforce the exact `SPEC-039` dedicated `auth` key isolation (`VW-SEALLINK-AUTH-001`) twice (describe + generation-pinned `SignIfKey` TOCTOU gate), refusing every foreign/unlabeled/extractable key with `seallink_role_refused` (exit `3`) before any presence prompt or private operation.
- `VW-SEALLINK-INVITE-002` [decided]: When `meta.seallink_name` is set on the key, `payload.iss` MUST equal it (`seallink_identity_mismatch`, exit `3`); an unpinned auth key MAY sign any valid `NameStr` `iss`.
- `VW-SEALLINK-INVITE-003` [decided]: The wire token MUST be an exact 3-segment canonical unpadded base64url compact JWS `<header_b64>.<payload_b64>.<sig_b64>` (`<= 8192` bytes, zero padding, zero line breaks, zero non-zero trailing bits). Closed Restricted JCS header: `{"alg":"p256","kid":"<66hex_compressed_p256>","typ":"seallink-invite/1"}`. Closed Restricted JCS payload: `{type:"seallink-invite/1", network, jti(64hex), iss(NameStr), iss_sub?(1..512), aud(1..255), project_id(1..128), level, role, dimensions?(1..64 strictly ascending unique strings 1..128), target_name?(NameStr), iat(uint53), exp(uint53), single_use:true}`. Signing digest MUST be `H_tag("seallink-invite/1", ASCII(header_b64 + "." + payload_b64))`; signature MUST be raw 64-byte low-S `r || s` (`s <= n/2`, no double hash), self-verified before output.
- `VW-SEALLINK-INVITE-004` [decided]: Both `payload.level` and `payload.role` MUST match the declarative role preset slug grammar `^[a-z][a-z0-9_-]{0,31}$` (e.g. `viewer`, `contributor`, `project_maintainer`, `read`, `write`, `admin`, `user`). `payload.role == "guest"` MUST ALWAYS refuse (`seallink_challenge_invalid`, exit `3`), even with `--allow-superadmin`. `"superadmin"` in either `payload.level` or `payload.role` MUST refuse by default (`seallink_challenge_invalid`, exit `3`, zero store calls) on both `sign-invite` and `verify-invite` unless `--allow-superadmin` (`AllowSuperadmin: true`) is explicitly passed.
- `VW-SEALLINK-INVITE-005` [decided]: Presence-gated Secure Enclave signing MUST bind a WYSIWYS prompt `seallink-invite <target|open> -> <aud>/<project_id> [<level>] <ttl>` (rendered with `mac-keyvault: ... with <service>/<purpose> vN`), appending `+<role>` (`[<level>+<role>]`, e.g. `[contributor+project_maintainer]`, `[admin+superadmin]`) whenever `role` is non-empty and differs from `"user"`. Control/format/bidi runes MUST be stripped (`<redacted>` if empty); prompt MUST stay `<= 200` runes, shortening only `target`, `aud`, and `project_id` with `...` while always preserving the frame, `[<level>(+<role>)]`, and compact TTL (`45s`, `1m30s`, `1h`, `1h0m1s`, `24h`).
- `VW-SEALLINK-INVITE-006` [decided]: `sign-invite` MUST refuse `exp <= iat`, `exp - iat > max_ttl` (`1..86400`, default `86400`), or `now >= exp` with `seallink_challenge_expired` (exit `3`) before touching custody. Drafts MAY omit `type`, `jti` (drawn from 32B CSPRNG), `role` (default `"user"`), and `single_use` (default `true`); explicit `single_use: false`, empty/unsorted/duplicate `dimensions`, and invalid slugs MUST refuse without silent repair (`seallink_challenge_invalid`, exit `3`).
- `VW-SEALLINK-INVITE-007` [decided]: `verify-invite` MUST validate compact framing, Restricted JCS, closed schemas, on-curve `p256` `kid`, preset/guest/superadmin policy, low-S `r || s` over `H_tag`, window (`iat < exp <= iat + max_ttl`), and optional `--expected-pubkey`/`--expected-iss`/`--expected-aud`/`--expected-project`/`--expected-target`/`--now`/`--max-ttl`/`--allow-superadmin` completely offline without opening the vault or lock.
- `VW-SEALLINK-INVITE-008` [open]: Live attended hardware Touch ID dialog rendering and end-to-end redemption against a live external SSO server remain attended operator verification gates.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

| Verdict | Condition | Exit |
|---|---|---|
| `Admit` | Draft/token passes schema, preset slug + guest/superadmin gate, TTL/clock gate, role+TOCTOU key gate, `<= 8192` B cap, and self-verified low-S signature over `H_tag("seallink-invite/1", header_b64 + "." + payload_b64)`. | `0` |
| `Refuse` | Any policy, role, identity, pubkey, JCS, preset, superadmin, TTL, or signature gate fails before side effect. | `3` |
| `Close` | Operational, IO, or self-verify security failure terminates without emitting a token. | `1` |

## 4. Wire, CLI, Config & Registry Contract

- `mac-keyvault [--json] seallink-auth sign-invite <service>/<purpose> (--invite FILE | --stdin) [--version N] [--max-ttl SEC] [--allow-superadmin] [--out FILE]`
- `mac-keyvault [--json] seallink-auth verify-invite (--token FILE | --stdin) [--expected-pubkey HEX66] [--expected-iss NAME] [--expected-aud S] [--expected-project P] [--expected-target NAME] [--now UNIX] [--max-ttl SEC] [--allow-superadmin]`
- Refusal codes (exit `3`): `seallink_role_refused`, `seallink_identity_mismatch`, `seallink_pubkey_mismatch`, `seallink_challenge_invalid`, `seallink_challenge_expired`, `seallink_signature_invalid`.
- `--out FILE` is pre-checked before prompt and created exclusively (`0600`, no symlink).

## 5. Honest Threat Model, Security & Access Control Invariants

- Enables hardware-enforced WYSIWYS approval of single-use short-lived project invites without ever issuing an unconstrained admin bearer token to an automated agent.
- Default-closed `superadmin` gating protects operators from accidental privilege escalation via untrusted draft JSON.
- Offline token verification proves issuer signature and payload integrity only; issuer authority, `jti` single-use consumption/revocation, and `target_name` caller binding belong strictly to the out-of-scope External Identity & SSO Service.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-002` (`internal/seallinkauth/testdata/invite_vectors.json`, golden P-256 token + 28 signed negative vectors including `level-bad-slug`, `role-bad-slug`, `role-guest`, `role-superadmin`, `level-superadmin`, high-S twin, non-canonical JCS, TTL bounds), executed by `TOOL-002` (`scripts/keyvault-test-confined.sh -race -count=1 ./internal/owneridentity ./internal/seallinkauth ./internal/keyvault ./cmd/mac-keyvault`).
- **Dual-Impl Cross-Verification:** Independently verified bidirectionally against external SSO wire verifier (`p256` low-S golden vector, `viewer`/`contributor`/`project_maintainer` presets, default `superadmin` refusal, and `--allow-superadmin` opt-in).
- **Maturity:** `dual-impl` (live hardware Touch ID remains attended `VW-SEALLINK-INVITE-008`).
