# SealLink auth challenges and invites

`mac-keyvault seallink-auth` signs `seallink-auth-challenge/1` objects
(seallink-spec `v1.0.0-draft.16`, SPEC-01 wire and crypto, SPEC-03 §2 key
roles and §5 foreign-service authentication) with a dedicated P-256 `auth`
key, exports that key's compressed public key, and verifies signed envelopes
offline. It also signs and verifies `seallink-invite/1` compact tokens
(seallink-sso SPEC-003) with the same key; see
[Invites](#invites-seallink-invite1). Only `auth_alg = "p256"` is produced and
accepted; `bip340`,
`ed25519`, `ssh-ed25519` and the `fido2-*` algorithms are not part of this
interface.

## Key-role isolation

SPEC-03 §2 separates key roles: `auth` keys authenticate to foreign services;
they never issue grants, credentials, notary acts, releases or contract
assents, and a challenge is never signed with a `device`, `grant` or
`name_owner` key. The vault enforces that separation on the record of the key
that actually signs. A key is admitted only when all of these hold:

| Field | Required value |
|---|---|
| record | readable, schema 2, passes the stored-record validation |
| `kind` / `algorithm` | `key` / `ec-p256` |
| `extraction` | `none` |
| `usages` | contain both `sign` and `verify` |
| `purpose` | `seallink-auth` or `seallink-auth-<suffix>` (`^seallink-auth(-[a-z0-9][a-z0-9-]{0,25})?$`) |
| `meta.seallink_role` | the string `auth` |
| `meta.seallink_name` | optional; when present a SealLink name (`^[a-z0-9][a-z0-9./_-]{0,254}$`) |

Every other key refuses with `seallink_role_refused` before any presence
prompt or private-key operation. That includes keys created for grant or
owner authority (`grant`, `grants-owner-v1`, `root-grants`, `owner-presence`,
`name_owner`), device keys, `nostr` and recovery keys, store KEKs, release,
publisher, notary and credential keys, and any key without
`seallink_role=auth`. Reusing one of them would let a phishing service obtain
a signature from a key whose signatures carry other authority; a `nostr` key
is also a secp256k1 key, not P-256.

The checks run twice: on the described key, and again inside the final
key-aware signing gate on the exact generation that is about to sign (label,
public key, role, purpose, usages, extraction and identity pin must be
unchanged). A record changed between the two lookups refuses without signing.

## Identity pinning

When the key carries `meta.seallink_name`, `payload.name` must equal it;
a missing or different name refuses with `seallink_identity_mismatch`. The
signer never inserts a name on its own. A key without a pin signs either a
named challenge or a provisional one (no `name` member).

## Operator commands

Run these attended on the Mac that holds the key. The Secure Enclave key below
asks for Touch ID or the login password for every signature.

Create the auth key:

```sh
mac-keyvault init --service a1exis --purpose seallink-auth --enclave --user-presence \
  --meta seallink_role=auth --meta seallink_name=id/a1exis
```

Show its compressed public key (66 lowercase hex, `02`/`03` + X):

```sh
mac-keyvault seallink-auth pub a1exis/seallink-auth
```

Sign a challenge draft (for example the body a service returned from its
challenge endpoint) and write the envelope to a new file:

```sh
mac-keyvault seallink-auth sign a1exis/seallink-auth --challenge challenge.json --name id/a1exis --out signed.json
```

`--stdin` reads the draft from standard input instead. The draft may also be
given inline: `--network N --genesis HEX --service-id S --nonce HEX
--issued-at UNIX --expires-at UNIX [--audience AUD] [--channel-binding HEX]`.
`--name` fills `payload.name` when the draft has none and must equal it when
it has one. Without `--out` the canonical envelope is printed followed by one
newline; `--json` returns it inside the usual result envelope together with
`envelope_jcs`, `digest`, `auth_pubkey`, `signature`, `label`, `fingerprint`,
`description` and `normalized`.

Verify offline (no vault, lock or key store is opened):

```sh
mac-keyvault seallink-auth verify --envelope signed.json \
  [--expected-pubkey HEX66] [--expected-service-id S] [--expected-name NAME] [--now UNIX]
```

Exit codes: `0` signed or verified, `2` usage error, `3` refusal (every
`seallink_*` code), `1` operational failure.

The client must derive `service_id` from the authenticated channel, not from
an unauthenticated value supplied by the service. Nonce consumption, and
the comparison against the stored challenge record, are the service's work.

### Presence prompt

The Touch ID prompt reads
`mac-keyvault: seallink-auth <service_id> (<name|provisional>) <nonce[:8]> with <service>/<purpose> vN`.
Control, format and bidi characters are removed, and long `service_id` or
`name` values are shortened with `...` so the description stays within 200
characters while the frame and nonce prefix remain. The description is bound
to the exact signing digest and cleared after the command.

## Draft and wire format

A draft is one JSON object (whitespace allowed) with the closed payload
member set. `type`, `auth_alg` and `auth_pubkey` may be omitted; when given
they must be `seallink-auth-challenge/1`, `p256` and the key's own compressed
public key (`seallink_pubkey_mismatch` otherwise).

| Member | Rule |
|---|---|
| `type` | `seallink-auth-challenge/1` |
| `network` | `main`, `regtest` or `<chain-slug>:<net>`, 4..64 characters |
| `genesis`, `nonce` | 64 lowercase hex |
| `service_id` | 1..255 characters |
| `audience` | optional, 1..512 characters |
| `channel_binding` | optional, 64 lowercase hex |
| `name` | optional SealLink name |
| `issued_at`, `expires_at` | integers 0..2^53-1, `issued_at < expires_at <= issued_at + 120` |
| `auth_alg` | `p256` |
| `auth_pubkey` | 66 lowercase hex, a valid compressed P-256 point |
| `rp_id` | forbidden |

Sign refuses a challenge whose `expires_at` the local clock has reached.

The signing digest is the BIP-340 tagged hash
`SHA256(SHA256(tag) || SHA256(tag) || JCS(payload))` with
`tag = "seallink-auth-challenge/1"`. The signature is 64-byte raw `r || s`
with low S (`s <= n/2`) as 128 lowercase hex over that digest, without a
second hash. The envelope is:

```json
{"payload":{...},"signatures":{"policy":{"alg":"p256","m":1,"pks":["<auth_pubkey>"]},"sigs":[{"pk":"<auth_pubkey>","sig":"<r||s>"}]}}
```

Every signed envelope is verified before it is printed.

### Restricted JCS

Both drafts and envelopes are read by a strict parser, not by
`encoding/json`. It refuses input over 16384 bytes, nesting deeper than 16,
invalid UTF-8, a byte order mark, duplicate member names, `null`, fractions,
exponents, negative numbers, leading zeros, integers above 2^53-1, control
characters U+0000..U+001F (newline included) and U+007F..U+009F whether raw
or escaped, unpaired surrogate escapes, and trailing data. A valid surrogate
pair escape decodes to its code point.

Canonical output sorts members by UTF-16 code units, has no whitespace,
writes strings as literal UTF-8 and escapes only `"` and `\` (`<`, `>` and
`&` stay literal). An envelope must be exactly these canonical bytes;
`verify` accepts one trailing newline as file framing and nothing else.

## Invites (`seallink-invite/1`)

An invite lets a service admit another identity to a project. The issuer signs
it with the dedicated auth key; role isolation, the two-step check of the key
and the identity pin apply exactly as for challenges, with `payload.iss` in
place of `payload.name`: on a key with `meta.seallink_name`, `iss` must equal
the pin (`seallink_identity_mismatch` otherwise). An unpinned auth key signs any
`iss`.

### Commands

Sign an invite draft and print the token:

```sh
mac-keyvault seallink-auth sign-invite a1exis/seallink-auth --invite invite.json [--max-ttl SEC] [--allow-superadmin] [--out FILE]
```

`--stdin` reads the draft from standard input instead; exactly one of
`--invite FILE` and `--stdin` is required. `--max-ttl` (default and maximum
`86400`, minimum `1`) bounds `exp - iat`. Invites carrying `level: "superadmin"`
or `role: "superadmin"` are refused by default (`seallink_challenge_invalid`,
before the key is opened) unless `--allow-superadmin` is passed explicitly. An
invite whose `exp` the local clock has reached is refused before the key is
opened. Without `--out` the token is printed followed by one newline. `--out FILE`
must name a new path (checked before the prompt, then created exclusively with
mode `0600`, no symlink followed); the file holds the token without a newline
and the command prints
`signed seallink-invite/1 <digest> with <label>: wrote <N> bytes to <FILE>`.
`--json` returns `token`, `header_jcs`, `payload_jcs`, `digest`, `jti`,
`auth_alg`, `auth_pubkey`, `signature` (128 hex), `label`, `fingerprint`,
`description`, `normalized` and, with `--out`, `out`.

Verify offline (no vault, lock or key store is opened):

```sh
mac-keyvault seallink-auth verify-invite --token invite.token \
  [--expected-pubkey HEX66] [--expected-iss NAME] [--expected-aud S] \
  [--expected-project P] [--expected-target NAME] [--now UNIX] [--max-ttl SEC] \
  [--allow-superadmin]
```

One trailing newline is accepted as file framing; a second newline or a CRLF
is refused. Text output is one line:
`verified: true iss=<iss> target=<target_name|open> aud="<aud>" project_id="<project_id>" level=<level> role=<role> auth_pubkey=<kid>`.
`--json` returns `verified`, `auth_alg`, `auth_pubkey`, `digest`, `signature`,
`jti`, `network`, `iss`, `aud`, `project_id`, `level`, `role`, `iat`, `exp`,
`single_use` and, when present, `iss_sub`, `target_name` and `dimensions`.
An expected target does not match an open invite.

Verifying a token proves only who signed it and what it says. Whether the
issuer may grant it, whether `jti` was already redeemed or revoked, and the
binding of `target_name` to the redeeming caller are the redeeming service's
checks.

### Presence prompt

The Touch ID prompt reads

```text
mac-keyvault: seallink-invite <target_name|open> -> <aud>/<project_id> [<level>] <ttl> with <service>/<purpose> vN
```

with `[<level>+<role>]` whenever `role` differs from `user` (for example
`[write+admin]`, `[write+project_maintainer]`, or `[admin+superadmin]`), e.g.
`mac-keyvault: seallink-invite id/a1exis.axiloom-lead -> axiloom.relux.works/proj_123 [write] 1h with a1exis/seallink-auth v1`.
`<ttl>` is `exp - iat` written from the largest to the smallest non-zero unit
with every unit in between: `45s`, `1m30s`, `30m`, `1h`, `1h30m`, `1h0m1s`,
`24h`. Control, format and bidi characters are removed; a value that is left
empty reads `<redacted>`. The description stays within 200 characters: a long
target, `aud` or `project_id` is shortened with `...` (short fields keep their
full text, long ones share the remaining space), while the frame, level, role
and TTL always remain. The description is bound to the exact signing digest and
cleared after the command.

### Draft

A draft is one JSON object (whitespace allowed) with the closed payload member
set below. `type`, `jti`, `role` and `single_use` may be omitted: they become
`seallink-invite/1`, 32 random bytes as 64 lowercase hex, `user` and `true`.
Nothing else is filled in or repaired: an explicit `single_use: false`, an
empty, unsorted or duplicated `dimensions` list, a `level` or `role` outside
`^[a-z][a-z0-9_-]{0,31}$`, `role: "guest"`, and `superadmin` (without
`--allow-superadmin`) are refused (`seallink_challenge_invalid`), so the signed
token is exactly what the draft says.

### Token format

```text
<header_b64>.<payload_b64>.<sig_b64>
```

Each segment is unpadded base64url in its only canonical spelling (no `=`, no
line breaks, zero trailing bits); the token is at most 8192 bytes. The header
and payload are the exact canonical restricted JCS bytes of closed objects.

Header: `{"alg":"p256","kid":"<auth_pubkey>","typ":"seallink-invite/1"}`;
`kid` must decompress to a P-256 point.

| Member | Rule |
|---|---|
| `type` | `seallink-invite/1` |
| `network` | `main`, `regtest` or `<chain-slug>:<net>`, 4..64 characters |
| `jti` | 64 lowercase hex |
| `iss` | SealLink name of the issuer |
| `iss_sub` | optional, 1..512 characters |
| `aud` | target `service_id`, 1..255 characters |
| `project_id` | 1..128 characters |
| `level` | declarative role preset slug matching `^[a-z][a-z0-9_-]{0,31}$` (e.g. `read`, `write`, `admin`, `viewer`, `contributor`, `project_maintainer`); `superadmin` refused unless `--allow-superadmin` |
| `role` | declarative role preset slug matching `^[a-z][a-z0-9_-]{0,31}$` (e.g. `user`, `admin`, `project_maintainer`); `guest` always refused; `superadmin` refused unless `--allow-superadmin` |
| `dimensions` | optional, 1..64 strings of 1..128 characters, strictly ascending (byte order) |
| `target_name` | optional SealLink name; absent for an open invite |
| `iat`, `exp` | integers 0..2^53-1, `iat < exp <= iat + max-ttl` |
| `single_use` | `true` |

Strings exclude control characters U+0000..U+001F and U+007F..U+009F. The
signing digest is `SHA256(SHA256(tag) || SHA256(tag) || ASCII(header_b64 "." payload_b64))`
with `tag = "seallink-invite/1"`; the signature is 64-byte raw `r || s` with low
S over that digest, without a second hash, encoded as the third segment. Every
signed token is verified before it is printed.

`internal/seallinkauth/testdata/invite_vectors.json` holds a golden token
signed once with a discarded ephemeral key, with its header and payload JCS,
digest, signature and prompt description, plus signed negative tokens with the
refusal each must produce.

## Refusal codes

All refusals exit 3 and carry a message and a hint.

| Code | Meaning |
|---|---|
| `seallink_role_refused` | the key is not a dedicated auth key, or changed before signing |
| `seallink_identity_mismatch` | `payload.name` or invite `iss` differs from the pin, the pin is not a name, or `--expected-name`, `--expected-iss` or `--expected-target` differs |
| `seallink_pubkey_mismatch` | `auth_pubkey` or invite `kid` is not the key's public key, or differs from `--expected-pubkey` |
| `seallink_challenge_invalid` | parse, schema, token or signature-set violation, or `--expected-service-id`, `--expected-aud` or `--expected-project` differs |
| `seallink_challenge_expired` | window empty, inverted or over 120 s (challenge) or over `--max-ttl` (invite), or the clock is outside the window |
| `seallink_signature_invalid` | high-S, out-of-range, not 64 bytes or non-verifying signature |

## Tests

```sh
MAC_KEYVAULT_SKIP_KEYCHAIN=1 go test -count=1 ./internal/seallinkauth
MAC_KEYVAULT_SKIP_KEYCHAIN=1 go test -count=1 ./cmd/mac-keyvault -run TestSeallinkAuth
```

The tests use ephemeral in-memory keys and recording stores only. They include
the invite golden and negative vectors
(`internal/seallinkauth/testdata/invite_vectors.json`) and the upstream golden
vector `d13-c2-auth-salted-p256-admit` from
`vectors/security-conformance.json` (`internal/seallinkauth/testdata/vectors.json`).
