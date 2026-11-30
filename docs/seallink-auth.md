# SealLink auth challenges

`mac-keyvault seallink-auth` signs `seallink-auth-challenge/1` objects
(seallink-spec `v1.0.0-draft.16`, SPEC-01 wire and crypto, SPEC-03 §2 key
roles and §5 foreign-service authentication) with a dedicated P-256 `auth`
key, exports that key's compressed public key, and verifies signed envelopes
offline. Only `auth_alg = "p256"` is produced and accepted; `bip340`,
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

## Refusal codes

All refusals exit 3 and carry a message and a hint.

| Code | Meaning |
|---|---|
| `seallink_role_refused` | the key is not a dedicated auth key, or changed before signing |
| `seallink_identity_mismatch` | `payload.name` differs from the pin, the pin is not a name, or `--expected-name` differs |
| `seallink_pubkey_mismatch` | `auth_pubkey` is not the key's public key, or differs from `--expected-pubkey` |
| `seallink_challenge_invalid` | parse, schema or signature-set violation, or `--expected-service-id` differs |
| `seallink_challenge_expired` | window empty, inverted or over 120 s, or the clock is outside `[issued_at, expires_at)` |
| `seallink_signature_invalid` | high-S, out-of-range or non-verifying signature |

## Tests

```sh
MAC_KEYVAULT_SKIP_KEYCHAIN=1 go test -count=1 ./internal/seallinkauth
MAC_KEYVAULT_SKIP_KEYCHAIN=1 go test -count=1 ./cmd/mac-keyvault -run TestSeallinkAuth
```

The tests use ephemeral in-memory keys and recording stores only. They include
the upstream golden vector `d13-c2-auth-salted-p256-admit` from
`vectors/security-conformance.json` (`internal/seallinkauth/testdata/vectors.json`).
