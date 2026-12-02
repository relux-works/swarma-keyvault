# Vaultward — Unified Compiled Specification

- **Project ID:** `proj_wy7xr6tx2oikyikrxumg67lcte`
- **Board Sequence (`board_seq`):** `534`
- **Published Nodes:** `52` (`90` support edges)

## Table of Contents

- **1. Root Axioms (Foundational Invariants)**
  - [`AXIOM-001` — Vaultward owner authority and evidence](./specs/AXIOM-001.md) (`accepted`)
- **3. Normative Specifications (RFC 2119 / RFC 8174)**
  - [`SPEC-001` — SPEC-001: Founder product scope and authority boundaries](./specs/SPEC-001.md) (`accepted`)
  - [`SPEC-002` — SPEC-002: P-256 custody, records and generation-bound signer](./specs/SPEC-002.md) (`accepted`)
  - [`SPEC-003` — SPEC-003: Certificate canonical representation and local lifecycle primitives](./specs/SPEC-003.md) (`accepted`)
  - [`SPEC-004` — SPEC-004: Deferred weak and email identity grant profiles](./specs/SPEC-004.md) (`accepted`)
  - [`SPEC-005` — SPEC-005: New-key SSH bridge, confirmation and namespace audit](./specs/SPEC-005.md) (`accepted`)
  - [`SPEC-006` — SPEC-006: kek-1 broker, code identity and service custody](./specs/SPEC-006.md) (`accepted`)
  - [`SPEC-007` — SPEC-007: Legacy Nostr BIP-340 custody and public verification](./specs/SPEC-007.md) (`accepted`)
  - [`SPEC-008` — SPEC-008: Typed repository owner issuance and exact review](./specs/SPEC-008.md) (`accepted`)
  - [`SPEC-009` — SPEC-009: Exact UTF-8 owner-document review and signing](./specs/SPEC-009.md) (`accepted`)
  - [`SPEC-010` — SPEC-010: Future repository-bound reproducible release signer](./specs/SPEC-010.md) (`accepted`)
  - [`SPEC-011` — SPEC-011: Parked certificate-pinned key-access idea](./specs/SPEC-011.md) (`accepted`)
  - [`SPEC-012` — SPEC-012: Always-local grant store, agent facade, sync provider and audit architecture](./specs/SPEC-012.md) (`accepted`)
  - [`SPEC-013` — SPEC-013: Manager-issued agent Nostr identity enrollment](./specs/SPEC-013.md) (`accepted`)
  - [`SPEC-014` — SPEC-014: Attended dual-purpose mnemonic recovery and seed release](./specs/SPEC-014.md) (`accepted`)
  - [`SPEC-015` — SPEC-015: Local repository mediation, durable holds and provider observations](./specs/SPEC-015.md) (`accepted`)
  - [`SPEC-016` — SPEC-016: Multi-use grant wire and cross-platform issuance r8.2](./specs/SPEC-016.md) (`accepted`)
  - [`SPEC-017` — SPEC-017: Root-grants storage ACL allowlist and qualification](./specs/SPEC-017.md) (`accepted`)
  - [`SPEC-018` — SPEC-018: Application-key a2a original-event verification and execution](./specs/SPEC-018.md) (`accepted`)
  - [`SPEC-019` — SPEC-019: Namecoin process2 paired custody and native transaction review](./specs/SPEC-019.md) (`accepted`)
  - [`SPEC-020` — SPEC-020: Owner-authorized agent registration and request-key enrollment proposal](./specs/SPEC-020.md) (`accepted`)
  - [`SPEC-021` — SPEC-021: Protected Nostr delegation contract and receiver seam](./specs/SPEC-021.md) (`accepted`)
  - [`SPEC-022` — SPEC-022: Reusable per-purpose seed utility and explicitly configured grant owner](./specs/SPEC-022.md) (`accepted`)
  - [`SPEC-023` — SPEC-023: Multi-use receiver, revocation continuity and replay accounting](./specs/SPEC-023.md) (`accepted`)
  - [`SPEC-024` — SPEC-024: Reviewed signing session and authenticated transport handoff](./specs/SPEC-024.md) (`accepted`)
  - [`SPEC-025` — SPEC-025: Namecoin protected journal, exclusion and sole-principal adoption](./specs/SPEC-025.md) (`accepted`)
  - [`SPEC-026` — SPEC-026: Namecoin lab exact JSON projections and trust-contract receipt windows](./specs/SPEC-026.md) (`accepted`)
  - [`SPEC-027` — SPEC-027: Encrypted messaging sender proof and external agent host effect qualification](./specs/SPEC-027.md) (`accepted`)
  - [`SPEC-028` — SPEC-028: Touch-ID-only P-256 protected grant root successor](./specs/SPEC-028.md) (`accepted`)
  - [`SPEC-029` — SPEC-029: Same-mnemonic third root-grants leaf and typed private operations](./specs/SPEC-029.md) (`accepted`)
  - [`SPEC-030` — SPEC-030: Linux Ed25519 evidence and application-source composition](./specs/SPEC-030.md) (`accepted`)
  - [`SPEC-031` — SPEC-031: Publisher original-message admission and private-entry fence](./specs/SPEC-031.md) (`accepted`)
  - [`SPEC-032` — SPEC-032: One-year owner authority design on external cross-signing master identity](./specs/SPEC-032.md) (`accepted`)
  - [`SPEC-033` — SPEC-033: Dedicated child-rights issuer under separate macOS user](./specs/SPEC-033.md) (`accepted`)
  - [`SPEC-034` — SPEC-034: Pending root trust-contract countersign successor](./specs/SPEC-034.md) (`accepted`)
  - [`SPEC-035` — SPEC-035: Bounded verification view, atomic plans and final admission fence](./specs/SPEC-035.md) (`accepted`)
  - [`SPEC-036` — SPEC-036: Open child-grant v4 source and host/custody integration register](./specs/SPEC-036.md) (`accepted`)
  - [`SPEC-037` — SPEC-037: Deferred owner-grant artifact signing after child issuer](./specs/SPEC-037.md) (`accepted`)
  - [`SPEC-038` — SPEC-038: Conformance, confinement, native qualification and release hygiene](./specs/SPEC-038.md) (`accepted`)
  - [`SPEC-039` — SPEC-039: SealLink auth-challenge/1 dedicated auth-key signing and role isolation](./specs/SPEC-039.md) (`accepted`)
  - [`SPEC-040` — SPEC-040: SealLink WYSIWYS Touch ID single-use invite signing (seallink-invite/1)](./specs/SPEC-040.md) (`accepted`)
- **7. Executable Conformance Suites**
  - [`CONF-001` — CONF-001: VaultWard seallink-auth-challenge/1 Conformance Vectors](./specs/CONF-001.md) (`accepted`)
  - [`CONF-002` — CONF-002: VaultWard seallink-invite/1 WYSIWYS Conformance Vectors](./specs/CONF-002.md) (`accepted`)
  - [`CONF-003` — CONF-003: P-256 Custody, signer-1 Protocol & SSH Agent Conformance Suite](./specs/CONF-003.md) (`accepted`)
  - [`CONF-004` — CONF-004: Certificate Codecs, Local Mediation & a2a G2 Conformance Suite](./specs/CONF-004.md) (`accepted`)
  - [`CONF-005` — CONF-005: kek-1 Broker Envelope, Audit Chain & Code-Identity Suite](./specs/CONF-005.md) (`accepted`)
  - [`CONF-006` — CONF-006: Dual-Purpose Mnemonic Recovery, Seed & Root-Grants Leaf Vectors](./specs/CONF-006.md) (`accepted`)
  - [`CONF-007` — CONF-007: Multi-Use Grant r8.2 & Linux Verification View Interop Corpus](./specs/CONF-007.md) (`accepted`)
  - [`CONF-008` — CONF-008: Namecoin process2, Protected Journal & Lab Projection Suite](./specs/CONF-008.md) (`accepted`)
  - [`CONF-009` — CONF-009: Nostr BIP-340 & Agent-Nostr Enrollment Conformance Suite](./specs/CONF-009.md) (`accepted`)
  - [`CONF-010` — CONF-010: Root-Grants Storage ACL Allowlist & KVQP1 Qualification Suite](./specs/CONF-010.md) (`accepted`)
  - [`CONF-011` — CONF-011: Root Trust-Contract v2 Countersign Carrier Conformance Suite](./specs/CONF-011.md) (`accepted`)

---

## 1. Root Axioms (Foundational Invariants)

### Vaultward owner authority and evidence

- **Key:** `AXIOM-001` · **Type:** `axiom` · **State:** `accepted` · **Support:** `supported` · **Depth:** `0` · **Revision:** `r1` (`rev_xa7lxddnwzhnbo27kahb7vuw3q`)
- **Supports:** `SPEC-001`, `SPEC-005`

# Vaultward owner authority and evidence

## 1. Abstract, scope and non-goals

Vaultward is the product name for swarma-keyvault. This axiom governs custody,
typed signing, recovery, certificates/grants, enrollment and effects. It records
requirements from the audited sources; it grants no private operation permission.
Source baseline: `eb103c8`, audited 2026-11-27. Sources: README.md, all docs/*.md,
UNRESOLVED_QUESTIONS.md, the native skill references, interoperability contracts
and the recovered founder decisions indexed by the specification DAG.

## 2. Terminology and numbered rule inventory

- VW-AUTH-001 [decided]: Private authority MUST bind the exact admitted owner or
  agent identity, semantic key address, explicit generation and independent public
  pin. A supplied identifier or signature alone MUST NOT enroll authority.
- VW-AUTH-002 [decided]: Owner-presence operations MUST use the selected attended
  sitting. A refused, mismatched or unavailable prompt MUST end the attempt without
  automation, retry, fallback or ACL alteration. Only the separately admitted
  manager/own-agent agent-nostr policy MAY operate within its exact exception.
- VW-AUTH-003 [decided]: Public verification, enrollment, installation, signing,
  persistence and execution MUST remain distinct. An open construct MUST fail
  closed; historical proposals MUST NOT acquire acceptance through this migration.
- VW-AUTH-004 [decided]: An uncertain possible mutation/effect MUST retain UNKNOWN,
  its evidence and any reserved allowance. Automatic retry, reset, repair or
  destructive cleanup MUST NOT turn uncertainty into apparent success.
- VW-AUTH-005 [decided]: Existing keys, stores, registrations and installed binaries
  MUST retain their compatibility and adoption boundaries. Source availability,
  compilation and public fixtures MUST NOT imply installed/native qualification.
- VW-AUTH-006 [decided]: The knowledge DAG MUST retain provenance, open decisions
  and profile-specific limits. Its empirical maturity starts at prose; existing
  implementation tests MUST NOT silently promote the imported specification.

## 3. State machine, verdicts and data model

Admit means all selected typed gates pass; Refuse means a gate fails before the
operation; Close ends the attempt/session without further authority. Operation
UNKNOWN is a separate durable uncertainty, never an admission or proof of effect.
Recorded normative acceptance is separate from owner acceptance of open proposals.

## 4. Wire, CLI, configuration and registries

Each child specification MUST retain its named closed schema, bounds, exact-byte
hash domains and refusal precedence. This axiom creates no umbrella wire format,
CLI aliases, default identities or universal validity interval.

## 5. Threat model and access control

Same-user files, locks, sockets and CLI flags do not isolate hostile same-UID
processes. Recoverable software secrets do not become Enclave non-extractable.
Public evidence MUST exclude secrets and credentials. No new custody operation
or external provider effect is authorized by this audit.

## 6. Conformance and mutation/race gates

Every specification MUST have accepted epistemic support, numbered decided/open
rules, source provenance and explicit qualification gaps. Strict graph validation
MUST report zero errors and warnings. Behavioral changes require focused positive
and negative controls, race tests and relevant static checks. Native/live gates
remain attended until separately qualified. Signed commits and native adoption
are separate evidence.

---

## 3. Normative Specifications (RFC 2119 / RFC 8174)

### SPEC-001: Founder product scope and authority boundaries

- **Key:** `SPEC-001` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r4` (`rev_t3wtpcp653avrqlmcrvqi6t7mm`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `SPEC-002`, `SPEC-003`, `SPEC-004`, `SPEC-010`, `SPEC-012`, `SPEC-020`, `SPEC-027`, `SPEC-033`, `SPEC-039`

# SPEC-001: Founder product scope and authority boundaries

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines the top-level product scope, cross-platform interoperability boundaries, validity ceilings, and authority-separation invariants of VaultWard (`swarma-keyvault`).

**Out of Scope (Abstract Subsystem Boundaries):** The following external subsystems are explicitly **out of scope** and interact with VaultWard strictly across typed wire/CLI contracts: (a) External Encrypted Messaging & Event Transport (e.g. an encrypted chat relay/projection CLI), (b) External Agent Session / Seat Host, (c) External Identity & SSO Verifier / Directory Service, (d) External Git/Code-Hosting Provider APIs, and (e) OS Keychain, Secure Enclave, Gatekeeper, and Launchd adoption pipelines.

## 2. Terminology & Numbered Rule Inventory

- `VW-PRODUCT-AUTHORITY-001` [decided]: Certificates and grants MUST remain stored locally on the enforcing host, expose an agent-facing local API, and support configurable external provider sync across an abstract sync contract. A certificate MAY carry multiple grant entries; finite validity MUST NOT exceed `10` calendar years, and any scope expansion or reissue MUST receive a fresh owner signature.
- `VW-PRODUCT-AUTHORITY-002` [decided]: Only newly created SSH keys MUST enter VaultWard custody. Existing operator SSH keys, service registrations, host/Git configurations, and external infrastructure MUST remain untouched (zero import, migration, replacement, or retirement).
- `VW-PRODUCT-AUTHORITY-003` [decided]: macOS owner-signed grants MUST interoperate with Linux verifiers (`CGO_ENABLED=0`). Admitted manager-assisted enrollment MUST establish each agent with its own exact-identity key enrollment. Public preparation, signature verification, enrollment, installation, and side-effect authority MUST remain strictly separated.
- `VW-PRODUCT-AUTHORITY-004` [open]: General-purpose certificate APIs, full certificate lifecycle orchestration, configurable sync/plugin selection, and repository-bound release-signing services remain unimplemented. Narrow PoC binaries MUST NOT be represented as those services; implementations MUST refuse affected operations fail-closed until their governing specifications pass acceptance and qualification gates.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

Common architectural verdict vocabulary (MUST NOT overwrite protocol-specific wire enums):

| Verdict | Semantics | Side-Effect / Recovery Invariant |
|---|---|---|
| `Admit` | Every selected cryptographic, policy, window, and pin gate passed. | Proceeds to the single typed operation only. |
| `Refuse` | Any gate failed before side effect. | Terminates attempt without fallback, silent repair, or ACL edit. |
| `Close` | Session, transport, or operational boundary terminated. | Releases no further authority or unverified output. |
| `UNKNOWN` | Possible external effect with uncertain receipt/journal evidence. | Retains durable journal & held allowance; NEVER becomes success via retry, reset, or truncation. |

Distinct, non-collapsible validity ceilings across profiles:
- Broad owner certificate ceiling: `10` calendar years (Feb 29 anniversary clamps to Feb 28; Gregorian UTC years `0001..9999`).
- Multi-use grant (`swarm-envelope/2` r8.2) ceiling: `1` calendar year (`<= 366d` for owner/publisher attestations, `<= 86400s` for Linux agent attestations, `exp - iat <= 120s` for requests).
- Application-key a2a PoC (`grants-a2a-certificate-1`): `<= 30m` certificate, `<= 5m` request.
- SealLink auth challenge (`SPEC-039`): `<= 120s`; single-use invite (`SPEC-040`): `<= 86400s`.

## 4. Wire, CLI, Config & Registry Contract

- Existing semantic address grammar `<service>/<purpose>`, schema-2 record labels (`works.relux.mac-keyvault.<kind>.<service>.<purpose>.v<N>`), generations (`v1+`), and on-disk Keychain/Enclave store layouts MUST retain backward compatibility; source extraction performs zero store migration or binary replacement.
- Closed wire/config JSON schemas MUST refuse unknown, duplicate, escaped-duplicate, aliased, or `null` members without silent repair. Explicitly documented non-conflicting extension members (e.g. external ledger RPC responses) remain admitted only where specified by their child SPEC.
- Deterministic CLI exit codes across VaultWard binaries: `0` admit/success, `1` operational/self-verify failure, `2` usage/CLI error, `3` policy/schema/cryptographic refusal.

## 5. Honest Threat Model, Security & Access Control Invariants

- Authority derives exclusively from separately trusted enrollment and exact public key pins (`SPKI` SHA-256 or compressed SEC1 point); request fields, filesystem paths, display aliases, and CLI arguments MUST NOT confer authority.
- Same-UID local files, POSIX file locks, UNIX domain sockets, and process labels do NOT isolate hostile same-UID processes.
- Confined software test fixtures and local CI checks prove wire/state logic only; they MUST NOT be presented as native Secure Enclave custody, authentic external transport, protected time, or live provider qualification.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

| Rule ID | Gate / Evidence | Status |
|---|---|---|
| `VW-PRODUCT-AUTHORITY-001` | Local-store & 10-year ceiling tests (`./internal/grants`), `CONF-004` | `vectors` |
| `VW-PRODUCT-AUTHORITY-002` | New-key SSH isolation tests (`./internal/keyvault`, `./cmd/mac-keyvault`) | `vectors` |
| `VW-PRODUCT-AUTHORITY-003` | Cross-platform `CGO_ENABLED=0` multi-use interop (`./interop/multi-use-grants`, `CONF-007`) | `vectors` |
| `VW-PRODUCT-AUTHORITY-004` | Closed-schema & source-identity guards (`./internal/owneridentity`) | `open` (fail-closed) |

- **Verification Gates:** `./scripts/keyvault-test-confined.sh -race -count=1 ./...`, `go vet ./...`, and `axiloom validate --strict` (`0/0`).
- **Maturity:** `prose` (root architectural scope; child contracts carry `vectors` / `dual-impl` maturity).

---

### SPEC-002: P-256 custody, records and generation-bound signer

- **Key:** `SPEC-002` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r3` (`rev_zeptxg2xcykbk43qaghabjde5i`)
- **Grounded On:** `SPEC-001`
- **Supports:** `CONF-003`, `SPEC-005`, `SPEC-006`, `SPEC-007`, `SPEC-008`, `SPEC-009`, `SPEC-010`, `SPEC-011`, `SPEC-019`, `SPEC-020`, `SPEC-028`, `SPEC-031`, `SPEC-038`, `SPEC-039`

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

---

### SPEC-003: Certificate canonical representation and local lifecycle primitives

- **Key:** `SPEC-003` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r3` (`rev_upfmfdosstxvnsc6l7wb4oehy4`)
- **Grounded On:** `SPEC-001`
- **Supports:** `CONF-004`, `SPEC-008`, `SPEC-012`, `SPEC-026`

# SPEC-003: Certificate canonical representation and local lifecycle primitives

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's portable (`CGO_ENABLED=0`) canonical ASCII JSON grammar, closed certificate/request/revocation/result schemas, domain-separated SHA-256 digest functions, logical use identity, and binary physical journal framing (`SWGRJNL1`) for local grant lifecycle verification.

**Out of Scope (Abstract Subsystem Boundaries):** Trusted issuer enrollment stores, authenticated external messaging receivers, protected clock and rollback-witness services, durable journal/state execution engines, and external repository providers are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-CERTIFICATE-CODECS-001` [decided]: Canonical bounded payloads MUST bind explicit issuer, subject, audience, cycle, use, and repository targets plus half-open `[not_before, expires_at)` validity (`<= 10` calendar years); exact owner P-256 SPKI MUST verify low-S ECDSA signatures. Every `repository.delete` entry MUST match a paired `repository.create` entry (`visibility: "private"`, same org/name) with an exact 1-to-1 `cycle_id` match.
- `VW-CERTIFICATE-CODECS-002` [decided]: Logical uses MUST be keyed by the separate 3-tuple `(certificate_id, entry_id, operation_use_id)` without delimiter concatenation; `request_id` and cycles MUST NOT refill allowance. A second distinct signed envelope or signature sharing an existing `certificate_id` or `revocation_id` MUST refuse as a collision. Revocations MUST match retained issuer authority and target `certificate_id`, and MUST refuse future-effective scheduling (`effective_at > observed_at`).
- `VW-CERTIFICATE-CODECS-003` [decided]: Physical journal scanning (`SWGRJNL1`) MUST validate the genesis-to-EOF hash chain and `64 MiB` scan budget, returning no partial summary on malformed or truncated tails and performing zero silent repair or truncation. Activation frame codecs MUST preserve exact signed envelope bytes without implying activation, trust, or durability.
- `VW-CERTIFICATE-CODECS-004` [open]: Native activation, full `RESERVED` reconciliation, complete clock/revocation/reissue lifecycle, protected rollback witnesses, and configurable sync remain separate gates; an empty physical stream is NOT authenticated genesis.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Canonical JSON Grammar:** Printable ASCII (`0x20..0x7E`) only; escapes limited strictly to `\"` and `\\` (no `\uXXXX`, no non-ASCII, no whitespace, no trailing LF, no floats/negatives/leading zeros, byte-sorted keys, zero duplicate keys); depth `<= 12`, tokens `<= 4096`, total members `<= 2048`, object members `<= 16`, default string `<= 1024` B.
- **Profile Byte Caps:** `grants-certificate-1` / `grants-local-certificate-1`: `65,536` B; signed certificate envelopes: `98,304` B (`payload` b64url `<= 87,382`, `signature` b64url `<= 96` / `8..72` B strict ASN.1 DER P-256 low-S `s <= n/2`); `grants-revocation-1`: `4,096` B; signed revocation / request / local-operation / result / error: `8,192` B; `grants-local-request-2`: `12,288` B.
- **Field Grammars:** `opaque_id`: `^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`; `wire_digest`: `[0-9a-f]{64}`; `wire_time`: exact 20B UTC `YYYY-MM-DDTHH:MM:SSZ` (years `0001..9999`, Feb 29 clamps to Feb 28 on +10y); `issuer_spki_der`: `1..1024` B P-256 PKIX DER; `device_ed25519`: 43-char canonical unpadded base64url (32 B).
- **Certificate Bounds:** `supersedes <= 16` (no self-ref/dups); `cycles 1..16` (unique `cycle_id`, closed external-agent-runtime adapter slug & encrypted channel enum, every cycle referenced by `>= 1` entry); `entries 1..16` (`repository.create | repository.delete`); `uses 1..16`/entry (`<= 256` total). `request.expires_at <= certificate.expires_at`.
- **Digest Domains (`SHA256(prefix || 0x0A || exact_bytes)`):** `swarma-grants/certificate/1`, `swarma-grants/revocation/1`, `swarma-grants/request/1`, `swarma-grants/result/1`, `swarma-grants/local-certificate/1`, `swarma-grants/local-operation/1`, `swarma-grants/local-request/2`, `swarma-grants/a2a-certificate/1`, `swarma-grants/a2a-request/1`.
- **Physical Journal (`SWGRJNL1`, `<= 64 MiB` scan):** 88-byte header (`SWGRJNL1` 8B | `ver=1` u16BE | `kind` u8 `1..8` | `flags=0` u8 | `total` u32BE | `seq` u64BE `>=1` | `prev` 32B zero iff `seq==1` | `epoch` 32B) || body (`1..kind_limit` B: Activation `108739`, Reservation `276784`, DispatchIntent `1259`, Outcome `270425`, Revocation `18476`, Blocked `71`, SnapshotMark `300`, SignerRevocation `18800`) || 32-byte `SHA256(header || body)`. Activation body binds 20B UTC `observed_at`, nonzero u64 `audit`, exact envelope (`1..98304` B), `<= 16` predecessors, and `<= 1024` strictly ascending disjoint `held_uses` (`0` when `pred_count==0`).
- **Result States (`grants-result-1`):** `refused` | `reserved` | `blocked` | `succeeded` | `failed` (`provider-refused-no-effect`) | `unknown` (`dispatch-outcome-unknown|required-audit-unknown|cleanup-unknown`). Error object (`grants-error-1`): `clock|receiver|issuer|store|provider|result-boundary-unavailable`.

## 4. Wire, CLI, Config & Registry Contract

- Portable pure-Go library (`internal/grants`, zero CLI entrypoints of its own; consumed by `cmd/swarma-keyvault`).
- **Closed 31-Code Wire Refusal Vocabulary:** `bad-encoding`, `bad-schema`, `issuer-untrusted`, `signature-invalid`, `subject-mismatch`, `receiver-unavailable`, `receiver-unverified`, `audience-mismatch`, `schedule-mismatch`, `resource-mismatch`, `not-yet-valid`, `expired`, `lifetime-exceeded`, `certificate-revoked`, `certificate-superseded`, `request-id-collision`, `use-already-reserved`, `paired-create-unavailable`, `instance-mismatch`, `provider-instance-capability-unavailable`, `required-state-unavailable`, `clock-unavailable`, `certificate-id-collision`, `revocation-id-collision`, `predecessor-unavailable`, `predecessor-authority-mismatch`, `bad-lifecycle-reference`, `lifecycle-reference-limit`, `predecessor-obligations-unsettled`, `input-limit-exceeded`, `state-capacity-exceeded` (plus internal `future-revocation-unsupported`).

## 5. Honest Threat Model, Security & Access Control Invariants

- Codecs verify representation, bounds, and pure public cryptographic math only; they do NOT authenticate issuer enrollment, transport senders, DELETE receipts, wall clocks, or empty-journal rollback without an external witness.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-004` (`internal/grants/testdata/{domain,lexical,payload,envelope_payload,result}_vectors.json` + exact `65536`/`65537` byte boundary fixtures), executed by `TOOL-002` (`CGO_ENABLED=0` and `scripts/keyvault-test-confined.sh -race -count=1 ./internal/grants`).
- **Maturity:** `vectors`.

---

### SPEC-004: Deferred weak and email identity grant profiles

- **Key:** `SPEC-004` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r3` (`rev_kwfuumwdnvmavjpinh7b4i7f5m`)
- **Grounded On:** `SPEC-001`

# SPEC-004: Deferred weak and email identity grant profiles

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification records the explicit deferral and fail-closed refusal boundaries for weak or email-based identity grant profiles. It defines NO active wire profile, CLI verb, or credential connector.

**Out of Scope (Abstract Subsystem Boundaries):** External mail servers (SMTP/IMAP), DKIM/PGP/S/MIME identity verification providers, external corporate identity directories, and operator credential stores are strictly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-WEAK-EMAIL-IDENTITIES-001` [decided]: Weak or email-based identity grant profiles MUST remain unimplemented backlog items until separately authored and accepted identity-source, assurance-level, and replay-prevention specifications exist.
- `VW-WEAK-EMAIL-IDENTITIES-002` [decided]: Frozen G2 closed schemas (`grants-a2a-certificate-1`, `grants-a2a-request-1`, `grants-a2a-key-registry-1`, `grants-a2a-grant-registry-1`, `grants-a2a-executor-config-1`) and local/certificate schemas (`SPEC-003`) MUST NOT be extended with speculative `identity_kind`, `source`, `assurance`, or email-principal members.
- `VW-WEAK-EMAIL-IDENTITIES-003` [decided]: Recording this specification MUST NOT authorize mail, SMTP, IMAP, or credential-store reads, prototype implementation, or grant issuance/verification for weak identities.
- `VW-WEAK-EMAIL-IDENTITIES-004` [open]: Cryptographic identity proof mechanism, authoritative source binding, assurance taxonomy, scope restrictions, and independent negative-control acceptance remain unspecified. Implementations MUST refuse all weak/email identity inputs fail-closed.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

| Input / Attempt | Gate Check | Verdict | Refusal Code |
|---|---|---|---|
| Speculative member (`identity_kind`, `source`, `assurance`, `email`) in closed grant JSON | Closed schema validator | `Refuse` | `bad-schema` |
| Bare email address (`user@example.org`) supplied where canonical `@local:server` MXID is required | Identity representation parser | `Refuse` | `bad-schema` / `issuer-untrusted` |
| Unenrolled key or bare proof-of-possession without authentic observed sender + registry pin | Registry admission check | `Refuse` | `issuer-untrusted` / `subject-mismatch` |
| Invocation of any unimplemented weak-identity CLI flag or profile | CLI parser / dispatcher | `Refuse` | Exit `2` (`usage`) or Exit `3` (`bad-schema`) |

## 4. Wire, CLI, Config & Registry Contract

- Zero wire types, zero CLI subcommands, and zero configuration keys are admitted under this specification.
- Every closed schema parser in `internal/grants` MUST reject unknown members (`bad-schema`) and non-canonical principal identifiers without silent coercion or fallback.

## 5. Honest Threat Model, Security & Access Control Invariants

- Email headers (`From`, `Sender`, `Reply-To`), display names, and unauthenticated weak assertions are trivially spoofable, replayable, and subject to relay substitution.
- Proof-of-possession of an arbitrary keypair without an independently verified enrollment pin (TOFU) MUST NOT substitute for owner authority.
- No future promotion to implementation MAY occur without explicit positive authentic-source vectors and negative spoof, replay, stale-assertion, and substituted-source controls.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

| Rule ID | Negative Control / Guard | Runner |
|---|---|---|
| `VW-WEAK-EMAIL-IDENTITIES-002` | Closed-schema unknown-member rejection in `./internal/grants` (`CONF-004`) | `TOOL-002` |
| `VW-WEAK-EMAIL-IDENTITIES-003` | Static absence of mail/SMTP connectors & source-identity guard (`./internal/owneridentity`) | `TOOL-002` |
| `VW-WEAK-EMAIL-IDENTITIES-004` | Deferred profile remains fail-closed (`open`) | `axiloom validate --strict` |

- **Maturity:** `prose` (explicitly deferred; fail-closed invariant enforced by `CONF-004`).

---

### SPEC-005: New-key SSH bridge, confirmation and namespace audit

- **Key:** `SPEC-005` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r4` (`rev_7new37nhubnx5pnwldvc32pp64`)
- **Grounded On:** `AXIOM-001`, `SPEC-002`
- **Supports:** `CONF-003`

# SPEC-005: New-key SSH bridge, confirmation and namespace audit

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's read-only OpenSSH agent bridge (`mac-keyvault ssh-agent`) for newly created generation-pinned P-256 keys, its direct-exec confirmation hook protocol (`confirm-dialog`), strict `SSHSIG` namespace filtering, timed wall-clock unlock expiry, and fail-closed `fsync`-backed signing audit log.

**Out of Scope (Abstract Subsystem Boundaries):** OpenSSH client/server implementations, Git CLI and external Git hosting providers, OS process managers (`launchd`), OS GUI scripting runtimes (`osascript`), and OS Keychain/Enclave ACL adoption are **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-SSH-BRIDGE-001` [decided]: `ssh-agent` MUST serve `1..32` explicitly generation-pinned P-256 keys (`<service>/<purpose>@<VERSION>`, `VERSION` in `1..2147483647`, duplicate pubkeys refused). The UNIX socket MUST be created as a new path (`0600`) inside an owned real `0700` directory without replacing existing files/sockets; kernel-attested peer UID MUST equal `os.Getuid()` before any protocol reply.
- `VW-SSH-BRIDGE-002` [decided]: The agent MUST enforce caps of `16` concurrent clients, `32` identities, `256 KiB` (`262144` B) max packet length, and `2m` per-request read/write deadline (`2s` shutdown grace). Only `SSH_AGENTC_REQUEST_IDENTITIES (11)` and `SSH_AGENTC_SIGN_REQUEST (13)` with `flags==0` are admitted; all other ops, extensions (including `session-bind@openssh.com`), and nonzero flags MUST refuse with `SSH_AGENT_FAILURE (5)`. Key policy, SPKI match, and expiry MUST recheck before private use; expired in-flight signatures MUST be discarded.
- `VW-SSH-BRIDGE-003` [decided]: Confirmation hooks MUST execute directly (no shell, fixed system `PATH`, isolated process group `Setpgid:true`, timeout `(0, 1m]` default `15s`, executable owned by owner or UID `0`, non-group/world-writable, no setuid/setgid/sticky). Unattended signing MUST enforce exact `SSHSIG` namespace (`^[A-Za-z0-9][A-Za-z0-9@._-]{0,63}$`) and write+`fsync` a private `0600` (`Nlink==1`, `Flock` + `SameFile` verified) JSONL audit record before emitting `SSH_AGENT_SIGN_RESPONSE`; any audit write/sync failure MUST withhold the signature and permanently poison (`broken=true`) further signing. `--unlock-for` (`(0, 24h]`) MUST track wall clock (immune to sleep pause).
- `VW-SSH-BRIDGE-004` [open]: Forwarding destination constraints and hostile same-UID isolation are not implemented. `--sign-namespace git` authenticates the SSHSIG namespace only, not a Git commit/tag object structure. Native Touch ID/ACL qualification remains separate.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Unlock & Poison FSM:** `Starting` (validate keys, optional `unlock` confirmation, bind socket `0600`, lock+sync audit log, emit single readiness JSON/text line) -> `Serving` -> (`DeadlineExpired` | `Signal` -> close clients, verify socket `(dev,ino,mode,ctime)`, unlink, exit `0`) | (`AuditIOError` -> withhold signature, set `broken=true`, refuse all subsequent sign requests).
- **Confirmation Stdin JSON (`<= 4096 B`):** `{"purpose":"sign"|"unlock","address":...,"version":N,"fingerprint":"SHA256:<43b64>","sha256"?:<64hex>,"until"?:<RFC3339>}`. Raw message bytes are NEVER passed to the hook. `confirm-dialog --wait [1s..55s]` returns exit `0` ONLY on exact `<Grant>|false\n`.
- **SSHSIG Wire Blob:** literal `"SSHSIG"` || `string namespace` || `string reserved ("")` || `string hash_alg ("sha256"|"sha512")` || `string hash (32B|64B)` || empty trailing bytes.
- **Audit JSONL Record:** `{time(RFC3339Nano UTC), outcome("signed"|"refused"), reason?, address?, version?, fingerprint?, namespace?, hash_algorithm?, message_hash_prefix?(16hex), digest_prefix(16hex), client_pid?}`.

## 4. Wire, CLI, Config & Registry Contract

- **CLI:**
  - `mac-keyvault [--json] ssh-agent --socket PATH --key S/P@V [...] [--confirm-exec ABS] [--confirm-arg ARG]... [--confirm-timeout 15s] [--confirm-when sign|unlock|both] [--unlock-for DUR] [--sign-namespace NS] [--audit-log ABS]`
  - `mac-keyvault confirm-dialog [--wait 12s]`
- **Wire Framing:** `uint32 BE len (1..262144)` || `payload`. Type `11` (len 1) -> `12` (`ecdsa-sha2-nistp256` blobs + comments). Type `13` (`flags==0`, no trailing bytes) -> `14` (`ecdsa-sha2-nistp256` mpint `R, S`, self-verified). Every refusal returns type `5` (`SSH_AGENT_FAILURE`) without leaking backend errors.
- **Exit Codes:** `0` clean exit/expiry/confirmed, `2` usage (missing flags, `--confirm-*` without `--confirm-exec`, `unlock|both` without `--unlock-for`), `3` `confirmation_required`, `1` operational/audit failure.

## 5. Honest Threat Model, Security & Access Control Invariants

- Same-UID processes can connect to the agent socket, tamper with the local audit file, or drive GUI dialogs via OS Accessibility; hardware user presence requires `--enclave --user-presence`.
- `client_pid` in audit logs is diagnostic only (subject to FD passing and PID reuse). `ForwardAgent` exposes signing capability to remote peers without key export.
- Never touches pre-existing `$HOME/.ssh` keys, configs, or external SSH agent sockets.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `internal/keyvault/testdata/ssh-agent/message.sig` + `./internal/keyvault` (`ssh_agent_test.go`, `ssh_sshsig_test.go`, `ssh_socket_*_test.go`) + `./cmd/mac-keyvault` (`ssh_agent_test.go`, `confirm_dialog*_test.go`), linked under `CONF-003` / `TOOL-002`.
- **Maturity:** `vectors` (confined `-race -count=1`; native Touch ID & GUI dialog remain attended).

---

### SPEC-006: kek-1 broker, code identity and service custody

- **Key:** `SPEC-006` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r3` (`rev_2j56t3luwke4cqwoncwjr2epwm`)
- **Grounded On:** `SPEC-002`
- **Supports:** `CONF-005`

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

---

### SPEC-007: Legacy Nostr BIP-340 custody and public verification

- **Key:** `SPEC-007` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r3` (`rev_f7vgdcxbam3ozbhqhn5w754fky`)
- **Grounded On:** `SPEC-002`
- **Supports:** `CONF-009`, `SPEC-013`, `SPEC-014`

# SPEC-007: Legacy Nostr BIP-340 custody and public verification

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's legacy standalone secp256k1 BIP-340 Schnorr custody command family (`mac-keyvault nostr`), including login-Keychain ACL storage, canonical `nostr-key/1` metadata, 32-byte digest-only signing, offline verification, and public-pin-gated deletion.

**Out of Scope (Abstract Subsystem Boundaries):** External Nostr relays, NIP-01 event serialization/publishing clients, paired mnemonic recovery (`SPEC-014`), manager-issued agent Nostr enrollment (`SPEC-013`), and macOS Keychain ACL adoption are **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-NOSTR-CUSTODY-001` [decided]: Legacy standalone secp256k1 scalars MUST be generated from OS CSPRNG (`crypto/rand`, nonzero `< n`, max 128 attempts), stored in the explicitly-pathed login Keychain under service `works.relux.mac-keyvault.nostr.v1` and account `<service>/<purpose>@<version>` with sole-signed-vault ACL, atomic no-overwrite `SecItemAdd`, UI-disabled refusal, and explicit `storage:"keychain-acl"`, `presence:false`, `private_export:false`.
- `VW-NOSTR-CUSTODY-002` [decided]: `nostr sign` MUST accept ONLY an exact 32-byte (`64` hex) event digest (no rehashing), derive x-only pubkey from the loaded scalar and constant-time compare against `rec.public_key` (`nostr_key_mismatch`), sign with 32-byte OS auxiliary randomness (`BIP-340`), self-verify before emission, and zero owned scalar/aux buffers. Private import, private export, `nsec` output, and fallback MUST NOT exist.
- `VW-NOSTR-CUSTODY-003` [decided]: Legacy `storage:"keychain-acl"` records and paired recovery `storage:"enclave-wrapped-keychain"` projections MUST remain explicitly distinct. `nostr delete` MUST require explicit `--version` and `--expected-npub` pin (`nostr_public_pin_mismatch` on diff) and MUST refuse paired recovery projections (`nostr_paired_group_requires_group_delete`).
- `VW-NOSTR-CUSTODY-004` [open]: Software scalar custody MUST NOT claim hardware non-extractability, constant-time execution across third-party libraries, or complete OS/GC memory erasure. Executable trust changes require attended owner adoption and native ACL qualification.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Canonical Record (`nostr-key/1`):** `{schema:"nostr-key/1", service(^[a-z0-9-]{1,40}$), purpose(^[a-z0-9-]{1,40}$), version(1..2147483647), algorithm:"secp256k1-bip340", storage:"keychain-acl"|"enclave-wrapped-keychain", presence:false, private_export:false, created:<RFC3339 UTC whole seconds>, public_key:<64 lower hex x-only>, npub:<NIP-19 bech32 (not bech32m)>}`.
- **Generation & Collision Guard:** Under vault lock, generation checks both physical and logical recovery reservations before atomic `SecItemAdd` (`-25299` -> `nostr_duplicate`). Default `--version` is `1` on `generate`/`describe`/`pub`/`sign` (NO implicit newest/rotation); mandatory explicit `--version` on `delete`.
- **Read/Verify Isolation:** `list`, `describe`, and `pub` read Keychain attributes only (never secret payloads). `verify` is 100% offline and constructs no vault.

## 4. Wire, CLI, Config & Registry Contract

- **Closed CLI (`mac-keyvault [--json] nostr ...`; no `--stdin`, `--data-file`, `--out`, import/export/`nsec`/store flags):**
  - `nostr generate --service S --purpose P [--version N]`
  - `nostr list`
  - `nostr describe S/P [--version N]`
  - `nostr pub S/P [--version N] [--format x-only-hex|npub]`
  - `nostr sign S/P [--version N] --digest <64hex>`
  - `nostr verify --pub <64hex> --digest <64hex> --sig <128hex>`
  - `nostr delete S/P --version N --expected-npub <npub>`
- **Exit Codes:** `0` ok, `1` operational/OSStatus failure, `2` usage, `3` refusal.
- **Refusal Codes:** `nostr_invalid_address`, `nostr_invalid_record`, `nostr_invalid_public_key`, `nostr_invalid_digest`, `nostr_invalid_signature`, `nostr_invalid_secret`, `nostr_sign_failed`, `nostr_key_mismatch`, `nostr_random_unavailable`, `nostr_public_pin_required`, `nostr_public_pin_mismatch`, `nostr_delete_unavailable`, `nostr_lock_unavailable`, `nostr_paired_group_requires_group_delete`, `nostr_store_unavailable`, `nostr_duplicate`, `not_found`, `security`.

## 5. Honest Threat Model, Security & Access Control Invariants

- Software secp256k1 scalar transiently resides in vault process RAM; neither hardware non-extractability nor universal GC/kernel erasure is claimed.
- Lack of Touch ID on legacy `nostr` does NOT authorize autonomous agent execution (`nostr` remains `OWNER-SITTING`; autonomous agent Nostr is strictly separated under `SPEC-013`).

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-009` (`internal/keyvault/testdata/nostr/bip340.csv` [all 19 official BIP-340 rows: 0–14 verified, 15–18 variable-length explicitly refused by 32-byte digest-only API] + `public-points.json` [32 reference x-only points]), executed by `TOOL-002` (`scripts/keyvault-test-confined.sh -race -count=1 ./internal/keyvault ./cmd/mac-keyvault`).
- **Maturity:** `vectors`.

---

### SPEC-008: Typed repository owner issuance and exact review

- **Key:** `SPEC-008` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r3` (`rev_m6deecmvculu76eipvreqnkymy`)
- **Grounded On:** `SPEC-002`, `SPEC-003`
- **Supports:** `CONF-004`, `SPEC-015`, `SPEC-016`, `SPEC-018`, `SPEC-024`

# SPEC-008: Typed repository owner issuance and exact review

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's typed repository grant preparation (`prepare`, `local-prepare`) and owner-reviewed Secure Enclave issuance (`issue`, `local-issue`) workflows under `cmd/swarma-keyvault` and `internal/grantissuer`.

**Out of Scope (Abstract Subsystem Boundaries):** Owner/requester enrollment registries, External Encrypted Messaging Transport device authentication, grant activation/persistence/reservation mediators (`SPEC-015`/`SPEC-018`), External Git Hosting Providers, and native OS build/code-signing qualification are **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-TYPED-ISSUANCE-001` [decided]: Unsigned preparation (`prepare`, `local-prepare`) MUST assemble all explicit canonical fields and SPKI pins (`<= 1,024` B regular no-follow DER files, never stdin) without touching custody or activating rights. Issuance MUST use explicitly configured `--owner-mxid`, exact `<service>/grants-owner-v1` address and explicit positive `--owner-key-version` (`1..2147483647`), independent `--owner-spki-der` pin, and Secure Enclave key policy (`store=enclave`, `user_presence=true`, `extraction=none`).
- `VW-TYPED-ISSUANCE-002` [decided]: Full same-payload Russian review plus `Owner key pin: key/<service>/grants-owner-v1@<N> sha256:<64hex>` MUST complete cleanly on stderr inside `Manager.SignIfKey` immediately before the single private call; write error or short write MUST prevent signing. Output signature MUST be independently verified against the owner SPKI before writing canonical envelope stdout (no trailing LF). Scope MUST remain first-issue (`supersedes:[]`, 1 cycle, 2 entries: private `repository.create` + paired `repository.delete` on fixed PoC target `relux-works/matrix-grants-poc-261031`) with zero generic digest escape.
- `VW-TYPED-ISSUANCE-003` [open]: Issuance does NOT enroll owner or requester keys, activate/persist/reserve certificates, authenticate messaging devices, or execute provider effects. Matched native pair/key/prompt qualification and attended operator approval remain prerequisites.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Authoring Draft (`<= 65,536` B canonical ASCII JSON, 8 closed fields):** `{audience, certificate_id, cycles, expires_at, name, not_before, organization, subject}` (3-field messaging subject for `prepare`; 2-field `{account_mxid, device_id}` + distinct `--requester-spki-der` for `local-prepare`).
- **Presence Reason Gate (`ownerkey.CheckPresenceReason`):** `"mac-keyvault: " + desc + " with <service>/grants-owner-v1 v<N>"` MUST be valid UTF-8 `<= 200` runes with zero control/`Cf`/`Zl`/`Zp`/non-ASCII-space runes (`desc`: `"grant [local ]repository.create relux-works/matrix-grants-poc-261031 sha256 <first12hex>"`).
- **Issuance Pipeline FSM:** `ValidateFlags (no repeated/extra)` -> `ParsePayload & ScopeCheck` -> `CheckOwnerPin & RequesterDistinct` -> `CheckPresenceReason` -> `SignIfKey (recheck Address, StoreEnclave, UserPresence, ExtractionNone, bytes.Equal(SPKI, pin))` -> `WriteFullReviewStderr` -> `SinglePrivateSign` -> `EncodeLowSDER & PackEnvelope` -> `IndependentSelfVerify` -> `WriteStdoutNoLF` (zero retry, zero key creation, zero store fallback).

## 4. Wire, CLI, Config & Registry Contract

- `swarma-keyvault grants prepare --plan FILE|- --issuer-spki-der FILE --owner-mxid MXID --owner-key S/grants-owner-v1 --owner-key-version N`
- `swarma-keyvault grants local-prepare --plan FILE|- --issuer-spki-der FILE --requester-spki-der FILE --owner-mxid MXID --owner-key S/grants-owner-v1 --owner-key-version N`
- `swarma-keyvault grants issue --payload FILE|- --owner-spki-der FILE --owner-mxid MXID --owner-key S/grants-owner-v1 --owner-key-version N`
- `swarma-keyvault grants local-issue --payload FILE|- --owner-spki-der FILE --requester-spki-der FILE --owner-mxid MXID --owner-key S/grants-owner-v1 --owner-key-version N`
- **Exit Codes & Refusals:** `0` ok/`--help`, `2` usage/bad owner flags (`owneridentity.ErrConfig`, `ownerkey.ErrAddress`, `ownerkey.ErrPresenceReason`), `1` refusal/failure (`grantissuer.ErrOwnerKeyMismatch`, `bad-encoding`, `bad-schema`, `input-limit-exceeded`, `issuer-untrusted`, `schedule-mismatch`, `resource-mismatch`, `requester-key-mismatch`). Raw helper stderr and store paths are withheld.

## 5. Honest Threat Model, Security & Access Control Invariants

- Supplying public SPKI DER files confers no enrollment or receiver trust. Local profile `encrypted-dm` is a declared label only (not E2EE authentication). Stderr review is not a tamper-proof terminal; post-sign stdout write loss leaves the issued envelope uncaptured without retry.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-004` + `./internal/grantissuer`, `./internal/owneridentity`, `./internal/ownerkey`, `./cmd/swarma-keyvault` (`issue_test.go`, `local_issue_test.go`, `owner_flags_test.go`), inert triplet `agents/skills/swarma-keyvault/assets/local-verify/{certificate,enrollment,request}.json`, executed by `TOOL-002` (`-race -count=1`).
- **Maturity:** `vectors` (native Touch ID prompt remains attended).

---

### SPEC-009: Exact UTF-8 owner-document review and signing

- **Key:** `SPEC-009` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r3` (`rev_a3kg5ebcuaz6xx2tvnhbcdwq3u`)
- **Grounded On:** `SPEC-002`

# SPEC-009: Exact UTF-8 owner-document review and signing

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's exact-bytes UTF-8 owner-document review, detached P-256 low-S signing (`swarma-keyvault owner-document`), two-stage native AppKit review helper protocol (`review-document`), and enrolled-pin offline verification.

**Out of Scope (Abstract Subsystem Boundaries):** Trusted owner-key-pin enrollment registries, macOS AppKit/CoreText/TextKit/LocalAuthentication/CryptoKit display runtimes, and independent native code-signing/adoption qualification are **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-OWNER-DOCUMENT-001` [decided]: Input documents MUST be regular no-follow files (checked pre- and post-read for identical `(dev, ino, size, mtime)`) containing unchanged valid UTF-8 (`1..16,384` B, `<= 256` lines, `<= 160` scalars/line, `>= 1` visible character) restricted strictly to printable ASCII (`0x21..0x7E`), Russian Cyrillic (`А..я`, `Ё`, `ё`), punctuation `«»–—‘’“”…№`, ASCII space, and LF. Control/CR/TAB/ESC/bidi/zero-width/combining/non-ASCII-space/leading-trailing-repeated spaces and framing-impersonation strings (`"BEGIN DOCUMENT"`, `"END DOCUMENT"`, `"UNSIGNED exact UTF-8 document;"`) MUST refuse without normalization.
- `VW-OWNER-DOCUMENT-002` [decided]: `verify` MUST require an independently enrolled `--owner-key-pin` file (`<= 192` B, exact ASCII `key/<SERVICE>/grants-owner-v1@<N> sha256:<64hex>\n`) matching `--owner-spki-der` (`<= 1,024` B canonical P-256 DER, PEM refused). Signature MUST be detached strict low-S P-256 DER (`<= 80` B) over raw `SHA-256(exact_document_bytes)` (no prefix/envelope) and confers zero platform/grant authority.
- `VW-OWNER-DOCUMENT-003` [decided]: The Enclave-only native helper (`64 KiB` frame cap, `5m` interactive timeout, zero Keychain fallback, `cleanHelperEnv`) MUST independently validate document/key/reason, render complete unclipped plain text with Core Text glyph & TextKit layout overflow checks, require scroll-to-end + unchecked consent + explicit button press, return `phase:"confirmed"` for a single Go post-consent recheck (unchanged file, Enclave blob, expiry, context), receive `phase:"dispatch"`, verify `presenceEnforced(blob)`, and acquire fresh `LAContext` before signing. Any post-admission or stdout error MUST wrap `ErrOutcomeUnknown` with zero retry.
- `VW-OWNER-DOCUMENT-004` [open]: Independent native pair review, full English/Russian AppKit glyph/layout/multi-screen/cancel/timeout/presence tests, and live owner-profile qualification remain open; Linux/synthetic peer tests do not establish visual rendering or human consent.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **DocumentBinding:** `{document(b64), digest(b64), point(b64), spki(b64), label, reason}` where `reason = "mac-keyvault: sign exact UTF-8 document SHA256 " + hex(digest) + " with <service>/grants-owner-v1 v<N>"` (`< 200` scalars, unclipped).
- **Two-Stage Helper FSM:**
  1. Go -> Swift: `{op:"review-document", blob, presence:"required", review:DocumentBinding}`.
  2. Swift validates immutable `DocumentPlan`, renders AppKit review, verifies bottom+checkbox+button+buffer -> Swift -> Go: `{phase:"confirmed", ...DocumentBinding}`.
  3. Go rechecks exact `DocumentBinding`, Enclave file (`tag,point,blob`), `CheckSource` (re-read file byte-equal), `ctx.Err()`, `Manager.authorize(OperationSign)` -> Go -> Swift: `{phase:"dispatch", ...DocumentBinding}` + close stdin.
  4. Swift compares dispatch to `DocumentPlan`, verifies `presenceEnforced(blob)`, runs fresh `LAContext(plan.reason)`, signs & self-verifies -> returns `{der, point}` + EOF.
  5. Go rechecks source & `ctx.Err()`, normalizes/verifies low-S DER against original SPKI pin -> emits detached DER (`ErrOutcomeUnknown` on any post-admission error).

## 4. Wire, CLI, Config & Registry Contract

- `swarma-keyvault owner-document review --document FILE --owner-spki-der FILE --owner-key S/grants-owner-v1 --owner-key-version N`
- `swarma-keyvault owner-document verify --document FILE --owner-spki-der FILE --owner-key S/grants-owner-v1 --owner-key-version N --signature FILE --owner-key-pin FILE`
- `swarma-keyvault owner-document sign --document FILE --owner-spki-der FILE --owner-key S/grants-owner-v1 --owner-key-version N` (refuses non-macOS before custody; no repeated flags, no stdin `-`).
- **Exit Codes:** `0` ok/`--help`, `2` usage, `1` refusal/failure.
- **Refusal Codes:** Go `owner-document-{input,display,public-key,changed,native-unavailable,signature-invalid,owner-pin,outcome-unknown}`; Swift helper `bad_request`, `invalid_blob`, `user_canceled`, `presence_not_enforced`, `security`.

## 5. Honest Threat Model, Security & Access Control Invariants

- `O_NOFOLLOW` + stat rechecks do not isolate hostile same-UID file races or binary replacement. Scroll-to-end ensures text availability, not human comprehension. Detached document signatures grant zero platform or repository rights.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `./internal/ownerdocument`, `./internal/keyvault` (`owner_document*_test.go`, synthetic peer `internal/keyvault/testdata/documentpeer/main.go`), `./cmd/swarma-keyvault` (`owner_document_test.go`), Swift `cmd/mac-keyvault-enclave/NativeHelperProtocolTests.swift`, executed via `TOOL-002` (`-race -count=1`) & `TOOL-005`.
- **Maturity:** `vectors` (native AppKit/Touch ID visual qualification remains `open`).

---

### SPEC-010: Future repository-bound reproducible release signer

- **Key:** `SPEC-010` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r3` (`rev_3xfan2l5n42i7qoxo35hk6yexm`)
- **Grounded On:** `SPEC-001`, `SPEC-002`
- **Supports:** `SPEC-037`

# SPEC-010: Future repository-bound reproducible release signer

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification records the architectural requirements projection for a future repository-bound reproducible release signer. It defines NO active wire schema, CLI entrypoint, or signing authority.

**Out of Scope (Abstract Subsystem Boundaries):** External Git hosting and review-provenance services, isolated unprivileged build hosts/accounts and toolchain distribution, OS developer-certificate signing/notarization/Gatekeeper infrastructures, external append-only transparency/audit checkpoint sinks, and separate-user child-issuer grant-artifact signing (`SPEC-033`, `SPEC-037`) are **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-TYPED-RELEASE-SIGNER-001` [decided]: A future release signer MUST accept only an allowlisted repository and exact commit SHA (never caller-supplied binary bytes), verify owner commit signature, default-branch landing, and independent exact-head review, build via a pinned reproducible route, and sign exclusively the build-bound output.
- `VW-TYPED-RELEASE-SIGNER-002` [decided]: Admitted `(repository, artifact_identifier)` pairs MUST be positively allowlisted; every issued release signature MUST be recorded in an append-only log with posted audit before signature emission (audit failure MUST yield zero signature).
- `VW-TYPED-RELEASE-SIGNER-003` [decided]: Per-tool classification MUST identify tools that hold or bind secrets; releases of such tools MUST require fresh owner presence explicitly bound to `(repository, commit_sha, artifact_identifier, actual_output_sha256)`.
- `VW-TYPED-RELEASE-SIGNER-004` [decided]: Reproducible builds MUST execute outside the keyholding OS account with zero access to signer home or Keychain, using a pinned local toolchain, readonly module cache, `-trimpath`, verified checksums, and zero `go generate` execution.
- `VW-TYPED-RELEASE-SIGNER-005` [open]: Requirements projection only — concrete wire schema, digest domain, versioning, replay defense, output framing, audit-entry schema, and native certificate adoption remain unspecified. Implementations MUST refuse any release-signing invocation fail-closed until accepted.
- `VW-TYPED-RELEASE-SIGNER-006` [open]: Remains strictly distinct from implemented `kek-1` (`SPEC-006`) and deferred child-issuer owner-grant artifact signing (`SPEC-037`); neither provides generic `sign(bytes)`.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

Required future pipeline FSM (currently closed/unimplemented; all invocations MUST `Refuse`):

| Stage | Required Gate | Failure Verdict |
|---|---|---|
| 1. `AdmitInput` | `(repo, exact_commit, artifact_id)` in positive allowlist; reject caller binary bytes. | `Refuse` (0 build, 0 sign) |
| 2. `VerifyProvenance` | Verify owner commit signature, default-branch landing, independent exact-head review. | `Refuse` (0 build, 0 sign) |
| 3. `IsolatedBuild` | Unprivileged non-keyholder build, local pinned toolchain, `-mod=readonly`, `-trimpath`, verified sums, no `go generate`. | `Refuse` / `Close` (0 sign) |
| 4. `PresenceGate` | Secret-holding tool class requires fresh owner Touch ID bound to `(repo, commit, id, output_sha256)`. | `Refuse` (0 sign) |
| 5. `SignAndAudit` | Sign build-bound hash -> durable append-only log + posted audit -> emit signature. | Post-sign failure -> `UNKNOWN` (no retry) |

## 4. Wire, CLI, Config & Registry Contract

- Zero CLI verbs, flags, wire formats, or configuration keys are implemented or admitted under this specification.
- Every request claiming release-signing capability MUST fail closed until a superseding revision specifies closed schemas, digest domains, replay/audit contracts, and deterministic refusal codes.

## 5. Honest Threat Model, Security & Access Control Invariants

- Blocks supply-chain substitution via caller-supplied binaries, unreviewed or unsigned commits, build-time Keychain exfiltration, toolchain/module drift, `go generate` arbitrary code execution, stale-approval output mismatch, missing presence on secret-bearing tools, and unaudited release signing.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Planned Negative Controls (required before promotion from `prose`):** unadmitted repo, unsigned/non-default/unreviewed head, wrong identifier, caller-supplied binary input, signer-custody read attempt during build, altered build output under prior approval, missing required presence, and audit-sink failure yielding zero signature.
- **Maturity:** `prose` (unimplemented future projection; fail-closed).

---

### SPEC-011: Parked certificate-pinned key-access idea

- **Key:** `SPEC-011` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r3` (`rev_7oxxk3j24gfindnwkxs6zc6n74`)
- **Grounded On:** `SPEC-002`

# SPEC-011: Parked certificate-pinned key-access idea

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification records owner decision `d313` parking the generic certificate-hash-pinned key-access concept. It defines NO active wire format, CLI surface, or ACL modification, and remains strictly separate from VaultWard's finite 4-role release code-signing policy (`internal/codesignpolicy`, `SPEC-017`).

**Out of Scope (Abstract Subsystem Boundaries):** OS code-signing and trust-evaluation frameworks (`SecCode`/`SecRequirement`), external PKI/CA certificate revocation infrastructures, and future owner-authorized migration tooling are **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-CERTIFICATE-PINNED-ACCESS-IDEA-001` [decided]: Generic certificate-hash-pinned key access MUST remain PARKED (`d313`); all prior tentative ETAs are withdrawn, and zero contract authoring or implementation MAY proceed without explicit owner reopening authorization.
- `VW-CERTIFICATE-PINNED-ACCESS-IDEA-002` [decided]: Any future reopened contract MUST explicitly specify leaf-versus-anchor pin semantics, trusted pin storage, native per-use code-identity/expiry/revocation enforcement, key/certificate rotation, finite migration and rollback procedures, and owner-visible setup before any implementation.
- `VW-CERTIFICATE-PINNED-ACCESS-IDEA-003` [decided]: Recording this parked idea MUST NOT widen existing Keychain ACLs, alter live custody, or expand generic signing authority.
- `VW-CERTIFICATE-PINNED-ACCESS-IDEA-004` [open]: Backlog-only parked concept; existing finite code-signing policy (`internal/codesignpolicy` with 4 fixed roles `Vault`, `Helper`, `Seed`, `Qualification`) MUST remain strictly separate and MUST NOT be exposed as a generic certificate-pinned access interface. Implementations MUST refuse any generic cert-pin operation fail-closed.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

| State / Attempt | Gate | Verdict |
|---|---|---|
| Current lifecycle state | `PARKED` (`d313`) | Unconditional `Refuse` before custody/ACL access |
| Team-only / wildcard / ad-hoc / unsigned fallback | Forbidden | `Refuse` (zero ACL edit) |
| Future owner reopening authorization | Requires new accepted SPEC + migration/rollback contract | Remains `PARKED` until accepted |

## 4. Wire, CLI, Config & Registry Contract

- Zero CLI flags, wire schemas, or configuration properties are admitted or reserved.
- Existing `internal/codesignpolicy` defines only a closed 4-role release verification policy (`Vault`, `Helper`, `Seed`, `Qualification`) with pinned leaf SHA-1/SHA-256, Team ID, hardened runtime `0x10000`, and empty entitlements — NOT a generic key-access ACL framework.

## 5. Honest Threat Model, Security & Access Control Invariants

- Unreviewed certificate-pinning designs risk conflating leaf vs CA anchor pins, admitting overly broad Team-only or wildcard requirements, accepting expired/revoked chains, or silently widening existing Keychain ACLs.
- Same-UID local files, sockets, and process labels provide no hostile-principal isolation.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Separation Guard:** `./internal/codesignpolicy` (`policy_test.go`) enforces the closed 4-role release policy only (`TOOL-002`).
- **Reopening Gate (if ever unparked):** positive exact leaf pin vs unsigned, ad-hoc, wrong-pin, Team-only, expired, and untrusted-chain negative controls plus attended native migration/rollback qualification.
- **Maturity:** `prose` (parked; fail-closed).

---

### SPEC-012: Always-local grant store, agent facade, sync provider and audit architecture

- **Key:** `SPEC-012` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r3` (`rev_piwnn2jew5i43jl6kattvalwqe`)
- **Grounded On:** `SPEC-001`, `SPEC-003`

# SPEC-012: Always-local grant store, agent facade, sync provider and audit architecture

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's local-first grant storage, modular authority separation, agent-facing facade, abstract sync-provider boundary, and secret-free audit architecture over the canonical codecs in `SPEC-003`.

**Out of Scope (Abstract Subsystem Boundaries):** The **External Sync Provider** (remote transport/replication backend — MUST interact strictly as an import/export byte carrier and NEVER mint issuer trust or extend freshness), **External Protected Clock / Rollback Witness**, **Public Agent Facade SDK** (unimplemented), and **Owner Custody Signer** are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-LOCAL-GRANT-FACADE-PROVIDER-001` [decided]: Certificates, grants, and revocations MUST always be persisted locally on the enforcing host. Any configurable external sync provider import/export MUST preserve local custody and MUST NEVER create issuer trust, bypass local pins, or extend expiry/freshness.
- `VW-LOCAL-GRANT-FACADE-PROVIDER-002` [decided]: A stable agent facade MUST support listing, inspecting, and checking proposed actions, while issue, reissue, and revoke MUST flow exclusively through owner-signed custody.
- `VW-LOCAL-GRANT-FACADE-PROVIDER-003` [decided]: A certificate MAY contain multiple grant entries; explicit `[not_before, expires_at)` MUST obey the `10`-calendar-year ceiling (whole UTC seconds, years `0001..9999`, Feb 29 clamping to Feb 28), narrowed by profile ceilings (`1` calendar year for multi-use `SPEC-016`, `30m` for a2a `SPEC-018`).
- `VW-LOCAL-GRANT-FACADE-PROVIDER-004` [decided]: Scope expansion or reissue MUST require a fresh owner signature, preserve immutable history, and explicitly supersede or revoke predecessors so broader prior certificates cannot remain usable after replacement.
- `VW-LOCAL-GRANT-FACADE-PROVIDER-005` [decided]: Custody, domain model, verifier, local store, sync provider, agent facade, and audit MUST remain narrow modules across typed seams with zero generic plugin framework.
- `VW-LOCAL-GRANT-FACADE-PROVIDER-006` [decided]: Audit records MUST capture stable IDs, digests, actor/subject fingerprints, target, timestamp, reason, and real outcome (`refused|reserved|blocked|succeeded|failed|unknown`) while strictly excluding secrets, credentials, and unnecessary message bodies.
- `VW-LOCAL-GRANT-FACADE-PROVIDER-007` [open]: Stable public agent facade SDK (`list/show/check/reissue/revoke`) and complete configurable sync provider remain unimplemented; internal `signerclient` (`SPEC-002`) does NOT satisfy the public SDK. Implementations MUST refuse unimplemented sync/facade routes fail-closed.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Local Store Lifecycle FSM (`SWGRJNL1`, `<= 64 MiB`):** `UNINITIALIZED` -> `ACTIVE` (signed activation frame `1`, superseding `<= 16` predecessors and carrying `<= 1024` disjoint held uses) -> `RESERVED` (frame `2`, keyed by `(certificate_id, entry_id, operation_use_id)`) -> `DISPATCH_INTENT` (frame `3`) -> `SUCCEEDED` (frame `4`) | `UNKNOWN` (permanently held, zero retry/reset) | `REVOKED` (frame `5`, irreversible, refuses future `effective_at > observed_at`) | `SUPERSEDED` (irreversible).
- **Replay & Collision Invariants (`public_lifecycle.go`):** Disjoint `certificate_id` and `revocation_id` namespaces; exact raw envelope + payload byte equality required for idempotent repeat; any distinct signature under an existing ID refuses as `certificate-id-collision` or `revocation-id-collision`.

## 4. Wire, CLI, Config & Registry Contract

- Inherits canonical ASCII JSON (`SPEC-003`), digest domains (`swarma-grants/{certificate,revocation,request,result}/1`), and profile size bounds (`certificate <= 65536` B, `signed-certificate <= 98304` B, `revocation <= 4096` B, `signed-revocation/request/result <= 8192` B).
- Implemented CLI subset (`cmd/swarma-keyvault`): `grants prepare` and `grants issue` (`SPEC-008`). Unimplemented facade/sync verbs refuse fail-closed.
- Deterministic refusal codes: `bad-encoding`, `input-limit-exceeded`, `bad-schema`, `signature-invalid`, `issuer-untrusted`, `bad-lifecycle-reference`, `subject-mismatch`, `audience-mismatch`, `schedule-mismatch`, `resource-mismatch`, `certificate-id-collision`, `revocation-id-collision`, `required-state-unavailable`, `future-revocation-unsupported`.

## 5. Honest Threat Model, Security & Access Control Invariants

- Portable codecs and local files do NOT establish issuer trust, protected time, receiver authenticity, or rollback defense against an empty/truncated stream without an external rollback witness; same-UID processes can mutate local files/locks.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-004` (`internal/grants/testdata/*_vectors.json` + `./internal/grants` lifecycle/journal/validity tests), executed by `TOOL-002` (`-race -count=1`).
- **Maturity:** `prose` (underlying codecs & journal frames are at `vectors` under `SPEC-003`; public facade & sync provider remain `open`).

---

### SPEC-013: Manager-issued agent Nostr identity enrollment

- **Key:** `SPEC-013` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `4` · **Revision:** `r3` (`rev_3xo4wrfs34uzpyb3fbyg5jjvqm`)
- **Grounded On:** `SPEC-007`
- **Supports:** `CONF-009`, `SPEC-020`, `SPEC-021`

# SPEC-013: Manager-issued agent Nostr identity enrollment

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's `mac-keyvault agent-nostr` custody family for manager-issued, Enclave-wrapped per-agent BIP-340 secp256k1 Nostr signing keys bound to an external enrollment receipt.

**Out of Scope (Abstract Subsystem Boundaries):** The **External Issuing-Manager Custody & Assignment Channel** (authoritative identity source and external receipt storage), **Owner One-Time Delegation Authorization Workflow**, and **Native macOS Keychain/Enclave Helper Qualification** are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-AGENT-NOSTR-001` [decided]: Only an admitted issuing manager MUST invoke `generate` or `list`, persist external canonical `agent-nostr-enrollment/1` receipts, or reconcile incomplete first issuance. Prior one-time owner/delegation authorization MUST exist before unattended issuance.
- `VW-AGENT-NOSTR-002` [decided]: An enrolled agent MAY invoke `sign` (and limited `describe`/`pub`) ONLY for its own exact full identity (`@local:domain`, `4..1024` UTF-8 bytes), `service` (`^agent-[a-z0-9][a-z0-9-]{0,33}$`, `1..40` chars), explicit `--version` (`1..2147483647`, no default), and independently stored enrollment receipt pin (`0600`/`&0022==0` regular no-follow file). CLI `--identity` and `--enrollment-receipt` are consistency inputs and MUST NOT authenticate callers or create enrollment.
- `VW-AGENT-NOSTR-003` [decided]: Any changed generation or identity mapping MUST require explicit manager-recorded enrollment; missing first-issuance receipts MUST remain unresolved without replacement. Implicit newest, `rotate`, `delete`, private export, trust edits, and arbitrary helper access are FORBIDDEN.
- `VW-AGENT-NOSTR-004` [open]: Trusted-actor shared-user operating policy is NOT hostile same-UID isolation; matched-pair native qualification and runtime adoption remain `REQUIRED_NOT_RUN` until natively executed.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Storage:** Keychain service `works.relux.mac-keyvault.agent-nostr.v1`, account `<service>/nostr@<version>`. Output cap `1 MiB` (`1048576` B).
- **Closed Canonical JSON Schemas (exact re-marshal byte equality enforced):**
  - `agent-nostr-key/1` (`<= 8192` B): `{schema, namespace, service, purpose:"nostr", version, algorithm:"secp256k1-bip340", storage:"enclave-wrapped-keychain", presence:false, private_export:false, created(UTC RFC3339s), public_key(hex64), npub(bech32), wrapping_point(stdB64 65B), wrapping_fingerprint(sha256hex)}`.
  - `agent-nostr-enrollment/1` (`<= 8192` B): `{schema, owner_mxid, service, purpose:"nostr", version, public_key(hex64), key_sha256(sha256hex(pub32)), record_fingerprint(sha256hex(canonical_metadata))}`.
  - `keyvault-agent-nostr-envelope/1` (`<= 32768` B): `{schema, algorithm:"kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM", enclave_blob(stdB64 1..16384B), point(stdB64 65B), fingerprint(hex64), ciphertext(stdB64 150B)}`.
- **ECIES & Plaintext Layout:** 69-byte plaintext `"KVAN1" (5B) || SHA256(canonical_metadata) (32B) || secp256k1_scalar (32B, 1 <= s < n checked constant-time before reduction)` -> 150-byte ciphertext `ephP256(65B) || AES-128-GCM(key=KDF[0:16], iv16=KDF[16:32], pt=69B, aad=nil)` with `KDF = SHA256(ECDH_z || 0x00000001 || eph_point)`.
- **Helper Pipe Protocol:** Request `<= 32768` B (`create-wrap` or `unwrap-agent-nostr`); Response `[status:u8][len:u32BE][payload]` + exact EOF + exit == `status` (`0` ok `<= 24576` B / 69 B; `1` closed ASCII error `<= 64` B in `{bad_request, invalid_blob, policy_refused, presence_required, auth_refused, enclave_unavailable, parent_not_admitted}`).
- **FSM (`Generate` & `Sign`):** `Generate`: validate -> lock -> dup check -> CSPRNG scalar -> helper `create-wrap (policy:"none", silent_refused:false)` -> seal -> atomic `AddAgentNostr` -> byte-equal readback -> `SUCCEEDED` | `UNKNOWN` (exit `1`, `agent_nostr_unknown`, retaining candidate pins). `Sign`: validate + receipt precheck -> lock -> `SelectAgentNostr` -> exact receipt match -> `LoadEnvelope` -> helper `unwrap-agent-nostr` -> 5 ordered guards (`domain KVAN1/69B`, `metadata-binding`, `scalar-range`, `private-scalar`, `public-key-match`) -> BIP-340 sign (32B aux) -> self-verify -> return 128-hex sig.

## 4. Wire, CLI, Config & Registry Contract

- `mac-keyvault [--json] agent-nostr generate --service agent-NAME --version N`
- `mac-keyvault [--json] agent-nostr list`
- `mac-keyvault [--json] agent-nostr describe|pub agent-NAME/nostr --version N [--format x-only-hex|npub]`
- `mac-keyvault [--json] agent-nostr sign agent-NAME/nostr --version N --identity FULL_MXID --enrollment-receipt PATH --digest HEX64`
- **Exit & Refusal Codes:** `0` ok; `2` `agent_nostr_invalid_input`; `3` `agent_nostr_{invalid_enrollment,enrollment_mismatch,duplicate,not_found,corrupt_record,untrusted}`; `1` `agent_nostr_unknown`, `agent_nostr_unavailable`.

## 5. Honest Threat Model, Security & Access Control Invariants

- Shared-user operating policy only (no hostile same-UID isolation, no Touch ID presence). Derived secp256k1 scalar transiently enters vault memory; device wrap prevents off-Mac decryption, not same-Mac blob+login extraction.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-009` (`internal/keyvault/testdata/agent-nostr/` 10 positive/mutant fixtures covering `KVAN1`, metadata binding, scalar `0`/`n`/`n+3`/key-mismatch + `./tools/agentnostrfixture`), executed by `TOOL-002` (`-race -count=1`).
- **Maturity:** `vectors` (native matched-pair qualification remains `open`).

---

### SPEC-014: Attended dual-purpose mnemonic recovery and seed release

- **Key:** `SPEC-014` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `4` · **Revision:** `r3` (`rev_4lrj6yhgntqynxwvmb7u7swu3m`)
- **Grounded On:** `SPEC-007`
- **Supports:** `CONF-006`, `SPEC-017`, `SPEC-019`, `SPEC-022`, `SPEC-029`

# SPEC-014: Attended dual-purpose mnemonic recovery and seed release

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's attended 24-word BIP-39 dual-purpose recovery workflow (`mac-keyvault recovery`), pairing NIP-06 Nostr and Namecoin BIP-84 account-0 custody inside one atomic Enclave-wrapped Keychain record, together with the pinned `keyvault-seed` installer.

**Out of Scope (Abstract Subsystem Boundaries):** Offline human paper/metal backup custody, OS Security/CryptoKit/LocalAuthentication runtimes, Namecoin PSBT transaction signing (`SPEC-019`), and the third `root-grants` leaf (`SPEC-029`) are **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-MNEMONIC-RECOVERY-001` [decided]: One 24-word English BIP-39 mnemonic (256-bit OS CSPRNG entropy, empty passphrase only, SHA-256 pinned wordlist `2f5eed53...dbda`) MUST derive exclusively NIP-06 Nostr leaf `m/44'/1237'/0'/0/0` (32B scalar, `presence:"none"`) and Namecoin account 0 `m/84'/7'/0'` (64B `scalar||chaincode`, `presence:"biometry-any"`, mainnet `xpub` `0488B21E`, `origin "[<hash160_4B>/84h/7h/0h]"`). Only those two separately Enclave-wrapped authorities MUST persist in one atomic paired Keychain item (`works.relux.mac-keyvault.nostr.v1`, `<nostr_svc>/recovery@<G>`); master seed, xprv, and common ancestors MUST NEVER persist.
- `VW-MNEMONIC-RECOVERY-002` [decided]: Mnemonic I/O MUST use unrecorded foreground `/dev/tty`, hidden input, two offline backup acknowledgments, and 3 random-position word confirmations. `restore` MUST verify all 3 public pins (`--expected-npub`, `--expected-namecoin-xpub`, `--expected-origin`) before wrapping or storage. Namecoin wrap MUST require fresh Touch ID (`biometryAny` + `privateKeyUsage`, no password fallback, verified via silent-auth refusal + ECDH qualification).
- `VW-MNEMONIC-RECOVERY-003` [decided]: Both Nostr and Namecoin identities (`^[a-z0-9-]{1,40}$`, explicit generations `1..2147483647`) MUST be retyped on controlling TTY before lock creation; advisory `recovery plan` MUST use read-only locking without creating locks. Collisions MUST refuse without generation substitution; `keyvault-recovery/1` and `keyvault-recovery/2` MUST keep distinct binding domains without automatic migration.
- `VW-MNEMONIC-RECOVERY-004` [decided]: `recovery delete` MUST confirm exact identities, generation, and 32-hex `group_id` pin, and MUST refuse pairs with an attached root-grants record (`attachment_exists`, exit `3`). Post-mutation or output uncertainty MUST return `recovery_outcome_unknown` (exit `1`) retaining unconfirmed references without retry or delete. `keyvault-seed` MUST install only into a new private `0700` directory under `<os-user-home>/Library/Application Support/swarma-keyvault/bin/`.
- `VW-MNEMONIC-RECOVERY-005` [open]: Derived secp256k1 keys transiently inhabit software memory; same-Mac blob+login theft and runtime GC erasure limits remain residual threats. Native Touch ID, Keychain ACL, and release adoption require attended qualification.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Closed Canonical Schemas:** `keyvault-recovery/1` & `keyvault-recovery/2` (`<= 32768` B) and matching `keyvault-recovery-ciphertext/1` & `/2` (`<= 65536` B, containing distinct P-256 Enclave `keyvault-enclave/1` ECIES envelopes: 149B Nostr ciphertext / 181B Namecoin ciphertext).
- **Plaintext & Binding Domain:** Plaintext `"KVN1" (4B) || binding[32] || secret (32B|64B)` where `binding = SHA256("works.relux.mac-keyvault.recovery-envelope.v{1|2}\0" || "works.relux.mac-keyvault.<purpose>-wrap.v1\0" || physical_account || "\0" || purpose || "\0" || logical_account || "\0" || canonical_metadata || "\0" || wrapping_point65)`.
- **Helper Pipe Protocol:** Parent verifies build-pinned `recoveryHelperCDHash` (20/32B hex) on live blocked child PID (`mac-keyvault-enclave --recovery-private`, `2m` timeout, fixed `PATH`, stderr discarded) BEFORE sending `[u32BE len][JSON <= 32768B]`; response `[status:u8][u32BE len][payload]` + exact EOF.
- **FSM:** `plan` (read-only) | `generate`/`restore` (`Validate -> TTY Retype -> Lock -> Preflight -> Mnemonic+3Word/PinCheck -> CreateWrap(nostr)+CreateWrap(namecoin)+Qualify -> Seal -> RePreflight -> AtomicSecItemAdd -> SUCCEEDED | RecoveryNotApplied | RecoveryOutcomeUnknown`) | `delete` (`Describe+Pin -> CheckNoRootAttachment -> TTY Retype -> Lock -> ByteEqualReDescribe -> RecheckNoRootAttachment -> Delete`).

## 4. Wire, CLI, Config & Registry Contract

- `mac-keyvault [--json] recovery plan|generate|restore|pub|delete ...` (`--nostr-identity`, `--namecoin-identity`, `--version`, `--nostr-version`, `--namecoin-version`, `--expected-npub`, `--expected-namecoin-xpub`, `--expected-origin`, `--expected-group-id`).
- `keyvault-seed --nostr-identity A --namecoin-identity B [--version G --nostr-version N --namecoin-version M] [--artifact-dir ABS]`.
- **Exit & Refusal Codes:** `0` ok, `2` usage, `3` policy refusal (`attachment_exists`, `recovery_duplicate`, `recovery_public_pin_mismatch`, `recovery_wrapping_policy_refused`, `recovery_helper_not_admitted`, `recovery_code_not_admitted`, etc.), `1` operational/`recovery_outcome_unknown`.

## 5. Honest Threat Model, Security & Access Control Invariants

- Enclave wrapping keys are hardware-bound, preventing off-Mac ciphertext decryption; derived secp256k1 scalars remain transient software material during signing/setup, and Nostr wrap has no biometric presence.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-006` (`internal/keyvault/testdata/recovery/{bip32-vectors.json,reference-public.json,v1-public-record.json,v1-public-ciphertext.json}` + standalone oracle `./tools/recoveryreference`), executed by `TOOL-002` (`-race -count=1`) & `TOOL-004` (`tools/recoverybuild`).
- **Maturity:** `vectors` (native Touch ID & ACL qualification remain attended).

---

### SPEC-015: Local repository mediation, durable holds and provider observations

- **Key:** `SPEC-015` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `4` · **Revision:** `r3` (`rev_pkfvzmjtoa6x44hhrehsr5gahe`)
- **Grounded On:** `SPEC-008`
- **Supports:** `CONF-004`, `SPEC-018`

# SPEC-015: Local repository mediation, durable holds and provider observations

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's local repository mediation profile (`grants local-*`, `grants verify`, `grants execute`), its 2-field subject + distinct P-256 requester pin, `SWGRJNL1` durable journal holds (`LCR1`/`LCI1`/`LCO1`), and sanitized single-shot repository provider attempt observations.

**Out of Scope (Abstract Subsystem Boundaries):** The **External GitHub/Forge Provider CLI** (abstract single-shot effect adapter invoked with pre-existing ambient credentials; credential custody out of scope), **External Protected Clock**, **External Encrypted Messaging Receiver**, and **Owner Key Custody Signer** are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-LOCAL-MEDIATION-001` [decided]: Local wire types (`grants-local-certificate-1`, `grants-signed-local-certificate-1`, `grants-local-operation-1`, `grants-local-request-2`, `grants-local-enrollment-2`) MUST remain distinct from messaging/a2a/multi-use profiles, bind a declared 2-field subject (`{account_mxid, device_id}`) to a separate P-256 `requester_spki_sha256` pin (`!= owner_spki`), and MUST NOT claim messaging device or E2EE authentication. Stateless `grants verify` MUST touch no state directory, provider, or private key.
- `VW-LOCAL-MEDIATION-002` [decided]: `grants execute` MUST verify the owner-private (`0600`, `O_NOFOLLOW`, UID-owned) enrollment config, both owner and requester low-S P-256 signatures, fixed scope (`relux-works/matrix-grants-poc-261031`, private `repository.create` only; signed paired DELETE is never dispatched), and host-clock validity; acquire exclusive `local.lock` (`45s` wait cap) and replay `local.journal` (`<= 64 MiB`, `<= 256` held uses); durably `fsync` reservation (`LCR1`) then dispatch intent (`LCI1`) BEFORE invoking one single-shot create call (`30s` deadline); and record a validated receipt (`LCO1`) before reporting `succeeded`.
- `VW-LOCAL-MEDIATION-003` [decided]: Any post-intent failure (start error, HTTP `>= 300`, malformed/overflow headers, invalid receipt, timeout, cancel, or journal write/stdout error) MUST remain `unknown`, retaining the held use and journal with zero retry, adoption, DELETE, reset, truncation, or new-request refill. Any config byte change MUST change the journal epoch (`SHA256("swarma-grants/local-state/2\n" || exact_enrollment_bytes)`) without automatic migration.
- `VW-LOCAL-MEDIATION-004` [decided]: `provider_attempt` diagnostics MUST emit ONLY closed classifications (`process-start-failure|http-response|transport-or-unknown`), validated HTTP status (`200..599`), bounded `X-GitHub-Request-Id` (4–5 colon-separated hex groups, `<= 128` B), and closed diagnostic codes; credentials, cookies, arbitrary headers, raw bodies, paths, and raw stderr MUST be omitted.
- `VW-LOCAL-MEDIATION-005` [open]: Host clock and cooperating same-UID files are the enforcement boundary; protected clock, authenticated messaging receiver, hostile same-UID isolation, and full revocation/reissue remain absent. HTTP metadata is unauthenticated subprocess output, never provider attestation.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Digest Domains:** Cert `SHA256("swarma-grants/local-certificate/1\n" || cert)`; Request `SHA256("swarma-grants/local-request/2\n" || op)`; Correlation `SHA256("swarma-grants/local-operation/1\n" || op)`; Epoch `SHA256("swarma-grants/local-state/2\n" || enrollment)`.
- **Journal Frames (`SWGRJNL1`):** `LCR1` (`observedAt[20] || corr[32] || u32BE certLen || cert(<=98304) || u32BE reqLen || req(<=12288)`); `LCI1` (`reservationSeq u64BE`, 12B); `LCO1` (`reservationSeq u64BE || u32BE receiptLen(<=65536) || rawReceipt`).
- **Provider Bounds:** HTTP headers `<= 16384` B (`<= 128` lines, `<= 1024` B/line, `HTTP/1.0|1.1|2.0`), stdout `<= 80 KiB`, stderr `<= 8192` B; receipt JSON requires `id > 0`, `node_id` (`1..1024` `[A-Za-z0-9_-/+=]`), `full_name == "relux-works/matrix-grants-poc-261031"`, `private == true`, zero duplicate keys.
- **Execute FSM:** `Preflight -> LockAndReplay -> CollisionAndCapCheck -> RecheckTimeAndProvider -> Sync(LCR1) -> Sync(LCI1) -> PostIntentRecheck -> Dispatch(1x) -> ValidateReceipt -> Sync(LCO1) -> succeeded` (any post-`LCI1` fault -> `unknown` with held use).

## 4. Wire, CLI, Config & Registry Contract

- `swarma-keyvault grants request --payload FILE|- --requester-spki-der FILE`
- `swarma-keyvault grants verify --config FILE --certificate FILE --request FILE|- [--owner-mxid MXID] [--at RFC3339]`
- `swarma-keyvault grants execute --config FILE --certificate FILE --request FILE|-`
- **Exit Codes & Refusals:** `0` accepted/succeeded/`--help`, `2` usage, `1` refused/unknown/IO (`required-state-unavailable`, `use-already-reserved`, `request-id-collision`, `certificate-id-collision`, `requester-key-mismatch`, `local dispatch outcome unknown; use remains held`, `local provider executable unavailable`).

## 5. Honest Threat Model, Security & Access Control Invariants

- Cooperating same-UID boundary only; same-UID actors can rewrite config/journal, swap the provider binary between `Lstat` and `exec`, or call the provider directly. `provider_attempt` never proves network transmission.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-004` + `./internal/grants` (`local_*_test.go`, `state_lock_test.go`, `bounded_wait_test.go`) + `./internal/grantrequester` + `./cmd/swarma-keyvault` (`local*_test.go`), executed by `TOOL-002` (`-race -count=1`).
- **Maturity:** `vectors` (live provider & protected clock remain `open`).

---

### SPEC-016: Multi-use grant wire and cross-platform issuance r8.2

- **Key:** `SPEC-016` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `4` · **Revision:** `r3` (`rev_zdjmo3donr4fxkir2ynmjxho3q`)
- **Grounded On:** `SPEC-008`
- **Supports:** `CONF-007`, `SPEC-021`, `SPEC-023`, `SPEC-024`, `SPEC-030`

# SPEC-016: Multi-use grant wire and cross-platform issuance r8.2

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines the cross-platform multi-use grant wire contract (`swarm-envelope/2`, r8.2), closed vocabulary-v2 actions/targets, owner-signed `grant/1` and `attestation/1` issuance, `revocation/1` snapshot construction, and deterministic canonical interop vectors across macOS P-256 and Linux Ed25519 actors.

**Out of Scope (Abstract Subsystem Boundaries):** The **External Platform Envelope & Verifier Module** (`swarma-envelope/2` pinned library), **External Event Transport Projection CLI** (`a2a.event-envelope-input/1`), **External Linux Key-Provisioning & Registry Evidence Service** (e.g. a Linux keymaker/owner-registry host), **External Protected Clock / Rollback Witness**, and **External Effect Providers** are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-MU-WIRE-ISSUANCE-001` [decided]: `swarm-envelope/2` records (`<= 65536` B, CCJ-1 depth `<= 16`) MUST use exact domain tags, content IDs (`sha256:<hex(SHA256(tag || 0x0A || CCJ-1(body)))>`), and raw 64-byte low-S signatures (ASN.1 DER inside wire envelopes MUST refuse). Local/a2a certificate profiles MUST refuse. Owner P-256 presence root, Mac P-256 agent/publisher, and Linux Ed25519 roles MUST remain strictly distinct (publisher key MUST differ from grant root, operator root, `service_root`, `agent_revocation_root`, commit-signing key, and enrollment publisher).
- `VW-MU-WIRE-ISSUANCE-002` [decided]: `grant/1` (closed 15 body members) MUST enforce `depth=0`, `parent=null`, closed vocabulary-v2 (`product`: `work.{assign,require,contract,prioritize,land-order,accept}`; `account-scope`: `account.manage` with `owner:` qualifier; `room-scope`: `room.membership`), WYSIWYS cross-product completeness (`1..64` pairs), owner-chosen `0 < expires - not_before <= 1` calendar year, `caveats/v2` with `use` in `{once, until_expiry}`, and zero delegation/widening. Local `use:"once"` admission MUST restrict to exact `1` action and `1` target.
- `VW-MU-WIRE-ISSUANCE-003` [decided]: Mac grantee (`mac-se-1`, `<= 366d`) and appointed publisher (`grant-revocation-1` P-256 / `grant-revocation-2` Ed25519, `<= 366d`) attestations MUST cover the full grant interval; Linux issuance MUST verify current Keymaker attestation (`<= 86400s`) and registry identity and display exact registry MXID. CLI `prepare`/`assemble` helpers MUST NOT imply signing, enrollment, or publication. Ed25519 MUST sign `Preimage()` directly without pre-hashing.
- `VW-MU-WIRE-ISSUANCE-004` [open]: Cross-host live adoption and protected custody/time/session providers remain separate qualification gates. Historical multi-right `once` interop vector `M-N-use-refill` retains signed bytes with stricter `mu-required-state-unavailable` refusal semantics.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Envelope (`swarm-envelope/2`):** `{body, id, signatures:[{key, role:"author", sig:b64url(64B)}], version:"swarm-envelope/2"}`; keys `p256:<b64url(33B)>` or `ed25519:<b64url(32B)>`. Preimage `tag || 0x0A || CCJ-1({body,key,role,version})` (P-256 signs `SHA256(preimage)`, DER converted to low-S raw64; Ed25519 signs `preimage` directly).
- **Domain Tags:** `grant/1` -> `"swarma-waggle grant/1"`; `message/1` -> `"swarma-msg/2"`; `attestation/1` -> `"swarma-attestation attestation/1"`; `revocation/1` -> `"swarma-attestation revocation/1"`.
- **`message/1` (13 members):** `0 < exp - iat <= 120s`, `arguments <= 16` (`k <= 64` printable, `v <= 512` UTF-8), text `<= 4096` B valid non-blank UTF-8 without control (except LF/TAB), `U+FFFD`, or bidi controls.
- **`revocation/1` (`<= 8192` B):** `{complete:true, entries:[{kind:"record"|"key", id, from}] (<= 64 sorted unique), issued_at, issuer, type:"revocation/1"}`; freshness `0 <= now - issued_at <= 60s` (no grace); owner-root revocations win at any age.
- **Touch ID Reason (`<= 200` scalars, unclipped):** `"<1×|до срока> · <grantee_mxid> · <MSK interval> · <short Russian labels> · SHA256 <last12hex>"`.

## 4. Wire, CLI, Config & Registry Contract

- **CLI (`swarma-keyvault grants ...`; spec `<= 16384` B, SPKI `<= 512` B, DER `<= 72` B; exits `0`/`1`/`2`):** `mu-key-id`, `mu-attestation-prepare`, `mu-grant-prepare`, `mu-request-prepare`, `mu-root-revocation-prepare`, `mu-assemble`, `mu-issue --kind grant|mac-agent|publisher|publisher-ed25519`, `mu-revocation-publish`, `mu-state-init`, `mu-execute`. Vector generator: `cmd/mu-interop-vectors`.
- **Refusal Codes:** Builder `mugrant-{plan,assembly,grant-spec,grant-interval,attestation-spec,attestation,request-spec,snapshot-spec,keymaker-attestation}-invalid`, `mugrant-reason-not-displayable`, `mu-owner-key-mismatch`; Platform `envelope_{signature_invalid,malformed}`, `audience_mismatch`, `message_{room,recipient,text}_mismatch`, `expired`, `revoked`, `key_binding_{unavailable,invalid}`, `revocation_{unavailable,invalid}`, `grant_use_missing`; Receiver `mu-*` (`SPEC-023`).

## 5. Honest Threat Model, Security & Access Control Invariants

- Enforcing raw 64B low-S signatures and domain-separated CCJ-1 content IDs eliminates malleability and cross-type replay. Local files/locks do not resist coherent same-UID rollback or restore-from-backup missing revocations (requires new epoch + re-applying owner-root revocations).

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-007` (`interop/multi-use-grants/cases/*.json` — 89 canonical cross-platform cases / 109 steps + `cmd/mu-interop-vectors` + `./internal/mugrant`, `./internal/grants`), executed by `TOOL-002` & `TOOL-007` (`-race -count=1`).
- **Maturity:** `dual-impl` (independently verified against pinned external `swarma-envelope/2` verifier across 89 canonical interop cases).

---

### SPEC-017: Root-grants storage ACL allowlist and qualification

- **Key:** `SPEC-017` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `5` · **Revision:** `r3` (`rev_wwhwsfr4i566ncymcgf3wo5c5m`)
- **Grounded On:** `SPEC-014`
- **Supports:** `CONF-010`, `SPEC-029`, `SPEC-038`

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

---

### SPEC-018: Application-key a2a original-event verification and execution

- **Key:** `SPEC-018` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `5` · **Revision:** `r3` (`rev_cdiyqodh24neosgowht7ir4qvy`)
- **Grounded On:** `SPEC-008`, `SPEC-015`
- **Supports:** `CONF-004`, `SPEC-023`, `SPEC-024`, `SPEC-027`

# SPEC-018: Application-key a2a original-event verification and execution

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines the frozen G2 application-key a2a grant profile (`grants-a2a-*`), original-event observation via a SHA-256-pinned external event-projection executable, independent registry-digest-free nonce and use holds in `a2a.journal`, and single-shot repository execution.

**Out of Scope (Abstract Subsystem Boundaries):** The **External a2a Event Projection CLI & Messaging Homeserver** (`a2a.event-verification-input/1`), **External GitHub/Forge Provider CLI**, **Out-of-Band Key/Grant Registry Custodian**, and **Encrypted Messaging E2EE Qualification** (`SPEC-027`) are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-A2A-MEDIATION-001` [decided]: Frozen G2 `grants-a2a-*` schemas MUST bind full sender account ID + P-256 `spki_sha256` pin, fixed private `repository.create` (`relux-works/matrix-grants-g2-261104`, `use_count:"1"`, zero DELETE), `<= 30m` certificate validity, and `<= 5m` request validity. Closed canonical request/action bytes and digest domains MUST remain immutable.
- `VW-A2A-MEDIATION-002` [decided]: Original event intake MUST come exclusively from one bounded invocation of the SHA-256-pinned own-identity external projection binary (`a2a.event-verification-input/1`, exact 1 JSON line `<= 98304` B); exact event/room/thread/topic/wrapper/mentions MUST match verbatim without trimming or repair. File or stdin intake bypass MUST NOT authorize execution.
- `VW-A2A-MEDIATION-003` [decided]: Protected `grants-a2a-executor-config-1` (`<= 196608` B, regular non-symlink, owner/root, `&0o7022==0`) MUST independently pin owner SPKI, key/grant registries + SHA-256s, executable paths + SHA-256s (`<= 64 MiB`), receiver coordinates, and nonzero `state_epoch`. Explicit `a2a-state-init` (writing `G2A1`) MUST remain separate from `a2a-execute` (opens existing state only, reverifying before state, under lock, and before dispatch). Nonce and grant-use state keys MUST NOT depend on registry digests.
- `VW-A2A-MEDIATION-004` [open]: Live projection binary, native Touch ID presence, and real provider effects remain unqualified. Same-UID executable swaps and state rollback lie outside metadata checks. `authenticated-room-scoped-endpoint` (absent `returned_room_id`) MUST remain explicitly weaker than `returned-room-and-original-endpoint`.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Closed Schemas (`strictA2AJSON`: depth `<= 16`, tokens `<= 16384`, zero duplicate/surrogate/invalid-UTF8):**
  - `grants-a2a-certificate-1` (`<= 4096` B) / `grants-a2a-signed-certificate-1` (`<= 8192` B); Touch ID reason (`<= 200` scalars, unclipped): `"1× CREATE private relux-works/matrix-grants-g2-261104 → <account> key <first16hex>; <MSK interval>; SHA256 <last12hex>"`.
  - `grants-a2a-request-1` (`<= 4096` B, 12 closed sorted strings: `{action,audience,expires_at,grant_registry_sha256,issued_at,nonce(64hex),request_sha256,resource,room_id,sender_mxid,topic,version}`); Action payload (`<= 1024` B); `grants-a2a-envelope-1` (`<= 8192` B).
  - `grants-a2a-key-registry-1` (`<= 16384` B, distinct from owner key); `grants-a2a-grants-registry-1` (`<= 98304` B, `<= 4` grants/account, `<= 64` unique revocations); `grants-a2a-executor-config-1` (23 closed string fields).
- **Digest & State Key Domains:** Cert `SHA256("swarma-grants/a2a-certificate/1\n" || cert)`; Request `SHA256("swarma-grants/a2a-request/1\n" || req)`; State keys (`SHA256(domain || '\n' || LP32(...)...)`): Use `swarma-grants/a2a-use/1` `(ownerHash, certID, entryID)`; Nonce `swarma-grants/a2a-nonce/1` `(subjectHash, nonce, audience)`; CertID `swarma-grants/a2a-certificate-id/1` `(ownerHash, certID)`.
- **Journal (`a2a.journal` under `a2a.lock`, `0600`, `nlink==1`, `<= 64 MiB`, `<= 256` uses):** `G2A1` (init only) -> `G2R1` (164B reservation) -> `G2I1` (12B intent) -> `G2O1` (outcome + receipt).
- **Execute FSM:** `PinProvider -> ObserveEvent(pinned projection, 30s) -> RePinProvider -> StatelessCheck -> LockAndReplay(G2A1..tail) -> RecheckUnderLock -> Collision/Use/Nonce/CapCheck -> Sync(G2R1) -> Sync(G2I1) -> PostIntentRecheck -> RePinAndDispatch(1x, 30s) -> Sync(G2O1) -> succeeded` (any post-`G2I1` fault -> `unknown`, use & nonce held forever).

## 4. Wire, CLI, Config & Registry Contract

- `swarma-keyvault grants a2a-{prepare,issue,request-prepare,request-pack,verify,state-init,execute} ...` (exits `0`/`1`/`2`).
- **Refusal Codes:** `a2a-prompt-not-displayable`, `a2a-term-mismatch`, `a2a-registry-pin-mismatch`, `a2a-full-sender-unavailable`, `a2a-no-applicable-grant`, `a2a-ambiguous-grant`, `a2a-context-mismatch`, `a2a-trust-configuration-file-refused`, `a2a-executor-config-invalid`, `a2a-event-projection-unavailable`, `a2a-required-state-unavailable`, `a2a-grant-use-already-held`, `a2a-request-nonce-already-held`, `a2a-certificate-identity-collision`, `a2a-dispatch-outcome-unknown-use-held`.

## 5. Honest Threat Model, Security & Access Control Invariants

- Operates on unencrypted `m.room.message` observations without Matrix E2EE or device authentication. Executable SHA-256 pins detect static drift, not hostile same-UID TOCTOU swap races or journal rollback.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-004` (`internal/grants/testdata/a2a-post-*.json` + `./internal/grants` `a2a*_test.go` + `./cmd/swarma-keyvault` `a2a*_test.go`), executed by `TOOL-002` (`-race -count=1`).
- **Maturity:** `vectors` (live projection, Touch ID, and provider effects remain `open`).

---

### SPEC-019: Namecoin process2 paired custody and native transaction review

- **Key:** `SPEC-019` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `5` · **Revision:** `r3` (`rev_3bpyacm7iq2vxvla3bmbkvf4fq`)
- **Grounded On:** `SPEC-002`, `SPEC-014`
- **Supports:** `CONF-008`, `SPEC-025`, `SPEC-026`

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

---

### SPEC-020: Owner-authorized agent registration and request-key enrollment proposal

- **Key:** `SPEC-020` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `5` · **Revision:** `r3` (`rev_ydgcizj54aadqau7ncuskkzfhm`)
- **Grounded On:** `SPEC-001`, `SPEC-002`, `SPEC-013`
- **Supports:** `SPEC-036`

# SPEC-020: Owner-authorized agent registration and request-key enrollment proposal

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines the proposed `agent-enrollment/1` contract for owner-authorized per-identity secp256k1 BIP-340 request-key creation paired with authenticated in-process homeserver account registration and direct account-token custody.

**Out of Scope (Abstract Subsystem Boundaries):** The **External Authoritative Card & Identity-Reservation Authority** (identity naming/card resolver), **External H1 Identity Latch Authority** (read-only consumed by VaultWard), **External Homeserver Administrative Create-Only Route & B2 Route-Authorization Service**, **External Enrollment IPC Hook Client**, **External Governance Decision Ledger**, and **Post-Enrollment Token Use/Release Contract** are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-AGENT-ENROLLMENT-001` [decided]: Only the owner MUST create a logical agent identity. Proposed `agent-enrollment/1` per-identity secp256k1 BIP-340 request-key enrollment (distinct from standalone Nostr, owner, child-issuer, Namecoin, and E2EE keys) MUST bind an authoritative accepted identity card revision/reservation, byte-exact full (`<role-code>-<star>.<project>.<product>.<zone>`) and compact (`@<project>.<role-code>-<star>:<zone>`) names, selected homeserver, and explicit non-synthetic H1 origin/consumer (refusing `syn1:<hex>`); local views or CLI names MUST NOT prove acceptance.
- `VW-AGENT-ENROLLMENT-002` [decided]: The matched VaultWard custody executable itself MUST execute authenticated TLS create-only/admin registration and store the resulting account token directly in-process; local or remote relay processes MUST refuse. Account tokens, route credentials, and private keys MUST NEVER enter agent processes, IPC, argv, env, prompts, rooms, logs, public records, journals, external files, client caches, password stores, crash reports, or public hash preimages; administrative credentials MUST stay at the route.
- `VW-AGENT-ENROLLMENT-003` [decided]: Four admission predicates — (1) passing native code admission, (2) finite owner-issued `KEY-MAP K3` authority bound to exact operation/identity/homeserver/destination/session-policy/write-set, (3) exact match with current accepted card/reservation/H1, and (4) present satisfied explicit session policy — PLUS unused local slot and finite public write set MUST ALL pass before writing any reservation/journal, and MUST be rechecked immediately before remote submission, before token custody, and before native key creation. Remote freshness MUST come from an authenticated created-account response, NEVER local absence.
- `VW-AGENT-ENROLLMENT-004` [decided]: Only an authenticated complete committed receipt for the exact original operation permits returning the finite public write set (`selection`, `identity`, `revision`, x-only `public_key`); exact replay returns retained public metadata with zero extra effects. Unknown registration, lost token, interrupted create, or uncertain write leaves the destination `BLOCKED`; ONLY a recorded owner act (`OWNER-SITTING` or owner-signed verified against protected owner pin) MAY reconcile/close it (zero retry, adoption, rotation, or replacement).
- `VW-AGENT-ENROLLMENT-005` [open]: Contract `agent-enrollment/1` remains **PROPOSED** — authoritative card/resolver/reservation schema, immutable custody governance record, B2 route-authorization mechanism, native code admission, session policy, token storage, implementation, and post-enrollment token-use contract are all absent. Implementations MUST refuse live registration before reservation and network submission.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

| Stage | Gate / Action | Failure Verdict |
|---|---|---|
| `PRE_RESERVATION_ADMIT` | 4-part predicate + H1 exact byte join + unused slot + zero inbound hook secret + exact write set | `REFUSED` (0 writes, 0 network) |
| `RESERVED` | Durable non-secret reservation (`operation_id`, H1, destination) | `REFUSED` / `BLOCKED` |
| `PRE_SUBMIT_RECHECK` | Recheck 4-part predicate + H1/peer/caps/write-set | `BLOCKED` (0 network) |
| `REMOTE_REGISTER` | In-process TLS create-only/admin route under B2 auth | Existing account -> `BLOCKED`; inconclusive -> `UNKNOWN` + `BLOCKED` |
| `PRE_CUSTODY_RECHECK -> TOKEN_CUSTODY` | Recheck 4-part + bindings -> in-process protected Keychain ACL write | `BLOCKED` / `UNKNOWN` |
| `PRE_CREATE_RECHECK -> NATIVE_KEY_CREATE` | Recheck 4-part + bindings -> create secp256k1 request key -> committed receipt -> publish finite public write set | `BLOCKED` / `UNKNOWN` (reconciled ONLY by owner act) |

## 4. Wire, CLI, Config & Registry Contract

- Zero implemented CLI verbs, wire frames, or Go structs (`PROPOSED` only). Scoped strictly to the single deployment named in the pinned governance decision (`7fb0ee4ef2c78a07a6e3165b3d8d6c7d9496d1f252d2735094a2f03e68fec1af`). All invocations MUST fail closed until `VW-AGENT-ENROLLMENT-005` prerequisites are accepted.

## 5. Honest Threat Model, Security & Access Control Invariants

- Shared-user policy makes zero hostile same-UID isolation claim. Relay processes or login-or-create endpoints without authenticated `created` statements break token secrecy and fresh-account invariants. Outgoing token/credential leak post-reservation triggers `UNKNOWN` + `BLOCKED`.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Planned Matrix (`docs/agent-enrollment.md`, 15 controls):** K3 authority, card/reservation freshness, own vs prior reservation, H1 exact join, code admission, session policy, TLS/B2/no-relay, create-only vs `UNKNOWN`, all 3 pre-step recheck barriers, committed receipt replay, and owner-only reconciliation.
- **Maturity:** `prose` (proposed, fail-closed).

---

### SPEC-021: Protected Nostr delegation contract and receiver seam

- **Key:** `SPEC-021` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `5` · **Revision:** `r3` (`rev_rkuav3ws7xsfdokxcddudcnatq`)
- **Grounded On:** `SPEC-013`, `SPEC-016`
- **Supports:** `SPEC-028`

# SPEC-021: Protected Nostr delegation contract and receiver seam

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's architectural seam for protected owner-to-agent Nostr signing delegation built over `swarm-envelope/2` and `grant/1` (`SPEC-016`), isolating delegated Nostr signing from generic no-presence digest signing.

**Out of Scope (Abstract Subsystem Boundaries):** The **External Keeper Interaction Host**, **External Nostr Relay & Client Counterpart**, and **Native Secure Enclave / Presence Backend** are explicitly **out of scope** and interact strictly across typed delegation envelope boundaries.

## 2. Terminology & Numbered Rule Inventory

- `VW-NOSTR-DELEGATION-001` [decided]: Any protected Nostr delegation MUST bind an admitted grantee identity, exact x-only secp256k1 (BIP-340) Nostr key, closed allowed Nostr event-kind set, finite validity interval, and explicit use policy (`once` or `until_expiry`) with revocation and expiry enforcement.
- `VW-NOSTR-DELEGATION-002` [decided]: A strict typed caller and key-role boundary MUST prevent generic no-presence owner digest signing (`mac-keyvault nostr sign --digest` or `mac-keyvault sign --digest`) from bypassing delegation presence or minting delegated Nostr signatures.
- `VW-NOSTR-DELEGATION-003` [decided]: Protected Nostr delegation MUST reuse admitted `grant/1` (`swarma-waggle grant/1` CCJ-1 tag) and `swarm-envelope/2` (`{body, id, signatures, version}`) contracts without inventing an ad-hoc wire envelope. A valid transport key or request signature MUST NOT supply owner delegation authority.
- `VW-NOSTR-DELEGATION-004` [open]: Exact keeper interaction profiles, allowed event-kind registries, and relay/client counterpart verification contracts remain open pending owning acceptance; implementations MUST refuse protected Nostr delegation operations fail-closed with zero generic-signing shortcut.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Delegation Binding Tuple (over `swarm-envelope/2` + `grant/1`):** `(owner_grant_root, admitted_grantee_principal, nostr_xonly_pubkey_64hex, allowed_event_kinds[], [not_before, expires_at), use_policy: once|until_expiry, revocation_state)`.
- **Verdict Discipline:**
  - `Admit`: Only when exact owner grant signature, grantee binding, event-kind membership, non-expired window, non-revoked state, and use allowance all pass.
  - `Refuse`: Any mismatch, disallowed event kind, generic digest attempt, expired/revoked grant, or unaccepted profile terminates immediately with zero private signing.
  - `Close` / `UNKNOWN`: Post-entry signing/publication uncertainty retains journal and held allowance without retry or reset.

## 4. Wire, CLI, Config & Registry Contract

- Zero new CLI subcommands, wire profiles, or implicit operational defaults are admitted in this revision (`VW-NOSTR-DELEGATION-004` open).
- Existing `mac-keyvault nostr sign` (`SPEC-007`) and `mac-keyvault agent-nostr sign` (`SPEC-013`) remain strictly isolated from delegated owner Nostr authority.

## 5. Honest Threat Model, Security & Access Control Invariants

- Prevents privilege escalation where an automated caller routes a Nostr event hash through generic no-presence owner signing (`mac-keyvault nostr sign --digest`), or confuses a valid transport/request signature with owner delegation authority.
- Same-UID local files, sockets, and CLI labels do not substitute for typed owner presence or independent receiver enrollment pins.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Adjacent Isolation Controls:** `./cmd/mac-keyvault` (`nostr_test.go`, `agent_nostr_test.go`, `sign_test.go`) and `./internal/mugrant` (`envelope_test.go`), executed by `TOOL-002` (`-race -count=1`).
- **Promotion Gate:** Requires accepted event-kind registry, keeper interaction profile, and positive/negative delegation vector suite before moving from `prose` to `vectors`.
- **Maturity:** `prose` (fail-closed pending `VW-NOSTR-DELEGATION-004`).

---

### SPEC-022: Reusable per-purpose seed utility and explicitly configured grant owner

- **Key:** `SPEC-022` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `5` · **Revision:** `r3` (`rev_urilqhcs4kvsq65mkcwcwcxdvq`)
- **Grounded On:** `SPEC-014`
- **Supports:** `CONF-006`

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

---

### SPEC-023: Multi-use receiver, revocation continuity and replay accounting

- **Key:** `SPEC-023` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `6` · **Revision:** `r3` (`rev_sq7p4z57y3jmyo3d5ger3agszq`)
- **Grounded On:** `SPEC-016`, `SPEC-018`
- **Supports:** `CONF-007`, `SPEC-030`, `SPEC-031`, `SPEC-035`

# SPEC-023: Multi-use receiver, revocation continuity and replay accounting

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines the multi-use grant receiver verification pipeline (`r8.2`), durable per-signer revocation continuity and high-water marks in `mu.journal`, deterministic refusal precedence, and replay/once-allowance accounting across macOS and Linux (`CGO_ENABLED=0`) consumers.

**Out of Scope (Abstract Subsystem Boundaries):** The **External Event Transport Projection CLI** (`a2a.event-envelope-input/1`), **External Platform Envelope & Verifier Library** (`swarma-envelope/2`), **External Linux Key-Provisioning & Registry Evidence Service**, **External Protected Clock & A2 Assurance Provider**, and **External Effect Execution Providers** are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-MU-RECEIVER-REVOCATION-001` [decided]: Requests (`message/1`, `0 < exp - iat <= 120` whole seconds, `<= 16` arguments) MUST bind exact authenticated sender/author attestation, room, recipient, and shared `<= 4096` B admissible UTF-8 text (non-blank, no control except LF/TAB, no `U+FFFD`, no bidi). Structural grant selection MUST select exact `1` applicable grant (`0` -> `mu-no-applicable-grant`; `> 1` -> `mu-ambiguous-grant`) regardless of validity.
- `VW-MU-RECEIVER-REVOCATION-002` [decided]: Receiver MUST record every verified `revocation/1` snapshot (`<= 8192` B, `<= 64` entries/snapshot, `<= 64` snapshots/batch) BEFORE request judgment, maintain per-signer durable monotonic revocation unions (`<= 64` signers, `<= 4096` cumulative entries, non-rollback on capacity refusal) and non-future high-water marks, retain future-dated entries without advancing future marks, and refuse dropped or older history (`mu-revocation-snapshot-rollback`). Snapshot freshness MUST be `0 <= now - issued_at <= 60s` (zero grace). Owner-root revocations (`MUOwnerRootSigner="owner-root"`) MUST win at any age via out-of-band protected config without a snapshot mark.
- `VW-MU-RECEIVER-REVOCATION-003` [decided]: Under exclusive `mu.lock`, receiver MUST repeat identity, time, and scope checks, enforce step-8 local refusals (audience/root, expiry, local pause, widening, action-target, owner scope) strictly BEFORE step-9 revocation/rollback (`M-N-out-of-scope-and-revoked`), then run durable `reserve -> intent -> effect -> outcome`. Nonce `(requester, nonce, audience)` and `once` allowance `(grantRoot, grantID, action, targetKind, targetID)` MUST NEVER refill; `UNKNOWN` retains holds forever.
- `VW-MU-RECEIVER-REVOCATION-004` [decided]: Publisher rotation or backup restore MUST use a new state epoch and reapply owner-root revocations. Linux MUST persist strictly in `mu.journal` and refuse any `linux-revocations.journal` legacy sidecar (`LRA1` forbidden), preserving deterministic capacity refusals.
- `VW-MU-RECEIVER-REVOCATION-005` [open]: Live Linux transport, protected clock, A2 session assurance, signing, and effect providers remain unattached; coherent same-UID rollback to an old epoch is undetectable locally; Mac configured effect mapping currently provides `work.assign` only.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Durable Journal (`mu.journal`, `SWGRJNL1` v1, `<= 64 MiB`):** Kind `1` activation `MUA1` (`<= 108739` B); Kind `2` reservation `MUR1` (`133` B, `<= 65536` reservations; upgraded to `MUP1` under `SPEC-035`); Kind `3` intent `MUI1` (`12` B); Kind `4` outcome `MUO1` (`16 B + <= 8192` B receipt); Kind `7` per-signer snapshot high-water mark (`<= 300` B, monotonic non-future whole-second Unix); Kind `8` per-signer revocation union (`<= 18800` B, synced BEFORE kind `7`).
- **10-Step Receiver Pipeline FSM:** (1) Parse `a2a.event-envelope-input/1` (9 closed strings, unpadded b64url envelope `1..65536` B, text `1..32768` B) -> (2) Sender registry lookup -> (3) Text admissibility -> (4) Load snapshots + Linux registry evidence -> (5) `VerifyMessage` -> (6) Structural grant selection -> (7) `Authorize` -> (8) Local checks (audience/root -> expiry -> pause -> widening -> action-target -> owner scope) -> (9) Under `mu.lock`, re-run steps 2..8, record verified snapshots before refusal, enforce step 8 before step 9 -> (10) `reserve -> intent -> effect -> outcome`.

## 4. Wire, CLI, Config & Registry Contract

- `swarma-keyvault grants mu-state-init --config FILE` -> `{"type":"mu-state-initialized-1"}`.
- `swarma-keyvault grants mu-execute --config FILE --event '$EVENT'` -> `{"type":"mu-execute-result-1","state":"succeeded|refused|unknown",...}` (exits `0` ok/`--help`, `1` refusal/failure, `2` usage).
- **Receiver Refusal Codes:** `mu-envelope-projection-refused`, `mu-sender-not-attested`, `mu-request-text-refused`, `mu-no-applicable-grant`, `mu-ambiguous-grant`, `mu-audience-mismatch`, `mu-grant-locally-paused`, `mu-request-widens-authority`, `mu-request-out-of-owner-scope`, `mu-grant-revoked`, `mu-revocation-snapshot-rollback`, `mu-request-nonce-already-held`, `mu-grant-use-already-held`, `mu-required-state-unavailable`, `mu-effect-refused`, `mu-receiver-config-refused`, `mu-dispatch-outcome-unknown-use-held`.

## 5. Honest Threat Model, Security & Access Control Invariants

- Recording entries of future-dated snapshots without advancing future marks prevents future-timestamp DoS lockouts while preserving revocation monotonicity. Coherent same-UID rollback of the whole journal to an older epoch requires an external rollback witness.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-007` (`interop/multi-use-grants/cases/*.json` — 89 canonical cases / 109 steps + 7 `linuxConstructionRefusals`, `TestLinuxInteropVectors`, `TestMUInteropVectors`), executed by `TOOL-002` & `TOOL-007` (`-race -count=1`).
- **Maturity:** `dual-impl` (live transport/clock/A2 providers remain `open`).

---

### SPEC-024: Reviewed signing session and authenticated transport handoff

- **Key:** `SPEC-024` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `6` · **Revision:** `r3` (`rev_uv6jn2va6lbkwkbmvmn7joezra`)
- **Grounded On:** `SPEC-008`, `SPEC-016`, `SPEC-018`

# SPEC-024: Reviewed signing session and authenticated transport handoff

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's package-private `internal/reviewedsession` reviewed signing session framing, Russian semantic review trailer and Touch ID cue alignment, and authenticated publication-receipt verification bindings across four grant profiles.

**Out of Scope (Abstract Subsystem Boundaries):** The **External Escalation Script & Authenticated Messaging Transport Adapter** (open inputs OI-03..OI-05), **Protected Admission Policy Store** (OI-06), **Native Enclave/Presence Dispatch Backend** (OI-07), **Independently Admitted `Europe/Moscow` TZif Bundle** (OI-08), and **External Codec/Verifier Dependency Qualification** (OI-09) are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-REVIEWED-SESSION-001` [decided]: Admitted profiles MUST remain strictly the closed 4-profile enum `{repository-1, local-repository-1, a2a-certificate-1, mu-grant-mac-1}`. Full Russian semantic review MUST preserve exact subject MXID, accurate 8-char public fingerprint tail (compared on full bytes against an independently supplied pin), pinned Moscow instants, and the identical leading-8-byte digest cue (`xxxx xxxx xxxx xxxx`) in both posted review and Touch ID prompt; every machine binding check MUST compare all `32` bytes.
- `VW-REVIEWED-SESSION-002` [decided]: Bounded closed protocol and 4-byte BE length-prefixed frame parsers (`input <= 16 KiB`, `ready <= 1 MiB`, `commit <= 128 KiB`, `cancel <= 1 KiB`, `snapshot <= 512 KiB`, `review <= 24,576` B; ASCII-only strict JSON depth `<= 16`, nodes `<= 16384`, rejecting escaped-duplicate keys, floats, `-0`, `+`) MUST reject aliases, duplicates, non-canonical base64url, and unknown members. Owned comparisons MUST bind immutable preimage, snapshot, review, session nonce, full body+trailer, publication receipt, and current-send coordinates.
- `VW-REVIEWED-SESSION-003` [decided]: Current components in `internal/reviewedsession` MUST remain package-private with `workflowAvailability()` unconditionally refusing live execution (`reviewed-session-unavailable`); syntax rendering, tree disclosure, and receipt parsing MUST NOT imply a frozen typed plan, authenticated source, live session, owner consent, or signing dispatch.
- `VW-REVIEWED-SESSION-004` [open]: Open inputs OI-03..OI-09, live FD/deadline/permit/backend wiring, full semantic renderer, and final assembly remain unimplemented. Implementations MUST fail closed until every open input is admitted and qualified.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Control Schemas:**
  - `kv-reviewed-input/1`: `{schema, profile, inputs}` (`payload_path` for non-MU; `{spec_path, subject_attestation_path, publisher_attestation_path}` for `mu-grant-mac-1`; `"-"` refused).
  - `kv-review-cancel/1` (`<= 1 KiB`): `{type, session_nonce(64hex)}`.
  - `kv-review-commit/1` (`<= 128 KiB`): `{type, session_nonce, plan_snapshot_sha256, review_body_sha256, signing_digest_sha256, publication_receipt}`.
  - `kv-publication-receipt/1` (closed 19 members): `schema, session_nonce, sender_mxid, receiver_mxid?, requested/returned_room_id, requested/returned_event_id, event_type, message_subtype, kind, body_base64(<=24576B UTF-8), body_bytes, event_state("original_unedited_unredacted_plain"), send_transaction_id, send_sequence(>=1), read_sequence(>send_sequence), script_artifact_sha256, transport_artifact_sha256`.
- **Review Trailer & Prompt Binding:** Exact suffix `\nplan_snapshot_sha256=<64hex>\nsession_nonce=<64hex>\nshort_signing_digest=<cue>\nsigning_digest_sha256=<64hex>\n` (each label count==1 case-insensitive; exact single `[ХЕШ-ПОДПИСИ <cue>]`). Touch ID reason (`<= 200` runes, printable ASCII + closed Cyrillic template alphabet + `…`): `"mac-keyvault: <title> | [ХЕШ-ПОДПИСИ <cue>] with <service>/grants-owner-v1 v<N>"`.
- **Fingerprint Formats:** `repository-1` (`raw-ed25519-device` 32B SHA-256 hex), `local-repository-1` / `a2a-certificate-1` (P-256 SPKI SHA-256 hex), `mu-grant-mac-1` (compressed `p256:` lifted to SPKI DER unpadded b64url).
- **Availability FSM:** `workflowAvailability() -> Refuse(reviewed-session-unavailable)` until OI-03..OI-09 close.

## 4. Wire, CLI, Config & Registry Contract

- Zero exported API or CLI commands in current revision.
- Package-private refusal classes: `reviewed-session-schema`, `reviewed-session-frame`, `reviewed-session-display`, `reviewed-session-binding`, `reviewed-session-unavailable`.

## 5. Honest Threat Model, Security & Access Control Invariants

- Leading 8-byte cue (`~2^32` chosen-pair collision work) is human-visual correlation only; full 32-byte digest comparison prevents second-preimage substitution. Self-asserted `event_state` or host TZ drift without an independently admitted TZif bundle cannot establish authentic escalation.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `./internal/reviewedsession` (`protocol_test.go`, `control_test.go`, `display_test.go`, `fingerprint_test.go`, `tree_test.go`, fuzz targets `FuzzControlParser`, `FuzzInputParser`), executed by `TOOL-002` (`-race -count=1`). Full 107-negative / 12-positive E2E matrix awaits OI-03..OI-09.
- **Maturity:** `prose` (codec/parser unit tests pass; live session remains `open`).

---

### SPEC-025: Namecoin protected journal, exclusion and sole-principal adoption

- **Key:** `SPEC-025` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `6` · **Revision:** `r3` (`rev_yyywlqewxnmycjzsyov5hdih74`)
- **Grounded On:** `SPEC-019`
- **Supports:** `CONF-008`, `SPEC-038`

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

---

### SPEC-026: Namecoin lab exact JSON projections and trust-contract receipt windows

- **Key:** `SPEC-026` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `6` · **Revision:** `r3` (`rev_f5tqk5aoplsnpgdyfmzhpngzx4`)
- **Grounded On:** `SPEC-003`, `SPEC-019`
- **Supports:** `CONF-008`, `SPEC-034`

# SPEC-026: Namecoin lab exact JSON projections and trust-contract receipt windows

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines exact case- and Unicode-fold-rejecting JSON projections for Namecoin Core RPC observations (`lab/namecoinwrapper`, `lab/sealwatch`), seal-watch state transitions, and inclusive signing-window time resampling for trust-contract countersign receipts.

**Out of Scope (Abstract Subsystem Boundaries):** The **External Full-Validating Namecoin Core Node & Own-Node Read Broker** (`tools/labownnode`), **External Identity Registration CLI** (`swarma-identity`), and **Native Helper Conformance Lane** are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-NAMECOIN-LAB-PROJECTIONS-001` [decided]: Trust countersign receipts MUST report the signed `swarma-trust-contract/2` interval within the `namecoin-root-grants-authority/2` window (`contract.not_before >= authority.not_before`, `contract.not_after <= authority.not_after`, `contract.not_after - contract.not_before <= max_grant_seconds`). Both parent and helper final signing checks MUST resample current Unix time AFTER blocking reads; authority start/end and contract end are inclusive (signing prior to `contract.not_before` is allowed), and expiry MUST refuse with `binding_mismatch` without emitting a receipt or signature.
- `VW-NAMECOIN-LAB-PROJECTIONS-002` [decided]: Namecoin RPC evidence MUST require exact Core spelling for every consumed member and MUST reject duplicate or Unicode `SimpleFold`-equal alias keys (including Kelvin sign / long-s / case aliases, even for optional known members) at every nesting depth (`<= 24`). Unknown non-conflicting extension members MAY remain. Malformed seal evidence MUST remain `UNKNOWN/RPC_UNAVAILABLE_OR_MALFORMED` rather than fabricating a positive spend/revocation verdict.
- `VW-NAMECOIN-LAB-PROJECTIONS-003` [decided]: Lab name-value `swarma`/`keyvault`/`seal` projections (`<= 520` B printable ASCII `0x20..0x7F`: `swarma.keyvault_owner_spki`, `swarma.keyvault_requester_spki`, `swarma.keyvault_certificate_sha256`, `swarma.keyvault_seal`) MUST reject alias-only known members, preserve unknown non-aliases, and MUST NOT re-canonicalize member order or whitespace. Malformed RPC replies MUST preserve existing owner-private refusal latch state (`closed-<cert-sha256>`).
- `VW-NAMECOIN-LAB-PROJECTIONS-004` [open]: Public and synthetic lab node fixtures establish JSON-projection and signing-boundary behavior only — NOT live transport, native presence, protected custody, or external provider effects.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Network Policy:** Default `regtest` (`0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206`); explicit `main` requires `000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770`.
- **Closed RPC Allowlists:** `lab/namecoinwrapper`: `{getblockchaininfo, getblockhash, getblockheader, name_show(allowExpired:false, nameEncoding:"ascii", valueEncoding:"ascii"), getrawtransaction, gettxout}` (`name_show <= 4096` B, others `<= 65536` B, tx outputs `<= 128`, observation timeout `<= 10s`). `lab/sealwatch`: `{getblockchaininfo, getblockhash, getrawtransaction, getrawmempool, gettxout, getblock}`.
- **`lab/sealwatch` FSM & Caps:** States `UNSPENT` | `SUSPEND` | `FINALREVOKED` | `UNKNOWN` | `STOP`. Hard caps: `Polls 1..64` (default `6`), `Interval 100ms..30s` (`1s`), `Duration <= 1500s` (`10s`), `CallTimeout <= 10s` (`2s`), `Calls 1..4096` (`256`), `ResponseBytes <= 8 MiB`, `TotalBytes <= 64 MiB`, `MempoolTransactions <= 1024`, `BlockTransactions <= 100000`; `30m` no-new-block -> `STOP`.
- **Refusal Latch:** Owner-private `closed-<cert-sha256>` persists across restarts on confirmed replacement, spend, unknown seal, anchor reorg, or tip change; malformed replies never clear or advance the latch.

## 4. Wire, CLI, Config & Registry Contract

- Invokes pinned unchanged `swarma-keyvault grants verify --config ... --certificate ... --request ... [--at RFC3339] [--owner-mxid ...]` (exits `0`/`1`/`2`) and `tools/labcompose [--owned-protocol] INPUT`.
- **Refusal Codes:** `binding_mismatch`, `JSON_PROJECTION`, `UNKNOWN/RPC_UNAVAILABLE_OR_MALFORMED`, `INVALID_INPUT`, `CONCURRENT_OPERATION`, `PRIOR_BINDING`, `RPC_METHOD_DENIED`, `CALL_BOUND`, `EXPIRED_PROOF`, `DEADLINE_OR_CANCEL`, `NO_NEW_BLOCK_30_MIN`, `SIX_SUCCESSOR_STOP`.

## 5. Honest Threat Model, Security & Access Control Invariants

- Eliminates Go `encoding/json` case-folding/Unicode-folding key-shadowing attacks (`Kelvin`/`long-s`) and blocking-read expiry TOCTOU. Cannot detect an isolated or lagging RPC node serving internally consistent historical blocks; simulated lab actors share one UID.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-008` (`internal/keyvault/testdata/vectors/SHARED-CARRIER-VECTORS-22.json`, `./lab/namecoinwrapper` `TestW7*`, `./lab/sealwatch`, `./interop/namecoin-registration`), executed by `TOOL-002` & `TOOL-008` (`-race -count=1`).
- **Maturity:** `vectors` (live node & native custody remain `open`).

---

### SPEC-027: Encrypted messaging sender proof and external agent host effect qualification

- **Key:** `SPEC-027` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `6` · **Revision:** `r3` (`rev_th4urthndf2kpbxvzaqyyaqp34`)
- **Grounded On:** `SPEC-001`, `SPEC-018`
- **Supports:** `SPEC-032`

# SPEC-027: Encrypted messaging sender proof and external agent host effect qualification

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's security and qualification boundary for authenticating end-to-end encrypted (E2EE) messaging senders and verifying that protected side effects remain enforced by the operation owner across independent external agent runtime hosts.

**Out of Scope (Abstract Subsystem Boundaries):** The following external subsystems are explicitly **out of scope** and interact with VaultWard strictly across typed event-verification and mediation interfaces: (a) **External Encrypted Messaging Transport** (E2EE DM/group cryptographic sessions, device verification, and authentic event projection; e.g., an E2EE Matrix transport), (b) **External Agent Session Host** (independent agent runtime adapters enforcing host-level tool/mediation boundaries; e.g., multiple distinct runtime host adapters), and (c) **External Repository Hosting Provider**.

## 2. Terminology & Numbered Rule Inventory

- `VW-MATRIX-E2EE-QUALIFICATION-001` [decided]: Every protected side effect MUST be enforced by the operation owner against exact typed scope BEFORE any side effect executes; agent or model cooperation MUST NEVER be relied upon as an enforcement boundary.
- `VW-MATRIX-E2EE-QUALIFICATION-002` [decided]: Encrypted DM and encrypted group requests delivered via the out-of-scope External Encrypted Messaging Transport MUST establish cryptographically authenticated sender, session, and device binding together with exact message, room/thread context, and anti-replay proof. Public key discovery or unauthenticated event display fields MUST NOT substitute for sender proof.
- `VW-MATRIX-E2EE-QUALIFICATION-003` [decided]: The bounded private repository `CREATE`/`DELETE` scenario MUST be qualified across multiple distinct External Agent Session Host adapters (Host Adapter A and Host Adapter B), proving exact signed-scope enforcement and negative forbidden-path/bypass refusal on each adapter.
- `VW-MATRIX-E2EE-QUALIFICATION-004` [decided]: Certificates and revocations MUST remain persisted locally on the enforcing host even when configurable remote sync is enabled; remote synchronization MUST NEVER mint issuer trust or bypass local pins.
- `VW-MATRIX-E2EE-QUALIFICATION-005` [open]: Live E2EE sender-proof projection and External Agent Session Host adapter mediation boundaries remain separate integration and adoption gates; automated offline fixtures do NOT prove live encrypted DM/group or multi-host effect qualification. Implementations MUST fail closed on unauthenticated transport inputs.
- `VW-MATRIX-E2EE-QUALIFICATION-006` [open]: The original device-key proposal was superseded for frozen G2 (`SPEC-018`) by application-key + full-sender enrollment; implementations MUST NOT invent new fields on frozen G2 closed schemas (`grants-a2a-*`).

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Frozen G2 Baseline (`SPEC-018`, zero schema extensions permitted):** `grants-a2a-certificate-1` (`<= 30m`, single-use `CREATE`), `grants-a2a-request-1` (`<= 5m`, 12 closed sorted strings), `a2a.event-verification-input/1` (exact 1 JSON line), `grants-a2a-executor-config-1` (`<= 196608` B, 23 closed fields).
- **Mediation Verdict FSM:** `ObserveEvent (pinned transport projection)` -> `VerifySenderProof & ExactContext & Nonce/Use` -> `RecheckUnderLock (45s cap)` -> `Sync(G2R1) -> Sync(G2I1) -> SingleDispatch -> ValidateReceipt -> Sync(G2O1) -> Admit (succeeded)`. Missing E2EE proof, forbidden host bypass path, or unknown schema member -> `Refuse` (0 side effects); post-intent uncertainty -> `UNKNOWN` (held permanently, zero retry/DELETE).

## 4. Wire, CLI, Config & Registry Contract

- Existing G2 executor interface (`SPEC-018`): `swarma-keyvault grants a2a-{prepare,issue,request-prepare,request-pack,verify,state-init,execute} --config ABS --event '$EVENT'` (exits `0` ok, `2` usage, `1` refusal/`unknown`; raw stderr withheld).
- Live E2EE sender-proof fields and multi-host adapter qualification routes remain closed (`VW-MATRIX-E2EE-QUALIFICATION-005`, `006`) until their governing transport and host contracts pass acceptance.

## 5. Honest Threat Model, Security & Access Control Invariants

- Prompt injection or adversarial agent tool calls MUST NOT bypass mediation via alternate shell/HTTP invocation paths on the External Agent Session Host.
- Display names, unauthenticated room fields, public key lookups, and remote sync mirrors confer zero authority; same-UID OS credential sharing remains an explicit boundary outside software checks.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Offline G2 Controls:** `CONF-004` + `./internal/grants` (`a2a*_test.go`) + `./cmd/swarma-keyvault` (`a2a*_test.go`), executed by `TOOL-002` (`-race -count=1`).
- **Live Qualification Gate (`open`):** End-to-end E2EE DM + E2EE group sender proof + multi-host adapter positive/forbidden-path negative runs.
- **Maturity:** `prose` (offline G2 executor is at `vectors` under `SPEC-018`; live E2EE + multi-host qualification remain `open`).

---

### SPEC-028: Touch-ID-only P-256 protected grant root successor

- **Key:** `SPEC-028` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `6` · **Revision:** `r3` (`rev_j5luedbqktpx253bmwt7ai6mpu`)
- **Grounded On:** `SPEC-002`, `SPEC-021`

# SPEC-028: Touch-ID-only P-256 protected grant root successor

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines the requirements for a future Touch-ID-only (`privateKeyUsage` + `biometryAny`) Secure Enclave P-256 grant-root successor (`grants-owner-v2`), strictly separating biometric-only delegation roots from legacy `userPresence` (`grants-owner-v1`) and mnemonic-derived secp256k1 `root-grants` (`SPEC-029`).

**Out of Scope (Abstract Subsystem Boundaries):** The macOS Secure Enclave & LocalAuthentication biometry subsystem, immutable release packaging, and external receiver re-enrollment infrastructures are **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-BIOMETRIC-GRANT-ROOT-V2-001` [decided]: Protected agent-delegation root signing under this successor MUST use a qualified Secure Enclave P-256 `Signing` key (never `KeyAgreement`) protected by `privateKeyUsage + biometryAny` with fresh owner presence; login password, companion watch, and software fallbacks MUST NOT admit.
- `VW-BIOMETRIC-GRANT-ROOT-V2-002` [decided]: Existing `grants-owner-v1` custody and historical records MUST remain intact without silent mutation. A record's generic `user_presence=true` flag or `userPresence` ACL is INSUFFICIENT evidence for biometric-only policy.
- `VW-BIOMETRIC-GRANT-ROOT-V2-003` [decided]: Absent independently qualified public custody evidence for an existing key, protected v2 issuance MUST target a distinct, explicitly enrolled `grants-owner-v2` purpose/root rather than relabeling a v1 generation.
- `VW-BIOMETRIC-GRANT-ROOT-V2-004` [decided]: Every consuming verifier/receiver MUST independently enroll the exact new P-256 root SPKI pin and explicit compatible attestation/publisher bindings before admitting v2-issued grants.
- `VW-BIOMETRIC-GRANT-ROOT-V2-005` [open]: This P-256 biometric delegation root (`grants-owner-v2`) is strictly distinct from the mnemonic-derived secp256k1 `root-grants` leaf (`namecoin-landlord-root/1`, `SPEC-029`); profiles MUST NEVER silently substitute one root for the other.
- `VW-BIOMETRIC-GRANT-ROOT-V2-006` [open]: Attended native biometric-positive and passcode-fallback-negative qualification plus immutable signed binary adoption remain open prerequisites; implementations MUST refuse `grants-owner-v2` issuance fail-closed until qualified.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

| Key Purpose / Policy | Current Admission State | Verdict |
|---|---|---|
| `<service>/grants-owner-v1` (`userPresence`) | Active v1 (`ownerkey.GrantPurpose`) | Admitted under `SPEC-008`/`SPEC-016` only; never treated as biometric-only |
| `<service>/grants-owner-v2` (`privateKeyUsage+biometryAny`) | Unqualified / Open (`VW-BIOMETRIC-GRANT-ROOT-V2-006`) | `Refuse` (`ownerkey.ErrAddress` / `owneridentity.ErrConfig`, exit `2`/`1`) |
| `KeyAgreement` or password-fallback ACL | Permanently forbidden for v2 | `Refuse` |
| Mnemonic secp256k1 `root-grants` (`SPEC-029`) | Distinct profile | `Refuse` cross-substitution |

## 4. Wire, CLI, Config & Registry Contract

- `ownerkey.ValidateAddress` and `owneridentity.New` currently admit ONLY `purpose == "grants-owner-v1"` and refuse `grants-owner-v2` fail-closed.
- Passing `--owner-key <service>/grants-owner-v2` to `swarma-keyvault grants ...` exits `2` (`ownerkey.ErrAddress`) or `1` (`owneridentity.ErrConfig`) with zero custody access.

## 5. Honest Threat Model, Security & Access Control Invariants

- `userPresence` allows macOS login password or Apple Watch fallback, weakening hardware-biometric owner confirmation; `biometryAny` removes password/watch fallback.
- Software test backends cannot verify Secure Enclave `SecAccessControlCreateFlags` or OS LocalAuthentication fallback rejection.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Current Fail-Closed Controls:** `./internal/ownerkey` (`address_test.go`), `./internal/owneridentity` (`config_test.go`), `./cmd/swarma-keyvault` (`owner_flags_test.go`, `mu_owner_pin_test.go`, `mu_issue_test.go`), executed by `TOOL-002` (`-race -count=1`).
- **Promotion Gate:** Attended native macOS positive biometric + negative passcode-fallback, denied/unavailable presence, `KeyAgreement`, `userPresence`, and v1/wrong-pin refusal controls.
- **Maturity:** `prose` (fail-closed pending native qualification).

---

### SPEC-029: Same-mnemonic third root-grants leaf and typed private operations

- **Key:** `SPEC-029` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `6` · **Revision:** `r3` (`rev_iyckdnhmkhfv2l6ylaaphul3nq`)
- **Grounded On:** `SPEC-014`, `SPEC-017`
- **Supports:** `CONF-006`, `SPEC-033`, `SPEC-034`

# SPEC-029: Same-mnemonic third root-grants leaf and typed private operations

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines owner decision `d315`: deriving a third personal secp256k1 `root-grants` authority (`namecoin-landlord-root/1`) from the same 24-word BIP-39 recovery phrase used by `SPEC-014`, attaching it into its own Keychain namespace with `KVG1` Enclave-wrapped custody, exporting public identity pins (`root-grants-pub`), and executing typed `review-sign-grant-v3` operations.

**Out of Scope (Abstract Subsystem Boundaries):** Offline mnemonic backup custody, macOS Secure Enclave / Keychain ACL / Touch ID runtime execution, external Namecoin ledger publication (`OP_NAME_UPDATE`), external consent-event relays, and the pending `authority/2` trust-contract countersign successor (`SPEC-034`) are **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-RECOVERY-ROOT-GRANTS-LEAF-001` [decided]: The third personal `root-grants` authority MUST derive from the SAME numbered 24-word English BIP-39 recovery phrase (empty passphrase only) alongside retained Nostr and Namecoin custody; existing paired records MUST remain untouched.
- `VW-RECOVERY-ROOT-GRANTS-LEAF-002` [decided]: Fixed profile `namecoin-landlord-root/1` MUST derive via `bip85-hdseed-wif/1` at permanent path `m/83696968h/2h/7h` (first 32 entropy bytes, normalized to even-Y secp256k1 point `K` for BIP-340 Schnorr and ECDSA seal `02||K` / P2PKH script). Caller path/index selection, WIF serialization, private export, and generic digest signing are FORBIDDEN.
- `VW-RECOVERY-ROOT-GRANTS-LEAF-003` [decided]: Before any randomness, sealing, or Keychain write, `attach-root-grants` MUST rederive and match BOTH retained Nostr (`npub`, x-only pubkey) and Namecoin (`xpub`, `origin`) pins AND the complete canonical paired metadata SHA-256 (supporting both `keyvault-recovery/1` inheritance and `keyvault-recovery/2` split/equal identities); any mismatch MUST refuse with zero mutation.
- `VW-RECOVERY-ROOT-GRANTS-LEAF-004` [decided]: Explicit root identity and positive generation MUST select `keyvault-root-grants/1` under its fixed dedicated root namespace binding canonical metadata, pair metadata hash, `K`, seal point `02||K`, and P2PKH script — zero implicit latest, overwrite, adoption, or migration.
- `VW-RECOVERY-ROOT-GRANTS-LEAF-005` [decided]: Sealed `keyvault-root-grants-ciphertext/1` MUST bind 68-byte plaintext `"KVG1" || SHA256("keyvault-root-grants/plaintext/1\0" || canonical_metadata) || normalized_scalar32`, using fresh qualified Secure Enclave ECIES wrapping (`kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM`, 149B ciphertext), sole-owning signed vault ACL (`SPEC-017`), and `biometry-any` per signature with zero password or export fallback.
- `VW-RECOVERY-ROOT-GRANTS-LEAF-006` [decided]: Numbered `1..24` word input + `END` MUST use controlling foreground `/dev/tty`, owned zeroed buffers, original `900s` deadline, bounded cleanup, and zero argv/env/file/stdin/IPC secret carriers.
- `VW-RECOVERY-ROOT-GRANTS-LEAF-007` [decided]: A single mutation guard MUST span preflight, attended derivation/sealing, and atomic create-only Keychain add; verified public readback AND unchanged retained pair MUST precede a `stored` receipt. Uncertain add, readback, or pair change MUST return `UNKNOWN` with zero retry, new generation, rollback, or delete.
- `VW-RECOVERY-ROOT-GRANTS-LEAF-008` [decided]: Typed `attach-root-grants`, `root-grants-pub`, and `review-sign-grant-v3` (`SHA256("swarma-grant-v3" || canonical_unsigned_grant_v3)`, `<= 65536` B) MUST enforce exact operation, profile, record, authority, digest, review, and native admission gates; public `id-value` contains ONLY validated Nostr + root pins and grants zero enrollment, publication, or effect authority.
- `VW-RECOVERY-ROOT-GRANTS-LEAF-009` [open]: Live native sealing/wrapping/sole-vault ACL, archive/helper/TTY docking, fresh all-3 creation/restore, live typed signing, and release adoption remain separate attended qualification gates.
- `VW-RECOVERY-ROOT-GRANTS-LEAF-010` [open]: This mnemonic-derived secp256k1 root MUST NOT be conflated with `grants-owner-v2` (`SPEC-028`) or `owner-document` (`SPEC-009`).

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Cryptographic Derivation Anchors:** BIP-39 (256-bit English, empty passphrase) -> BIP-32 master -> BIP-85 `m/83696968h/2h/7h` -> `HMAC-SHA512("bip-entropy-from-k", child_priv)` -> first 32B scalar `s` (`1 <= s < n`), normalized `s' = n - s` if `Y` is odd -> even-Y x-only `K` (64 lowerhex) + compressed seal `02||K` + P2PKH script. Attach retains NO chaincode.
- **Schemas:** `keyvault-root-grants/1` (closed 16-key canonical metadata, `<= 32768` B) + `keyvault-root-grants-ciphertext/1` (149B ECIES ciphertext over 68B `KVG1` plaintext).
- **Attach & Sign FSM:** `Preflight & PairPinVerify -> GuardLock -> TTY 1..24 Words (900s) -> RederivePair & MatchAllPinsAndPairHash -> DeriveBIP85Leaf -> FreshEnclaveWrap(biometry-any) -> AtomicCreateOnlyAdd -> PublicReadback & PairUnchanged -> stored | UNKNOWN`.

## 4. Wire, CLI, Config & Registry Contract

- `mac-keyvault [--json] recovery attach-root-grants|root-grants-pub|review-sign-grant-v3 ...` (`cmd/mac-keyvault/recovery_root_grants*.go`); exits `0` ok, `2` usage, `3` refusal, `1` `unknown`/failure.
- Closed refusal & helper status codes align with `SPEC-014` and `SPEC-034` (`1..24`: `invalid_arguments`, `terminal_required`, `retained_record_mismatch`, `public_pin_mismatch`, `wrapping_policy_refused`, `invalid_envelope`, `binding_mismatch`, `code_not_admitted`, `acl_refused`, `lock_unavailable`, `inventory_changed`, `outcome_unknown`).

## 5. Honest Threat Model, Security & Access Control Invariants

- Owned scalar/phrase/seed/entropy handles share one zeroed buffer (`Clear` invalidates all copies; JSON marshaling refuses), while Go runtime/crypto/kernel copies cannot be guaranteed erased. Software structural parsing never substitutes for attended native biometry & ACL proof.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-006` (`internal/keyvault/testdata/recovery/{root-grants-vectors.md,reference-root-grants.json,bip32-vectors.json}`, official BIP-85 v2.1.0, BIP-39, BIP-32, NIP-06, BIP-340 row 0 + independent oracle `./tools/recoveryreference/rootgrants`), executed by `TOOL-002` (`-race -count=1`).
- **Maturity:** `vectors` (live native Touch ID & sole-vault ACL remain `open`).

---

### SPEC-030: Linux Ed25519 evidence and application-source composition

- **Key:** `SPEC-030` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `7` · **Revision:** `r3` (`rev_nbq4xvmazk6aobohckvgabmlrq`)
- **Grounded On:** `SPEC-016`, `SPEC-023`
- **Supports:** `CONF-007`, `SPEC-035`

# SPEC-030: Linux Ed25519 evidence and application-source composition

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines the Linux Ed25519 application-key evidence model (`LinuxEvidenceSource`, `LinuxStateSource`, `AdmitLinuxGrantee`) and the fail-closed `LinuxApplicationSource` composition adapter (`internal/grants`) integrating protected external evidence and state providers into the multi-use verifier (`SPEC-016`/`SPEC-023`).

**Out of Scope (Abstract Subsystem Boundaries):** The **External Linux Key-Provisioning Service** (purpose-5 `service_root` & Keymaker `attestation/1` issuer), **External Owner-Registry & Current-Generation Evidence Authority**, **External Registrar** (`swarma-registrar registration/1` & `enrollment/1`, distinct non-`swarm-envelope/2` records), **External Protected Clock & A2 Assurance Provider**, and **External Event Transport** are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-LINUX-EVIDENCE-001` [decided]: Four authorities MUST remain distinct and separately pinned in protected installation policy: owner `GrantRoot` (signs `grant/1` and appoints revocation publisher), purpose-5 `service_root` (authenticates Linux Ed25519 `attestation/1`), `agent_revocation_root`, and appointed publisher. Neither sender MXID, display name, nor registry storage/commit signatures MAY appoint a trust root or substitute for `attestation/1`.
- `VW-LINUX-EVIDENCE-002` [decided]: Linux subject keys MUST be `ed25519:<canonical_unpadded_b64url_32B>`. Attestation bodies MUST carry exact closed fields (`type,issuer,subject,key_class:"agent",purpose:"swarma-msg",roles:["author"],actions:["message.sign"],iat,exp,binding`) with exact 6-field `binding: {uid(0..4294967294), generation, registration_number(1..9007199254740991), master_epoch, owner, path}` (four non-empty UTF-8 strings `<= 255` B, compared without normalization) matching fresh `CurrentAgent` (`Active==true`) AND independently pinned `LinuxVerifierConfig.LinuxAgents[mxid] = {Key, UID, RegistrationNumber}`. Reused UID alone or registrar `registration/1`/`enrollment/1` records MUST NOT satisfy agent attestation.
- `VW-LINUX-EVIDENCE-003` [decided]: `NewLinuxApplicationSource(LinuxApplicationBindings)` MUST require all four protected bindings (`Attestation`, `CurrentAgent`, `Snapshot`, `VerificationState`); missing bindings MUST refuse construction and a nil/zero source MUST refuse every call. `Attestation(contentID)` MUST return exact original bytes for the requested content ID without reserialization or fallback to a newer attestation. `CurrentAgent`, `Snapshot`, and `VerificationState` MUST never be cached across calls, MUST copy returned byte slices, and MUST preserve `Available`/`RollbackSafe` flags unchanged.
- `VW-LINUX-EVIDENCE-004` [open]: Synchronous Go ports do not enforce transport cancellation, network timeouts, or provider-side allocation limits; protected production provider bindings (authenticated server/principal, read deadlines, monotonic continuity, qualified clock, and independent request-bound A2 assurance) remain unattached. Current attestation yields A1 origin ONLY and MUST NEVER synthesize A2 session assurance.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Go Port Contracts (`internal/grants/linux_verifier.go`):**
  - `LinuxEvidenceSource`: `Attestation(contentID string) ([]byte, error)`, `CurrentAgent(key string) (LinuxRegistryAgent, error)`, `Snapshot(root string) (LinuxSnapshot, error)`.
  - `LinuxStateSource`: `VerificationState(requestHash [32]byte) (LinuxVerificationState, error)` (all-zero `requestHash` reserved strictly for issuer-side `AdmitLinuxGrantee` check).
  - `LinuxRegistryAgent`: `{Key, MXID, UID, RegistrationNumber, Generation, MasterEpoch, Owner, Path, Active}`.
  - `LinuxSnapshot`: `{Wire []byte, Available bool, RollbackSafe bool}` (both grant-publisher and agent-revocation-root snapshots required for Linux authors).
  - `LinuxVerificationState`: `{Now, AuthorityUntil, Watermark, Available, IDJournal []byte, IDJournalAvailable, Assurance}`.
- **Composition Pipeline:** `NewLinuxApplicationSource(4 non-nil bindings)` -> `NewLinuxVerifier(policy, source, source, events)` -> per-request fresh sampling (including second sample inside `mu.lock` before reservation/effect; generation change at second sample refuses with `0` holds/effects).

## 4. Wire, CLI, Config & Registry Contract

- Portable `CGO_ENABLED=0` Go library ports (`internal/grants`, zero standalone CLI or network endpoints).
- **Deterministic Refusals:** missing binding refuses construction; nil/zero source refuses all ops; exact-ID mismatch, oversized envelope (`> 65536` B), inactive/conflicting `CurrentAgent`, unavailable continuity/time/journal, A1-only assurance on A2-required grants (`grant_assurance_insufficient`), or second-sample generation change refuse with zero reservations, nonce holds, allowance holds, or effects.

## 5. Honest Threat Model, Security & Access Control Invariants

- Prevents registry/registrar role confusion, silent latest-attestation fallback, stale cross-call caching, and synthetic A2 escalation. Because ports are synchronous Go functions, external providers MUST enforce their own transport deadlines and memory bounds before returning.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-007` + `./internal/grants` (`TestLinuxApplicationSource*`, `linux_verifier_test.go`, `linux_requester_test.go`), executed by `TOOL-002` (`-race -count=1`).
- **Maturity:** `vectors` (protected production provider wiring remains `open`).

---

### SPEC-031: Publisher original-message admission and private-entry fence

- **Key:** `SPEC-031` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `7` · **Revision:** `r3` (`rev_jnf22d7fl7rkzcatrqpn5vjzcu`)
- **Grounded On:** `SPEC-002`, `SPEC-023`

# SPEC-031: Publisher original-message admission and private-entry fence

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's `internal/keyvault/publishergate` original-message admission, exclusive per-key private-entry fence, durable replay/slot reservation, and typed `PublishCurrent` revocation snapshot publication contract (`publisher-call/1`), alongside the separate legacy `mu-revocation-publish` CLI publisher.

**Out of Scope (Abstract Subsystem Boundaries):** The OS per-message peer/code-requirement/exec/forwarding/attachment-exclusion IPC transport (e.g. macOS XPC), exclusive native key custody excluding generic/legacy/blob routes, independently protected policy/entries/replay/qualified-time authority, and durable native fence crash reconciliation are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-PUBLISHER-ADMISSION-001` [decided]: `publisher-call/1` requests MUST be flat closed UTF-8 JSON (`<= 1024` B, zero nested values, duplicates, escaped aliases, unknown members, or trailing tokens) carrying exact 5 fields (`version:"publisher-call/1"`, `op:"publish-current"`, `scope_id` `1..64` printable ASCII `0x21..0x7E`, positive `uint64` `policy_epoch`, 43-char canonical unpadded base64url 32-byte `request_nonce`) bound to an immutable original received-message witness (`AdmittedRequest` has no public constructor). Claimed PID, path, hash, or nonce MUST NEVER supply native sender identity.
- `VW-PUBLISHER-ADMISSION-002` [decided]: Typed `PublishCurrent(ctx)` MUST derive the canonical `revocation/1` snapshot (`<= 64` sorted deduplicated entries, `entries <= 65536` B matching `entriesHash`), wall time (`notBefore <= now < expires`), cadence slot (`issued.Unix() / cadenceSeconds`, `cadenceSeconds` in `1..60`), and signing digest internally; hold an exclusive non-queuing per-key revoke/private-entry fence; durably reserve BEFORE resolving the single held key object (`presence:false`, exact `publisherKeyPin` match, zero fallback); revalidate the original witness, current policy, fence, slot, and key facts BEFORE one silent signature (`requestBudget=5s`, `privateBudget=15s`); and durably commit & atomically publish the verified envelope (`PublicationReceipt{contentID, duplicate}`, never returning raw signatures).
- `VW-PUBLISHER-ADMISSION-003` [decided]: Production code MUST NOT fabricate a key capability or IPC adapter; `publishergate.NewReceiver()` MUST unconditionally return `native_unavailable` until all native prerequisites exist. Every post-`signSilent`-entry error, invalid signature, cancellation, or commit failure MUST retain the durable reservation and return `private_outcome_unknown` with zero retry; an exact completed replay (matching `request_nonce` and `messageHash`) MAY return the retained public receipt with `duplicate:true` and zero private calls.
- `VW-PUBLISHER-ADMISSION-004` [open]: OS per-message sender/exec/forwarding/attachment enforcement, exclusive existing-key custody excluding generic/legacy paths, independently protected policy/entries/replay/clock stores, durable native fence, and deployment policy remain open; implementations MUST fail closed (`native_unavailable`).

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Replay State Caps:** `replayState.healthy == true` (authenticated state including explicit genesis, never inferred from missing file), `encodedBytes 1..16 MiB`, `records <= 65536` (all `complete==true`, unique `nonce`, strictly increasing `slot`, `now >= lastTime`).
- **6-Stage `PublishCurrent` FSM:** (1) Nil/unwired -> `native_unavailable`; (2) `Admit(ctx)` (read policy + time -> authenticate/copy raw message -> decode 5-field request -> check scope/epoch/ctx -> re-read exact policy & time); (3) `tryBegin` exclusive non-queuing fence + validate policy/pin/entries/replay; (4) Completed nonce match -> verify exact `messageHash` (else `replay_refused`), revalidate fence + original witness -> return `{contentID, duplicate:true}`; (5) New slot (`slot > lastSlot`, `< 65536` records) -> durable `reserve(intent)` -> `resolve(keyPin)` -> verify `facts()==pin` -> revalidate fence/witness/slot/facts -> single `signSilent` -> `mugrant.AssembleNative` -> durable `commit` -> `PublicationReceipt`; (6) Any post-`signSilent` fault -> `private_outcome_unknown` (reservation retained, zero retry).

## 4. Wire, CLI, Config & Registry Contract

- **Closed `publishergate.Code` Enum (11 codes, zero native/policy error leakage):** `caller_refused`, `operation_refused`, `policy_unavailable`, `policy_stale`, `clock_refused`, `resource_limit`, `native_unavailable`, `key_mismatch`, `replay_refused`, `state_unavailable`, `private_outcome_unknown`.
- **Separate Legacy Publisher CLI (not wired to `publishergate`):** `swarma-keyvault grants mu-revocation-publish --publisher p256:... --signer S/P --keyvault PATH --keyvault-sha256 HEX --entries FILE --out ABS --interval 1s..60s [--once]` (atomic `0600` temp+fsync+rename, `20s` sign timeout, exits `0`/`1`/`2`).

## 5. Honest Threat Model, Security & Access Control Invariants

- Connect-time identities and request fields never prove sender identity; same-UID files/locks/sockets provide no hostile-principal isolation. Synthetic tests prove Go codec and state-ordering invariants only, never native OS IPC authentication.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `./internal/keyvault/publishergate` (`request_test.go` incl. fuzz, `admission_test.go`, `publication_test.go`) + `./cmd/swarma-keyvault` (`mu_publish_test.go`), executed by `TOOL-002` (`-race -count=1`).
- **Maturity:** `vectors` (Go codec/fence verified under `-race` + fuzz; native IPC transport remains `open`).

---

### SPEC-032: One-year owner authority design on external cross-signing master identity

- **Key:** `SPEC-032` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `7` · **Revision:** `r3` (`rev_m3yh2qr5chzlgjpbu4xi2fa46y`)
- **Grounded On:** `SPEC-027`

# SPEC-032: One-year owner authority design on external cross-signing master identity

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines the post-G2 architectural design constraints for a 1-year owner authority root anchored to the owner's selected external cross-signing messaging master identity rather than silently minting a separate root.

**Out of Scope (Abstract Subsystem Boundaries):** The **External Federated E2EE Cross-Signing Identity-Root Subsystem** (homeservers, cross-signing master/self-signing/user-signing keys, and device-verification protocol; e.g., a Matrix cross-signing identity root) and **Local Private / Corporate Custody Stores** are explicitly **out of scope** and interact with VaultWard strictly across an abstract identity-proof, verified device-chain projection, and reset/revocation-event interface.

## 2. Terminology & Numbered Rule Inventory

- `VW-MATRIX-MASTER-OWNER-ROOT-001` [decided]: A future cross-signing owner-root profile MUST bind the owner's explicitly selected external cross-signing master-key identity rather than silently generating a replacement root. A federated user identifier is ONLY an index into independently pinned public keys (zero TOFU).
- `VW-MATRIX-MASTER-OWNER-ROOT-002` [decided]: The requested validity interval MUST be bounded to `1` year (distinct from the `10`-year certificate ceiling and shorter grant windows), and scope MUST explicitly segregate `host`, `organization`, and `project` authority with positive action allowlists; blanket destructive permissions are FORBIDDEN.
- `VW-MATRIX-MASTER-OWNER-ROOT-003` [decided]: Verified device-chain projections binding signing devices to the pinned master identity, expiry, explicit revocation, master-key reset detection, and exact typed owner review MUST all be explicit closed contracts.
- `VW-MATRIX-MASTER-OWNER-ROOT-004` [decided]: Private/employer/client/organization names and private custody content MUST stay in separate local private storage outside all public product code, specs, tests, and board artifacts.
- `VW-MATRIX-MASTER-OWNER-ROOT-005` [open]: Exact master-key identity proof format, device-chain projection schema, segregated scope grammar, master-reset invalidation, and revocation contracts remain open design items (not issued authority). Implementations MUST fail closed and refuse any master-root issuance or verification until accepted.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

| Gate / Event | Condition | Verdict |
|---|---|---|
| Current status | Post-G2 unimplemented design (`VW-MATRIX-MASTER-OWNER-ROOT-005`) | `Refuse` (zero issuance/verification) |
| Future `Admit` | Pinned master proof + verified device-chain projection + non-reset state + `<= 1y` validity + exact `{host, organization, project}` allowlist + non-revoked | `Admit` |
| Wrong master/device, master reset, stale chain, expired/revoked, broader/wildcard scope | Any failure | `Refuse` (zero side effect) |
| Uncertain external effect | Ambiguous receipt | `UNKNOWN` (retains journal & held allowance, zero retry/reset) |

## 4. Wire, CLI, Config & Registry Contract

- Zero CLI commands, wire schemas, or configuration keys are implemented or authorized under this specification.
- Existing installed `GrantRoot` SPKI custody (`SPEC-016`/`SPEC-035`) is a static SPKI pin and MUST NOT be represented as implementing an external cross-signing master-key chain.

## 5. Honest Threat Model, Security & Access Control Invariants

- Mitigates silent root substitution, unverified leaf-device spoofing, replay of stale device chains after a master-key reset, implicit wildcard destructive scope escalation, and leakage of private/organizational metadata into public artifacts.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Promotion Gate (prose -> vectors):** Positive authentic master + verified device-chain + exact `{host, organization, project}` scope vectors paired with negative wrong-master, wrong-device, post-reset stale chain, expired, revoked, and over-broad scope controls yielding zero effect.
- **Maturity:** `prose` (post-G2 design; fail-closed).

---

### SPEC-033: Dedicated child-rights issuer under separate macOS user

- **Key:** `SPEC-033` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `7` · **Revision:** `r3` (`rev_ytsrjlxq63h2ypk2btqdqxnamq`)
- **Grounded On:** `SPEC-001`, `SPEC-029`
- **Supports:** `SPEC-036`, `SPEC-037`

# SPEC-033: Dedicated child-rights issuer under separate macOS user

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines the OS-user-isolated architectural boundary for a future dedicated child-rights issuer service running under a separate macOS OS account with its own delegation key and authoritative issuer journal.

**Out of Scope (Abstract Subsystem Boundaries):** The **External Key-Provisioning / Keymaker Service** (explicitly prohibited as a prerequisite or fallback for this unit), **External Request / Messaging Channel**, **External Chain & Notary Observers**, and **macOS OS User, Keychain, Code-Signing & Launchd Enforcement** are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-CHILD-ONLY-ISSUER-001` [decided]: The child-rights issuer MUST operate as a dedicated child-only VaultWard service under a separate macOS OS user account holding solely its dedicated child-delegation key and authoritative issuer journal.
- `VW-CHILD-ONLY-ISSUER-002` [decided]: The child issuer MUST NOT share custody with the owner/root user or with the request-channel account, and MUST NEVER control owner, name-owner, seal, child-seal, operator row-coin, funding, or fee keys.
- `VW-CHILD-ONLY-ISSUER-003` [decided]: Its build and delivery pipeline MUST independently verify author-signed Git source, build locally, and Apple-sign produced artifacts; source signature verification and native macOS code-identity/DR verification MUST remain separate gates.
- `VW-CHILD-ONLY-ISSUER-004` [decided]: An external key-provisioning subsystem (e.g. a Linux keymaker) MUST NOT become a prerequisite or fallback for this dedicated child-signer unit.
- `VW-CHILD-ONLY-ISSUER-005` [decided]: Authentic trusted RUN, origin, and delegate-list authority MUST be verified BEFORE durable reservation and private signing; copied K3 signatures, caller process IDs, OS UIDs, or display labels are insufficient.
- `VW-CHILD-ONLY-ISSUER-006` [decided]: Authoritative durable ledger, exact idempotent replay (returning prior result with zero extra private calls), and `UNKNOWN` post-entry rules MUST retain held state and strictly prohibit fresh-genesis reset or duplicate signing.
- `VW-CHILD-ONLY-ISSUER-007` [open]: Product/account owner decision evidence and successor addendum integration remain proposed; implementations MUST fail closed until formally accepted.
- `VW-CHILD-ONLY-ISSUER-008` [open]: Exact IPC authentication, OS-account admission, protected key/journal continuity, native code identity, RUN/origin binding, finite management authority, and native installation qualification remain open prerequisites.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

| Stage | Required Gate | Failure / Uncertainty Verdict |
|---|---|---|
| 1. `AdmitAuthority` | Trusted RUN + origin + delegate-list + native code identity | `Refuse` (0 ledger write, 0 private sign) |
| 2. `LedgerCheck` | Open authoritative issuer journal; exact repeat returns prior result (0 private calls); conflict/torn/missing ledger refuses | `Refuse` (zero fresh-genesis recovery) |
| 3. `Reserve` | Durable reservation before private signing | `Refuse` / `Close` |
| 4. `SignAndCommit` | Single private delegation sign -> durable commit | Post-entry uncertainty -> `UNKNOWN` (held forever, 0 retry) |

## 4. Wire, CLI, Config & Registry Contract

- Zero CLI commands, IPC protocols, or wire schemas are implemented or admitted in this revision (`VW-CHILD-ONLY-ISSUER-007`, `008` open).
- All child-issuer operations MUST refuse fail-closed until its concrete IPC, ledger, and native qualification contracts pass acceptance.

## 5. Honest Threat Model, Security & Access Control Invariants

- Same-UID processes cannot isolate hostile principals; isolating the child issuer in its own dedicated macOS user account prevents a compromised request channel or child service from pivoting to owner, root, seal, or funding custody.
- Copied signatures, UIDs, or labels do not prove current RUN/origin authority.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Promotion Gate (prose -> vectors):** Dedicated-user issuer positive flow paired with shared-owner-custody, wrong/missing RUN, caller-selected identity, wrong helper/code identity, unsigned source, and torn/lost journal negative controls proving zero fallback and zero extra private calls.
- **Maturity:** `prose` (fail-closed architectural specification).

---

### SPEC-034: Pending root trust-contract countersign successor

- **Key:** `SPEC-034` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `7` · **Revision:** `r3` (`rev_5i2lhkhaszgugd3txp6pcbnaqu`)
- **Grounded On:** `SPEC-026`, `SPEC-029`
- **Supports:** `CONF-011`

# SPEC-034: Pending root trust-contract countersign successor

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's candidate `namecoin-root-grants-authority/2` and `swarma-trust-contract/2` countersign contract, its strict separation from final Grant v3 signing, its 9-rule ordered parser refusal taxonomy, its two-recheck C1 helper exchange (`KVR3`/`KVR4`/`KVG2`), and its pending R3 acceptance gate.

**Out of Scope (Abstract Subsystem Boundaries):** External blockchain/notary state observers (`offline-document-review/1`), external consent-event transports (e.g. Nostr kind-8181 in final Grant v3), and macOS Secure Enclave / `LAContext` / kernel code-signing enforcement are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-ROOT-TRUST-COUNTERSIGN-SUCCESSOR-001` [decided]: Trust-contract countersigning MUST remain distinct from `authority/1` rental, final Grant v3, and public multi-use grants; a configured owner remains `NOT_ISSUABLE` without exact accepted instance values.
- `VW-ROOT-TRUST-COUNTERSIGN-SUCCESSOR-002` [decided]: Candidate `authority/2` MUST bind exact canonical `swarma-trust-contract/2` bytes + independently recomputed SHA-256, zero-depth / zero-spend root-only instance policy (`parent_grant_id==""`, `ordinal==0`, `delegate.depth==0`, `spend` absent, `spend_budget==0`), issuer/grantee/record/window/seal/actions/repos, and exact ordered operations `["review-sign-trust-contract-countersign","review-sign-grant-v3"]`.
- `VW-ROOT-TRUST-COUNTERSIGN-SUCCESSOR-003` [decided]: Countersign raw `SHA256(exact canonical swarma-trust-contract/2 bytes)` and final Grant v3 prefixed `SHA256("swarma-grant-v3" || canonical unsigned Grant v3)` MUST NEVER interchange; each purpose independently validates full bytes, verifies the exact installed root (`m/83696968h/2h/7h`), and uses distinct C-ABI context handle bits (`1<<62` for countersign).
- `VW-ROOT-TRUST-COUNTERSIGN-SUCCESSOR-004` [decided]: Two ordered parent rechecks (`KVR3`, `KVR4`), bounded private request (`<= 262,144` B), one consumed fresh Touch ID attempt (`reuseDuration=0`, zero fallback), signature verification, live child code pin, 36-byte `KVG2` completion ACK, empty EOF, stdout close, clean same-child wait (`exit==0`), and second full-key verify MUST ALL pass before emitting a receipt (`keyvault-root-grants-trust-contract-countersign-receipt/1`); zero biometric reuse, retry, or deadline reset (`120s` timeout, `2s` grace).
- `VW-ROOT-TRUST-COUNTERSIGN-SUCCESSOR-005` [decided]: Malformed/lost results or any attempted-exchange cancellation, timeout, or protocol uncertainty MUST retain `Outcome:"unknown"`; local parser success or a raw 64B signature frame alone is never a receipt.
- `VW-ROOT-TRUST-COUNTERSIGN-SUCCESSOR-006` [open]: Finite C1–C3 agreement exists, while final exact R3 acceptance remains PENDING; zero live issuance or private-use authorization follows.
- `VW-ROOT-TRUST-COUNTERSIGN-SUCCESSOR-007` [open]: Purpose-specific Go/Swift/C-ABI symbols (`kv_rg_sign_trust_contract_countersign_*_v1`) remain candidate contract symbols, not accepted live public endpoints.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **`swarma-trust-contract/2` (`<= 8192` B printable ASCII canonical JSON, exact 15 ordered keys):** `profile`, `network (main|regtest)`, `landlord_name`, `agent_name (!= landlord)`, `grantee_key (64hex secp256k1 x-only)`, `actions (sorted subset of [instruct,land,review,spend])`, `repos (<=16 https:// <=200B, non-empty iff land)`, `spend_budget (0..2100000000000000, >0 iff spend)`, `not_before`, `not_after (0<=nb<na<=253402300799)`, `scope_text_sha256`, `parent_grant_id`, `ordinal (0..16)`, `delegate (6 keys)`, `note (<=280B)`.
- **`namecoin-root-grants-authority/2` (`<= 32768` B, exact 20 ordered keys):** pins `owner_principal`, `landlord_name`, `network`, `genesis`, `record`, `root_generation`, `operations`, `agent/grantee`, derived v3 `scope` (`land->repository.push`, `spend->pay`), inclusive signing window (`authority.not_before <= now <= authority.not_after && now <= contract.not_after`), `max_grant_seconds`, `max_budget_sat:0`, `seal`, `approved_contract`, `observation_policy:"offline-document-review/1"`.
- **C1 Helper Exchange FSM:** `2x TTY Review -> Fresh Touch ID -> Recheck1 (KVR3) -> C-ABI PolicyCheck -> Enclave ECIES Unwrap (149B -> 68B KVG1) -> Recheck2 (KVR4) -> C-ABI BIP-340 Sign (64B) -> Parent Verify Sig + Child Code Pin -> Write 36B KVG2 ACK + Close Stdin -> Empty EOF -> Close Stdout -> Reap Child(0) -> Second Full-Key Verify -> Receipt`.

## 4. Wire, CLI, Config & Registry Contract

- Helper CLI: `mac-keyvault-enclave --root-grants-sign-trust-contract-countersign-v1` (framed `[u32BE len][req]`, child replies `[status:1B][len:4B][body]`, control `[0,0,0,0,0]` or error `1..24`, completion ACK `"KVG2" || SHA256("keyvault-root-grants-completion/2\0" || u32BE(len(req)) || req || 0x00 || u32BE(len(sig)) || sig)`).
- **Ordered 9-Rule Parser Refusal Codes:** R1 `CONTRACT_ENCODING`, R2 `CONTRACT_PROFILE`, R3 `CONTRACT_FIELD`, R4 `CONTRACT_ACTIONS`, R5 `CONTRACT_REPOS`, R6 `CONTRACT_BUDGET`, R7 `CONTRACT_NOTE`, R8 `CONTRACT_PARENT`, R9 `DELEGATE_NO_NOTARY` (precedes value-level R9) / `CONTRACT_DELEGATE`. Closed helper status codes `1..24` (`14`/`15`/`16` or post-attempt fault -> `Outcome:"unknown"`).

## 5. Honest Threat Model, Security & Access Control Invariants

- Non-interchangeable digest domains, independent full-byte validation, and distinct C-ABI handle bits prevent cross-purpose signature confusion between countersign and final Grant v3. No biometric reuse, retry, or deadline extension is permitted.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-011` (`internal/keyvault/testdata/vectors/{CONTRACT-27-CONTROLS.json,SHARED-CARRIER-VECTORS-22.json,VECTORS-19-r3.json,root-grants-sign-request-v2.json}` + mirrored Swift `cmd/mac-keyvault-enclave/testdata/` + `cmd/mac-keyvault-namecoin-archive/testdata/root-request-v{1,2}.json`), executed by `TOOL-002` & `TOOL-005` (`-race -count=1`).
- **Maturity:** `vectors` (Go + Swift carrier vectors pass; final R3 acceptance & live native signing remain `open`).

---

### SPEC-035: Bounded verification view, atomic plans and final admission fence

- **Key:** `SPEC-035` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `8` · **Revision:** `r3` (`rev_zldnvgfbtgftftuf7iemiztygi`)
- **Grounded On:** `SPEC-023`, `SPEC-030`
- **Supports:** `CONF-007`, `SPEC-038`

# SPEC-035: Bounded verification view, atomic plans and final admission fence

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines the Linux verification-view memory/time bounds (`1 MiB`, `128` records, `4096` ID bindings, `2s` staging), single-frame atomic `MUP1` verification-plan + nonce/use commit in `mu.journal`, and the in-process `LinuxAdmissionDomain` final exclusion fence (`100ms` budget).

**Out of Scope (Abstract Subsystem Boundaries):** The **External Event / Transport Source**, **External Protected Clock, Attestation & Registry Providers**, **External Cross-Process Restore Fence**, **Production Effect Executors**, and **Pinned `swarma-envelope/verifier` Engine** are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-VERIFICATION-VIEW-001` [decided]: Immutable `linuxProviderView` MUST enforce pre-copy/pre-parse caps of `1 MiB` (`1<<20` B, including overhead + domain extras), `128` records/reads, `4096` ID bindings (wire `<= 65536` B, signed evidence `<= 8192` B, event text `<= 4096` B), `2s` staging from original monotonic `ObservedAt`, and static private diagnostics `<= 1024` B (zero backend/payload text). It MUST preserve `nil` vs empty `IDJournal`, monotonic `ObservedAt` + earliest-expiry deadline narrowing, and refuse missing history or opaque assurance (only explicit `A1/presence:false` stageable; `A2`/`A3` never synthesized).
- `VW-VERIFICATION-VIEW-002` [decided]: Qualified time, watermark, and exact content-ID plans MUST commit atomically with nonce and `once` allowance in one `MUP1` reservation frame (`159..276,784` B) inside existing `mu.journal` (`<= 64 MiB`, `<= 65536` reservations) with zero second authority journal, chunking, or eviction. Once `MUP1` is present (`verificationIDs != nil`), legacy `MUR1` reservations and downgrade MUST refuse (`ErrMUState`). Single-right `use:"once"` (`len(actions)==1 && len(targets)==1`) MUST enforce after platform signature/interval/revocation/assurance checks.
- `VW-VERIFICATION-VIEW-003` [decided]: `LinuxAdmissionDomain` (`LinuxDomainPrerequisites{Clock:true, Continuity:true, 0 < StorageReturnBound <= 100ms}`) MUST exclude source replacement through real final reverify and synchronous effect entry under one absolute `100ms` deadline created BEFORE lock contention and journal open. Late pre-dispatch MUST wait for synchronous storage to complete before returning a private-tagged deadline refusal with zero detached writes or post-deadline effects; `UNKNOWN` retains full history and holds.
- `VW-VERIFICATION-VIEW-004` [open]: Protected-source identity, read admission, qualified clock, cross-process restore fence, and kernel fsync SLA remain absent; production provider effects stay disabled. Installed `GrantRoot` SPKI custody is an explicit installation premise, not an external cross-signing chain or inferred consent.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **`MUP1` Binary Frame Body (`SWGRJNL1` kind `2`, `159..276,784` B):** `"MUP1"(4) || MUR1[4:133](129) || now(u64BE Unix s, 1..253402300799) || authorityUntil(u64BE) || watermark(u64BE, now<=wm<authorityUntil) || count(u16BE, 1..4096) || count * [u16BE len(id) || strictly-sorted contentID || u32BE len(wire) || wire(1..65536B)]`. Failed/short write or `fsync` poisons the open handle (`failed=true`); reopen reconciles complete frames or refuses partial frames.
- **`LinuxAdmissionDomain` FSM:** `NewLinuxAdmissionDomain (rev=1)` -> `Replace(ctx, expectedRev, update)` (CAS `rev++`, immutable roots/pins/journal, monotonic `ObservedAt`/`Now`/`Watermark`, union of `IDJournal`/roots/observations within `1 MiB`/`128`/`4096` caps; equal `ObservedAt` cannot extend `deadline`) -> `Invalidate(ctx)` (irreversible `disabled=true`, drains active `Handle`). `Handle(ctx, e)`: start `100ms` deadline -> prerequisites -> advisory check -> real `VerifyAdmission` -> `reserveVerifiedUntil (MUP1)` -> `markIntent (MUI1)` -> synchronous effect (`< deadline`) -> `recordOutcome (MUO1)`.

## 4. Wire, CLI, Config & Registry Contract

- Portable Go library (`internal/grants`, zero new CLI or wire error grammar; package-private clock seam only — public constructors always bind `linuxRealClock`).
- **Sentinels & Codes:** `ErrMUState`, `ErrMUUseHeld`, `ErrMUNonceHeld`, `ErrMUUnknown`, `ErrMURevoked`, `ErrMUProjection`, `ErrMUPaused`, `ErrMURollback`, `ErrMUPlatform` (`time_unavailable`, `grant_assurance_insufficient`, `grant_assurance_unavailable`, `mu-request-text-refused`), plus private deadline wrapper preserving exact error text/`errors.Is`/`errors.As`.

## 5. Honest Threat Model, Security & Access Control Invariants

- In-process exclusion does not supply cross-process restore fencing, protected-source authentication, qualified wall clocks, or OS disk fsync SLAs (`StorageReturnBound` is custodian-declared). A grant never supplies request `A2` session assurance.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `CONF-007` (`internal/grants/testdata/mu-legacy-c0146d26/`, `internal/grants/testdata/linux-coverage/unknown.json`, `./internal/grants` `linux_*_test.go`, `mu_verification_commit_test.go`, `verifier_*_test.go`), plus hosted non-race real-time latency gate `TestLinuxRealVerifierP95` (40 fresh attempts, 0 retries: advisory 40/40, rank-38 p95 `<= 80ms`, max `< 100ms`), executed by `TOOL-002` & `TOOL-009`.
- **Maturity:** `vectors` (live protected clock/restore fence/effect providers remain `open`).

---

### SPEC-036: Open child-grant v4 source and host/custody integration register

- **Key:** `SPEC-036` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `8` · **Revision:** `r3` (`rev_wwyf27tgjxhqu73exjkwzwb2jq`)
- **Grounded On:** `SPEC-020`, `SPEC-033`

# SPEC-036: Open child-grant v4 source and host/custody integration register

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification registers the decided fail-closed integration invariants and open source-owner clauses (`H1`, `T1`, `O1..O8`, `R8/Q2`, `S-PREDICATE-03`) for future child-grant v4 custody and host integration. Cataloging open proposals confers zero wire acceptance or implementation authority.

**Out of Scope (Abstract Subsystem Boundaries):** The **External v4 Contract, Profile & Action-Registry Source Owners**, **External Chain & Registration Network Observers**, **External Federated Messaging Identity Providers**, **External Clock Authorities**, and **macOS Native Custody / ACL / Touch ID Qualification Runtime** are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-CHILD-SOURCE-INTEGRATION-001` [decided]: Every open `H1`, `T1`, action-profile, and `O1..O8` clause MUST remain fail-closed pending formal acceptance by its authoritative source owner.
- `VW-CHILD-SOURCE-INTEGRATION-002` [decided]: The `H1` identity metadata latch MUST enforce a single owning writer (core owns create-once/compare home identity; launcher separately owns complete selection), exact idempotent repeat (no-op), and two-record conflict/torn-state fencing — zero guessed home directories, PID/slot/agent-label selectors, or automatic federated messaging identity assignment.
- `VW-CHILD-SOURCE-INTEGRATION-003` [decided]: Enrollment (`S-AUTH-01`) MUST latch original `operation_id` before remote create-only registration (`expected revision 0`), perform two separate protected-authority admissions (pre-reservation/network AND pre-native-key-creation), enforce a finite single debit, preserve three distinct `UNKNOWN` outcomes (registration loss, private-create uncertainty, public-publication failure), and prohibit automatic retry or fallback to a new account/key/operation.
- `VW-CHILD-SOURCE-INTEGRATION-004` [decided]: All v4 identifiers, salts, canonical contract grammars, term mirrors, party assents, invocation members, refusal code orderings, and limit arithmetic MUST derive exclusively from accepted owning contracts; an empty action registry grants zero effect authority.
- `VW-CHILD-SOURCE-INTEGRATION-005` [decided]: Linux public verifier runs, source commits, or two-reader agreement MUST NEVER be presented as macOS native custody qualification.
- `VW-CHILD-SOURCE-INTEGRATION-006` [open]: Open clauses requiring acceptance before implementation: `H1` identity latch; `T1` v4 contract profile; concrete action/kind mapping; `O1` seal/anchor/issuance order; `O2` narrow request-auth placement; `O3` invocation semantic order; `O4` identifier/profile/term mirror; `O5` closure-journal unavailability vs continuity fence; `O6` validated spend closure; `O7` whole-parent admission; `O8` `ISSUE` freshness class; and remaining `R8/Q2` & `S-PREDICATE-03` proposals.
- `VW-CHILD-SOURCE-INTEGRATION-007` [open]: Proposed refusal names, tentative `3600s` `ISSUE` freshness assignment, and parent-global admission are NOT accepted merely by being cataloged here.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Whole-Life Key Ledger (`S-LEDGER-02`):** Proof starts at `MAKING`; imported, new-genesis, and prior-use keys remain permanently held; operational audit logs cannot prove non-use; exact replay emits prior result with zero extra private calls.
- **Current Verdict:** All v4 child-source integration operations MUST `Refuse` fail-closed until every clause in `VW-CHILD-SOURCE-INTEGRATION-006` is accepted by its owning source and bound to an immutable contract revision.

## 4. Wire, CLI, Config & Registry Contract

- Zero v4 wire types, CLI subcommands, or configuration properties are admitted under this register.
- Implementations MUST reject speculative v4 identifiers or unaccepted refusal/freshness assignments without silent defaults.

## 5. Honest Threat Model, Security & Access Control Invariants

- PID, slot, agent-label selectors, and same-UID files cannot establish trusted RUN/origin identity; cataloging open proposals must never silently enable unreviewed profiles or freshness cutoffs.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Promotion Gate (prose -> vectors):** Independent whole-profile signed both-mode vectors with exact observation/node/clock/engine-entry counts covering lost continuity, wrong origin/authority/bytes/assent, replay/`UNKNOWN`, zero extra effects, plus attended macOS native custody qualification.
- **Maturity:** `prose` (open proposal register; fail-closed).

---

### SPEC-037: Deferred owner-grant artifact signing after child issuer

- **Key:** `SPEC-037` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `8` · **Revision:** `r3` (`rev_lazac7wy6teexzcz6oezkzkh2y`)
- **Grounded On:** `SPEC-010`, `SPEC-033`

# SPEC-037: Deferred owner-grant artifact signing after child issuer

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification records the deferred sequencing constraint and mandatory future contract elements for owner-grant-key build/artifact signing, strictly gated behind the landing of the dedicated child-rights issuer (`SPEC-033`) and retention of Apple code signing.

**Out of Scope (Abstract Subsystem Boundaries):** macOS code signing, Gatekeeper, Keychain Designated Requirements (DRs), and Launchd platform enforcement; the dedicated child-only issuer (`SPEC-033`); and the separate repository-bound reproducible release signer (`SPEC-010`) are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-GRANT-ARTIFACT-SIGNING-001` [decided]: Grant-key build and artifact signing MUST wait for BOTH the accepted landing of the dedicated child-rights issuer predecessor (`SPEC-033`) AND its own separately authored, reviewed, and accepted technical specification.
- `VW-GRANT-ARTIFACT-SIGNING-002` [decided]: That future specification MUST explicitly define exact signed artifact byte framing, digest algorithm and domain separator, grant type/scope/issuer/trust pins, validity and revocation rules, source/build provenance binding, and update/rollback policy.
- `VW-GRANT-ARTIFACT-SIGNING-003` [decided]: Apple code signing MUST remain mandatory until a supported replacement cleanly resolves macOS code identity, Gatekeeper execution policy, helper CDHash pairing, hardened runtime, and Keychain Designated Requirements (DRs).
- `VW-GRANT-ARTIFACT-SIGNING-004` [decided]: A VaultWard grant signature MUST NEVER be equated with native OS platform acceptance or exposed as arbitrary byte-signing authority.
- `VW-GRANT-ARTIFACT-SIGNING-005` [open]: Unassigned backlog item with zero delivery estimate, implementation, issuer, or signing authority accepted; implementations MUST refuse any grant-key artifact signing fail-closed.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

| Gate / Attempt | Condition | Verdict |
|---|---|---|
| Current status | Predecessor `SPEC-033` open + contract `VW-GRANT-ARTIFACT-SIGNING-005` open | `Refuse` (Apple code signing retained) |
| Future `Admit` | `SPEC-033` landed + accepted contract + exact artifact bytes/digest/domain + valid non-revoked grant + authorized caller + satisfied native identity | `Admit` |
| Altered artifact, unrelated sig, expired/revoked/wrong-purpose grant, unauthorized caller, missing native identity | Any failure | `Refuse` (zero effect) |
| Uncertain post-signing publication | Ambiguous receipt | `UNKNOWN` (retains held state, zero retry) |

## 4. Wire, CLI, Config & Registry Contract

- Zero CLI commands, wire schemas, digest domains, or configuration options are admitted under this specification.
- Existing Apple code signing policies (`internal/codesignpolicy`, `SPEC-017`, `SPEC-038`) remain authoritative and untouched.

## 5. Honest Threat Model, Security & Access Control Invariants

- Prematurely retiring Apple code signing or equating custom grant signatures with OS platform identity would weaken macOS Gatekeeper enforcement, helper CDHash verification, hardened runtime, and Keychain item DR/ACL isolation.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Promotion Gate (prose -> vectors):** Valid authorized artifact + grant positive vector paired with altered-artifact, unrelated-signature, expired/revoked/wrong-purpose grant, unauthorized caller, and unsatisfied native-identity negative controls, proving zero premature retirement of Apple code signing.
- **Maturity:** `prose` (deferred backlog; fail-closed).

---

### SPEC-038: Conformance, confinement, native qualification and release hygiene

- **Key:** `SPEC-038` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `9` · **Revision:** `r3` (`rev_xkxc4eelrtc6wtzebyutjsqdsi`)
- **Grounded On:** `SPEC-002`, `SPEC-017`, `SPEC-025`, `SPEC-035`

# SPEC-038: Conformance, confinement, native qualification and release hygiene

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's multi-lane verification, macOS Keychain confinement (`sandbox-exec` + cgo canary), 6-fixture offline CI harness (`tools/suiterunner`), hosted bubblewrap non-race latency lane, macOS serial code-identity lane (`tools/codesigntest`), matched native build/qualification receipts (`tools/recoverybuild`), and repository release hygiene.

**Out of Scope (Abstract Subsystem Boundaries):** External GitHub-hosted CI runner infrastructure (`ubuntu-24.04` ephemeral VMs), macOS OS sandbox/Keychain/codesign kernels, external secondary build hosts, and operator Keychain/Enclave custody environments are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-QUALIFICATION-CI-001` [decided]: macOS software/fake tests MUST inherit exec-level confinement (`scripts/keyvault-test-confined.sh` running `/usr/bin/sandbox-exec` with `scripts/keyvault-no-keychain.sb` denying `SecurityServer`/`securityd`/`secd`/`ctkd`/`trustd`/`security.agent`/`security.authhost` mach-lookups and writes under `Library/Keychains`, with `MAC_KEYVAULT_SKIP_KEYCHAIN=1`) BEFORE native startup; real Keychain/biometrics MUST run in a separate attended lane. In-process `keychaingate` MUST verify confinement via a read-only nonexistent-item `SecItemCopyMatching` canary requiring exact `OSStatus == -50` (any other status exits `1`; never silent missing-gate pass).
- `VW-QUALIFICATION-CI-002` [decided]: Full CI suites MUST run `-race -count=1` and `go vet` with all `6` independently pinned offline lab fixture binaries (`LAB_KEYVAULT_CLI`, `LAB_CANDIDATE_KEYVAULT_CLI`, `LAB_TEST_SIGNER`, `LAB_COMPOSE`, `LAB_OWN_NODE`, `LAB_NODE_FIXTURE_CLI`, derived from `.github/fixtures/pinned-lab.bundle` SHA-256 `d0e442e3...abcd89`, `GOMAXPROCS=2`, `GOFLAGS='-mod=readonly -p=2'`, Unix sockets `< 104` B, `>= 72` MU interop vectors); missing fixtures MUST report `NOT RUN` and exit nonzero (never silently skipped as green). Serial macOS code-identity tests (`tools/codesigntest`) MUST run under exclusive account lock (FD 3, `0600`, `nlink==1`), healthy host-watch checks, boot UUID binding, max `1` retained run tree, and `10m` post-exit cleanup retention.
- `VW-QUALIFICATION-CI-003` [decided]: Exact signed source (`git verify-commit --raw`), matched artifacts, and runtime checks MUST precede adoption claims. `tools/recoverybuild` MUST enforce `darwin`, exact `go1.26.10` matching `go.mod`, empty `GOROOT`, absolute `go` path, clean git tree, `MACOSX_DEPLOYMENT_TARGET=14.0`, and matching `keyvault-native-archive/1` (`archive-receipt.json`) hashes. Uncompiled Swift or skipped native cases remain unverified.
- `VW-QUALIFICATION-CI-004` [decided]: Transient caches, scratch files, and logs MUST reside outside the repository (e.g. OS temp/cache dirs); SSH-signed commits (`git commit -S`, zero AI attribution) and `axiloom validate --strict` (`0/0`) MUST evidence landing. Existing installed trusted binary paths and Keychain ACLs MUST NEVER be repointed automatically.
- `VW-QUALIFICATION-CI-005` [open]: Historical native Swift test adjustments and `-trimpath` tool discovery remain separate runtime qualification gates; portable or `-race` software fixtures MUST NEVER be reported as live native custody proof.
- `VW-QUALIFICATION-CI-006` [open]: Historical build docs and receipt-bound native archive generation retain legacy staging paths until migrated under their own reviewed change; all new scratch work MUST stay outside the repo.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Linux Complete-Suite Supervisor (`tools/suiterunner`):** Linux-only (`PR_SET_CHILD_SUBREAPER` + `/proc/self/task/*/children` reaping; refuses macOS); default/max `--timeout=30m`, single `5s` cleanup budget; exclusive `0600` JSON report `{reason, cause, exit_code, root_exit, reaped, elapsed_ns, first_signal, observed_causes}` with cause precedence `deadline > canceled > active-reap-refused > exit > success`.
- **Hosted Verifier Non-Race Sandbox (`scripts/verifier-latency-confined.sh`):** Disposable `ubuntu-24.04` amd64 VM only, pinned `bubblewrap_0.9.0-1ubuntu0.3_amd64.deb` (SHA-256 `2461f1be...3094`), `bwrap --die-with-parent --unshare-all --clearenv` with RO mounts, `tools/verifiertoolchain` exact Go version match, offline `go test -count=1 -v ./internal/grants`, and `verifier-private-cleanup.py` (`st_dev` + `mnt_id` verified, max `100000` entries, depth `128`, `12s` timeout).
- **Confinement Gate Verdict:** `sandbox-exec` + `OSStatus == -50` canary -> `Admit` confined test execution; any unconfined status -> hard `Close` (`exit 1`).

## 4. Wire, CLI, Config & Registry Contract

- **Root `Makefile` Scripting Facade:** `.PHONY: spec-sync vet test test-confined build` where `spec-sync` runs `axiloom spec sync --commit` (never hand-editing or hand-merging `.spec/`).
- **Runners & Guards:** `scripts/keyvault-test-confined.sh`, `scripts/keyvault-build-guard.sh`, `scripts/verifier-{hosted-package,hosted-userns,latency-confined}.sh`, `tools/suiterunner`, `tools/codesigntest`, `tools/recoverybuild`, `tools/verifiertoolchain`.

## 5. Honest Threat Model, Security & Access Control Invariants

- Confinement prevents accidental developer/CI Keychain reads or Touch ID prompts during software tests; it is NOT a hostile-code sandbox. Hosted latency runs are valid only on clean disposable runners; local dev machines cannot claim hosted p95 qualification.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suites & Runners:** `TOOL-002` (`scripts/keyvault-test-confined.sh`), `TOOL-003` (`tools/suiterunner`), `TOOL-004` (`tools/recoverybuild`), `TOOL-006` (`tools/codesigntest`), `TOOL-009` (`scripts/verifier-latency-confined.sh` + `tools/verifiertoolchain`), exercising `./internal/keyvault/keychaingate`, `./internal/codesigntest`, `./internal/nativebuild`, `./tools/suiterunner`, `./tools/recoverybuild`.
- **Maturity:** `vectors` (automated confinement, fixture pinning, and Linux supervisor tests pass under `-race`; live native Swift/Touch ID qualification remains `open`).

---

### SPEC-039: SealLink auth-challenge/1 dedicated auth-key signing and role isolation

- **Key:** `SPEC-039` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r2` (`rev_2nlnaia7yjlluoix476lmsszwe`)
- **Grounded On:** `SPEC-001`, `SPEC-002`
- **Supports:** `CONF-001`, `SPEC-040`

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

---

### SPEC-040: SealLink WYSIWYS Touch ID single-use invite signing (seallink-invite/1)

- **Key:** `SPEC-040` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `4` · **Revision:** `r2` (`rev_p3lrpi3o4iuybnoon24i3edce4`)
- **Grounded On:** `SPEC-039`
- **Supports:** `CONF-002`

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

---

## 7. Executable Conformance Suites

### CONF-001: VaultWard seallink-auth-challenge/1 Conformance Vectors

- **Key:** `CONF-001` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `4` · **Revision:** `r2` (`rev_nbmtezzbzvjza6rlfmpf7f7geu`)
- **Grounded On:** `SPEC-039`

# CONF-001: VaultWard seallink-auth-challenge/1 Conformance Vectors

- **Governing SPEC:** `SPEC-039`
- **Vector Path:** `internal/seallinkauth/testdata/vectors.json`
- **Runner Tool:** `TOOL-002` (`scripts/keyvault-test-confined.sh -race -count=1 ./internal/owneridentity ./internal/seallinkauth ./cmd/mac-keyvault`)
- **Repository:** `swarma-keyvault`
- **Maturity:** `dual-impl`

## Positive & Negative Coverage Matrix
1. **Upstream Golden Vector (`d13-c2-auth-salted-p256-admit`):** Restricted RFC 8785 JCS canonicalization, BIP-340 `H_tag("seallink-auth-challenge/1", JCS(payload))`, compressed 66-hex `p256` pubkey, and raw 64-byte low-S `r || s` signature verification.
2. **Ephemeral P-256 Round-Trip:** Named (`id/example-owner`), provisional (omitted `name`), `audience`, `channel_binding`, and both `02`/`03` point parities.
3. **Key-Role Isolation Refusals (`seallink_role_refused`, exit 3, 0 store calls):** Rejects `grant`, `grants-owner-v1`, `root-grants`, `owner-presence`, `name_owner`, `nostr`, `device`, `recovery`, `store-kek`, `publisher`, unlabeled, extractable, and TOCTOU-mutated keys.
4. **Identity & Pubkey Pin Mismatches:** `seallink_identity_mismatch` and `seallink_pubkey_mismatch`.
5. **Wire, JCS, TTL & Signature Boundaries:** `TTL=0`, `TTL=121`, `now >= expires_at`, forbidden `rp_id`, `null`, duplicate keys, non-canonical whitespace/order, high-S twin, flipped bit, wrong key, `> 16384` B.

---

### CONF-002: VaultWard seallink-invite/1 WYSIWYS Conformance Vectors

- **Key:** `CONF-002` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `5` · **Revision:** `r2` (`rev_itkr3wlylwu72vd32vgiq2asi4`)
- **Grounded On:** `SPEC-040`

# CONF-002: VaultWard seallink-invite/1 WYSIWYS Conformance Vectors

- **Governing SPEC:** `SPEC-040`
- **Vector Path:** `internal/seallinkauth/testdata/invite_vectors.json`
- **Runner Tool:** `TOOL-002` (`scripts/keyvault-test-confined.sh -race -count=1 ./internal/owneridentity ./internal/seallinkauth ./internal/keyvault ./cmd/mac-keyvault`)
- **Repository:** `swarma-keyvault`
- **Maturity:** `dual-impl`

## Positive & Negative Coverage Matrix
1. **Golden P-256 Compact JWS Vector (`vw-seallink-invite-p256-targeted-write`):** 3-segment unpadded base64url, Restricted JCS header (`alg:"p256"`, `typ:"seallink-invite/1"`) and payload, `H_tag("seallink-invite/1", ASCII(header_b64 + "." + payload_b64))`, raw 64-byte low-S `r || s`, and WYSIWYS prompt rendering.
2. **Named Role Presets (`^[a-z][a-z0-9_-]{0,31}$`):** Positive round-trips for `viewer`, `contributor`, `project_maintainer`, `read`, `write`, `admin`, `user`, 1-char and 32-char boundary slugs; `[<level>+<role>]` prompt rendering for non-`user` roles within 200 runes.
3. **Superadmin Default-Closed & Guest Unconditional Refusals:** Signed negative vectors `role-superadmin` and `level-superadmin` refuse (`seallink_challenge_invalid`, exit 3, 0 store calls) by default and verify with `--allow-superadmin`; `role-guest` refuses even with `--allow-superadmin`.
4. **28 Signed Negative Vectors:** `single-use-false`, `single-use-missing`, `level-bad-slug`, `role-bad-slug`, `role-superadmin`, `level-superadmin`, `role-guest`, `role-missing`, empty/unsorted/duplicate `dimensions`, extra/null/duplicate/non-canonical members, wrong `alg`/`typ`, off-curve `kid`, padding/trailing-bits/4-segment framing, `ttl-zero`/`inverted`/`over-max`, `high-s-twin`, `flipped-bit`, `wrong-key`, 63B/65B signatures.
5. **Dual-Impl Bidirectional Interop:** Cross-verified bidirectionally against external SSO verifier golden P-256 vector (`38fa44fa...9098`) and preset/`--allow-superadmin` flows.

---

### CONF-003: P-256 Custody, signer-1 Protocol & SSH Agent Conformance Suite

- **Key:** `CONF-003` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `4` · **Revision:** `r3` (`rev_zcquo7puf765rj5pskmilyqcr4`)
- **Grounded On:** `SPEC-002`, `SPEC-005`

# CONF-003: P-256 Custody, signer-1 Protocol & SSH Agent Conformance Suite

- **Governing SPECs:** `SPEC-002`, `SPEC-005`
- **Vector Path:** `internal/keyvault/testdata/signer-v1/` (93 JSON fixtures) & `internal/keyvault/testdata/ssh-agent/message.sig`
- **Runner Tool:** `TOOL-002` (`scripts/keyvault-test-confined.sh -race -count=1 ./internal/keyvault/... ./cmd/mac-keyvault`)

## Coverage Matrix
1. Schema-2 record validation, address/label grammar, duplicate/escaped-duplicate JSON key rejection, and closed 40-code error registry.
2. `signer` contract-1 startup hello generation pinning through EOF, rotation invariance, strict per-op closed request frames, and protocol-error process reaping (`93` golden fixtures).
3. `ssh-agent` peer UID gate, 16-client/32-identity/256 KiB caps, `SSHSIG` namespace parser (`message.sig`), wall-clock unlock expiry, confirmation hook validation, and `fsync` audit-poison refusal.

---

### CONF-004: Certificate Codecs, Local Mediation & a2a G2 Conformance Suite

- **Key:** `CONF-004` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `6` · **Revision:** `r2` (`rev_h33wj544foj6efxsvxq56dwura`)
- **Grounded On:** `SPEC-003`, `SPEC-008`, `SPEC-015`, `SPEC-018`

# CONF-004: Certificate Codecs, Local Mediation & a2a G2 Conformance Suite

- **Governing SPECs:** `SPEC-003`, `SPEC-008`, `SPEC-015`, `SPEC-018`
- **Vector Path:** `internal/grants/testdata/{domain,lexical,payload,envelope_payload,result}_vectors.json`, `certificate-exact-{65536,65537}.json`, `a2a-post-*.json`
- **Runner Tool:** `TOOL-002` (`CGO_ENABLED=0` & `scripts/keyvault-test-confined.sh -race -count=1 ./internal/grants ./internal/grantissuer ./internal/grantrequester ./cmd/swarma-keyvault`)

## Coverage Matrix
1. Canonical ASCII JSON parser limits, 10-calendar-year interval bounds, domain-separated SHA-256 digests, paired CREATE/DELETE cycle binding, and `SWGRJNL1` binary journal scanning.
2. Local mediation `LCR1`/`LCI1`/`LCO1` durable holds, sanitized `provider_attempt` diagnostics, and `UNKNOWN` post-intent preservation.
3. Frozen G2 a2a closed schemas, `G2A1`/`G2R1`/`G2I1`/`G2O1` journal replay, registry-independent nonce/use indexes, and fail-closed rejection of unknown/weak-identity fields (`SPEC-004`).

---

### CONF-005: kek-1 Broker Envelope, Audit Chain & Code-Identity Suite

- **Key:** `CONF-005` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `4` · **Revision:** `r2` (`rev_7ikm3yoicc5fsvowtc2fme7n5y`)
- **Grounded On:** `SPEC-006`

# CONF-005: kek-1 Broker Envelope, Audit Chain & Code-Identity Suite

- **Governing SPEC:** `SPEC-006`
- **Vector Path:** `internal/keyvault/kek/testdata/codesignclient/main.go`
- **Runner Tools:** `TOOL-002` (confined `-race -count=1 ./pkg/kekclient ./internal/keyvault/kek ./cmd/mac-keyvault-kek`) & `TOOL-006` (`tools/codesigntest` opt-in macOS native code-identity lane)

## Coverage Matrix
1. Closed strict `kek-1` envelope/payload parsing, ECIES unwrap + `KCV` HMAC verification, zero-copy buffer clearing, and 10 closed wire error codes.
2. Hash-chained `audit.jsonl` torn-tail detection and pre-response `fsync`.
3. `pkg/kekclient` metadata-only `Preflight` (`<= 103` B socket path), process-group kill/reap on cancel, and macOS audit-token code-identity / hardened-runtime / library-validation inspection.

---

### CONF-006: Dual-Purpose Mnemonic Recovery, Seed & Root-Grants Leaf Vectors

- **Key:** `CONF-006` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `7` · **Revision:** `r2` (`rev_x2frqr4vi542bjioqtyzfglnnq`)
- **Grounded On:** `SPEC-014`, `SPEC-022`, `SPEC-029`

# CONF-006: Dual-Purpose Mnemonic Recovery, Seed & Root-Grants Leaf Vectors

- **Governing SPECs:** `SPEC-014`, `SPEC-022`, `SPEC-029`
- **Vector Path:** `internal/keyvault/testdata/recovery/{bip32-vectors.json,reference-public.json,reference-root-grants.json,v1-public-record.json,v1-public-ciphertext.json}`
- **Runner Tools:** `TOOL-002` (`scripts/keyvault-test-confined.sh -race -count=1 ./internal/keyvault ./internal/seedsetup ./internal/owneridentity ./internal/ownerkey ./cmd/keyvault-seed ./cmd/mac-keyvault`) & standalone `./tools/recoveryreference`

## Coverage Matrix
1. Official BIP-39 24-word wordlist SHA-256 pin, BIP-32 17 xpub/path vectors, NIP-06 `m/44'/1237'/0'/0/0`, Namecoin BIP-84 `m/84'/7'/0'`, and BIP-85 v2.1.0 `m/83696968h/2h/7h` even-Y normalization cross-checked against independent `tools/recoveryreference` oracle.
2. `keyvault-recovery/1` & `/2` binding domains, `KVN1`/`KVG1` plaintext framing, `attachment_exists` deletion guard, and `recovery_outcome_unknown` discipline.
3. Reusable `keyvault-seed` pin/install/TTY confirmation workflow and `owneridentity` planted-literal source guard.

---

### CONF-007: Multi-Use Grant r8.2 & Linux Verification View Interop Corpus

- **Key:** `CONF-007` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `9` · **Revision:** `r2` (`rev_6jjgohq6rct7czsottkpwt454u`)
- **Grounded On:** `SPEC-016`, `SPEC-023`, `SPEC-030`, `SPEC-035`

# CONF-007: Multi-Use Grant r8.2 & Linux Verification View Interop Corpus

- **Governing SPECs:** `SPEC-016`, `SPEC-023`, `SPEC-030`, `SPEC-035`
- **Vector Path:** `interop/multi-use-grants/cases/` (89 canonical case files / 109 steps), `internal/grants/testdata/mu-legacy-c0146d26/`, `internal/grants/testdata/linux-coverage/unknown.json`
- **Runner Tools:** `TOOL-002` (`TestMUInteropVectors`, `TestLinuxInteropVectors`), `TOOL-007` (`cmd/mu-interop-vectors`), `TOOL-003` (`tools/suiterunner`), & `TOOL-009` (`scripts/verifier-latency-confined.sh` p95 gate)

## Coverage Matrix
1. 89 canonical `swarm-envelope/2` r8.2 interop cases covering Mac P-256 + Linux Ed25519 grants, attestations, step-8 vs step-9 precedence (`M-N-out-of-scope-and-revoked`), single-right `once` (`M-N-use-refill`), revocation unions, and snapshot rollback refusal.
2. `LinuxApplicationSource` 4-binding composition, exact-ID attestation fetch, second-sample generation drift, and A1 vs A2 assurance enforcement.
3. `linuxProviderView` `1 MiB`/`128`/`4096`/`2s` caps, atomic `MUP1` journal commit & anti-downgrade, `LinuxAdmissionDomain` `100ms` fence, and hosted 40-run p95 `<= 80ms` / max `< 100ms` latency gate.

---

### CONF-008: Namecoin process2, Protected Journal & Lab Projection Suite

- **Key:** `CONF-008` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `7` · **Revision:** `r2` (`rev_e2l65vyzlby3fzxy7fo2ufn4fu`)
- **Grounded On:** `SPEC-019`, `SPEC-025`, `SPEC-026`

# CONF-008: Namecoin process2, Protected Journal & Lab Projection Suite

- **Governing SPECs:** `SPEC-019`, `SPEC-025`, `SPEC-026`
- **Vector Path:** `internal/namecoinwire/testdata/`, `internal/namecoinpsbt/testdata/`, `internal/namecoinprocess/testdata/`, `internal/keyvault/testdata/recovery/process2/`, `interop/namecoin-registration/`
- **Runner Tools:** `TOOL-002` (`scripts/keyvault-test-confined.sh -race -count=1 ./internal/namecoin* ./lab/... ./interop/namecoin-registration`), `TOOL-005`, & `TOOL-008`

## Coverage Matrix
1. `keyvault-namecoin-psbt/2` `all-four-before-release` & `two-stage` registration plans, Core28 minimums, fee caps, and 21 closed refusal codes.
2. Process/2 `fd5` `KVCY1` custody handoff, `fd4` 2-frame `KVNS` status-r3 protocol, 11-descriptor close audit, and post-launch `outcome_unknown`.
3. `127.0.0.1:47739` kernel exclusion gate, `KVNA1`/`KVJF1`/`KVNS1`/`KVNT2`/`KVNT1` HKDF-authenticated journal integrity, `KVAD1` sole-principal adoption, and `lab/namecoinwrapper` + `lab/sealwatch` Unicode-fold-rejecting RPC projections.

---

### CONF-009: Nostr BIP-340 & Agent-Nostr Enrollment Conformance Suite

- **Key:** `CONF-009` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `5` · **Revision:** `r2` (`rev_5ntj6obrvsfng2qpsb5k3glntu`)
- **Grounded On:** `SPEC-007`, `SPEC-013`

# CONF-009: Nostr BIP-340 & Agent-Nostr Enrollment Conformance Suite

- **Governing SPECs:** `SPEC-007`, `SPEC-013`
- **Vector Path:** `internal/keyvault/testdata/nostr/bip340.csv` (19 official BIP-340 rows) + `public-points.json` (32 points) + `internal/keyvault/testdata/agent-nostr/` (10 positive/mutant fixtures)
- **Runner Tool:** `TOOL-002` (`scripts/keyvault-test-confined.sh -race -count=1 ./internal/keyvault ./cmd/mac-keyvault ./tools/agentnostrfixture`)

## Coverage Matrix
1. All 19 official BIP-340 Schnorr rows (0–14 positive/negative verified; 15–18 variable-length explicitly refused by 32-byte digest-only API) and 32 x-only / `npub` encoding vectors.
2. Legacy `keychain-acl` vs recovery `enclave-wrapped-keychain` separation and `--expected-npub` deletion guard.
3. `agent-nostr` `KVAN1` 69B plaintext & 150B ECIES mutant vectors (`kvax1` domain, metadata binding mismatch, scalar `0`/`n`/`n+3`, key mismatch) and strict enrollment receipt verification.

---

### CONF-010: Root-Grants Storage ACL Allowlist & KVQP1 Qualification Suite

- **Key:** `CONF-010` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `6` · **Revision:** `r2` (`rev_bzgs24fc73d7vlgrl5jlohpcsu`)
- **Grounded On:** `SPEC-017`

# CONF-010: Root-Grants Storage ACL Allowlist & KVQP1 Qualification Suite

- **Governing SPEC:** `SPEC-017`
- **Vector Path:** `internal/rootqualification/testdata/observed/h4-frames.json` (intended 1437B & stored 2199B `KVQP1` baselines)
- **Runner Tools:** `TOOL-002` (`./internal/rootqualification`, `./internal/codesignpolicy`, `./internal/keyvault -tags kvqfault`), `TOOL-004` (`tools/recoverybuild --root-storage-qualification-only`), & `TOOL-006`

## Coverage Matrix
1. Exact positive multiset matching of all 5 admitted macOS Keychain ACL shapes (`encrypt`, `change`, `release`, `partition`, `integrity`) and refusal of nil policy, extra apps, wildcard DRs, or unexpected prompt bits.
2. Closed 4-role release code-signing policy (`Vault`, `Helper`, `Seed`, `Qualification`) with pinned leaf SHA-1/SHA-256, Team ID, hardened runtime `0x10000`, and empty entitlements.
3. Exclusive `created-item.pending`/`created-item.json` & `cleanup.pending`/`cleanup.json` receipt FSM, `KVQP1` binary framing, and closed diagnostic `Stage` codes.

---

### CONF-011: Root Trust-Contract v2 Countersign Carrier Conformance Suite

- **Key:** `CONF-011` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `8` · **Revision:** `r2` (`rev_6jwb5vat7zb5mh6kmsdcl32f7y`)
- **Grounded On:** `SPEC-034`

# CONF-011: Root Trust-Contract v2 Countersign Carrier Conformance Suite

- **Governing SPEC:** `SPEC-034`
- **Vector Path:** `internal/keyvault/testdata/vectors/{CONTRACT-27-CONTROLS.json,SHARED-CARRIER-VECTORS-22.json,VECTORS-19-r3.json,root-grants-sign-request-v2.json}` (mirrored in `cmd/mac-keyvault-enclave/testdata/`)
- **Runner Tools:** `TOOL-002` (Go `-race -count=1 ./internal/keyvault ./cmd/mac-keyvault-namecoin-archive`) & `TOOL-005` (Swift `RootGrantsTrustContractV2Tests.swift`, `RootGrantsTrustContractCountersignTests.swift`)

## Coverage Matrix
1. Exact 9-rule ordered parser refusal taxonomy (`R1 CONTRACT_ENCODING` through `R9 DELEGATE_NO_NOTARY` / `CONTRACT_DELEGATE`) across Go and Swift mirrored vectors (`CONTRACT-27-CONTROLS.json`).
2. `SHARED-CARRIER-VECTORS-22.json` and `VECTORS-19-r3.json` verifying raw countersign `SHA256` vs prefixed `swarma-grant-v3` digest separation, inclusive signing windows, and scope-text binding.
3. Two-recheck (`KVR3`/`KVR4`) C1 helper wire protocol, 36-byte `KVG2` completion ACK, closed helper status codes `1..24`, and `Outcome:"unknown"` preservation.

---

