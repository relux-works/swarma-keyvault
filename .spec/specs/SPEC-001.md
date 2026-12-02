<!-- axiloom-spec-sync: key=SPEC-001 type=spec state=accepted rev_no=4 rev_id=rev_t3wtpcp653avrqlmcrvqi6t7mm -->

> **Key:** `SPEC-001` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_t3wtpcp653avrqlmcrvqi6t7mm`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [SPEC-002](./SPEC-002.md), [SPEC-003](./SPEC-003.md), [SPEC-004](./SPEC-004.md), [SPEC-010](./SPEC-010.md), [SPEC-012](./SPEC-012.md), [SPEC-020](./SPEC-020.md), [SPEC-027](./SPEC-027.md), [SPEC-033](./SPEC-033.md), [SPEC-039](./SPEC-039.md)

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
