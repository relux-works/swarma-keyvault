<!-- axiloom-spec-sync: key=SPEC-030 type=spec state=accepted rev_no=3 rev_id=rev_nbq4xvmazk6aobohckvgabmlrq -->

> **Key:** `SPEC-030` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_nbq4xvmazk6aobohckvgabmlrq`)
> **Grounded On:** [SPEC-016](./SPEC-016.md), [SPEC-023](./SPEC-023.md)
> **Supports:** [CONF-007](./CONF-007.md), [SPEC-035](./SPEC-035.md)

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
