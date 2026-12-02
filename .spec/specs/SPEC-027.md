<!-- axiloom-spec-sync: key=SPEC-027 type=spec state=accepted rev_no=3 rev_id=rev_th4urthndf2kpbxvzaqyyaqp34 -->

> **Key:** `SPEC-027` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_th4urthndf2kpbxvzaqyyaqp34`)
> **Grounded On:** [SPEC-001](./SPEC-001.md), [SPEC-018](./SPEC-018.md)
> **Supports:** [SPEC-032](./SPEC-032.md)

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
