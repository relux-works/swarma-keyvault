<!-- axiloom-spec-sync: key=SPEC-034 type=spec state=accepted rev_no=3 rev_id=rev_5i2lhkhaszgugd3txp6pcbnaqu -->

> **Key:** `SPEC-034` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_5i2lhkhaszgugd3txp6pcbnaqu`)
> **Grounded On:** [SPEC-026](./SPEC-026.md), [SPEC-029](./SPEC-029.md)
> **Supports:** [CONF-011](./CONF-011.md)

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
