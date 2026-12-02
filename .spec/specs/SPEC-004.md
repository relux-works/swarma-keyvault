<!-- axiloom-spec-sync: key=SPEC-004 type=spec state=accepted rev_no=3 rev_id=rev_kwfuumwdnvmavjpinh7b4i7f5m -->

> **Key:** `SPEC-004` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_kwfuumwdnvmavjpinh7b4i7f5m`)
> **Grounded On:** [SPEC-001](./SPEC-001.md)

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
