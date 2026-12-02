<!-- axiloom-spec-sync: key=SPEC-036 type=spec state=accepted rev_no=3 rev_id=rev_wwyf27tgjxhqu73exjkwzwb2jq -->

> **Key:** `SPEC-036` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_wwyf27tgjxhqu73exjkwzwb2jq`)
> **Grounded On:** [SPEC-020](./SPEC-020.md), [SPEC-033](./SPEC-033.md)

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
