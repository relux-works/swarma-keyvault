<!-- axiloom-spec-sync: key=AXIOM-001 type=axiom state=accepted rev_no=1 rev_id=rev_xa7lxddnwzhnbo27kahb7vuw3q -->

> **Key:** `AXIOM-001` · **Type:** `axiom` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_xa7lxddnwzhnbo27kahb7vuw3q`)
> **Supports:** [SPEC-001](./SPEC-001.md), [SPEC-005](./SPEC-005.md)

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
