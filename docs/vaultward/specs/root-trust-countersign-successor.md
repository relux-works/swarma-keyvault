# Pending root trust-contract countersign successor

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `.temp/TASK-261115-tywzr1/trust-countersign-r3-23/R3-SOURCE-CONTRACT.md`

## 2. Terminology and numbered rule inventory

- VW-ROOT-TRUST-COUNTERSIGN-SUCCESSOR-001 [decided]: Proposed trust-contract countersign MUST remain distinct from authority/1 rental, existing final Grant v3 and public multi-use grants; configured owner remains NOT_ISSUABLE absent exact accepted instance values.

- VW-ROOT-TRUST-COUNTERSIGN-SUCCESSOR-002 [decided]: The proposed authority/2 branch MUST bind exact swarma-trust-contract/2 canonical bytes and independently recomputed digest, explicit zero-depth/no-spend instance, issuer/grantee/record/window/seal/actions/repos and ordered countersign then final grant operations.

- VW-ROOT-TRUST-COUNTERSIGN-SUCCESSOR-003 [decided]: Contract countersign raw SHA256 and final Grant v3 prefixed digest MUST NOT interchange; each purpose independently validates full bytes and verifies exact installed root.

- VW-ROOT-TRUST-COUNTERSIGN-SUCCESSOR-004 [decided]: Existing two parent rechecks, bounded private request, one consumed fresh presence attempt, signature verification, exact completion ACK, empty EOF, close and clean same-child wait MUST all precede a success receipt; no biometric reuse/retry/deadline reset.

- VW-ROOT-TRUST-COUNTERSIGN-SUCCESSOR-005 [decided]: Malformed or lost results and attempted-exchange cancellation/timeout/protocol uncertainty MUST retain UNKNOWN; local parser success or signature frame alone is not complete receipt.

- VW-ROOT-TRUST-COUNTERSIGN-SUCCESSOR-006 [open]: Source/Mac agreement accepts finite C1-C3 inputs, but final exact R3 acceptance explicitly remains pending. No authority/2 instance, implementation, issuance or private-use authorization follows. Implementations MUST refuse the affected operation until its stated gates pass.

- VW-ROOT-TRUST-COUNTERSIGN-SUCCESSOR-007 [open]: Proposed purpose-specific API/schema/native symbols are contract candidates, not current implemented public endpoints. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Separate valid contract/final-grant signatures and cross-purpose failures; exact first-refusal order; root-only/no-spend and scope-text hashes; 8192/8193 contract bounds; late ACK/EOF/wait/cancellation/status14-16 preserve uncertainty; no helper/native entry on local parser refusal.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
