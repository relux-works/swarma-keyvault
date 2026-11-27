# Certificate canonical representation and local lifecycle primitives

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `README.md:343`
- `README.md:409`

## 2. Terminology and numbered rule inventory

- VW-CERTIFICATE-CODECS-001 [decided]: Canonical bounded payloads MUST bind explicit issuer/subject/audience/cycle/use/repository and half-open validity; exact owner SPKI MUST verify signatures. DELETE matching MUST require paired CREATE same cycle.

- VW-CERTIFICATE-CODECS-002 [decided]: Logical uses MUST retain separate certificate_id/entry_id/operation_use_id; request IDs/cycles MUST NOT refill allowance. Same signed ID with distinct envelope/signature MUST be collision. Revocation MUST match retained authority/target and refuse future scheduling.

- VW-CERTIFICATE-CODECS-003 [decided]: Physical journal scanning MUST validate genesis-to-EOF chain/budget and return no partial summary on malformed tail; MUST NOT repair/truncate. Activation codec MUST preserve exact envelope and MUST NOT imply activation, trust or durability.

- VW-CERTIFICATE-CODECS-004 [open]: Native activation, complete RESERVED reconciliation, clock/revocation/reissue lifecycle, protected rollback witness and configurable sync remain separate. Empty physical history is not authenticated genesis. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Exact-byte positive/negative certificate, revocation, collision, frame/activation codec and 64MiB scanner controls; state/effect gates independently checked.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
