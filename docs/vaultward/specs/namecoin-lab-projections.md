# Namecoin lab exact JSON projections and trust-contract receipt windows

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `README.md:706`
- `README.md:903`

## 2. Terminology and numbered rule inventory

- VW-NAMECOIN-LAB-PROJECTIONS-001 [decided]: Trust countersign receipt MUST report signed contract interval within authority window; final parent/helper signing checks MUST resample time after blocking reads. Authority/contract end MUST be inclusive under this contract and expiry MUST yield binding_mismatch without receipt/signature.

- VW-NAMECOIN-LAB-PROJECTIONS-002 [decided]: Node evidence MUST require exact Core spelling for every consumed field and reject duplicate/Unicode-casefold-equal aliases even for optional known fields. Unknown nonconflicting extensions MAY remain. Malformed seal evidence MUST remain UNKNOWN/RPC_UNAVAILABLE_OR_MALFORMED rather than positive spend proof.

- VW-NAMECOIN-LAB-PROJECTIONS-003 [decided]: Name-value swarma/keyvault/seal projections MUST reject alias-only known members, preserve unknown nonaliases and avoid canonicalizing member order/whitespace. Malformed replies MUST preserve latch state.

- VW-NAMECOIN-LAB-PROJECTIONS-004 [open]: Public/synthetic node fixtures establish JSON/signing-boundary behavior only, not live transport, native presence, protected custody or provider effects. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Shared carrier22 exact bytes/digests through independent Go/native lanes, expiry recheck neighbors; W7 record/projection graph valid/malformed/alias controls with pinned verifier/signer fixture environment.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
