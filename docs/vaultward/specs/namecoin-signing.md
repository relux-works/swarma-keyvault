# Namecoin process2 paired custody and native transaction review

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `README.md:313`
- `docs/namecoin-native.md:1`
- `docs/namecoin-native.md:61`

## 2. Terminology and numbered rule inventory

- VW-NAMECOIN-SIGNING-001 [decided]: Explicit process-contract2 MUST enable sign-psbt only; absent selector MUST retain contract1. Vault MUST admit retained child against build-pinned helper CDHash before releasing one bounded fd5 Namecoin-only selected-pair frame. Helper MUST NOT read paired Keychain item or receive Nostr envelope.

- VW-NAMECOIN-SIGNING-002 [decided]: Native review MUST render complete immutable parsed transaction facts, accounts/pins/lineage/all inputs/outputs/scripts/values/fees/policy and exact unsigned bytes before fresh Touch ID without password fallback. Caller digest/summary MUST NOT replace facts.

- VW-NAMECOIN-SIGNING-003 [decided]: Same child writer/descriptors/status/ACK/output signature verification/wait MUST all complete under original deadline before SUCCESS. UNKNOWN MUST retain output and publish no result/final transaction; no retries or helper/pin override.

- VW-NAMECOIN-SIGNING-004 [open]: Positive native signing, code identity, pair custody, biometric review, protected durability and installed adoption remain separate unqualified gates; process2 does not enable journal initialization/reconciliation. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Bounded codecs/software subprocess/fd5 EOF/barrier/deadline tests; Swift malformed-ACK+missing-EOF control, actual native complete review/presence and result verification.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
