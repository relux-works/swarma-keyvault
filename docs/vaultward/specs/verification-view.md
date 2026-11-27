# Bounded verification view, atomic plans and final admission fence

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `docs/linux-verification-state-safeguards.md:22`
- `docs/linux-verification-provider-view.md:1`

## 2. Terminology and numbered rule inventory

- VW-VERIFICATION-VIEW-001 [decided]: Complete immutable view MUST cap 1MiB,128 records/reads,4096 ID bindings,2s staging and private diagnostic <=1024 bytes; retain nil/empty distinction and original monotonic observation/earliest expiry. Missing history/opaque assurance MUST refuse.

- VW-VERIFICATION-VIEW-002 [decided]: Time/watermark/exact-ID plans MUST commit atomically with nonce/use in one MUP1 reservation frame in existing mu.journal; frame <=276784 bytes, no second authority journal/chunk/eviction. After MUP1, legacy reservations/downgrade MUST refuse.

- VW-VERIFICATION-VIEW-003 [decided]: Admission domain MUST exclude source replacement through real final reverify/effect entry using original 100ms deadline before contention/journal open. Late synchronous storage MUST finish before refusal; no detached writes or effect after deadline. UNKNOWN keeps full history and holds.

- VW-VERIFICATION-VIEW-004 [open]: Protected-source identity/read admission/clock/restore fence/storage guarantee remain absent; provider effects disabled. GrantRoot installation is premise, not implemented Matrix-master chain or inferred consent. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- 40 fresh nonrace attempts/path, zero retries/warmup; advisory p95<=80ms AND max<100ms. Final path MUST demonstrate timely effect entry, synchronous durable reopen proof and >=1 success; completion latency separately reported without threshold. Race controls MUST retain synthetic monotonic seam only privately.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
