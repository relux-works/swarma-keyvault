# Publisher original-message admission and private-entry fence

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `docs/publisher-caller-admission.md:23`
- `docs/publisher-caller-admission.md:146`

## 2. Terminology and numbered rule inventory

- VW-PUBLISHER-ADMISSION-001 [decided]: publisher-call/1 MUST accept exact bounded five-field flat message, immutable original received-message witness, scope/epoch/nonce and protected policy; claimed PID/path/hash/nonce MUST NOT supply native sender identity.

- VW-PUBLISHER-ADMISSION-002 [decided]: Typed PublishCurrent MUST derive snapshot/entries/time/cadence/digest internally, hold exclusive per-key revoke/private-entry fence, durably reserve before held-key resolution, revalidate original witness/current policy/key facts before one silent signature and durably publish complete verified envelope.

- VW-PUBLISHER-ADMISSION-003 [decided]: No production key capability/adapter MUST be fabricated: NewReceiver MUST remain native_unavailable everywhere until prerequisites supplied. All post-entry failures MUST retain reservation/private_outcome_unknown without retry; completed exact replay MAY return retained public receipt.

- VW-PUBLISHER-ADMISSION-004 [open]: Actual sender/exec/forwarding/attachment enforcement; exclusive existing-key custody excluding generic/old/blob paths; independently protected policy/releases/entries/replay/time; durable native fence/publication; minimum SDK/platform and approved-program-copy vs specific-job policy are open. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Synthetic same-bytes admitted/foreign sender and spoofed-field pairs, cancellation callbacks, held-key/policy substitution, revocation/cadence/persistence/unknown controls; no native success claimed.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
