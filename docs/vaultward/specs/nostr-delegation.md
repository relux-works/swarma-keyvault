# Protected Nostr delegation contract and receiver seam

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `TASK-261110-hmpfvx README; dated owner 2026-11-10`
- `TASK-261110-zxq4bt README; root amendment r3`

## 2. Terminology and numbered rule inventory

- VW-NOSTR-DELEGATION-001 [decided]: Nostr delegation MUST bind admitted grantee and Nostr key, allowed event kinds, interval and use policy with revocation/expiry.

- VW-NOSTR-DELEGATION-002 [decided]: The typed caller/key-role boundary MUST prevent generic no-presence owner digest signing from bypassing delegation presence.

- VW-NOSTR-DELEGATION-003 [decided]: Reuse admitted grant/1 and swarm-envelope/2 contracts; a transport key or valid request signature MUST NOT supply delegation authority.

- VW-NOSTR-DELEGATION-004 [open]: Exact keeper interaction and relay/client counterpart profiles require owning acceptance before implementation/adoption; no generic signing shortcut. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Valid admitted delegation vs wrong grantee/key/kind/window/use/revocation; raw no-presence owner digest route refuses for protected delegation.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
