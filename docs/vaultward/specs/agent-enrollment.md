# Owner-authorized agent registration and request-key enrollment proposal

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `docs/agent-enrollment.md:1`
- `UNRESOLVED_QUESTIONS.md:26`

## 2. Terminology and numbered rule inventory

- VW-AGENT-ENROLLMENT-001 [decided]: Owner alone MUST create logical identity. Proposed per-identity secp256k1 request-key enrollment MUST bind authoritative accepted Pulse card revision/reservation, byte-exact full+compact names, selected homeserver and explicit H1 origin/consumer; Pulse view/CLI names MUST NOT prove acceptance.

- VW-AGENT-ENROLLMENT-002 [decided]: Matched custody process MUST itself perform authenticated create-only/admin registration and receive/store token; relay processes MUST refuse. Tokens/route credentials/private key MUST never enter agent/IPC/argv/env/log/public record/journal/cache/hash preimage. Admin credential MUST remain at route.

- VW-AGENT-ENROLLMENT-003 [decided]: Native code admission, finite owner-issued K3 operation authority, explicit current session policy, local unused slot and finite public write set MUST pass before any reservation/journal. Complete authority/identity/peer/principal/caps MUST recheck before submission, token custody and native create. Remote freshness MUST use authenticated created-account evidence, never local absence.

- VW-AGENT-ENROLLMENT-004 [decided]: Only exact committed operation receipt MUST permit finite public metadata publication; exact replay MUST reuse result without effects. Unknown registration/lost token/interrupted create/write MUST leave destination blocked; only recorded owner act MUST reconcile. No retry/adopt/rotate/replacement.

- VW-AGENT-ENROLLMENT-005 [open]: Contract remains PROPOSED: accepted naming-v2 card/resolver/reservation representation, immutable dated Link custody record, B2 authorization mechanism, native admission/session policy/storage/implementation/use path remain absent. Live registration MUST refuse before reservation/network. Post-enrollment token use/release requires separate accepted contract. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Full contract-control matrix including own reservation vs earlier reservation, pre-reservation zero writes, final K3 expiry/revoke and H1 changes, other-server/user/account-existing response, no token leak, exact receipt replay and UNKNOWN preserved.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
