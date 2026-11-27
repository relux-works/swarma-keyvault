# New-key SSH bridge, confirmation and namespace audit

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `docs/keyvault-ssh-new-keys.md:18`
- `docs/keyvault-ssh-new-keys.md:108`

## 2. Terminology and numbered rule inventory

- VW-SSH-BRIDGE-001 [decided]: SSH agent MUST serve explicitly generation-pinned P-256 identities only; socket MUST be 0600 in owned real 0700 directory and kernel peer UID MUST equal owner. Existing sockets/files MUST NOT be replaced.

- VW-SSH-BRIDGE-002 [decided]: The agent MUST cap 16 clients, 32 identities, 256 KiB requests and two-minute idle/incomplete connections; unsupported operations/extensions/flags MUST refuse. Expiry and policy MUST recheck before private use; expired in-flight signatures MUST be discarded.

- VW-SSH-BRIDGE-003 [decided]: Confirmation hooks MUST execute directly with bounded timeout and validated data. Unattended signing MUST use exact SSHSIG namespace restriction and synced private audit before returning signature; audit failure MUST poison further signing. Unlock expiry MUST NOT extend through sleep.

- VW-SSH-BRIDGE-004 [open]: Forwarding/destination constraints and same-UID principal isolation are not implemented. Namespace git authenticates namespace, not a Git object. Native presence/ACL acceptance remains separate. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Golden SSHSIG, tamper, real local Git sign/push, UID/socket privacy, policy change, limits, concurrent/cancel/audit failure controls.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
