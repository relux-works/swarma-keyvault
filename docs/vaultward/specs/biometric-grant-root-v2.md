# Touch-ID-only P-256 protected grant root successor

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `TASK-261110-zxq4bt README`
- `.task-board/.resources/TASK-261110-zxq4bt/keeper-touchid-root-amendment-r3.md; 2026-11-10 owner amendment`

## 2. Terminology and numbered rule inventory

- VW-BIOMETRIC-GRANT-ROOT-V2-001 [decided]: Agent delegation root signing MUST use qualified Secure Enclave P-256 Signing with privateKeyUsage+biometryAny and fresh owner presence; login password/watch/software fallback MUST NOT admit.

- VW-BIOMETRIC-GRANT-ROOT-V2-002 [decided]: Existing v1 root/history MUST remain intact; presence=true and userPresence are insufficient evidence for biometric-only policy.

- VW-BIOMETRIC-GRANT-ROOT-V2-003 [decided]: Absent independently qualified existing public custody evidence, protected issuance MUST select a distinct explicitly enrolled v2 purpose/root, not relabel v1 generation.

- VW-BIOMETRIC-GRANT-ROOT-V2-004 [decided]: Each receiver MUST independently enroll the exact new root pin and explicit compatible attestation/publisher bindings.

- VW-BIOMETRIC-GRANT-ROOT-V2-005 [open]: Historical root-v2 requirement is distinct from later seed-derived secp256k1 root-grants leaf; profiles MUST NOT silently substitute these roots. Implementations MUST refuse the affected operation until its stated gates pass.

- VW-BIOMETRIC-GRANT-ROOT-V2-006 [open]: Native biometric-positive and passcode-fallback-negative qualification and actual immutable binary adoption remain separate. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Distinguish Signing vs KeyAgreement, biometryAny vs userPresence, exact v2 pin vs v1/wrong/unknown root; denied/unavailable presence and password fallback refuse; preserve valid old work-grant behavior.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
