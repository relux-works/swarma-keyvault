# Future repository-bound reproducible release signer

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `.temp/startup-261031/release-signer-requirements-r1.md; 2026-10-30 requirements projection`

## 2. Terminology and numbered rule inventory

- VW-TYPED-RELEASE-SIGNER-001 [decided]: Future release signing MUST accept an admitted repository and exact commit, verify owner signature/default-branch landing/independent exact-head review, build itself through a pinned reproducible route, and sign only build-bound output.

- VW-TYPED-RELEASE-SIGNER-002 [decided]: Repository/identifier pairs MUST be positively allowlisted; signatures MUST enter append-only log with posted audit.

- VW-TYPED-RELEASE-SIGNER-003 [decided]: Per-tool classification MUST identify whether the tool holds/binds secrets; those releases require owner presence bound to repository, commit, identifier and actual output hash.

- VW-TYPED-RELEASE-SIGNER-004 [decided]: Builds MUST run outside the keyholding account without signer-home/Keychain access, using pinned toolchain, local toolchain selection, readonly modules, trimpath, verified sums and no go generate.

- VW-TYPED-RELEASE-SIGNER-005 [open]: Preparation projection, no published implementation or accepted wire schema. Concrete schema/domain/version/replay/output/audit contract and certificate/native adoption remain unresolved. Implementations MUST refuse the affected operation until its stated gates pass.

- VW-TYPED-RELEASE-SIGNER-006 [open]: This is distinct from implemented kek-1 and later child-issuer grant-key artifact signing; neither provides generic sign(bytes). Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Unadmitted repo, unsigned/nondefault/unreviewed head, wrong identifier, caller binary input, signer custody read attempt, changed output under old approval, missing required presence and audit failure produce no signature.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
