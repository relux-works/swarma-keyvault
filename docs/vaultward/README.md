# Vaultward specification DAG

Audit date: 2026-11-27. Source baseline: `eb103c8`. Product: Vaultward; repository/module: swarma-keyvault.

Axiloom project: `vaultward` (`proj_wy7xr6tx2oikyikrxumg67lcte`). The knowledge dimension contains **AXIOM-001 and SPEC-001 through SPEC-038**, with explicit epistemic support. Each imported specification has six sections, numbered decided/open rules, source provenance and immutable revision `claims.maturity=prose`. Acceptance records requirements; it does not approve open proposals or prove implementation, native qualification, installation or deployment.

[Machine-readable DAG](specification-dag.json) records exact accepted revision IDs, parents and SHA-256 of each body. The files below mirror those exact board bodies.

| Knowledge key | Contract | Premises |
| --- | --- | --- |
| AXIOM-001 | [Vaultward owner authority and evidence](authority.md) | root axiom |
| SPEC-001 | [Founder product scope and authority boundaries](specs/product-authority.md) | AXIOM-001 |
| SPEC-002 | [P-256 custody, records and generation-bound signer](specs/custody-records.md) | SPEC-001 |
| SPEC-003 | [Certificate canonical representation and local lifecycle primitives](specs/certificate-codecs.md) | SPEC-001 |
| SPEC-004 | [Deferred weak and email identity grant profiles](specs/weak-email-identities.md) | SPEC-001 |
| SPEC-005 | [New-key SSH bridge, confirmation and namespace audit](specs/ssh-bridge.md) | SPEC-002 |
| SPEC-006 | [kek-1 broker, code identity and service custody](specs/kek-broker.md) | SPEC-002 |
| SPEC-007 | [Legacy Nostr BIP-340 custody and public verification](specs/nostr-custody.md) | SPEC-002 |
| SPEC-008 | [Typed repository owner issuance and exact review](specs/typed-issuance.md) | SPEC-002, SPEC-003 |
| SPEC-009 | [Exact UTF-8 owner-document review and signing](specs/owner-document.md) | SPEC-002 |
| SPEC-010 | [Future repository-bound reproducible release signer](specs/typed-release-signer.md) | SPEC-001, SPEC-002 |
| SPEC-011 | [Parked certificate-pinned key-access idea](specs/certificate-pinned-access-idea.md) | SPEC-002 |
| SPEC-012 | [Always-local grant store, agent facade, sync provider and audit architecture](specs/local-grant-facade-provider.md) | SPEC-001, SPEC-003 |
| SPEC-013 | [Manager-issued agent Nostr identity enrollment](specs/agent-nostr.md) | SPEC-007 |
| SPEC-014 | [Attended dual-purpose mnemonic recovery and seed release](specs/mnemonic-recovery.md) | SPEC-007 |
| SPEC-015 | [Local repository mediation, durable holds and provider observations](specs/local-mediation.md) | SPEC-008 |
| SPEC-016 | [Multi-use grant wire and cross-platform issuance r8.2](specs/mu-wire-issuance.md) | SPEC-008 |
| SPEC-017 | [Root-grants storage ACL allowlist and qualification](specs/root-storage-acl.md) | SPEC-014 |
| SPEC-018 | [Application-key a2a original-event verification and execution](specs/a2a-mediation.md) | SPEC-008, SPEC-015 |
| SPEC-019 | [Namecoin process2 paired custody and native transaction review](specs/namecoin-signing.md) | SPEC-014, SPEC-002 |
| SPEC-020 | [Owner-authorized agent registration and request-key enrollment proposal](specs/agent-enrollment.md) | SPEC-001, SPEC-002, SPEC-013 |
| SPEC-021 | [Protected Nostr delegation contract and receiver seam](specs/nostr-delegation.md) | SPEC-013, SPEC-016 |
| SPEC-022 | [Reusable per-purpose seed utility and explicitly configured grant owner](specs/generic-seed-owner-config.md) | SPEC-014 |
| SPEC-023 | [Multi-use receiver, revocation continuity and replay accounting](specs/mu-receiver-revocation.md) | SPEC-016, SPEC-018 |
| SPEC-024 | [Reviewed signing session and authenticated transport handoff](specs/reviewed-session.md) | SPEC-008, SPEC-018, SPEC-016 |
| SPEC-025 | [Namecoin protected journal, exclusion and sole-principal adoption](specs/namecoin-journal-adoption.md) | SPEC-019 |
| SPEC-026 | [Namecoin lab exact JSON projections and trust-contract receipt windows](specs/namecoin-lab-projections.md) | SPEC-019, SPEC-003 |
| SPEC-027 | [Encrypted Matrix sender proof and Claude/Codex effect qualification](specs/matrix-e2ee-qualification.md) | SPEC-001, SPEC-018 |
| SPEC-028 | [Touch-ID-only P-256 protected grant root successor](specs/biometric-grant-root-v2.md) | SPEC-021, SPEC-002 |
| SPEC-029 | [Same-mnemonic third root-grants leaf and typed private operations](specs/recovery-root-grants-leaf.md) | SPEC-014, SPEC-017 |
| SPEC-030 | [Linux Ed25519 evidence and application-source composition](specs/linux-evidence.md) | SPEC-016, SPEC-023 |
| SPEC-031 | [Publisher original-message admission and private-entry fence](specs/publisher-admission.md) | SPEC-023, SPEC-002 |
| SPEC-032 | [One-year owner authority design on Matrix cross-signing master identity](specs/matrix-master-owner-root.md) | SPEC-027 |
| SPEC-033 | [Dedicated child-rights issuer under separate macOS user](specs/child-only-issuer.md) | SPEC-001, SPEC-029 |
| SPEC-034 | [Pending root trust-contract countersign successor](specs/root-trust-countersign-successor.md) | SPEC-029, SPEC-026 |
| SPEC-035 | [Bounded verification view, atomic plans and final admission fence](specs/verification-view.md) | SPEC-030, SPEC-023 |
| SPEC-036 | [Open child-grant v4 source and host/custody integration register](specs/child-source-integration.md) | SPEC-033, SPEC-020 |
| SPEC-037 | [Deferred owner-grant artifact signing after child issuer](specs/grant-artifact-signing.md) | SPEC-033, SPEC-010 |
| SPEC-038 | [Conformance, confinement, native qualification and release hygiene](specs/qualification-ci.md) | SPEC-002, SPEC-017, SPEC-025, SPEC-035 |

The [dated founder inventory](founder-requirements.md) preserves legacy directions and their original proposed/parked status. [Document requirements](document-requirements.md) separates direct owner-attributed directions from derived interface contracts. [Worktree dispositions](worktree-audit.md) records every auxiliary checkout and why its changes were already landed, superseded or preserved as historical diagnostics.

Key open gates include production root ACL observations and mutation qualification; native biometric/custody adoption; authenticated enrollment/card/route contracts; protected Linux time, identity and rollback evidence; native publisher caller custody; complete reviewed sessions; Matrix E2EE runtime qualification; the separate-user child issuer; complete local grant facade/provider sync; and future release/artifact signing. Parked certificate-pinned access and weak/email identities stay parked.

The broad certificate ceiling is ten calendar years. MU grants retain their narrower one-calendar-year ceiling, and the a2a proof of concept retains its thirty-minute grant and five-minute request bounds. These limits are separate.

Use external private scratch under `/tmp` or `$TMPDIR` for new binaries, test output, logs and caches. Historical `.temp` build examples are not retained build artifacts. The native archive builder still requires receipt-bound repository staging; moving that implementation needs a separate reviewed change, not a guessed path substitution.

Verification for this consolidation: all 39 board bodies and 63 support edges checked; `axiloom validate --strict` reports 0 errors and 0 warnings; `go vet ./...` passes; confined `-race -count=1` tests pass for `internal/grants`, `cmd/swarma-keyvault` and `tools/labtestsigner`. This documentation change does not qualify native/private operations or represent a full-suite/live-runtime pass.

All 24 auxiliary worktrees are retired after their refs and four dirty snapshots were preserved in a verified private Git bundle/patch archive. Legacy board records and selected founder source artifacts were archived before removing `.task-board` and `.temp`. Only the main worktree remains. The archive location is in the local audit handoff; raw historical artifacts are excluded from Git.
