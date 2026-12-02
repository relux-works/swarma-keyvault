<!-- axiloom-spec-sync: key=SPEC-038 type=spec state=accepted rev_no=3 rev_id=rev_xkxc4eelrtc6wtzebyutjsqdsi -->

> **Key:** `SPEC-038` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_xkxc4eelrtc6wtzebyutjsqdsi`)
> **Grounded On:** [SPEC-002](./SPEC-002.md), [SPEC-017](./SPEC-017.md), [SPEC-025](./SPEC-025.md), [SPEC-035](./SPEC-035.md)

# SPEC-038: Conformance, confinement, native qualification and release hygiene

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's multi-lane verification, macOS Keychain confinement (`sandbox-exec` + cgo canary), 6-fixture offline CI harness (`tools/suiterunner`), hosted bubblewrap non-race latency lane, macOS serial code-identity lane (`tools/codesigntest`), matched native build/qualification receipts (`tools/recoverybuild`), and repository release hygiene.

**Out of Scope (Abstract Subsystem Boundaries):** External GitHub-hosted CI runner infrastructure (`ubuntu-24.04` ephemeral VMs), macOS OS sandbox/Keychain/codesign kernels, external secondary build hosts, and operator Keychain/Enclave custody environments are explicitly **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-QUALIFICATION-CI-001` [decided]: macOS software/fake tests MUST inherit exec-level confinement (`scripts/keyvault-test-confined.sh` running `/usr/bin/sandbox-exec` with `scripts/keyvault-no-keychain.sb` denying `SecurityServer`/`securityd`/`secd`/`ctkd`/`trustd`/`security.agent`/`security.authhost` mach-lookups and writes under `Library/Keychains`, with `MAC_KEYVAULT_SKIP_KEYCHAIN=1`) BEFORE native startup; real Keychain/biometrics MUST run in a separate attended lane. In-process `keychaingate` MUST verify confinement via a read-only nonexistent-item `SecItemCopyMatching` canary requiring exact `OSStatus == -50` (any other status exits `1`; never silent missing-gate pass).
- `VW-QUALIFICATION-CI-002` [decided]: Full CI suites MUST run `-race -count=1` and `go vet` with all `6` independently pinned offline lab fixture binaries (`LAB_KEYVAULT_CLI`, `LAB_CANDIDATE_KEYVAULT_CLI`, `LAB_TEST_SIGNER`, `LAB_COMPOSE`, `LAB_OWN_NODE`, `LAB_NODE_FIXTURE_CLI`, derived from `.github/fixtures/pinned-lab.bundle` SHA-256 `d0e442e3...abcd89`, `GOMAXPROCS=2`, `GOFLAGS='-mod=readonly -p=2'`, Unix sockets `< 104` B, `>= 72` MU interop vectors); missing fixtures MUST report `NOT RUN` and exit nonzero (never silently skipped as green). Serial macOS code-identity tests (`tools/codesigntest`) MUST run under exclusive account lock (FD 3, `0600`, `nlink==1`), healthy host-watch checks, boot UUID binding, max `1` retained run tree, and `10m` post-exit cleanup retention.
- `VW-QUALIFICATION-CI-003` [decided]: Exact signed source (`git verify-commit --raw`), matched artifacts, and runtime checks MUST precede adoption claims. `tools/recoverybuild` MUST enforce `darwin`, exact `go1.26.10` matching `go.mod`, empty `GOROOT`, absolute `go` path, clean git tree, `MACOSX_DEPLOYMENT_TARGET=14.0`, and matching `keyvault-native-archive/1` (`archive-receipt.json`) hashes. Uncompiled Swift or skipped native cases remain unverified.
- `VW-QUALIFICATION-CI-004` [decided]: Transient caches, scratch files, and logs MUST reside outside the repository (e.g. OS temp/cache dirs); SSH-signed commits (`git commit -S`, zero AI attribution) and `axiloom validate --strict` (`0/0`) MUST evidence landing. Existing installed trusted binary paths and Keychain ACLs MUST NEVER be repointed automatically.
- `VW-QUALIFICATION-CI-005` [open]: Historical native Swift test adjustments and `-trimpath` tool discovery remain separate runtime qualification gates; portable or `-race` software fixtures MUST NEVER be reported as live native custody proof.
- `VW-QUALIFICATION-CI-006` [open]: Historical build docs and receipt-bound native archive generation retain legacy staging paths until migrated under their own reviewed change; all new scratch work MUST stay outside the repo.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Linux Complete-Suite Supervisor (`tools/suiterunner`):** Linux-only (`PR_SET_CHILD_SUBREAPER` + `/proc/self/task/*/children` reaping; refuses macOS); default/max `--timeout=30m`, single `5s` cleanup budget; exclusive `0600` JSON report `{reason, cause, exit_code, root_exit, reaped, elapsed_ns, first_signal, observed_causes}` with cause precedence `deadline > canceled > active-reap-refused > exit > success`.
- **Hosted Verifier Non-Race Sandbox (`scripts/verifier-latency-confined.sh`):** Disposable `ubuntu-24.04` amd64 VM only, pinned `bubblewrap_0.9.0-1ubuntu0.3_amd64.deb` (SHA-256 `2461f1be...3094`), `bwrap --die-with-parent --unshare-all --clearenv` with RO mounts, `tools/verifiertoolchain` exact Go version match, offline `go test -count=1 -v ./internal/grants`, and `verifier-private-cleanup.py` (`st_dev` + `mnt_id` verified, max `100000` entries, depth `128`, `12s` timeout).
- **Confinement Gate Verdict:** `sandbox-exec` + `OSStatus == -50` canary -> `Admit` confined test execution; any unconfined status -> hard `Close` (`exit 1`).

## 4. Wire, CLI, Config & Registry Contract

- **Root `Makefile` Scripting Facade:** `.PHONY: spec-sync vet test test-confined build` where `spec-sync` runs `axiloom spec sync --commit` (never hand-editing or hand-merging `.spec/`).
- **Runners & Guards:** `scripts/keyvault-test-confined.sh`, `scripts/keyvault-build-guard.sh`, `scripts/verifier-{hosted-package,hosted-userns,latency-confined}.sh`, `tools/suiterunner`, `tools/codesigntest`, `tools/recoverybuild`, `tools/verifiertoolchain`.

## 5. Honest Threat Model, Security & Access Control Invariants

- Confinement prevents accidental developer/CI Keychain reads or Touch ID prompts during software tests; it is NOT a hostile-code sandbox. Hosted latency runs are valid only on clean disposable runners; local dev machines cannot claim hosted p95 qualification.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suites & Runners:** `TOOL-002` (`scripts/keyvault-test-confined.sh`), `TOOL-003` (`tools/suiterunner`), `TOOL-004` (`tools/recoverybuild`), `TOOL-006` (`tools/codesigntest`), `TOOL-009` (`scripts/verifier-latency-confined.sh` + `tools/verifiertoolchain`), exercising `./internal/keyvault/keychaingate`, `./internal/codesigntest`, `./internal/nativebuild`, `./tools/suiterunner`, `./tools/recoverybuild`.
- **Maturity:** `vectors` (automated confinement, fixture pinning, and Linux supervisor tests pass under `-race`; live native Swift/Touch ID qualification remains `open`).
