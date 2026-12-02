<!-- axiloom-spec-sync: key=CONF-007 type=conformance state=accepted rev_no=2 rev_id=rev_6jjgohq6rct7czsottkpwt454u -->

> **Key:** `CONF-007` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r2` (`rev_6jjgohq6rct7czsottkpwt454u`)
> **Grounded On:** [SPEC-016](./SPEC-016.md), [SPEC-023](./SPEC-023.md), [SPEC-030](./SPEC-030.md), [SPEC-035](./SPEC-035.md)

# CONF-007: Multi-Use Grant r8.2 & Linux Verification View Interop Corpus

- **Governing SPECs:** `SPEC-016`, `SPEC-023`, `SPEC-030`, `SPEC-035`
- **Vector Path:** `interop/multi-use-grants/cases/` (89 canonical case files / 109 steps), `internal/grants/testdata/mu-legacy-c0146d26/`, `internal/grants/testdata/linux-coverage/unknown.json`
- **Runner Tools:** `TOOL-002` (`TestMUInteropVectors`, `TestLinuxInteropVectors`), `TOOL-007` (`cmd/mu-interop-vectors`), `TOOL-003` (`tools/suiterunner`), & `TOOL-009` (`scripts/verifier-latency-confined.sh` p95 gate)

## Coverage Matrix
1. 89 canonical `swarm-envelope/2` r8.2 interop cases covering Mac P-256 + Linux Ed25519 grants, attestations, step-8 vs step-9 precedence (`M-N-out-of-scope-and-revoked`), single-right `once` (`M-N-use-refill`), revocation unions, and snapshot rollback refusal.
2. `LinuxApplicationSource` 4-binding composition, exact-ID attestation fetch, second-sample generation drift, and A1 vs A2 assurance enforcement.
3. `linuxProviderView` `1 MiB`/`128`/`4096`/`2s` caps, atomic `MUP1` journal commit & anti-downgrade, `LinuxAdmissionDomain` `100ms` fence, and hosted 40-run p95 `<= 80ms` / max `< 100ms` latency gate.
