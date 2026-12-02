<!-- axiloom-spec-sync: key=CONF-008 type=conformance state=accepted rev_no=2 rev_id=rev_e2l65vyzlby3fzxy7fo2ufn4fu -->

> **Key:** `CONF-008` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r2` (`rev_e2l65vyzlby3fzxy7fo2ufn4fu`)
> **Grounded On:** [SPEC-019](./SPEC-019.md), [SPEC-025](./SPEC-025.md), [SPEC-026](./SPEC-026.md)

# CONF-008: Namecoin process2, Protected Journal & Lab Projection Suite

- **Governing SPECs:** `SPEC-019`, `SPEC-025`, `SPEC-026`
- **Vector Path:** `internal/namecoinwire/testdata/`, `internal/namecoinpsbt/testdata/`, `internal/namecoinprocess/testdata/`, `internal/keyvault/testdata/recovery/process2/`, `interop/namecoin-registration/`
- **Runner Tools:** `TOOL-002` (`scripts/keyvault-test-confined.sh -race -count=1 ./internal/namecoin* ./lab/... ./interop/namecoin-registration`), `TOOL-005`, & `TOOL-008`

## Coverage Matrix
1. `keyvault-namecoin-psbt/2` `all-four-before-release` & `two-stage` registration plans, Core28 minimums, fee caps, and 21 closed refusal codes.
2. Process/2 `fd5` `KVCY1` custody handoff, `fd4` 2-frame `KVNS` status-r3 protocol, 11-descriptor close audit, and post-launch `outcome_unknown`.
3. `127.0.0.1:47739` kernel exclusion gate, `KVNA1`/`KVJF1`/`KVNS1`/`KVNT2`/`KVNT1` HKDF-authenticated journal integrity, `KVAD1` sole-principal adoption, and `lab/namecoinwrapper` + `lab/sealwatch` Unicode-fold-rejecting RPC projections.
