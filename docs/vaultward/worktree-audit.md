# Vaultward worktree audit — 2026-11-27
Read-only inspection of all 25 registered worktrees (main plus 24 auxiliary). Baseline main: eb103c8f361ce430589c50b26e42604c43b2e83e.
## Landing verdict
No unlanded production fix was found. Preserve unique branch tips and detached tips in a bundle; preserve dirty diagnostics as patches plus untracked files. Then remove auxiliary worktrees and repository scratch. Existing committed history already contains the useful native, root, signer, verifier and provider changes. Do not cherry-pick obsolete security policy over newer policy.
| Worktree (relative) | HEAD | Status | Unique commits vs main | Ignored files | Verdict |
| --- | --- | --- | --- | --- | --- |
| `.` | `eb103c8f361c` | 4 status entries | 0 | 176792 | main; keep local bindings |
| `.temp/BUG-261104-qyxo1u/worktree` | `13c83a3c2512` | clean | 2 | 0 | superseded; see below |
| `.temp/TASK-261031-i4flbf/worktree` | `16b51d6e6b60` | clean | 0 | 8148 | already in main |
| `.temp/TASK-261031-vzlv4f/validity-worktree` | `fd4f82289dc5` | clean | 0 | 3 | already in main |
| `.temp/TASK-261104-yuspvf/worktree` | `c7d157ca7795` | clean | 0 | 1 | already in main |
| `.temp/TASK-261105-b04fk1/worktree` | `ae6656bb482b` | clean | 1 | 0 | superseded; see below |
| `.temp/TASK-261105-gpi6n5/worktree` | `ed2651175f39` | clean | 1 | 0 | superseded; see below |
| `.temp/TASK-261105-h5w6lp/worktree` | `fcebb857dc55` | clean | 0 | 1 | already in main |
| `.temp/TASK-261109-p90l9g/integration-worktree` | `32cc47157691` | clean | 6 | 0 | superseded; see below |
| `.temp/TASK-261109-p90l9g/signer-fixture` | `1045aac3ea20` | clean | 3 | 0 | superseded; see below |
| `.temp/TASK-261109-p90l9g/t1-source-A` | `fcaf645a6efc` | 6 status entries | 0 | 0 | dirty instrumentation exactly reproduces committed patches; archive |
| `.temp/TASK-261109-p90l9g/t1-source-B` | `82886f1d90e3` | 6 status entries | 0 | 0 | dirty instrumentation exactly reproduces committed patches; archive |
| `.temp/TASK-261109-p90l9g/t1-worktree` | `4718635d0539` | clean | 2 | 0 | historical diagnostic only; archive |
| `.temp/TASK-261109-p90l9g/verifier-fixture` | `12b3ffac1993` | clean | 1 | 0 | superseded; see below |
| `.temp/TASK-261109-p90l9g/worktree` | `768abf5fa329` | clean | 5 | 0 | superseded; see below |
| `.temp/TASK-261111-hk60d8/host-health-worktree` | `41e0c71b0ddb` | clean | 0 | 18 | already in main |
| `.temp/TASK-261112-awv4yp/worktree` | `2c1036b74945` | clean | 0 | 0 | already in main |
| `.temp/TASK-261112-e7zsl3/worktree` | `41e0c71b0ddb` | 103 status entries | 0 | 0 | dirty files match main or earlier main revisions |
| `.temp/TASK-261112-fvc5zf/facade-review/worktree` | `3915b8464466` | clean | 0 | 0 | already in main |
| `.temp/TASK-261112-fvc5zf/private-review/worktree` | `08a507419c78` | clean | 0 | 0 | already in main |
| `.temp/TASK-261112-fvc5zf/record-review/worktree` | `9e51b7f4eeb6` | clean | 0 | 0 | already in main |
| `.temp/TASK-261112-fvc5zf/sdk-compat-worktree` | `5241458b0b61` | clean | 0 | 308 | already in main |
| `.temp/TASK-261112-fvc5zf/trimpath-worktree` | `5d899e3eb681` | clean | 0 | 122 | already in main |
| `.temp/TASK-261112-fvc5zf/worktree` | `41e0c71b0ddb` | 33 status entries | 0 | 0 | dirty files match main or earlier main revisions |
| `.temp/TASK-261117-ih1ifa/worktree` | `1a504d29f283` | clean | 0 | 14716 | already in main |

## Unique commit disposition
- `a542d6546abf1c33bd117e845efd4e32986bd44d`, `13c83a3c2512ee3e5773c4981288f75aacee721a`: superseded by `937fb0c`. docs/local-provider-attempts.md, local_mediator.go, local_provider.go and local_provider_test.go are byte-identical. Main parser selects the first stream boundary across LF/CRLF; main tests add legitimate whitespace and adjacent-response controls.
- `ae6656bb482b1824acef6b8230aea8428b05a7ed`: skill WIP superseded by expanded installed-source skill references and current OWNER-SITTING/agent-nostr authority boundaries. Older operational examples would weaken current policy.
- `ed2651175f390782b48cf77101418762450a3971`: git cherry reports exact patch-equivalent already in main.
- `a0ed39550c78320147cbeafed908a7f73f1f371e`, `1fbf435dd3c6e792c58283088842f41b395718e3`, `cef1c9c5ce7bef521439b4b398eab1f368c42a4f`, `6ad32c2bef168d4126368d2943f4fe40fa7bb5fd`, `32cc4715769153210425dafb9c06d3b408c623a1`: exact patch-equivalents already in main.
- `6998ed60a14f410bc583eab86a5f3127dc8f506b`, `5c72ed5e536914e8adf0bd6813c7dcdb495a0478`, `95a079d30c5ee5c3a2a551c06cc2ef34cc5c43ee`, `768abf5fa329166408c1f619e4c0d6e2932e5498`: exact patch-equivalents already in main.
- `28fcf5f81e659817029dd6b8e915301ee791a2e6`, `484ac06eb9f8b1f365451802921fe81a8650dfdf`: crypto process cleanup retained; upstream_process_control_test.go and upstream_process_test.go are exact matches. Main crypto_repair_test.go additionally covers chainhash tests.
- `04ab4088fb1f99342b06fab8217c99caa4f71549`: exact patch-equivalent already in main. `ded56be50bb8ee708289e980c018adb2323341e9`, `1045aac3ea204722aaaf0e60dac69eb8f622a7fb`: superseded by explicit-principal policy in `bb52dc7`, `096c0ac`, `7786532`, `5916ccf`. Current signer requires owner explicitly; old signer defaults an operator identity.
- `12b3ffac1993cc5b35074b569018b4db7c9bbd82`: verifier mirror work superseded by those same explicit-principal changes. Main uses an independently installed enrollment principal and optional RequireOwner assertion; old LocalVerifierForOwner fixed-default route is obsolete.
- `1b9e9e913a462e3ca7d9063d8d2e517b2a49274f`, `4718635d0539284ee0a5955b1ae98ef340aba561`: unique ABBA diagnostic coordinator, frozen A/B commits and branch-specific CI job. Preserve as historical diagnostic work; no production correctness fix and no reason to activate old CI experiment.

## Dirty files and preservation

- `t1-source-A` and `t1-source-B` each modify linux_admission_evidence.go, linux_verifier_timing_test.go, mu_state.go, verifier_latency_harness_test.go and scripts/verifier-latency-confined.sh; each adds internal/grants/zz_verifier_storage_diagnostic_test.go. `git apply --reverse --check` against diagnostic branch patches/main.patch and patches/r8.patch succeeds, proving their dirty content exactly represents committed instrumentation. Preserve binary diffs and untracked files before removal. This observer introduces diagnostic storage events and synthetic delay/error controls; it is not a product change.
- `feat/namecoin-route-a-signer`: 306 modified/untracked file paths. 259 are byte-identical to current main; every remaining file matches a historical main revision. Most are `2f4a987c27`, with root records in `9e51b7f4ee` and root recovery in `662623f944`. README.md and UNRESOLVED_QUESTIONS.md also match `2f4a987c27`. No unique source file remains. Current main adds later protocol/ACL/tty/native refinements, so do not copy backwards.
- `feat/recovery-root-grants-leaf`: 33 untracked files. 27 match main exactly. Remaining 6 match `662623f944`, `9e51b7f4ee`, `2f4a987c27` or `aeb47a6305`; main root terminal tests improve full malformed-input controls in `08a5074`. No unique source file remains.
- Other auxiliary worktrees have clean tracked/untracked status. Eight have ignored `.temp` content: extraction 8148 paths, grants-validity 3, identity-grants 1, mu-envelope 1, host-health 18, sdk-compat 308, trimpath 122, agent-nostr 14716. These are disposable artifacts; do not publish their contents or treat executables as qualified.

## Process use and limits

`lsof -n -a -d cwd -F pn` found no process cwd beneath the auxiliary `.temp` worktree paths. Process argument inspection found no command referencing a `/swarma-keyvault/.temp/` path. These are instantaneous checks, not proof against future users; check again immediately before deletion. No owner-presence, key-store, private signing, native qualification or live service command was executed by this audit.

Full per-worktree JSON metadata is `/tmp/vaultward-worktree-data.json`. It includes statuses, unique commits, cherry-equivalence, ignored path inventories and dirty comparison details. Keep it private and outside Git. Main's 176792 ignored paths at initial scan include all nested worktrees, caches and historical artifacts; this count is not independent of auxiliary counts.

Historical `.temp` and `.task-board` paths above identify evidence preserved in the private external recovery archive before cleanup. They are not current workspace paths.
