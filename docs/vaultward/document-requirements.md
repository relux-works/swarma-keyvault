# Vaultward requirements audit (2026-11-27)

Scope: all README, UNRESOLVED_QUESTIONS, LOGBOOK and docs/*.md, native repository skill references, agreed MU r8.2 interoperability contract; source checkout eb103c8. This is extraction of recorded requirements, not evidence of every original founder conversation. Owner-attributed decisions are distinguished from derived engineering contracts. No board, git, custody or external effect was mutated.

## Explicit founder decisions (source provenance)

- F01 — New SSH keys only (2026-10-15). Existing SSH keys, GitHub/GitLab registrations, host configuration, signing settings and corporate infrastructure stay untouched; no import, migration, replacement or retirement. New service onboarding uses fresh names/files and refuses collisions. Source: docs/keyvault-ssh-new-keys.md:3.
- F02 — Certificates/grants remain local (2026-10-31), with an agent-facing API and configurable provider synchronization. A certificate can contain multiple grants; finite validity is capped at ten calendar years; reissue/expansion requires a fresh owner signature. This broad layer is not established by the narrow source extraction. Source: README.md:345.
- F03 — Finish Mac owner grants and ensure Linux cross-platform support (2026-11-05 16:51 MSK); agreed r8.2 specifies the bilateral boundary. Source: interop/multi-use-grants/CONTRACT.md:5.
- F04 — Every agent gets its own keypair against its exact identity without manual repeated issuance; one-time owner Touch ID/delegation before manager automation (2026-11-16). Requirements-owner policy permits admitted manager issuance/enrollment, own-enrolled-agent signing/reconciliation only; shared-user policy does not authenticate CLI callers. Source: agents/skills/swarma-keyvault/references/nostr.md:5,65.
- F05 — Namecoin choices delegated to Vanya; issue needed key material through the applicable admitted route (2026-11-17). The dated quote grants no arbitrary private operation or identity creation authority. Source: same reference:75.
- F06 — Owner creates logical agent identity; selected deployment's system administrator retains administrative registration route; Keyvault holds each new account token; each agent receives only its own key; Keyvault owns this contract and Link refers to it (2026-11-19). Immutable Link custody-decision record pending. Other deployments require their own decision. Source: docs/agent-enrollment.md:114.
- F07 — Recorded accepted d202 review choices: Russian full review/title, full subject MXID, exact fingerprint tail, Moscow instants, identical short digest cue in post/prompt, adoption only at owner sitting. Source: docs/so59uu-source-r2.md:84.

The ten-year F02 certificate cap, one-year MU grant cap, 30-minute a2a PoC, and other narrower windows are distinct profile scopes. They MUST NOT be collapsed into a universal duration or used to widen a narrower grant.

## Root axiom proposal

VAULTWARD-ROOT: owner authority, exact identity/key/generation/public pin, narrow typed operations, explicit custody boundaries and empirical qualification govern all private actions. Parsing, public signatures, installation, enrollment, persistence, issuance and effect authority remain separate. Open constructs fail closed. UNKNOWN after possible effects preserves evidence and holds, never automatic retry/reset/cleanup. Same-UID policy/code/files do not prove hostile-principal isolation. Source extraction/adoption never silently migrates keys or replaces trusted binaries.

Historical `.temp` and `.task-board` paths above identify evidence preserved in the private external recovery archive before cleanup. They are not current workspace paths.
