<!-- axiloom-spec-sync: key=SPEC-005 type=spec state=accepted rev_no=4 rev_id=rev_7new37nhubnx5pnwldvc32pp64 -->

> **Key:** `SPEC-005` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_7new37nhubnx5pnwldvc32pp64`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md), [SPEC-002](./SPEC-002.md)
> **Supports:** [CONF-003](./CONF-003.md)

# SPEC-005: New-key SSH bridge, confirmation and namespace audit

## 1. Abstract, Scope & Non-Goals

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

This specification defines VaultWard's read-only OpenSSH agent bridge (`mac-keyvault ssh-agent`) for newly created generation-pinned P-256 keys, its direct-exec confirmation hook protocol (`confirm-dialog`), strict `SSHSIG` namespace filtering, timed wall-clock unlock expiry, and fail-closed `fsync`-backed signing audit log.

**Out of Scope (Abstract Subsystem Boundaries):** OpenSSH client/server implementations, Git CLI and external Git hosting providers, OS process managers (`launchd`), OS GUI scripting runtimes (`osascript`), and OS Keychain/Enclave ACL adoption are **out of scope**.

## 2. Terminology & Numbered Rule Inventory

- `VW-SSH-BRIDGE-001` [decided]: `ssh-agent` MUST serve `1..32` explicitly generation-pinned P-256 keys (`<service>/<purpose>@<VERSION>`, `VERSION` in `1..2147483647`, duplicate pubkeys refused). The UNIX socket MUST be created as a new path (`0600`) inside an owned real `0700` directory without replacing existing files/sockets; kernel-attested peer UID MUST equal `os.Getuid()` before any protocol reply.
- `VW-SSH-BRIDGE-002` [decided]: The agent MUST enforce caps of `16` concurrent clients, `32` identities, `256 KiB` (`262144` B) max packet length, and `2m` per-request read/write deadline (`2s` shutdown grace). Only `SSH_AGENTC_REQUEST_IDENTITIES (11)` and `SSH_AGENTC_SIGN_REQUEST (13)` with `flags==0` are admitted; all other ops, extensions (including `session-bind@openssh.com`), and nonzero flags MUST refuse with `SSH_AGENT_FAILURE (5)`. Key policy, SPKI match, and expiry MUST recheck before private use; expired in-flight signatures MUST be discarded.
- `VW-SSH-BRIDGE-003` [decided]: Confirmation hooks MUST execute directly (no shell, fixed system `PATH`, isolated process group `Setpgid:true`, timeout `(0, 1m]` default `15s`, executable owned by owner or UID `0`, non-group/world-writable, no setuid/setgid/sticky). Unattended signing MUST enforce exact `SSHSIG` namespace (`^[A-Za-z0-9][A-Za-z0-9@._-]{0,63}$`) and write+`fsync` a private `0600` (`Nlink==1`, `Flock` + `SameFile` verified) JSONL audit record before emitting `SSH_AGENT_SIGN_RESPONSE`; any audit write/sync failure MUST withhold the signature and permanently poison (`broken=true`) further signing. `--unlock-for` (`(0, 24h]`) MUST track wall clock (immune to sleep pause).
- `VW-SSH-BRIDGE-004` [open]: Forwarding destination constraints and hostile same-UID isolation are not implemented. `--sign-namespace git` authenticates the SSHSIG namespace only, not a Git commit/tag object structure. Native Touch ID/ACL qualification remains separate.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Unlock & Poison FSM:** `Starting` (validate keys, optional `unlock` confirmation, bind socket `0600`, lock+sync audit log, emit single readiness JSON/text line) -> `Serving` -> (`DeadlineExpired` | `Signal` -> close clients, verify socket `(dev,ino,mode,ctime)`, unlink, exit `0`) | (`AuditIOError` -> withhold signature, set `broken=true`, refuse all subsequent sign requests).
- **Confirmation Stdin JSON (`<= 4096 B`):** `{"purpose":"sign"|"unlock","address":...,"version":N,"fingerprint":"SHA256:<43b64>","sha256"?:<64hex>,"until"?:<RFC3339>}`. Raw message bytes are NEVER passed to the hook. `confirm-dialog --wait [1s..55s]` returns exit `0` ONLY on exact `<Grant>|false\n`.
- **SSHSIG Wire Blob:** literal `"SSHSIG"` || `string namespace` || `string reserved ("")` || `string hash_alg ("sha256"|"sha512")` || `string hash (32B|64B)` || empty trailing bytes.
- **Audit JSONL Record:** `{time(RFC3339Nano UTC), outcome("signed"|"refused"), reason?, address?, version?, fingerprint?, namespace?, hash_algorithm?, message_hash_prefix?(16hex), digest_prefix(16hex), client_pid?}`.

## 4. Wire, CLI, Config & Registry Contract

- **CLI:**
  - `mac-keyvault [--json] ssh-agent --socket PATH --key S/P@V [...] [--confirm-exec ABS] [--confirm-arg ARG]... [--confirm-timeout 15s] [--confirm-when sign|unlock|both] [--unlock-for DUR] [--sign-namespace NS] [--audit-log ABS]`
  - `mac-keyvault confirm-dialog [--wait 12s]`
- **Wire Framing:** `uint32 BE len (1..262144)` || `payload`. Type `11` (len 1) -> `12` (`ecdsa-sha2-nistp256` blobs + comments). Type `13` (`flags==0`, no trailing bytes) -> `14` (`ecdsa-sha2-nistp256` mpint `R, S`, self-verified). Every refusal returns type `5` (`SSH_AGENT_FAILURE`) without leaking backend errors.
- **Exit Codes:** `0` clean exit/expiry/confirmed, `2` usage (missing flags, `--confirm-*` without `--confirm-exec`, `unlock|both` without `--unlock-for`), `3` `confirmation_required`, `1` operational/audit failure.

## 5. Honest Threat Model, Security & Access Control Invariants

- Same-UID processes can connect to the agent socket, tamper with the local audit file, or drive GUI dialogs via OS Accessibility; hardware user presence requires `--enclave --user-presence`.
- `client_pid` in audit logs is diagnostic only (subject to FD passing and PID reuse). `ForwardAgent` exposes signing capability to remote peers without key export.
- Never touches pre-existing `$HOME/.ssh` keys, configs, or external SSH agent sockets.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Conformance Suite:** `internal/keyvault/testdata/ssh-agent/message.sig` + `./internal/keyvault` (`ssh_agent_test.go`, `ssh_sshsig_test.go`, `ssh_socket_*_test.go`) + `./cmd/mac-keyvault` (`ssh_agent_test.go`, `confirm_dialog*_test.go`), linked under `CONF-003` / `TOOL-002`.
- **Maturity:** `vectors` (confined `-race -count=1`; native Touch ID & GUI dialog remain attended).
