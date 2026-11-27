# Same-mnemonic third root-grants leaf and typed private operations

## 1. Abstract, scope and non-goals

This specification records the audited Vaultward requirements for this domain. It does not authorize custody operations or establish native/live qualification. Acceptance records this inventory; open proposals retain their original status.

Source baseline: `eb103c8`; migration date: 2026-11-27.

Provenance:
- `TASK-261112-fvc5zf README; owner d315 dated 2026-11-12`
- `TASK-261112-oqn57f README`
- `internal/keyvault/testdata/recovery/root-grants-vectors.md`
- `internal/keyvault/testdata/recovery/root-grants-records.md`
- `internal/keyvault/testdata/recovery/root-grants-private.md`
- `docs/recovery.md`
- `docs/root-storage-acl-policy.md`
- `README.md; cmd/mac-keyvault/recovery_root_grants.go`

## 2. Terminology and numbered rule inventory

- VW-RECOVERY-ROOT-GRANTS-LEAF-001 [decided]: Owner d315 requires a third personal root-grants authority from SAME numbered 24-word recovery phrase in SAME reusable seed utility, alongside retained Nostr/Namecoin; existing pair/records MUST remain unchanged.

- VW-RECOVERY-ROOT-GRANTS-LEAF-002 [decided]: Fixed profile namecoin-landlord-root/1 MUST derive bip85-hdseed-wif/1 at permanent path m/83696968h/2h/7h; no caller path/index, WIF/private export or generic digest shortcut. Normalize valid scalar to even-Y secp256k1 K for BIP340 and ECDSA seal use.

- VW-RECOVERY-ROOT-GRANTS-LEAF-003 [decided]: Before random/seal/write, rederive and match BOTH retained Nostr/Namecoin public pins/origin and complete canonical pair metadata hash, including v1 inheritance and v2 split/equal identity forms with independent generations; mismatches refuse without mutation.

- VW-RECOVERY-ROOT-GRANTS-LEAF-004 [decided]: Exact explicit root identity/generation MUST select keyvault-root-grants/1 under fixed root namespace, canonical metadata/pair binding, K, seal point 02||K and P2PKH script; no latest, overwrite, adoption or implicit migration.

- VW-RECOVERY-ROOT-GRANTS-LEAF-005 [decided]: Sealed keyvault-root-grants-ciphertext/1 MUST bind KVG1 plus SHA256(domain NUL complete-canonical-metadata) plus normalized scalar, use fresh qualified Enclave wrapping, sole-owning signed vault ACL and biometry-any-per-signature with no password/export fallback.

- VW-RECOVERY-ROOT-GRANTS-LEAF-006 [decided]: Numbered 1..24 word input and END MUST use controlling foreground tty, owned buffers, original 900s deadline, bounded cleanup and no argv/env/files/stdin/IPC secret carrier.

- VW-RECOVERY-ROOT-GRANTS-LEAF-007 [decided]: One existing mutation guard MUST span preflight, attended derivation/sealing and atomic create-only add; verified public readback and unchanged retained pair precede stored receipt; uncertain add/readback/pair change remains UNKNOWN with no retry/new generation/rollback/delete.

- VW-RECOVERY-ROOT-GRANTS-LEAF-008 [decided]: Typed attach-root-grants, root-grants-pub and review-sign-grant-v3 MUST enforce exact operation/profile/record/authority/digest/review and native admission gates; public id-value contains only validated Nostr/root pins and creates no enrollment/publication/effect authority.

- VW-RECOVERY-ROOT-GRANTS-LEAF-009 [open]: Source fixture texts explicitly leave actual native sealing/wrapping/sole-vault ACL, archive/helper/TTY docking, fresh-all3 creation/restore, live typed signing and release/adoption qualification separate; current implementation evidence MUST be assessed per exact revision. Implementations MUST refuse the affected operation until its stated gates pass.

- VW-RECOVERY-ROOT-GRANTS-LEAF-010 [open]: This derived secp256k1 root MUST NOT be conflated with separate biometric P256 grants-owner-v2 or generic owner-document signing. No signing/Keychain/owner sitting is authorized by this specification audit. Implementations MUST refuse the affected operation until its stated gates pass.

## 3. State machine, verdicts and data model

The cited domain contract supplies its states, transitions and typed records. Admit requires every selected gate; Refuse ends an inadmissible attempt; Close terminates the session. A possible effect with uncertain evidence remains UNKNOWN with its journal and held allowance; it MUST NOT become success through retry or reset. These common verdict words MUST NOT replace an existing protocol wire enum.

## 4. Wire, CLI, configuration and registry contract

The exact schema names, CLI selectors, limits, digest domains and refusal ordering in the cited contracts MUST be preserved. Unknown-member handling MUST follow each cited schema: closed formats refuse unknown members; explicitly permitted nonconflicting extension members remain permitted. Duplicate/aliased known members, malformed required encodings and unsupported variants MUST refuse without silent repair. This inventory defines no new wire profile or implicit operational default.

## 5. Threat model, security and access control

Authority MUST come from separately trusted enrollment and exact public pins; request fields, file paths and display aliases MUST NOT grant it. Same-UID files, locks, sockets and process labels do not establish hostile-principal isolation. Software fixtures and local checks MUST NOT be represented as native custody, authentic transport, protected time or live provider evidence.

## 6. Conformance matrix, vectors and mutation/race gates

- Published BIP85/BIP32/BIP340 and independent reference; word/order/count/checksum/wrong-leaf/no-presence controls; wrong retained pins/path/pair/created/hash/generation, odd or out-of-range scalar, wrong K, ciphertext/tag/recipient/binding corruption; same guard/collision/UNKNOWN/clear-alias controls.
- Actual owner/native qualification must prove fresh biometric positive and password-fallback negative, item owner/foreign access, code identity, matched pair and release; software structural ciphertext parsing is not native proof.

Imported maturity: **prose**. Each normative rule MUST be traced to positive and negative controls before promotion to vectors; dual-impl and live-verified require their own evidence. Relevant behavioral changes MUST pass focused regressions, `-race -count=1`, static checks and `axiloom validate --strict`. Native/presence and real effects remain separate attended gates.
