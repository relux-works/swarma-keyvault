# Vaultward — Specification Snapshot (`.spec/`)

> Generated directly from published Axiloom `knowledge` nodes (`accepted`, `superseded`, `deprecated`, `retired`). Do not hand-edit; refresh via `make spec-sync` or `axiloom spec sync --commit`.

- **Project:** `Vaultward` (`proj_wy7xr6tx2oikyikrxumg67lcte`)
- **Board Sequence (`board_seq`):** `534`
- **Published Nodes:** `52` (`90` epistemic edges)
- **Artifacts:** [SPEC-COMPILED.md](./SPEC-COMPILED.md) · [spec-graph.json](./spec-graph.json) · `./specs/<KEY>.md`

## Table of Contents & Status

| Key | Type | State | Support | Rev | Title |
|---|---|---|---|---|---|
| [AXIOM-001](./specs/AXIOM-001.md) | `axiom` | `accepted` | `supported` | r1 (`rev_xa7lxddnwzhnbo27kahb7vuw3q`) | Vaultward owner authority and evidence |
| [SPEC-001](./specs/SPEC-001.md) | `spec` | `accepted` | `supported` | r4 (`rev_t3wtpcp653avrqlmcrvqi6t7mm`) | SPEC-001: Founder product scope and authority boundaries |
| [SPEC-002](./specs/SPEC-002.md) | `spec` | `accepted` | `supported` | r3 (`rev_zeptxg2xcykbk43qaghabjde5i`) | SPEC-002: P-256 custody, records and generation-bound signer |
| [SPEC-003](./specs/SPEC-003.md) | `spec` | `accepted` | `supported` | r3 (`rev_upfmfdosstxvnsc6l7wb4oehy4`) | SPEC-003: Certificate canonical representation and local lifecycle primitives |
| [SPEC-004](./specs/SPEC-004.md) | `spec` | `accepted` | `supported` | r3 (`rev_kwfuumwdnvmavjpinh7b4i7f5m`) | SPEC-004: Deferred weak and email identity grant profiles |
| [SPEC-005](./specs/SPEC-005.md) | `spec` | `accepted` | `supported` | r4 (`rev_7new37nhubnx5pnwldvc32pp64`) | SPEC-005: New-key SSH bridge, confirmation and namespace audit |
| [SPEC-006](./specs/SPEC-006.md) | `spec` | `accepted` | `supported` | r3 (`rev_2j56t3luwke4cqwoncwjr2epwm`) | SPEC-006: kek-1 broker, code identity and service custody |
| [SPEC-007](./specs/SPEC-007.md) | `spec` | `accepted` | `supported` | r3 (`rev_f7vgdcxbam3ozbhqhn5w754fky`) | SPEC-007: Legacy Nostr BIP-340 custody and public verification |
| [SPEC-008](./specs/SPEC-008.md) | `spec` | `accepted` | `supported` | r3 (`rev_m6deecmvculu76eipvreqnkymy`) | SPEC-008: Typed repository owner issuance and exact review |
| [SPEC-009](./specs/SPEC-009.md) | `spec` | `accepted` | `supported` | r3 (`rev_a3kg5ebcuaz6xx2tvnhbcdwq3u`) | SPEC-009: Exact UTF-8 owner-document review and signing |
| [SPEC-010](./specs/SPEC-010.md) | `spec` | `accepted` | `supported` | r3 (`rev_3xfan2l5n42i7qoxo35hk6yexm`) | SPEC-010: Future repository-bound reproducible release signer |
| [SPEC-011](./specs/SPEC-011.md) | `spec` | `accepted` | `supported` | r3 (`rev_7oxxk3j24gfindnwkxs6zc6n74`) | SPEC-011: Parked certificate-pinned key-access idea |
| [SPEC-012](./specs/SPEC-012.md) | `spec` | `accepted` | `supported` | r3 (`rev_piwnn2jew5i43jl6kattvalwqe`) | SPEC-012: Always-local grant store, agent facade, sync provider and audit architecture |
| [SPEC-013](./specs/SPEC-013.md) | `spec` | `accepted` | `supported` | r3 (`rev_3xo4wrfs34uzpyb3fbyg5jjvqm`) | SPEC-013: Manager-issued agent Nostr identity enrollment |
| [SPEC-014](./specs/SPEC-014.md) | `spec` | `accepted` | `supported` | r3 (`rev_4lrj6yhgntqynxwvmb7u7swu3m`) | SPEC-014: Attended dual-purpose mnemonic recovery and seed release |
| [SPEC-015](./specs/SPEC-015.md) | `spec` | `accepted` | `supported` | r3 (`rev_pkfvzmjtoa6x44hhrehsr5gahe`) | SPEC-015: Local repository mediation, durable holds and provider observations |
| [SPEC-016](./specs/SPEC-016.md) | `spec` | `accepted` | `supported` | r3 (`rev_zdjmo3donr4fxkir2ynmjxho3q`) | SPEC-016: Multi-use grant wire and cross-platform issuance r8.2 |
| [SPEC-017](./specs/SPEC-017.md) | `spec` | `accepted` | `supported` | r3 (`rev_wwhwsfr4i566ncymcgf3wo5c5m`) | SPEC-017: Root-grants storage ACL allowlist and qualification |
| [SPEC-018](./specs/SPEC-018.md) | `spec` | `accepted` | `supported` | r3 (`rev_cdiyqodh24neosgowht7ir4qvy`) | SPEC-018: Application-key a2a original-event verification and execution |
| [SPEC-019](./specs/SPEC-019.md) | `spec` | `accepted` | `supported` | r3 (`rev_3bpyacm7iq2vxvla3bmbkvf4fq`) | SPEC-019: Namecoin process2 paired custody and native transaction review |
| [SPEC-020](./specs/SPEC-020.md) | `spec` | `accepted` | `supported` | r3 (`rev_ydgcizj54aadqau7ncuskkzfhm`) | SPEC-020: Owner-authorized agent registration and request-key enrollment proposal |
| [SPEC-021](./specs/SPEC-021.md) | `spec` | `accepted` | `supported` | r3 (`rev_rkuav3ws7xsfdokxcddudcnatq`) | SPEC-021: Protected Nostr delegation contract and receiver seam |
| [SPEC-022](./specs/SPEC-022.md) | `spec` | `accepted` | `supported` | r3 (`rev_urilqhcs4kvsq65mkcwcwcxdvq`) | SPEC-022: Reusable per-purpose seed utility and explicitly configured grant owner |
| [SPEC-023](./specs/SPEC-023.md) | `spec` | `accepted` | `supported` | r3 (`rev_sq7p4z57y3jmyo3d5ger3agszq`) | SPEC-023: Multi-use receiver, revocation continuity and replay accounting |
| [SPEC-024](./specs/SPEC-024.md) | `spec` | `accepted` | `supported` | r3 (`rev_uv6jn2va6lbkwkbmvmn7joezra`) | SPEC-024: Reviewed signing session and authenticated transport handoff |
| [SPEC-025](./specs/SPEC-025.md) | `spec` | `accepted` | `supported` | r3 (`rev_yyywlqewxnmycjzsyov5hdih74`) | SPEC-025: Namecoin protected journal, exclusion and sole-principal adoption |
| [SPEC-026](./specs/SPEC-026.md) | `spec` | `accepted` | `supported` | r3 (`rev_f5tqk5aoplsnpgdyfmzhpngzx4`) | SPEC-026: Namecoin lab exact JSON projections and trust-contract receipt windows |
| [SPEC-027](./specs/SPEC-027.md) | `spec` | `accepted` | `supported` | r3 (`rev_th4urthndf2kpbxvzaqyyaqp34`) | SPEC-027: Encrypted messaging sender proof and external agent host effect qualification |
| [SPEC-028](./specs/SPEC-028.md) | `spec` | `accepted` | `supported` | r3 (`rev_j5luedbqktpx253bmwt7ai6mpu`) | SPEC-028: Touch-ID-only P-256 protected grant root successor |
| [SPEC-029](./specs/SPEC-029.md) | `spec` | `accepted` | `supported` | r3 (`rev_iyckdnhmkhfv2l6ylaaphul3nq`) | SPEC-029: Same-mnemonic third root-grants leaf and typed private operations |
| [SPEC-030](./specs/SPEC-030.md) | `spec` | `accepted` | `supported` | r3 (`rev_nbq4xvmazk6aobohckvgabmlrq`) | SPEC-030: Linux Ed25519 evidence and application-source composition |
| [SPEC-031](./specs/SPEC-031.md) | `spec` | `accepted` | `supported` | r3 (`rev_jnf22d7fl7rkzcatrqpn5vjzcu`) | SPEC-031: Publisher original-message admission and private-entry fence |
| [SPEC-032](./specs/SPEC-032.md) | `spec` | `accepted` | `supported` | r3 (`rev_m3yh2qr5chzlgjpbu4xi2fa46y`) | SPEC-032: One-year owner authority design on external cross-signing master identity |
| [SPEC-033](./specs/SPEC-033.md) | `spec` | `accepted` | `supported` | r3 (`rev_ytsrjlxq63h2ypk2btqdqxnamq`) | SPEC-033: Dedicated child-rights issuer under separate macOS user |
| [SPEC-034](./specs/SPEC-034.md) | `spec` | `accepted` | `supported` | r3 (`rev_5i2lhkhaszgugd3txp6pcbnaqu`) | SPEC-034: Pending root trust-contract countersign successor |
| [SPEC-035](./specs/SPEC-035.md) | `spec` | `accepted` | `supported` | r3 (`rev_zldnvgfbtgftftuf7iemiztygi`) | SPEC-035: Bounded verification view, atomic plans and final admission fence |
| [SPEC-036](./specs/SPEC-036.md) | `spec` | `accepted` | `supported` | r3 (`rev_wwyf27tgjxhqu73exjkwzwb2jq`) | SPEC-036: Open child-grant v4 source and host/custody integration register |
| [SPEC-037](./specs/SPEC-037.md) | `spec` | `accepted` | `supported` | r3 (`rev_lazac7wy6teexzcz6oezkzkh2y`) | SPEC-037: Deferred owner-grant artifact signing after child issuer |
| [SPEC-038](./specs/SPEC-038.md) | `spec` | `accepted` | `supported` | r3 (`rev_xkxc4eelrtc6wtzebyutjsqdsi`) | SPEC-038: Conformance, confinement, native qualification and release hygiene |
| [SPEC-039](./specs/SPEC-039.md) | `spec` | `accepted` | `supported` | r2 (`rev_2nlnaia7yjlluoix476lmsszwe`) | SPEC-039: SealLink auth-challenge/1 dedicated auth-key signing and role isolation |
| [SPEC-040](./specs/SPEC-040.md) | `spec` | `accepted` | `supported` | r2 (`rev_p3lrpi3o4iuybnoon24i3edce4`) | SPEC-040: SealLink WYSIWYS Touch ID single-use invite signing (seallink-invite/1) |
| [CONF-001](./specs/CONF-001.md) | `conformance` | `accepted` | `supported` | r2 (`rev_nbmtezzbzvjza6rlfmpf7f7geu`) | CONF-001: VaultWard seallink-auth-challenge/1 Conformance Vectors |
| [CONF-002](./specs/CONF-002.md) | `conformance` | `accepted` | `supported` | r2 (`rev_itkr3wlylwu72vd32vgiq2asi4`) | CONF-002: VaultWard seallink-invite/1 WYSIWYS Conformance Vectors |
| [CONF-003](./specs/CONF-003.md) | `conformance` | `accepted` | `supported` | r3 (`rev_zcquo7puf765rj5pskmilyqcr4`) | CONF-003: P-256 Custody, signer-1 Protocol & SSH Agent Conformance Suite |
| [CONF-004](./specs/CONF-004.md) | `conformance` | `accepted` | `supported` | r2 (`rev_h33wj544foj6efxsvxq56dwura`) | CONF-004: Certificate Codecs, Local Mediation & a2a G2 Conformance Suite |
| [CONF-005](./specs/CONF-005.md) | `conformance` | `accepted` | `supported` | r2 (`rev_7ikm3yoicc5fsvowtc2fme7n5y`) | CONF-005: kek-1 Broker Envelope, Audit Chain & Code-Identity Suite |
| [CONF-006](./specs/CONF-006.md) | `conformance` | `accepted` | `supported` | r2 (`rev_x2frqr4vi542bjioqtyzfglnnq`) | CONF-006: Dual-Purpose Mnemonic Recovery, Seed & Root-Grants Leaf Vectors |
| [CONF-007](./specs/CONF-007.md) | `conformance` | `accepted` | `supported` | r2 (`rev_6jjgohq6rct7czsottkpwt454u`) | CONF-007: Multi-Use Grant r8.2 & Linux Verification View Interop Corpus |
| [CONF-008](./specs/CONF-008.md) | `conformance` | `accepted` | `supported` | r2 (`rev_e2l65vyzlby3fzxy7fo2ufn4fu`) | CONF-008: Namecoin process2, Protected Journal & Lab Projection Suite |
| [CONF-009](./specs/CONF-009.md) | `conformance` | `accepted` | `supported` | r2 (`rev_5ntj6obrvsfng2qpsb5k3glntu`) | CONF-009: Nostr BIP-340 & Agent-Nostr Enrollment Conformance Suite |
| [CONF-010](./specs/CONF-010.md) | `conformance` | `accepted` | `supported` | r2 (`rev_bzgs24fc73d7vlgrl5jlohpcsu`) | CONF-010: Root-Grants Storage ACL Allowlist & KVQP1 Qualification Suite |
| [CONF-011](./specs/CONF-011.md) | `conformance` | `accepted` | `supported` | r2 (`rev_6jwb5vat7zb5mh6kmsdcl32f7y`) | CONF-011: Root Trust-Contract v2 Countersign Carrier Conformance Suite |
