# 3GPP specifications

This directory holds excerpts of the specification clauses this tree's claims cite. The register
in `docs/claims.json` names, for every claim, the specification, release
version and clause it reads; this directory is the text those references point
at.

The pinned release is **3GPP Release 16**, the newest release whose PFCP
feature set this tree supports. The parser and compiler are exercised against
this text. `go-pfcp` (our `v0.0.25-upf.4` fork) implements the same release's PFCP IEs; its own
conformance statement names TS 29.244 V16.7.0, while the claims below cite the
final V16.9.1 revision for the exact clauses. Later releases are not copied or
cited: their clauses may add fields or change conditions this tree has not
implemented, and a newer text is not evidence for this implementation.

| Specification | Version | File | Official source |
|---|---|---|---|
| TS 29.244 — Interface between the Control Plane and the User Plane Nodes | 16.9.1 | `29.244-v16.9.1.txt` | https://www.3gpp.org/ftp/Specs/archive/29_series/29.244/29244-g91.zip |
| TS 29.281 — GPRS Tunnelling Protocol User Plane (GTPv1-U) | 16.2.0 | `29.281-v16.2.0.txt` | https://www.3gpp.org/ftp/Specs/archive/29_series/29.281/29281-g20.zip |
| TS 29.214 — Policy and charging control over Rx reference point | 16.8.0 | `29.214-v16.8.0.txt` | https://www.3gpp.org/ftp/Specs/archive/29_series/29.214/29214-g80.zip |
| TS 32.255 — 5G data connectivity domain charging; stage 2 | 16.14.0 | `32.255-v16.14.0.txt` | https://www.3gpp.org/ftp/Specs/archive/32_series/32.255/32255-ge0.zip |
| TS 38.415 — PDU Session User Plane Protocol | 16.6.0 | `38.415-v16.6.0.txt` | https://www.3gpp.org/ftp/Specs/archive/38_series/38.415/38415-g60.zip |
| TS 23.501 — System architecture for the 5G System (5GS) | 16.9.0 | `23.501-v16.9.0.txt` | https://www.3gpp.org/ftp/Specs/archive/23_series/23.501/23501-g90.zip |
| TS 23.502 — Procedures for the 5G System (5GS) | 16.9.0 | `23.502-v16.9.0.txt` | https://www.3gpp.org/ftp/Specs/archive/23_series/23.502/23502-g90.zip |
| TS 23.007 — Restoration procedures | 16.1.0 | `23.007-v16.1.0.txt` | https://www.3gpp.org/ftp/Specs/archive/23_series/23.007/23007-g10.zip |
| TS 23.527 — 5G System; Restoration procedures | 16.7.0 | `23.527-v16.7.0.txt` | https://www.3gpp.org/ftp/Specs/archive/23_series/23.527/23527-g70.zip |
| TS 33.501 — Security architecture and procedures for 5G System | 16.20.0 | `33.501-v16.20.0.txt` | https://www.3gpp.org/ftp/Specs/archive/33_series/33.501/33501-gk0.zip |
| TS 33.210 — Network Domain Security (NDS); IP network layer security | 16.5.0 | `33.210-v16.5.0.txt` | https://www.3gpp.org/ftp/Specs/archive/33_series/33.210/33210-g50.zip |
| TS 33.310 — Network Domain Security (NDS); Authentication Framework (AF) | 16.16.0 | `33.310-v16.16.0.txt` | https://www.3gpp.org/ftp/Specs/archive/33_series/33.310/33310-gg0.zip |
| TS 33.513 — 5G Security Assurance Specification (SCAS); User Plane Function (UPF) | 16.3.0 | `33.513-v16.3.0.txt` | https://www.3gpp.org/ftp/Specs/archive/33_series/33.513/33513-g30.zip |
| TS 33.117 — Catalogue of general security assurance requirements | 16.10.0 | `33.117-v16.10.0.txt` | https://www.3gpp.org/ftp/Specs/archive/33_series/33.117/33117-ga0.zip |

The archive and excerpt hashes make the copies checkable:

| Specification | Archive SHA-256 | Excerpt SHA-256 |
|---|---|---|
| TS 29.244 V16.9.1 | `88c0e4d30643bb49403214c09c749bd4c70da0ecbd32f6c9eb182b995da4dac7` | `051dd0652107e7ee9451d8a4e9b512f465e07be6de98f8645c1c0c078897f813` |
| TS 29.281 V16.2.0 | `1cd5d70ebbe60393c215cf259196e7ac18622bea540c8c12d80fefceb10fdece` | `0fe1face5e6e76953e3fd37e69f7270d8fe44d541c99fe71e7c002787a2f12d5` |
| TS 29.214 V16.8.0 | `993816a3ec7e83f24cd6472e08e39d8ad2675a4174a01fc57dcb95e259ee8cdf` | `1f290821830909665f9a5ac2bafca623225448bbe16c6eee4c0547d75bd5002b` |
| TS 32.255 V16.14.0 | `0a0ed77aa737684a06b054161649c3c5e08af6de0acca8937062f03ed48f642f` | `8ebbdf7aa00214eb8bf93cd661b64181e3714b2ec168bc411289cc9cf7f34538` |
| TS 38.415 V16.6.0 | `0a54fa84efb85eb7c377160e4458cb8cf90f91cce57f5598fd5f06da4c7c9f6f` | `c326a896f403343c981c91d92bb96c7ae24d8d54eaff747b69b490d962c296a8` |
| TS 23.501 V16.9.0 | `c88a8dbc0d7cfb36b9c77140a5133649fcd02834c7b91a6943e5b58a7c086052` | `5c1cb69106a95154fa6d94ae7f6a21a12aec338389c865d90bac731cf7c2ae51` |
| TS 23.502 V16.9.0 | `8a4ac102596e64fda6251c3af0b8a54cdbb61c35f4c48d852bf7413b9ea13e1e` | `7e1fb731941745d3aa622332b4ad334e3612fd7be39b77a243b30cc419a0dea1` |
| TS 23.007 V16.1.0 | `4393458095ae5c95ad5b3a3989ef4e177046d6b1572c8aaedd4127a052185c34` | `b522ce99fc2ea103be8ffff300c3420d354b66f0a46c0bd4bdd1192d387d3d80` |
| TS 23.527 V16.7.0 | `cef655e979a23eb27b93e701b5a10f567d2e87196c5e4eef8c6f8b3798533658` | `cb8e823ac436fa4272defd9762ab2995385602c8b79d062471beb0ee2deea7bd` |
| TS 33.501 V16.20.0 | `f3cf4b2e8056388363797e716575cfbd4b892019f745093f9a2c2d3832a32952` | `2c31b39b07667153d9580bb0d6a0bc725caa7df6ad0f27ded58386769763f753` |
| TS 33.210 V16.5.0 | `0474f1fb570d57dc98fb1983ba30cfff46846d16da60e59e2ec65dceb8b6c9a5` | `ae58fb5c8cb4cd751d3c2da12ae4f9468ec52fe92552ec905fb66f66258717e6` |
| TS 33.310 V16.16.0 | `9a9606bd22af516a19b3dfa5c9f4f0099792cbb06b97a42fffd6551c888ea8d5` | `fd5978707a42cbe05b63435e07e33dc3febf89de4eefb5c3d6b0e914a4c69806` |
| TS 33.513 V16.3.0 | `ebb59f76ceb1f11525105ff69f8da162dc4e257038db54f748e846e3617842ea` | `efaa7e35b19767a92a2e311e1bd505b0446f598c1af0c6513f5c20213b2bb43c` |
| TS 33.117 V16.10.0 | `ea74aaf4b319fc94ea2ffb26c8d780a4c85d9f7c1639956df7fafa52c0c14ffc` | `7e69dc80c34dfcd609144888d1a0e8a7594985531db36254bb58b5117488d1b0` |

The `.txt` files are excerpts: the cited clause headings and body text, cut
from the official 3GPP `.docx`/`.doc` archives converted to UTF-8 with
LibreOffice (`--convert-to 'txt:Text (encoded):UTF8'`). 3GPP does not publish a
plain-text edition of these specifications: the archive holds `.docx` (or
`.doc`) only. The archive hash and excerpt hash above make the provenance
checkable; the table of contents, page breaks and uncited clauses are omitted.
They are reference copies, not a second source of truth: the specification
number, version and clause in a claim identify the text. Page numbers and line breaks are LibreOffice's and are not stable; cite
clauses, never line numbers.

The five TS 33 series excerpts are the clauses [security-3gpp.md](../security-3gpp.md) quotes:
the transport protection 3GPP requires of N3, N4 and N9, the NDS/IP and TLS profiles, and the
UPF security assurance requirements. Each is the last Release 16 revision. The TS 33.117,
TS 33.310 and TS 33.513 archives hold `.doc` files, the others `.docx`; each was converted the
same way. The two private-use characters LibreOffice wrote for TS 33.210 5.6.2's arrows are
kept as written.

TS 29.214 and TS 32.255 are the clauses [datapath.md](../datapath.md#what-a-rate-counts) quotes: what a
requested bandwidth contains, and what a charged data volume reflects.

**Audit within the pinned release.** `go-pfcp` names TS 29.244 V16.7.0 as its
conformance baseline, so the 15 clauses this tree cited there were compared
between V16.7.0 and the pinned V16.9.1. Thirteen are identical after
whitespace normalization; 7.5.4 differs only by a missing space. 5.2.1
gained one new normative requirement -- every PDR must carry enough
information to identify its PFCP session (Traffic Endpoint Identifier, or
equivalent such as the UE address or local F-TEID) -- and reworded the
look-up steps without changing the rule this tree implements. The compiler
already enforces the new requirement: an uplink PDR must name the F-TEID the
decap writes, and a downlink PDR is keyed by the session's UE address (see
`status-25` and `status-37`). The remaining specifications are pinned at
their latest Release 16 revision, so there is no later revision in the
released baseline to audit. The TS 29.244 clauses excerpted later for the
N9, N19 and indirect-forwarding scenarios (5.23, 8.2.2, 8.2.24, 8.2.64 and
8.2.118), and the Packet Rate clauses excerpted for `status-36` (7.5.4.22,
7.5.5.4, 8.2.63 and 8.2.139), are cited from V16.9.1 only and were not part
of that comparison.

**Newer releases, not claimed.** The newest published revisions on 2026-10-20
are TS 29.244 V20.1.0, TS 29.281 V19.2.0, TS 38.415 V19.1.0, TS 23.501
V20.3.0 and TS 23.502 V20.3.0. They are not vendored, cited or tested here.
The cited clauses do differ from the pinned Release 16 text: for example,
nearly every cited TS 29.244 clause gained N4mb columns, flags or optional
IEs in later releases. That is why "latest" is not automatically the right
pin: a newer clause can change a condition this implementation has not
implemented. The check is against the pinned release, and a move to a newer
release is a separate implementation and audit.

**Textual change audit.** The 15 TS 29.244 clauses this tree then cited were
compared over the later releases (whitespace and `[n]` reference markers
normalized). The counts below are textual, not a support statement: much of
the growth is the repeated `N4mb` column and MBS parameters in large IE
tables.

| Release | Cited clauses changed | Words added / removed | Main additions |
|---|---|---|---|
| 17 | 11 of 15 | +5,091 / -133 | MBS and the N4mb interface, DNS Query Filter, URR User Plane Inactivity Timer and Quota Action, Apply Action FSSM/MBSU |
| 18 | 8 of 15 | +3,001 / -160 | MPTCP expanded to Multipath/MPQUIC, HR-SBO mapped N6 IP/routing, Forwarding Policy metadata, MAR Redundant steering |
| 19 | 13 of 15 | +3,799 / -95 | PDU Set marking, transport level marking, SDF Filter SMMII, MPQUIC-E, ePDG/TWAN FQ-CSID; several other diffs are only "3GPP TS"→"TS" cleanup |
| 20 | 3 of 15 | +175 / -26 | SCONE marking, start pause of charging, PDU Set Importance for N6-unmarked PDUs |

5.4.5, excerpted later for the QER removal (`status-43`), was compared the
same way: identical in V16.7.0 and in Releases 17 and 18; Release 19 only
drops "3GPP" before two "TS" references; Release 20 is identical to 19.

The 5.22 clause was added on 2026-12-16 for MPAS and was not part of that
earlier comparison; it was read directly from the pinned V16.9.1 archive.
Clause 5.21.3.1 was added the same day for UEIP allocation in the UP
function and was read directly from the same archive.
Clause 8.2.37 (F-SEID) was added on 2026-12-17 for the MPAS report redirect
and was read directly from the pinned V16.9.1 archive.

The other cited clauses changed very little: TS 29.281 7.3.1 gained
"Recovery Time Stamp" in Release 17 and is otherwise stable through 19;
TS 38.415 5.5.3.3 (QFI) is identical from 16 through 19. None of the later
additions is implemented or claimed. The table shows why a pin can be the
latest revision of a release while still being far from the latest
published text.

**Release policy.** A claim may cite a clause only from the pinned release
above. A newer release's clause is not evidence for this tree: it may add
fields or change a condition, and the compiler's behaviour is defined against
the pinned text. Moving the pin is a deliberate change to every affected
claim, the claim register's `specs` map, and the tests that cite it. There is
no implicit "latest" anywhere in the register.

The official 3GPP specification pages are at
https://www.3gpp.org/specifications-technologies/specifications-by-series;
the archives above are the 3GPP FTP `Specs/archive` copies. 3GPP specifications
are copyright their Organizational Partners; these copies are included as the
references the claims are checked against.
