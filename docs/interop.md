# Real-SMF interop: free5GC v4.3.0 and OAI v2.2.2 against `upfd`

Section references in this document are to the pinned 3GPP Release 16
excerpts in `docs/spec/`; the claims register names the exact version and clause
for every conformance claim.
Claims -- what is verified, and by which evidence -- live in
`docs/claims.md`; this document explains mechanisms, not status.

## Current evidence

**Pinned-pair rerun (2026-11-29):** `DATAPLANE=1 ci/interop/run.sh` reached
stage (c) with stock free5GC v4.3.0, UPF `e625edb` and BESS `0229926a`.
Both UEs had distinct addresses. Each returned all 20 echoes, with 20
additional packets in each direction's UPF counter. The capture contains
two responses each for Establishment, Modification and Deletion. Both
daemons shut down cleanly.

**OAI rerun (2026-12-16):** `CORE=oai DATAPLANE=1 ci/interop/run.sh` reached
stage (c) against OAI v2.2.2. Both UEs established (10.60.0.2 and 10.60.0.3),
each returned all 20 echoes with `cnt_ul` and `cnt_dl` rising 0→20 and
20→40, both PDU session releases were accepted by the SMF, and `upfd` and
`bessd` shut down cleanly (evidence `runs/oai-full`). The same working tree
also passes the stock free5GC `DATAPLANE=1` lane to stage (c), with both
daemons shutting down cleanly (evidence `runs/free5gc-full`).

**Pre-release bundle rerun (2026-12-24):** `DATAPLANE=1 ci/interop/run.sh` with
the v1.0.0 release-candidate bundle carrying `upfd` commit `b74eaad` and BESS
pin `a2f2bd4` passed both stock cores to stage (c). free5GC v4.3.0 established
both UEs (10.60.0.1 and 10.60.0.2) and OAI v2.2.2 established both (10.60.0.2
and 10.60.0.3); each UE returned all 20 echoes with 0% loss, `cnt_ul` and
`cnt_dl` rising 0→20 and 20→40, both PDU session releases were accepted, and
both daemons shut down cleanly (evidence `runs/v1-free5gc`, `runs/v1-oai`).
After the releases, UERANSIM re-established sessions as recorded above
(free5GC seid 3 and 4; OAI seid 3); they were still established at shutdown.

The UPF `v1.0.0` tag is `8ce3108`, paired with BESS `6176dd10` (v1.1.0).
The interop lane needs the container rig and is skipped in the
default local verification run; no final-release-pair interop rerun is
recorded here yet.

## Origin and result history

No test of this repository had a real 5GC SMF on the other end of N4 when this
work began. This environment puts one there (free5GC's SMF, with the rest of
the core and a UERANSIM gNB/UE to make it create sessions) and records what it
sends and what `upfd` answers. Everything here is **measured** unless marked
**[INFERRED]**. Measured on 2026-10-18 against the working tree of that day
(`upfd` built from it, `internal/session/compile.go` modified and uncommitted
by another agent).

**Result (2026-10-18, `upfd` built from `40daf7b`, which contains the
fixes; evidence `runs/fixes-ccf667c`): the stock free5GC configuration reaches
stage (c) unshimmed.** Association, Session Establishment, Session
Modification, Heartbeats and Session Deletion are all answered `Cause 1`, with
no warning in `upfd`'s log. Scope, stated plainly: **N4 only.** The gNB and UE
ran, but no packet crossed `bessd` (no N3/N6 ports in this environment), so the
usage reports of the deletion carry zero volume, and no periodic or threshold
Session Report Request was seen in the 15 s hold.

**Two UEs (2026-11-26, `upfd` at `20a29b6`, the BESS stage from
`build/bess`; evidence `runs/two-ue-netns` for N4 and `runs/two-ue-dp3` for
the dataplane): the stock SMF now drives two sessions from two UEs on the one
gNB.** Each UE has its own subscription (`subscriber.json`,
`subscriber-2.json`) and UE config (`uecfg.yaml`, `uecfg2.yaml`). The second UE
runs in its own network namespace and reaches the gNB's radio link over the
interop network: two `nr-ue` processes in one namespace collide on UERANSIM's
per-session routing table, because both PDU sessions are PSI 1. The gNB's
`linkIp` is `gnb.free5gc.org` for the same reachability.

In `runs/two-ue-dp3` (`DATAPLANE=1`, graph target) the SMF established
10.60.0.1 and 10.60.0.2, two distinct UE addresses in `upfd`; twenty echoes
from each UE's tunnel returned with zero loss, and the graph's `cnt_ul` and
`cnt_dl` counters rose 0→20 for the first UE and 20→40 for the second. Both
releases were accepted (two PFCP Session Deletion responses). The second UE
then re-established a session (10.60.0.3): its local release is followed by a
new establishment, which the environment took down. `ci/interop/run.sh`
checks the two sessions' distinct addresses and, with `DATAPLANE=1`, both
echo paths; `SECOND_UE=0` runs the original one-UE environment.

| # | message | what the capture shows |
|---|---|---|
| 1 | Association Setup | accepted, heartbeats every 10 s answered |
| 7-8 | Session Establishment (478 B) | accepted; response carries Node ID, UP F-SEID with V4 address, Created PDR |
| 9-10 | Session Modification (173 B: Update PDR 2, Update FAR 2 with the gNB's tunnel) | accepted; the response carried a Created PDR on the first run, and since `4f40f59` it is `Cause 1` alone (re-run `runs/final`, capture checked: the only Created PDR is in the establishment response) |
| 13-14 | Session Deletion | accepted; the 197 B response carries one TERMR Usage Report per URR (trigger `000800`, URSEQN 0); the SMF completed the release |

```mermaid
sequenceDiagram
    participant SMF as free5GC SMF
    participant UPF as upfd
    participant DP as bessd
    SMF->>UPF: Association Setup Request
    UPF-->>SMF: Cause 1, Node ID, Recovery Time Stamp
    loop every 10 s
        UPF->>SMF: Heartbeat Request
        SMF-->>UPF: Heartbeat Response
    end
    SMF->>UPF: Session Establishment (2 PDR/FAR, 2 QER, 2 URR)
    UPF->>DP: one control_v2 transaction
    UPF-->>SMF: Cause 1, Node ID, UP F-SEID, Created PDR
    SMF->>UPF: Session Modification (Update PDR 2, FAR 2 + Outer Header Creation)
    UPF-->>SMF: Cause 1
    SMF->>UPF: Session Deletion
    UPF-->>SMF: Cause 1 + TERMR Usage Report
```

The earlier result, kept below as the record of what failed first, is that
against an unmodified `upfd` of that day the furthest stage was (a): the first
PDU session was refused for three independent reasons (section "Findings"),
and stage (c) was reached only with a diagnostic relay (`SHIM=1`); that
evidence is labelled *shimmed*.

## Images

Open5GS publishes no usable image: `ghcr.io/open5gs/open5gs`, `…/open5gs-smf`
and `docker.io/open5gs/open5gs` all answer *denied* to `docker manifest
inspect` (they do not exist). Only third-party builds exist (`gradiant/open5gs:2.8.0`,
`openverso/open5gs:2.7.0`, manifests resolve). `gradiant/open5gs:2.8.0` was used
for one 2026-12-16 N4 probe only, recorded below; it is not an end-to-end run.
free5GC publishes one image per NF on Docker Hub, all pulled:

| image (pulled, `docker pull`) | digest |
|---|---|
| `free5gc/smf:v4.3.0` | `sha256:8b005eeb6af02fa9f3c5a65b5017ecfc057a53392db1be9fbd3b3fa2ac8ef473` |
| `free5gc/amf:v4.3.0` | `sha256:5035b443fb2d780ba75e576cde6cb7264ba143462945fd84c6b1bb10c0f4eeb2` |
| `free5gc/nrf:v4.3.0` | `sha256:e0c7bf50ca27d2af01ad4bad3f4772f9d07a564b9b280786f9bec9ec0d023751` |
| `free5gc/udr:v4.3.0` | `sha256:47d9f8be58b32d6284eff42efe68e868e31c21e0f5372744ddbcab87d46c49b8` |
| `free5gc/udm:v4.3.0` | `sha256:7bff71f639e1666f315a6059fe99812ff7bfdfceea4cd3b021aa7145cbbe3197` |
| `free5gc/ausf:v4.3.0` | `sha256:0692a2583bc10700bd4f7e6d02c8a97acaa58acf5a1c707e16a741cfc014f6bd` |
| `free5gc/nssf:v4.3.0` | `sha256:b073ed0b2f918a0d54338a8cedf03b53304d51ad3778f6b5aa739397df37515f` |
| `free5gc/pcf:v4.3.0` | `sha256:035d238081e393294a8c880b1582aab497d75e9a2169a4b65673403c9a27a19c` |
| `free5gc/chf:v4.3.0` | `sha256:844d775d2a29eb99101e543514a23a0c0e343564dfdc3dbd37a9d188573944f6` |
| `free5gc/webui:v4.3.0` | `sha256:425e8d609ce9f34644b4382170ba5f29dbbbb252c7504004688358608c93aadb` |
| `free5gc/ueransim:v4.3.0` (UERANSIM v3.3.0) | `sha256:93bcf5277024f204d355a2f1a902f02a2c78015f73289f2eb597bc1c8f91126a` |
| `mongo:4.4` | `sha256:4be76f674fc4b27859816811b8baa3c51830eb1dbf4ca81a51e26b79edd662ef` |

### Open5GS probe (2026-12-16)

A manual `gradiant/open5gs:2.8.0` run sent six Session Establishment Requests
and received Cause 73 (Rule creation/modification Failure, encoded `0x49`) for
every one. Each request carried two CP-function PDRs that `upfd` refuses:

- PDR 3: PDI Source Interface CP-function (3), CHOOSE F-TEID
  `flags V4|V6|CH`, Outer Header Removal GTP-U/UDP/IP. This is Open5GS's
  CP-to-UP Router Advertisement PDR.
- PDR 4: PDI Source Interface Access, F-TEID, SDF filter
  `permit out 58 from ff02::2/128 to assigned`; FAR 3 Destination Interface
  CP-function (3) with Outer Header Creation GTP-U/UDP/IPv4. This is its
  UP-to-CP Router Solicitation PDR.

`upfd` logged `the PDI's Source Interface value 3 is not one this UP serves`
for each request; Destination Interface 3 is refused by the same compiler.
Open5GS v2.7.7 has the same construction in `smf_sess_create_cp_up_data_forwarding`
(`src/smf/context.c`), so the probe is one observed instance of a design both
versions share. No PDU session reached establishment in this probe.

On 2026-12-24 `upfd` keeps CP-function forwarding deferred (`docs/design.md`).
The Open5GS request's PDR 3 carries F-TEID CHOOSE on the CP path and its PDR 4's
filter is `permit out 58 from ff02::2/128 to assigned`; Open5GS rewrites `to
assigned` to `to any` in `lib/ipfw/ogs-ipfw.c` before matching. **[INFERRED]**
Accepting Source and Destination Interface 3 alone would therefore not make
Open5GS RS/RA forwarding work. free5GC and OAI do not need the CP-function path.

The SMF's PFCP stack is `github.com/wmnsk/go-pfcp` (v0.0.25 pre-release per its
`go.mod`), the same library `upfd` uses, so a parse difference is not a library
difference. Its source (`internal/pfcp/session.go`) is what the "missing
mandatory IE(s)" line below was traced to.

### OAI v2.2.2

OpenAirInterface's simple (no NRF) profile needs MySQL plus the AMF and SMF:
MySQL holds the AMF's AKA rows (`deploy/interop/oai/auth.sql`), and the AMF
and SMF share one `deploy/interop/oai/config.yaml` (the stock config with the
UPF host set to `upf.interop` and the SMF's subscription/PCC rules local). No
OAI UPF runs; the SMF associates with this rig's `upfd` at
`upf.interop:8805`. `CORE=oai` renders the two UEs' configs (`uecfg.yaml`,
`uecfg2.yaml`) and starts `upf-interop-oai-mysql`, `upf-interop-oai-amf`,
`upf-interop-oai-smf`.

| image (pulled, `docker pull`) | digest |
|---|---|
| `oaisoftwarealliance/oai-smf:v2.2.2` | `sha256:6f7a499255d05c292611065e13e7022ebe5c65a55e90a75b0448578f6fb1518b` |
| `oaisoftwarealliance/oai-amf:v2.2.2` | `sha256:2935c9a8b4720aeb55367ca9aa038ff2c98c3cf557572ad41db1caa0bb6c58ab` |
| `mysql:9.0` | `sha256:92dc869678019f65d761155dacac660a904f6245bfe1b7997da0a73b2bfc68c9` |

OAI SMF v2.2.2 puts the current wall clock in every Heartbeat Request's
Recovery Time Stamp instead of its start time, so a strict UP function sees
the stamp move after association and treats the CP function as restarted.
`ci/interop/up.sh` compiles `ci/interop/oai/smf_recovery_time.c` and preloads
it only into the OAI SMF container, freezing `time()` to its startup value.
This is a test-only shim for the peer bug; it is not in `upfd`. Freezing
`time()` globally also freezes other `time()` callers in that OAI SMF process,
not only the Recovery Time Stamp; a stock OAI SMF without the shim sends a
moving Recovery Time Stamp and drops its association with strict `upfd` on the
first heartbeat. Do not weaken `upfd`'s default for the peer bug.

The OAI SMF profile has `enable_usage_reporting: no` (stock): the OAI lane
checks the association/heartbeats, two sessions with distinct UE addresses,
both UEs' dataplane echoes and both session releases, but no Session Report
Request. URR reporting is covered by the free5GC lane and the `internal/n4`
tests.

## The environment

Minimum chain that makes the free5GC SMF create a PFCP session: NRF, UDR, UDM,
AUSF, NSSF, PCF, CHF, WebUI (subscriber provisioning, and CHF's CGF peer), AMF,
SMF, MongoDB, one gNB, one UE. (free5GC's SMF starts charging toward CHF on
every session, so the CHF is part of the minimum.) Its configs are the
free5gc-compose ones, in `deploy/interop/free5gc/`; changes from stock are the
SMF's UPF address and Node ID (`@UPF_IP@`, `@SMF_IP@`, `@SMF_NODE_ID@`), one
slice and one PDU session for the UE, and `urrPeriod/urrThreshold` made
switchable. `CORE=oai` replaces that chain with the OAI simple profile
(MySQL, OAI AMF, OAI SMF), configured in `deploy/interop/oai/`.

```mermaid
flowchart LR
    subgraph HOST["Host System"]
        BESS["bessd (own gRPC port)"]
        UPFD["upfd (-n4 10.77.88.1:8805)"]
    end
    
    subgraph DOCKER["Docker Network: upf-interop-net (10.77.88.0/24)"]
        BRIDGE["bridge: upfinterop0 (10.77.88.1)<br/>tcpdump on udp 8805"]
        SMF["upf-interop-smf (10.77.88.10)"]
        CONTAINERS["Other NFs & Containers (10.77.88.128+)"]
    end
    
    UPFD <--> BRIDGE
    BRIDGE <--> SMF
    BRIDGE <--> CONTAINERS
```

The diagram shows the free5GC chain. With `CORE=oai`, the SMF container is
`upf-interop-oai-smf` on a dynamic address from the network's `.128/25`
range (`10.77.88.130` in the 2026-12-16 run).

| file | role |
|---|---|
| `ci/interop/lib.sh` | names, addresses, helpers; everything is prefixed `upf-interop-` |
| `ci/interop/up.sh` | network, firewall rule, bessd + graph, upfd, capture, core, subscriber; idempotent |
| `ci/interop/ue.sh start\|release\|status\|traffic [count] [1\|2]\|stop` | gNB + UE containers (the second UE in its own namespace); `release` = each UE's `nr-cli … ps-release 1`; `traffic` selects the UE's tunnel |
| `ci/interop/down.sh` | removes exactly those, saves container logs, stops upfd/bessd with SIGTERM and fails on a non-zero exit status (as `ci/n4-path.sh` does); idempotent |
| `ci/interop/report.sh <label>` | evidence into `build/run/interop/runs/<label>/`: pcap, decoded IE tree (`n4.txt`), one-line view (`n4.summary`), every log |
| `ci/interop/run.sh` | down, up, stage a, b, (b2), b3 (second UE), c, report, down; prints `stage reached: x` and exits non-zero unless every stage passed (b2/b3: twenty echoes back and at least twenty packets on each of `cnt_ul`/`cnt_dl`; b3: two establishments with distinct UE addresses) |
| `ci/interop/pfcpdump/` | pcap -> PFCP IE tree (tshark is not installed; `go-pfcp` decodes, the common UPF IEs are decoded bit by bit, every leaf also in hex) |
| `ci/interop/n4shim/` | **diagnostic** relay used only with `SHIM=1` (below) |
| `ci/interop/oai/smf_recovery_time.c` | test-only LD_PRELOAD shim for OAI SMF v2.2.2's moving Recovery Time Stamp |
| `deploy/interop/free5gc/*.yaml`, `subscriber*.json` | NF configs, the subscribers |
| `deploy/interop/oai/config.yaml`, `gnbcfg.yaml`, `uecfg*.yaml`, `auth.sql` | OAI simple-core configs, the gNB/UE configs and the IMSI rows |

```
ci/interop/run.sh                                         # free5GC stock SMF, two UEs
CORE=oai ci/interop/run.sh                                # OAI simple AMF/SMF, two UEs
SECOND_UE=0 ci/interop/run.sh                             # the one-UE baseline
DATAPLANE=1 ci/interop/run.sh                             # both UEs' data paths
CORE=oai DATAPLANE=1 ci/interop/run.sh                    # OAI with both UEs' data paths
LABEL=no-urr URR_PERIOD=0 URR_THRESHOLD=0 ci/interop/run.sh
LABEL=x SHIM=1 URR_PERIOD=0 URR_THRESHOLD=0 ci/interop/run.sh        # diagnostic, reaches (c)
SUBSCRIBER=subscriber-flows.json ...                      # two PCC rules: SDF filters, per-rule QER/URR
SMF_NODE_ID_FQDN=1 ...                                    # the SMF's Node ID as its FQDN (stock config)
```

A full `run.sh` takes about 70 s with two UEs (100 s with `subscriber-flows.json`, where the first UE waits out T3580).

Isolation: ports are bessd's picked-free gRPC port (`build/run/interop/state/bess_port`)
and UDP 8805 on the bridge gateway only (`up.sh` refuses if 8805 is held on a
wildcard or on that address); nothing in `/tmp`; docker is reached through
`sudo -n -u $USER -g docker docker` when the shell lacks the group;
`down.sh` removes only containers named `upf-interop-*` and the network
`upf-interop-net`. With `DATAPLANE=1`, bessd runs as root and its
graph-created marker sockets are root-owned; `up.sh` hands those socket files
to the invoking user so the unprivileged `upfd` can connect.

**One change to host state outside the project: an iptables rule.** The host's
`INPUT` chain is policy DROP (ufw), so a container's datagram to the gateway
never reaches `upfd`. `up.sh` inserts, and `down.sh` deletes, exactly
`iptables -I INPUT -i upfinterop0 -p udp --dport 8805 -m comment --comment upf-interop-n4 -j ACCEPT`
(runtime only, not saved). Without it the SMF's association fails as:

```
[WARN][SMF][Main] Failed to setup an association with UPF[[10.77.88.1]], error:PFCP Association Setup Request to 10.77.88.1:8805: PFCP request to 10.77.88.1:8805 timed out
```

## Stage (a): association and heartbeats — PASSED, unmodified `upfd`

The SMF dials the UPF the moment it starts. Request and answer
(`runs/stock-urr/n4.txt`, decoded from the capture; Node IDs are IPs):

```
#1  10.77.88.10:8805 -> 10.77.88.1:8805   Association Setup Request seq=0
      NodeID (60)            000a4d580a  = IPv4 10.77.88.10
      RecoveryTimeStamp (96) ee7f3c9d    = 2026-10-18T12:39:57Z
      CPFunctionFeatures (89) 00
#2  10.77.88.1:8805 -> 10.77.88.10:8805   Association Setup Response seq=0
      NodeID (60)            000a4d5801  = IPv4 10.77.88.1
      Cause (19)             01          = Request accepted
      RecoveryTimeStamp (96)
      UPFunctionFeatures (43) 10000000
```

```
[INFO][SMF][Main] Sending PFCP Association Request to UPF[10.77.88.1]
[INFO][SMF][Main] Received PFCP Association Setup Accepted Response from UPF[10.77.88.1]
[INFO][SMF][Main] UPF(10.77.88.1) setup association
upfd: level=INFO msg="n4: association established" node_id=10.77.88.10 from=10.77.88.10:8805 has_recovery_time_stamp=true
```

* The SMF advertises CP Function Features `00` (nothing). `upfd`'s UP Function
  Features is `10000000`; the SMF logged nothing about it.
* The SMF's Node ID as an FQDN (`SMF_NODE_ID_FQDN=1`, the stock config's
  `nodeID: smf.free5gc.org`) works too: request `NodeID (60) 0203736d66… = FQDN
  smf.free5gc.org`, response accepted, `upfd` logs
  `msg="n4: association established" node_id=smf.free5gc.org` (`runs/fqdn-node-id`).
* **Heartbeats are one-directional.** In every run (observed up to 98 s) the
  only Heartbeat Requests are `upfd`'s, every 10.0 s, at `upfd`'s default
  interval; the SMF answers each in under 1 ms with its Recovery Time Stamp
  `ee7f3c9d` (unchanged) and sends none of its own. `upfd` logs, at debug:

```
level=DEBUG msg="n4: heartbeat request" to=10.77.88.10:8805 seq=1 try=1
level=DEBUG msg="n4: unmatched heartbeat response" from=10.77.88.10:8805 seq=1
```

  The second line is logged for a response that is in fact the answer (same
  sequence number in the capture, seq 1..N). **[INFERRED from `internal/n4/server.go`]**
  cosmetic: `noteActivity` clears `s.pending` on any datagram from the peer
  before `onHeartbeatResponse` compares it, so the response always looks
  unmatched; liveness itself is not affected.

## Stage (b): registration PASSED, PDU session first REFUSED — now PASSED

gNB and UE (UERANSIM, one container pair sharing a network namespace):

```
[ngap] [info] NG Setup procedure is successful
[nas] [debug] Sending Initial Registration
[nas] [debug] Registration accept received
[nas] [info] Initial Registration is successful
[nas] [debug] Sending PDU Session Establishment Request
```

Registration touches only the core; `upfd` sees nothing until the PDU session.

### What the SMF sends (stock config) — `runs/stock-urr/n4.txt`

One Session Establishment Request, 478 bytes, header `seid=0` (decoded; hex in the file):

```
NodeID           IPv4 10.77.88.10
FSEID            flags V4 seid=0x1 v4=10.77.88.10                       (CP F-SEID)
CreatePDR 1  Precedence 255
  PDI: SourceInterface Access
       FTEID           flags V4 teid=0x00000002 v4=10.77.88.1           (CHOOSE not set)
       NetworkInstance "internet"
       UEIPAddress     flags V4 v4=10.60.0.1                            (SD clear: source)
  OuterHeaderRemoval   GTP-U/UDP/IPv4
  FARID 1   URRID 1, URRID 2   QERID 2, QERID 1
CreatePDR 2  Precedence 255
  PDI: SourceInterface Core, NetworkInstance "internet"
       UEIPAddress     flags V4|SD v4=10.60.0.1                         (SD set: destination)
  FARID 2   URRID 1, URRID 2   QERID 2, QERID 1
CreateFAR 1  ApplyAction FORW  ForwardingParameters: DestinationInterface Core, NetworkInstance "internet"
CreateFAR 2  ApplyAction FORW  ForwardingParameters: DestinationInterface Access     (no Outer Header Creation yet)
CreateURR 1  MeasurementMethod VOLUM  ReportingTriggers PERIO|VOLTH  MeasurementPeriod 10 s
             VolumeThreshold ULVOL|DLVOL ul=1000 dl=1000   MeasurementInformation 0x11 = MBQE|MNOP
CreateURR 2  (same, MeasurementInformation 0x10 = MNOP)
CreateQER 1  GateStatus UL/DL OPEN  MBR ul=1000000 dl=1000000 kbps  QFI 1
CreateQER 2  GateStatus UL/DL OPEN  QFI 1
PDNType IPv4
```

What is **not** there: no SDF Filter (no PCC rules), no F-TEID CHOOSE (the SMF
allocates TEID `0x00000002` and takes the N3 address from
`interfaces.endpoints`; `ci/interop/up.sh` supplies that address through
`-fteid-address endpoint=1,reference=n3,transport-domain=1,source=access,ipv4=$N3_IP`),
no Outer Header Creation in the downlink FAR (the gNB is not known yet: it is
plain `FORW` to Access until the Modification), no BAR, no Traffic Endpoint.

With `URR_PERIOD=0 URR_THRESHOLD=0` the SMF creates no default URRs
(`[WARN][SMF][PduSess] No Create URR`): the request is 332 bytes, the same minus
the 2 CreateURR and the URRIDs (`runs/no-urr/n4.txt`).

With `SUBSCRIBER=subscriber-flows.json` (two PCC rules, `runs/shim-no-urr-flows/n4.txt`)
the request is 1276 bytes and carries **six PDRs** (default rule pair 1/2 at
precedence 255, rule `8.8.8.8/32 53-53` pair 3/4 at 127, rule `1.1.1.1/32` pair
5/6 at 128), six FARs, **four QERs** (QER 1 QFI 1 MBR 1000000 kbps, QER 2 QFI 1 no MBR, QER 3 QFI 2 MBR 100000, QER 4 QFI 3 MBR 208000) and
three URRs (one per rule: `ReportingTriggers VOLTH`, `MeasurementInformation 0x00`).
Every PDR, uplink and downlink, carries one SDF Filter, flag FD only (no BID, no
Filter ID), the same text for both directions:

```
PDR 1 (Access) SDFFilter fd="permit out ip from any to assigned"
PDR 2 (Core)   SDFFilter fd="permit out ip from any to assigned"
PDR 3 (Access) SDFFilter fd="permit out ip from 8.8.8.8/32 53 to assigned"
PDR 4 (Core)   SDFFilter fd="permit out ip from 8.8.8.8/32 53 to assigned"
PDR 5 (Access) SDFFilter fd="permit out ip from 1.1.1.1/32 to assigned"
PDR 6 (Core)   SDFFilter fd="permit out ip from 1.1.1.1/32 to assigned"
```

That is the "uplink SDF filters are not swapped for ACCESS PDRs" case seen
from the sender: the SMF writes every filter in the downlink orientation
(`from <server> to assigned`) and relies on the UP to read it per
Source Interface. A PDI holds exactly one SDF Filter here, so the
"several SDF Filter IEs per PDI" case does not occur with free5GC's PCF, and
no bidirectional (BID + Filter ID) filter was sent. Not reached by `upfd`: see below.

### Network Instance in the free5GC request

From the captured Session Establishment Requests `runs/stock-urr/n4.txt`
(stock config, 2 PDRs) and `runs/shim-no-urr-flows/n4.txt` (PCC rules, 6 PDRs).
Every Network Instance IE (type 22) is the same 8 bytes, `696e7465726e6574` =
`"internet"` (the DNN, no APN-style length prefix); the two captures agree
PDR for PDR.

| IE | Source / Destination Interface | Network Instance | where it sits |
|---|---|---|---|
| Create PDR 1 (stock), 1/3/5 (PCC) | Source Interface `00` ACCESS | `"internet"` | **inside the PDI**, directly after the F-TEID (`01000000020a4d5801`), before the UE IP Address |
| Create PDR 2 (stock), 2/4/6 (PCC) | Source Interface `01` CORE | `"internet"` | inside the PDI, no F-TEID |
| Create FAR 1 (stock), 1/3/5 (PCC), the uplink FAR | Destination Interface `01` CORE | `"internet"` | inside Forwarding Parameters |
| Create FAR 2 (stock), 2/4/6 (PCC), the downlink FAR | Destination Interface `00` ACCESS | **absent** | Forwarding Parameters is 5 bytes: Destination Interface only |

No Create PDR carries a Network Instance as its own child (outside the PDI); the
only place it appears next to the F-TEID is the ACCESS PDR's PDI, as above.
In the Session Modification Request the SMF sends later (`runs/shim-no-urr`),
Update FAR 2's Update Forwarding Parameters carries Destination Interface
ACCESS, Network Instance `"internet"` and the Outer Header Creation, and the
re-sent Update PDR 2's PDI carries `"internet"` again: the access-side FAR
gains a Network Instance only there.

### What `upfd` answered — three independent failures (all fixed; kept as the record)

**1. A URR naming Measurement Information is refused, even when it names nothing.**
Stock config (`runs/stock-urr`), and again with PCC rules whose URRs carry
`MeasurementInformation 0x00` (`runs/shim-no-urr-flows`):

```
upfd:  level=WARN msg="session: cannot read the establishment request" error="the rule cannot be expressed by a mask: the URR names Measurement Information, and this UP does not implement it"
```

`#8  10.77.88.1:8805 -> 10.77.88.10:8805  Session Establishment Response seq=1 seid=0x1`
`      Cause (19) 49 = Rule creation/modification Failure` — and nothing else (21 bytes:
header + Cause; no Offending IE, no Failed Rule ID).
free5GC sends Measurement Information on both default URRs (`0x11` MBQE|MNOP and
`0x10` MNOP) and, with PCC rules, on every per-rule URR as `0x00`. Both are
refused, so the IE's presence, not its value, is what is tested **[INFERRED from
the log text and the `0x00` case]**.

**2. The response carries no Node ID (mandatory, TS 29.244 7.5.3.1).** Quoted
from the SMF, stock config:

```
[WARN][SMF][PduSess] PFCP Session Establishment failed: PFCP Session Establishment Response from 10.77.88.1:8805 is missing mandatory IE(s)
```

The SMF (`internal/pfcp/session.go`) tests `response.NodeID == nil || response.Cause == nil`.
The 21-byte response above has no Node ID, so even the rejection is
unreadable to the SMF; it answers the UE with a 5GSM
`PDU Session Establishment Reject [NETWORK_FAILURE]` at once and the UE retries
every ~1 s (`UE: Sending PDU Session Establishment Request` ... `Reject received [NETWORK_FAILURE]`).
With the Node ID repaired (`runs/shim-stock-urr`) the SMF logs the cause:
`PFCP Session Establishment failed: PFCP Session Establishment rejected with Cause 73`.

**3. An accepted response has an UP F-SEID with no address.** With URRs avoided
(`runs/no-urr`, unmodified `upfd`) `upfd` accepts and programs the session
(`level=INFO msg="session: established" cp_seid=1 seid=1 ue_ip=10.60.0.1 pdrs=2 changes=7`)
but answers (57 bytes):

```
Session Establishment Response seq=1 seid=0x1
    Cause (19)   01 = Request accepted
    FSEID (57)   000000000000000001 = flags - seid=0x1          <- neither V4 nor V6 bit, no address
    CreatedPDR (8): PDRID 1, FTEID flags V4 teid=0x00000002 v4=10.77.88.1
```

and no Node ID. The SMF rejects it on failure 2 before it could use the F-SEID;
**[INFERRED]** the empty address would be its next failure (`accepted PFCP Session
Establishment Response ... missing UP F-SEID` / address use, `session.go`).
`upfd` echoes the SMF-chosen F-TEID back in Created PDR (the SMF sent no CHOOSE).

The SMF then releases its side at once (`Release IP[10.60.0.1]`, `smContext ... is
deleted from pool`), sends no Session Deletion (it never learnt the UP SEID),
and does not retry the PFCP request; the UE does, and every retry is a fresh
establishment (new SEID, `seid=0x2`, `0x3`, ... and a fresh UE IP 10.60.0.2, .3).
On `upfd` those accepted-but-unreadable sessions stay programmed
(`session: established` for cp_seid 1, 2, 3 in `runs/no-urr/upfd.log`; no Deletion
arrives) **[measured: no deletion in the capture]**.

### The diagnostic shim: how far it goes once 2 and 3 are repaired

`SHIM=1` starts `ci/interop/n4shim` on `10.77.88.1:8805` and moves `upfd` to a
loopback port. It relays UDP both ways and changes one thing: it adds the Node
ID `10.77.88.1` to a Session Establishment Response that lacks it, and gives an
address-less UP F-SEID the address `10.77.88.1`. It logs each patch
(`n4shim: Session Establishment Response seq=1: [added Node ID 10.77.88.1 gave the UP F-SEID (seid 0x1) the address 10.77.88.1]`)
and `n4-upfd.pcap` keeps what `upfd` really said. **Everything below this line
(`shim-*` runs) is not an unmodified `upfd`'s behaviour.** The URR cause (failure 1)
is not shimmed: it needs `URR_PERIOD=0 URR_THRESHOLD=0`.

Shimmed + no URRs (`runs/shim-no-urr`): the session establishes.

```
[INFO][SMF][PduSess] Received PFCP Session Establishment Accepted Response
[INFO][SMF][PduSess] Received PFCP Session Modification Accepted Response from AN UPF
[nas] [info] PDU Session establishment is successful PSI[1]
[app] [info] Connection setup for PDU session[1] is successful, TUN interface[uesimtun0, 10.60.0.1] is up.
```

The SMF's next message, 47 ms after the Establishment Request (the UE's `PDU
Session Establishment Accept` is logged 2 ms before it), is a **Session
Modification Request**, `seid=0x1`, 157 bytes:

```
FSEID  flags V4 seid=0x1 v4=10.77.88.10
UpdatePDR 2 (the downlink PDR, sent whole again): Precedence 255; PDI SourceInterface Core,
          NetworkInstance "internet", UEIPAddress V4|SD 10.60.0.1; FARID 2; QERID 2, QERID 1
UpdateFAR 2  ApplyAction FORW
  UpdateForwardingParameters: DestinationInterface Access, NetworkInstance "internet",
     OuterHeaderCreation desc GTP-U/UDP/IPv4 teid=0x00000001 v4=10.77.88.138      (the gNB)
```

`upfd` logs `session: modified seid=1 pdrs=2 changes=8` and answers `Cause 01`
**plus a `CreatedPDR` (PDR 1, the uplink F-TEID again)**: a Created PDR in a
Modification Response, which the Modification never asked for (no CHOOSE). The
SMF accepted it. Nothing in the SMF's request was refused.

## Stage (c): PDU session release — PASSED; the shimmed run below is the record

In the current result the deletion is answered `Cause 1` with the TERMR Usage
Report the table above records. The run below was shimmed and had no URRs, so
its response carries no Usage Report; it is kept as the release-path record.

`ci/interop/ue.sh release` (`nr-cli imsi-208930000000001 -e "ps-release 1"`):

```
#13 10.77.88.10:8805 -> 10.77.88.1:8805  Session Deletion Request  seq=3 seid=0x1     (16 bytes: header only, no IEs)
#14 10.77.88.1:8805  -> 10.77.88.10:8805 Session Deletion Response seq=3 seid=0x1
      Cause (19) 01 = Request accepted                                                (21 bytes: no Usage Report)
upfd:  level=INFO msg="session: deleted" seid=1
SMF:   [INFO][SMF][PduSess] Sending PFCP Session Deletion Request
       [INFO][SMF][PduSess] Received PFCP Session Deletion Accepted Response
       [INFO][SMF][Charging] build MultiUnitUsageFromUsageReport
       [INFO][SMF][Charging] Send Charging Data Request[Termination] successfully
UE:    [nas] [debug] PDU Session Release Command received
```

The response carries no Usage Report (known); free5GC's Termination charging
request is built from usage reports, so it has none to send (that run had no
URRs). The SMF then sees the N2 resource release answer in the wrong state
(`[WARN] ... Unexpected state, expect: [InActive], actual:[InActivePending]`,
a free5GC/UERANSIM matter, not N4). UERANSIM re-requests a session 141 ms
after the release (its config asks for one session, so it re-establishes),
which the SMF answers as a duplicate (`Cause_REL_DUE_TO_DUPLICATE_SESSION_ID`);
no PFCP follows it in that run.

## Findings for `upfd`, in order of what blocks first

Status after the re-run above: findings 1, 2 and 3 are **fixed** (`ccf667c`,
confirmed by the run); finding 4 is **fixed** in `4f40f59` (test-proven, not
re-run against the SMF); 5 is a sender fact, not a defect.

1. **The Session Establishment Response carries no Node ID** (mandatory,
   7.5.3.1), accepted or rejected; fatal for free5GC's SMF ("is missing
   mandatory IE(s)"). The Association Setup Response has one. *Blocks every session.*
2. **Any `Measurement Information` IE in a URR is refused**, value 0 included,
   with Cause 73 and no Offending IE / Failed Rule ID. free5GC's default
   config sends it on both default URRs (`urrPeriod: 10`, `urrThreshold: 1000`)
   and on every per-rule URR. *Blocks every session of the stock SMF config.*
3. **Accepted Establishment Response has an UP F-SEID with flags 0** (no V4/V6
   address). Mandatory to carry the UP's address (8.2.37).
4. **A Created PDR rides on a Session Modification Response** that asked for no
   F-TEID allocation.
5. Known and now seen on the wire from the sender's side: free5GC writes every
   SDF filter in downlink orientation in both directions (section above); it
   never sends BID/Filter-ID or several SDF Filters in one PDI.

What the SMF sends that `upfd`'s own logs never mention (**[INFERRED]** from an
accepted run's log: one `session: established … pdrs=2 changes=7` line, no
per-IE message): the QER MBR/QFI/Gate Status, PDN Type, Precedence, Network
Instance on the PDI and FAR, the CP F-SEID's address, the CP Function
Features, the Recovery Time Stamp value after association. Whether any of
those is programmed is not visible in the log; the only notice `upfd` gives of
an IE it does not support is the URR refusal.

Open: Open5GS (no official image), free5GC's own UPF (not relevant), a second
UE/session, N9, the SMF-initiated release/modify paths (T3591/T3592 timers),
and status-34's narrow residue (a report already in flight when the deletion
arrives can be counted twice -- 5 packets, once, on `runs/dp-fix`).
`ci/interop/run.sh` is the regression entry point: it ends with
`stage reached: c` and `upfd` and `bessd` shutting down cleanly.

## The dataplane arm (`DATAPLANE=1`): real packets through `bessd`

Everything above is N4 only: the gNB and UE run, but no packet reaches the
graph, so every volume is zero. With `DATAPLANE=1` the same environment carries
the UE's own traffic, and nothing about the N4 side changes.

```
gNB container 10.77.88.20 (MAC fixed)  --docker bridge-->  veth upfi-n3b | upfi-n3  = bessd's N3 port (10.77.88.2)
bessd, upfd on the host                bessd's N6 port upfi-n6  <--veth-->  eth0 of netns upf-interop-dn (10.99.0.1)
```

| piece | who makes it | why |
|---|---|---|
| the two veths, the data network's namespace, the bridge port | `ci/interop/net.sh` (fixed names, MACs, addresses; removed by `down.sh`) | the gNB's GTP-U must reach a port bessd owns, and the UPF's N3 address must be answered by nobody's kernel |
| the graph | `ci/interop/graph.py`, rendered from `deploy/upf.yaml` | runtime port names, endpoint addresses, route domains and resolver interfaces; there is no custom PDR graph |
| the gNB's fixed address and MAC, and a permanent neighbor for the N3 address | `ci/interop/ue.sh` | the gNB needs a static entry because no host kernel owns the UPF's N3 address; `rt_transport` learns the gNB's next-hop MAC by ARP and writes the outer Ethernet pair |
| the UE's route to the data network, then the echo | `ci/interop/ue.sh traffic` | UERANSIM installs the session's prefix on the tunnel and nothing else, so without it the echo leaves by the container's default route |
| usage reporting tick | `upfd` (`-urr-interval`, default 1s) | reads URRs for periodic and threshold reports |
| `echo0` with `track_end_markers` and `track_errors` | the graph applied by `ci/interop/up.sh` | `upfd` discovers both roles, drains the End Marker log for REEMR usage reports and reports peer Error Indications for known tunnels; `decap0` itself relays received End Markers through the tunnels their F-TEIDs forward into |

Measured (`runs/dp4`, `runs/dp5`, generic; `runs/dp-custom`, custom):

| what | result |
|---|---|
| the echo | 20 packets, **0% loss**, each way: `cnt_ul +20`, `cnt_dl +20` packets (the graph's own counting modules) |
| the URRs at a real SMF | PERIO reports before the traffic, then VOLTH reports with real volume: 2052 octets / 9 packets each way, accepted (`Session Report Response`, cause 1) |
| the whole traffic accounted | both URRs' windows plus the deletion's termination report sum to 20 packets / 4560 octets each way, exactly what crossed (`runs/dp-fix`; before the fix `runs/dp5` delivered 20 for URR 1 and 11 for URR 2 -- status-34) |
| a report the session's end overtook | the queued report is cancelled, not sent (`upf_usage_reports_total{outcome="cancelled"}`), and its usage goes in the termination report instead |

Two gaps this arm exposed; the first is closed:

1. **The deployed graph cannot put a destination MAC on an N6 egress frame --
   closed.** The decap leaves the inner packet behind the *outer* frame's
   addresses (`docs/design.md`, "Framing"), and the fork's `Router` used to
   pick the gate from a resolved next hop without writing its addresses;
   **BESS D-153** landed (`route::RewriteL2`: a resolved hop's
   `dst_mac`/`src_mac` go into the frame the Router forwards), and
   `deploy/upf.yaml`'s hop 1 now carries the data network's pair. The rig's
   `GenericDecap`+`GenericEncap` gap-filler is deleted from `ci/interop/graph.py`;
   what the renderer still does is translate the graph's addresses to this rig's
   veths -- the hop's MACs, and the N6 interface's own (the `vif_n6`
   `deploy/upf.yaml` now has, which matches the rig's data network; `arp_n6`
   answers for its gateway address; the rig's permanent neighbour means no ARP is
   exchanged). The deployed behaviour has a lane of its own: `ci/session-path.sh`
   byte-checks the addresses in the frame that left `dump_n6`.
2. **Finding 20** (above): the URR windows, not the packets.

## Reproduce

```
cd datapath && ninja -C build                    # the plugin, once
ci/interop/run.sh                                # stage a/b/b3/c with the stock SMF, two UEs
DATAPLANE=1 ci/interop/run.sh                    # and both UEs' data paths
LABEL=flows SUBSCRIBER=subscriber-flows.json URR_PERIOD=0 URR_THRESHOLD=0 ci/interop/run.sh
build/run/interop/runs/<label>/n4.summary        # one line per PFCP message; n4.txt: full IE tree
```

Evidence of the runs quoted here is in `build/run/interop/runs/`:
`fixes-ccf667c` (the current result), `stock-urr`, `no-urr`, `fqdn-node-id`,
`shim-no-urr`, `shim-stock-urr`, `shim-no-urr-flows` (gitignored, regenerated
by `run.sh`), and `two-ue-netns` / `two-ue-dp3` for the second UE (N4 and the
dataplane).
