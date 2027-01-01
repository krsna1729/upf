# upf — a 5G UPF on BESS

One Go controller (`upfd`) speaks PFCP/N4 to the SMF and drives one `bessd`
through control_v2: the graph is applied once, and every PFCP session change
becomes one transaction. The UPF-specific datapath is a BESS plugin in
`datapath/`; the rest of the pipeline is BESS's own classifier, meter and
router. A rule's result writes the action id, the meter stack and the next hop
straight into metadata; there is no action table in the chain.

```mermaid
flowchart LR
    SMF["SMF<br/>(Control Plane)"] <-->|"PFCP / N4<br/>(UDP 8805)"| UPFD["upfd<br/>(Go Controller)"]
    UPFD -->|"control_v2<br/>(gRPC)"| BESS["bessd (C++ Dataplane + Plugin)<br/>• Classifier &rarr; {gate, action, meter, hop}<br/>• GTP-U decap / encap &amp; Echo<br/>• Router (N3 / N6 / N9 domains)"]
    
    BESS <-->|"N3: GTP-U"| RAN["(R)AN / gNB"]
    BESS <-->|"N6: IPv4 / IPv6"| DN["Data Network"]
    BESS <-->|"N9: GTP-U"| PEER["Peer UPF"]
```

## Pipeline

<p align="center">
  <img src="docs/pipeline.svg" alt="UPF Processing Pipeline" width="100%" />
</p>

The source is [BSD-3-Clause](LICENSE); bundled dependencies and 3GPP excerpts
retain their own terms.

## Onboarding

Pick a route before installing build tools:

| Host and goal | Start here |
|---|---|
| Haswell-class or newer Linux amd64, container runtime | [Verify and import the OCI archive](docs/release.md#verify-and-install-operator). No compiler or source checkout needed. |
| Haswell-class or newer Ubuntu 24.04 amd64, native runtime | [Verify the signed native bundle and install its BESS package](docs/release.md#verify-and-install-operator). No compiler or source checkout needed. |
| Older CPU, or controller development | [Build the Go controller](#the-go-side--no-bess-needed). For a complete UPF on an older CPU, also [build BESS and the plugin from source](#the-datapath-from-source) for your CPU. |

If the signed bundle does not cover your host, use the source route.

Dependency profiles:

- Packaged runtime: no compiler, Go, Python or source checkout.
- Go controller: Go 1.27.2; direct `go build`/`go test` for `cmd` and `internal`
  needs no BESS or Python. The checkout's `ci/verify.sh` helpers use Python 3.
- Datapath from source and lanes: C++ toolchain, Meson, Ninja, pkg-config,
  system Python 3, Go 1.27.2 and the BESS build dependencies (including
  `python3-pyelftools` for DPDK). Checkout lanes and the Open5GS recipe's
  config rendering also need PyYAML (`python3-yaml`). No pip packages or virtual
  environment are needed.

Next, [start both daemons without a NIC](docs/quickstart.md#1-start-without-a-nic).
That checks plugin loading and graph binding, not live forwarding. Then try
the [recorded free5GC route or the unverified Open5GS recipe](docs/quickstart.md#2-try-a-5g-core).

### The Go side — no BESS needed

```sh
go build ./cmd/upfd
go test ./cmd/... ./internal/...
```

`./upfd` alone serves N4 and refuses sessions; a session needs the session
layer, which is `-bess <addr>` against a running daemon.

### The datapath from source

Use a C++ toolchain, Meson, Ninja, pkg-config and Python 3 for the source
build and CI helpers; checkout lanes and the Open5GS recipe's config rendering
also need PyYAML (`python3-yaml`). No pip packages or virtual environment are
needed. Build the [BESS fork](https://github.com/krsna1729/bess) at the
revision in [`.github/bess.sha`](.github/bess.sha). Follow its build
instructions and the [CI staging example](.github/workflows/ci.yml): stage
`bess-dev` under `build/stage-fast/usr/local` in the BESS checkout and keep its
DPDK build there too. On an older CPU, choose a compatible target for both
BESS and DPDK instead of copying CI's `x86-64-v3` setting. Use an absolute
BESS checkout path at least as long as the vendored destination; the vendor
script rewrites the embedded DPDK paths in place. For benchmark work, configure
BESS with `--buildtype=release` (or `debugoptimized`/`minsize`):
`ci/vendor-bess.sh` refuses a plain fast or stage tree. CI builds BESS plain
for its correctness lanes and passes `--allow-plain`; do not use that stage for
performance measurements.

From the UPF checkout, after building and staging pinned BESS:

```sh
# Use the actual absolute path to the staged BESS checkout.
ci/vendor-bess.sh /path/to/bess-checkout

stage_pc=$(find "$PWD/build/bess/stage/lib" -type d -name pkgconfig | paste -sd: -)
PKG_CONFIG_PATH="$stage_pc" meson setup datapath/build datapath
ninja -C datapath/build

# Source-only packet smoke: byte-check decapsulation and encapsulation.
ci/smoke-gtpu.sh
```

### Configure a deployment

```sh
# controller only: N4 is served, session requests are refused (no session layer)
./upfd -n4 0.0.0.0:8805 -node-id 10.0.0.1

# against a daemon that has deploy/upf.yaml applied
./upfd -bess 127.0.0.1:10514 -n4 0.0.0.0:8805 -node-id 10.0.0.1 \
  -fteid-address 'endpoint=1,reference=n3,transport-domain=1,source=access,ipv4=192.0.2.1' \
  -fteid-address 'endpoint=2,reference=n9,transport-domain=2,source=core,ipv4=192.0.2.3'
```

Apply the manifest before starting `upfd`. The controller reads the running
graph once at startup: target, module roles, PDR keys, routing, table limits
and tracking come from BESS. Stop `upfd` before applying a changed graph, then
start it again; it does not update its binding while running.
See [the binding contract](docs/datapath.md#compiler-targets) for custom graphs.

When upgrading, remove the old dataplane settings from command lines,
`UPFD_*` variables and JSON config files; removed settings are errors.
`upfd -print-config` shows only effective controller settings and does not
connect to BESS. The startup log shows the graph binding. The first restart
with a pre-binding checkpoint starts clean with a newer Recovery Time Stamp,
so the SMF re-establishes its sessions.

The sample maps endpoint 1 to N3 and endpoint 2 to N9. Each endpoint binds an
ingress F-TEID identity and a transport route domain; N9 may be omitted when the
deployment does not serve it. The graph's post-encap Router resolves the peer
MAC from ARP/ND. Decap relays a received End Marker through the transit or
forwarding tunnel its F-TEID forwards into, in the packet path, from the
relays the compiler writes with each F-TEID.

The production graph accepts SMF-provisioned IPv6 subscriber prefixes as well
as IPv4 addresses. Route the subscriber prefixes on N6 through the UPF;
this is routed IPv6, not proxy Neighbor Discovery for individual subscriber
addresses. Custom IPv4-only graphs can still use the supported IPv4 packet
offsets in their PDR tables. Update the plugin and controller together for
appliance targets.

GTP-U path monitoring defaults to on with `-bess` and requires both Echo
Response tracking and routed `cp_marker*` injection ports in the applied
graph. `upfd` and `bessd` must run on the same host when the graph has routed
marker ports. Containers must share the socket directory at the same path.
`upfd` sends a PFCP Node Report to the associated SMF when an in-use path
fails, and a recovery report if it returns within
`-gtpu-path-recovery-window`. The SMF owns session cleanup.
Set `-gtpu-path-monitor=off` for labs or custom graphs without those roles.

The reporting interval defaults to 1s. `-urr-interval=0` disables periodic
usage, Error Indication and End Marker reception reporting and causes REEMR
URRs to be refused. Deployments with buffering, including the appliance
targets, require a positive interval for Downlink Data Reports.

`upfd` dials bessd in plaintext unless `-bess-tls-ca` is set. Keep plaintext
for a co-located bessd, on a unix socket (`-bess unix:/run/bess/control.sock`)
or loopback. For a bessd on another host, give the following:

- `-bess-tls-ca`: the CA that signed bessd's server certificate. That
  certificate must name the `-bess` host as a DNS or IP SAN (`localhost` for
  `unix:`).
- `-bess-tls-cert` and `-bess-tls-key`: when bessd requires mutual TLS, a
  client certificate that bessd's client CA signed.

`upfd` dials TLS 1.3 only. Go offers the `X25519MLKEM768` hybrid post-quantum
key exchange by default. N3, N4 and N9 are 3GPP interfaces and are not covered
here.
See the [PQ-ready deployment recipe](docs/pq-deployment.md) for the BESS TLS
backend requirements and external protection of the 3GPP interfaces.

`ci/session-path.sh` drives a session through the compiler and BESS SDK on
both synthetic packet chains and checks the End Marker. `ci/n4-path.sh`
establishes a session over PFCP and checks both directions and restart
behavior. `ci/veth-port.sh` exercises a compiler-programmed session and
routed egress on a real veth.
`ci/veth-layouts.sh` exercises nine one-to-four-PMD attachment layouts, each as
the production-shaped graph with one compiler holding every permitted
scenario's sessions (Modes 1 to 6 and N19, set up over N4): each scenario's real N3/N9
G-PDUs or N6 traffic on every attachment, endpoint-scoped admission and an
unknown-TEID case.

## Capacity

One instance, 1 million resident sessions, N4 session changes offered at
10,000/s (16 probe flows, 8 session workers, TCP, one 20-thread host). Release
builds (`-O3 -DNDEBUG`), BESS `1147c393`, medians of eight 1M runs. The profile,
the method and the gates are in
[`docs/performance.md`](docs/performance.md#profile-and-reproduction); every
figure here is measured, not a rating.

| N4 change (10K/s offered) | Sustained | p99 | CPU per message, upfd + bessd | Cores, upfd + bessd |
|---|---:|---:|---:|---:|
| Session deletion | 9,838/s | 67 ms | 43 + 154 µs | 0.42 + 1.51 |
| Session replacement (erase + establish) | 4,863 cycles/s = 10,910 messages/s | 107 ms | 70 + 151 µs | 0.76 + 1.64 |
| Session establishment | 8,628/s | 144 ms | 84 + 176 µs | 0.73 + 1.52 |
| FAR-only modification | 9,343/s | 100 ms | 63 + 168 µs | 0.59 + 1.57 |

Memory per 1M sessions: 1.72 GiB `upfd` cgroup peak (1,848 B/session), 1,194.6 B
of live session heap. Sizing at this shape: about **2 cores and 1.72 GiB per 1M
sessions at 10K N4 changes/s**; 19.7 end-to-end cores per 100K deletions/s and
22.0 per 100K replacements/s. At 1K/s offered the same changes hold p99
3.5-5.5 ms.

## The inner loop

These are source/CI lanes, not runtime requirements. The Python helpers
render graphs and enforce test limits. No physical NIC is needed. `ci/veth-port.sh`
and `ci/veth-transport.sh` need root to create temporary links (and a namespace
for `veth-transport`); the other lanes run unprivileged on free ports.

```sh
go test ./cmd/... ./internal/...                 # after a Go change
ninja -C datapath/build && ci/smoke-gtpu.sh      # after a datapath change
ci/verify.sh --quick                             # every claim's unit evidence
ci/verify.sh --lanes-only                        # every cited lane
ci/verify.sh                                     # both, then render the register
ci/verify.sh --render                            # markdown only, last results
```

`./...` also walks the untracked lane scratch under `build/run`, so build and
test the two source trees explicitly, as above. `ci/verify.sh --benches` also
runs any claim-cited `ci/bench-*.sh` (none are cited today); run the benchmark
scripts `ci/bench-ab.sh`, `ci/bench-chain.sh`, `ci/bench-modules.sh`,
`ci/bench-n4.sh` and `ci/bench-graph.sh` directly.

Run the lane that proves the path you touched:

| lane | what it proves |
|---|---|
| `ci/smoke-gtpu.sh` | decap, encap, echo reply, Error Indication; QFI and DSCP bytes |
| `ci/session-path.sh` | one session programmed over the SDK; both chains and the End Marker byte-checked, on all three targets |
| `ci/pdu-session-type.sh` | PDU Session Container egress bytes for uplink N9, indirect forwarding and downlink tunnels on all three targets |
| `ci/subscriber-ipv6.sh` | SMF-provisioned IPv6 prefixes and dual-stack matching, update and deletion on all three targets |
| `ci/session-live.sh` | session lifecycle, restart sweep, shared records and directional QER/rate deletion against a live daemon, on all three targets |
| `ci/cancel-under-load.sh` | BESS client transaction-stream cancellation under healthy load against the idle ExactMatch stage fixture: healthy callers complete, cancelled callers return, and admission slots are free afterwards |
| `ci/multiworker.sh` | all three targets on two workers: `session-path` (on the graph an uplink stream from each worker through one `PacketRate` and `UrrCount`, and End Marker relays through one Queue per worker), plus the buffering live cases on both appliance layouts |
| `ci/route-path.sh` | the same session with the inner Router in destination mode on all three targets: the FIB, not the action's hop, picks the exit |
| `ci/route-bridge.sh` | `upfd -route-bridge`: Linux routes mirrored into the transport router of the graph UPF and both appliances (BESS tests the bridge itself with packets): IPv4/IPv6 installs, gateway moves, the wait for a gateway that does not answer (and none for one that answers ARP, on the appliances), multipath routes as weighted groups, fallback to the graph default, collisions, graph reapply reset and repair, restart adoption, refused id and group ranges and interfaces, no orphaned bindings or groups, a bridge each for N3 and N9 on one router, nothing else changed (user network namespace) |
| `ci/route-bridge-packets.sh` | `upfd -route-bridge` on `deploy/appliance.yaml` and `deploy/session-major.yaml` with their ports on veths, under PFCP sessions' traffic to an IPv4 and an IPv6 gNB, and uplink with the inner router by destination and a bridge each for N3 and N6: a route appears, moves to a gateway that answers late and is withdrawn with no packet lost; a gateway that never answers is waited for about 2 s (user network namespace) |
| `ci/linux-handoff.sh` | [Linux handoff](docs/linux-handoff.md) on all three targets, a Linux host as the router on N3, N9 and N6: ping, TCP 179 and BFD both ways in IPv4 and IPv6, multicast, no GTP-U or other host's packet handed over, and no user or BFD packet lost beside a flood (user network namespace) |
| `ci/n4-path.sh` | PFCP message → compiler → one transaction → packets; restart and checkpoint replay |
| `ci/session-report.sh` | URR reports — period, threshold, quota — over PFCP |
| `ci/buffer-path.sh` | BAR buffering, DDN, and the duration's expiry on all three targets |
| `ci/graph-bindings.sh` | startup bindings for shipped and generated graphs, including all nine veth layouts; no dataplane ports opened and no packets sent; a refused apply that tears down a PacketRate before the rules naming it leaves the daemon and its graph |
| `ci/iface-path.sh` | every Source/Destination Interface value and the exit it names; a ULCL session's two uplink PDRs take the data network's hop and an N9 tunnel, and its remote PSA's downlink arrives on N9; Mode 4's N9 transit, N19 through a group-level session, and Mode 6's indirect forwarding step by step, End Markers relayed through its tunnels and Mode 4's; Modes 1 to 6 and N19 live together with every stream at once, each session's bytes at its own exit |
| `ci/all-modes.sh` | `deploy/upf.yaml`, `deploy/appliance.yaml` and `deploy/session-major.yaml` with their ports on veths: Modes 1 to 6 and N19 at once at every step of Mode 6's handover, each packet leaving once by its own exit with its tunnel and inner bytes, End Markers relayed last; IPv6 tunnels on N3 and N9 and packets that fragment in them, a MAR's access going down, every gateway changing its MAC; both appliances on seven layouts of one to four NICs (user network namespace) |
| `ci/meter-compose.sh` | graph-only fixture for two QERs on one PDR composing one two-level Meter |
| `ci/veth-port.sh` | one PMD port split into N3/N6/N9; the post-encap Router resolves its outer next hop on the veth (needs root) |
| `ci/veth-transport.sh` | the outer transport Router on a veth, byte-checked on the peer: ARP and ND resolution, outer TTL/hop limit decremented once and the inner TTL only by the inner hop (IPv4 and IPv6 tunnels), routed End Markers, a neighbor MAC change followed, an unreachable gateway failing closed (needs root) |
| `ci/veth-layouts.sh` | nine real-veth layouts: all five 1–3-PMD partitions, MAC/VLAN demux, direct per-port tags, four-port fan-in; each the production-shaped graph with Modes 1 to 6 and N19 established together over N4 and driven on every attachment, End Markers relayed through transit and forwarding tunnels to the peer, same N3/N9 local IPv4+TEID, and unknown-TEID handling (user network namespace; nightly) |
| `ci/session-instances.sh` | one subscriber address served by two network instances, each with its own F-TEID and exit, on all three targets |
| `ci/gtpu-path-echo.sh` | a routed GTP-U path Echo round trip on all three targets |
| `ci/atsss-steer.sh` | a MAR's two accesses, the health table, policy update and erase; every window byte-checked |
| `ci/bench-n4.sh` | the N4 envelope: establish / modify / delete rates |
| `ci/bench-graph.sh` | graph composition throughput and per-direction p50/p99/p99.9 packet latency; `LATENCY=0` is the uninstrumented control |

Push and pull request checks and the nightly run execute `ci/session-path.sh`,
`ci/n4-path.sh` and `ci/session-report.sh` for `UPF_TARGET=graph`, `appliance`
and `session-major`; `ci/route-path.sh`, `ci/session-instances.sh`,
`ci/gtpu-path-echo.sh`, `ci/pdu-session-type.sh`, `ci/subscriber-ipv6.sh`,
`ci/buffer-path.sh` and `ci/session-live.sh` loop the three targets themselves.
[docs/parity.md](docs/parity.md) lists what each target is tested for and the gaps.
The weekly evidence run includes the root-only lanes (`veth-port`,
`veth-transport`); they do not run on pushes, pull requests or the nightly run.

Every lane starts its own `bessd` on free ports, writes under `build/run/`, and
fails unless the daemon shuts down cleanly and stays within its memory row.
A datapath change that no lane observes is not proven.

Every test, package and lane declares its memory in `ci/test-memory.tsv`,
and CI fails one without a row or above it (`ci/check-test-memory.py`;
docs/engineering-guide.md, "Test memory"). `ci/go-test.sh` is the unit pass
as CI runs it, each test binary under its row.

### The rules that keep it honest

- **A claim carries evidence.** `docs/claims.json` is the source; `ci/verify.sh`
  runs every cited test and lane and renders `docs/claims.md`. Never edit the
  markdown by hand. Every claim names its specification, pinned release
  version and clause; the texts are in `docs/spec/`.
- **Fail first where practical.** Write the test that fails on the old code,
  then fix it; the commit that closes a gap says so.
- **A lane that records a number uses its own graph**, so the number does not
  move under unrelated changes. `deploy/*.yaml` is the deployment's
  configuration.
- **Generated files carry no timestamps**, so a rerun with the same verdicts is
  byte-identical.

## Where things are

| path | what |
|---|---|
| `cmd/upfd/` | the controller: PFCP server, session store, flags |
| `internal/n4/` | association, heartbeats, restart detection, reports, the PFCP state machine |
| `internal/session/` | the compiler and model: PFCP objects → one BESS transaction |
| `internal/routing/` | network instances, route domains, per-egress hops, ARP identity |
| `internal/steer/` | Toeplitz hash and GF(2) worker-pool enumerator for RSS steering |
| `internal/routetarget/` | the appliances' routers described to BESS's route controller (`upfd -route-bridge`) |
| `cmd/nic-qualify/` | hardware-day RSS, queue and NIC qualification runner |
| `internal/bess/` | the SDK wrapper: resources, transactions, bootstrap, restart handling |
| `datapath/` | the plugin: decap, encap, responder, counters, ARP, the keyed PDR matcher |
| `deploy/` | the deployment graph and the lanes' graphs |
| `ci/` | the lanes, the claims contract, the interop rig |
| `docs/` | design, datapath, quickstart/release, security, claims register, interop record |
| `docs/spec/` | the pinned Release 16 3GPP excerpts the claims cite, with source URLs and hashes |

## Status

See the [evidence register](docs/claims.md) for the latest test and lane results.

- Packet Rate: graph, appliance and session-major enforce one packet-rate
  QER per PDR direction and report its status on query or requested release.
  Native deployments size the shared quota table with `packet_rate_capacity`.
- MAR/ATSSS-LL implements active/standby; other Steering Modes and MPTCP
  remain open (`status-38`).
- Live deletion usage: the SMF received a termination usage report for the
  session's URR (`ci/session-report.sh`).
- Real-SMF interop: stock free5GC v4.3.0, unshimmed, and OAI v2.2.2, through
  establishment, traffic and deletion for two UEs; OAI's moving Recovery Time
  Stamp is handled by a test-only peer shim (`docs/interop.md`).
- Competitive mean over twelve compliance blocks: **90**.

The register also includes the competitive matrix and its per-cell audit.

## Read next

- `docs/quickstart.md` — start both daemons without a NIC, then the recorded 5G-core labs.
- `docs/release.md` — the signed release bundle, verification and installation.
- `docs/engineering-guide.md` — the rules review and the lanes enforce (scale,
  3GPP, the BESS interface, lanes, measurement, pull requests).
- `docs/design.md` — why the deployment is shaped this way: walls, costs,
  milestones.
- `docs/datapath.md` — modules, resources and keys, placement, and the
  processing graphs for both directions.
- `docs/router.md` — the two Router instances, routes, ARP/ND and packet limits.
- `docs/compliance.md` — Release 16 role scope and the interface matrices.
- `docs/claims.md` — clause-by-clause status, the evidence, and the competitive
  score.
- `docs/interop.md` — a real SMF against this UPF, including the failure record
  that got it there.
- `docs/compatibility.md` — the hardware-day checklist, NIC qualification
  runner and certification matrix.
- `docs/security-3gpp.md` and `docs/pq-deployment.md` — the 3GPP security gap
  analysis and the PQ-ready external deployment recipes.
