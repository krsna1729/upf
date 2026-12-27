# UPF quickstart

For a Haswell-class or newer Linux amd64 host, use the
[release verification and installation guide](release.md#verify-and-install-operator)
to import the verified OCI archive, or install the verified native bundle on
Ubuntu 24.04. Neither route needs a compiler, Python or a source checkout.
If no `signed-upf-<version>` artifact is available, or your CPU is older,
[build from source](../README.md#onboarding). A Go-only build can serve N4
but cannot accept sessions without BESS and the UPF plugin.
Run the examples below from Bash.

## 1. Start without a NIC

This check uses the shipped `session-live.yaml` graph. The graph has no
ports. You don't need an SMF, any devices, hugepages, host networking or
`sudo`.
Success is `n4 listening` from `upfd` after the graph was applied, followed
by a clean shutdown. This proves startup, plugin loading and graph binding;
it sends no traffic and does not prove PFCP interoperability or forwarding.

The [OCI release smoke](../ci/release.sh) uses the same topology with
smaller tables. The commands below apply the shipped table sizes. On a
constrained host, initialization can exceed the five-second `bessctl apply`
deadline (`no answer: status 4`). The result of the apply is then unknown;
the examples stop both processes on exit. Use a host with more CPU and
memory headroom and start a fresh run.

### Verified OCI archive

Use `IMAGE` from the release guide (`upf-release:$VERSION`). Both daemons run
in the same short-lived container; their loopback listeners are not published.

```sh
docker run --rm --network none --entrypoint /bin/bash "$IMAGE" -euc '
  bessd -f --mem_backing=normal --buffers=32768 --skip_root_check \
    --modules=/usr/local/lib/upf/bess/modules -i /run/bessd.pid > /run/bessd.log 2>&1 &
  bess=$!
  trap '\''cat /run/bessd.log /run/upfd.log 2>/dev/null || :; kill "$bess" "${upf:-}" 2>/dev/null || :; wait || :'\'' EXIT
  for _ in {1..50}; do
    bessctl -s 127.0.0.1:10514 status >/dev/null 2>&1 && break
    kill -0 "$bess"
    sleep .1
  done
  bessctl -s 127.0.0.1:10514 apply /usr/local/share/upf/session-live.yaml
  upfd -bess 127.0.0.1:10514 -n4 127.0.0.1:8805 -gtpu-path-monitor=off \
    -fteid-address endpoint=1,reference=n3,transport-domain=1,source=access,ipv4=192.0.2.1 > /run/upfd.log 2>&1 &
  upf=$!
  for _ in {1..50}; do
    grep -q "n4 listening" /run/upfd.log && break
    kill -0 "$upf"
    sleep .1
  done
  grep "n4 listening" /run/upfd.log
  kill "$upf"; wait "$upf"
  kill "$bess"; wait "$bess"
  trap - EXIT
'
```

### Native bundle or complete source build

Use a lab host with TCP 10514 and UDP 8805 free. For the verified native
bundle, use the absolute `BUNDLE` directory from the release guide:

```sh
export STAGE=/usr/local PLUG="$BUNDLE/lib/bess/modules"
export UPFD_BIN="$BUNDLE/bin/upfd" GRAPH="$BUNDLE/deploy/session-live.yaml"
```

For a complete source build, use these instead, from the checkout root
after [building the controller and datapath](../README.md#onboarding):

```sh
export STAGE="$PWD/build/bess/stage" PLUG="$PWD/datapath/build"
export UPFD_BIN="$PWD/upfd" GRAPH="$PWD/deploy/session-live.yaml"
export DPDK_LIB="$PWD/build/bess/dpdk/install/lib"
```

Run the smoke with Bash. It binds control and N4 to loopback and keeps the
temporary PID file and logs in a private directory under `build/run/`.

```bash
(
  set -eu
  mkdir -p build/run
  work=$(mktemp -d "$PWD/build/run/upf-smoke.XXXXXXXX")
  trap 'rm -rf -- "$work"' EXIT
  export LD_LIBRARY_PATH="$STAGE/lib${DPDK_LIB:+:$DPDK_LIB}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  "$STAGE/bin/bessd" -f --mem_backing=normal --buffers=32768 --skip_root_check \
    --grpc_url=127.0.0.1:10514 --modules="$PLUG" -i "$work/bessd.pid" >"$work/bessd.log" 2>&1 &
  bess=$!
  trap 'cat "$work/bessd.log" "$work/upfd.log" 2>/dev/null || :; kill "$bess" ${upf:+"$upf"} 2>/dev/null || :; wait || :; rm -rf -- "$work"' EXIT
  for _ in {1..50}; do
    kill -0 "$bess"
    "$STAGE/bin/bessctl" -s 127.0.0.1:10514 status >/dev/null 2>&1 && break
    sleep .1
  done
  "$STAGE/bin/bessctl" -s 127.0.0.1:10514 apply "$GRAPH"
  "$UPFD_BIN" -bess 127.0.0.1:10514 -n4 127.0.0.1:8805 -gtpu-path-monitor=off \
    -fteid-address endpoint=1,reference=n3,transport-domain=1,source=access,ipv4=192.0.2.1 >"$work/upfd.log" 2>&1 &
  upf=$!
  for _ in {1..50}; do
    grep -q "n4 listening" "$work/upfd.log" && break
    kill -0 "$upf"
    sleep .1
  done
  grep "n4 listening" "$work/upfd.log"
  kill "$upf"; wait "$upf"
  kill "$bess"; wait "$bess"
  trap 'rm -rf -- "$work"' EXIT
)
```

## 2. Try a 5G core

The following lab recipes use **host** UPF binaries (the native bundle or a
complete source build), not the imported OCI image. If you started with OCI,
verify and install the matching native bundle or build its revision from source
before continuing. Check out the UPF commit reported by `upfd -version` for
a release, and run the lab commands from that checkout with `STAGE`, `PLUG`,
`UPFD_BIN` and, for source builds, `DPDK_LIB` set as above.

Use a disposable Linux lab VM. For the included cores you need rootful Docker,
`sudo -n` for the script's privileged network and packet capture steps, Go
1.27.2 for the PFCP capture decoder, Python 3 with PyYAML for lab graph
generation (no pip packages or virtual environment), curl, jq, iproute2,
iptables, ethtool, tcpdump and `/dev/net/tun`;
OAI also needs a C compiler (`cc`) for its test-only time shim. These
are checkout lab dependencies, not dependencies of the packaged daemons.
Keep the checkout and lab state in a short absolute path accessible to the
dataplane and your user (Unix socket paths must fit within 108 bytes). The
veth kit needs no physical NIC, VFIO or hugepages. Check that the lab names
and the bridge `10.77.88.0/24`, data network `10.99.0.0/24` and subscriber
pool `10.60.0.0/16` are unused. Run the two labs separately.

### Observed: free5GC v4.3.0

No separate core or subscriber setup is needed. The lane pulls the free5GC
NF and UERANSIM images and MongoDB, fetches public lab certificates, and
creates stock `internet` DNN test subscriptions and the veth graph. It adds a
bridge-scoped N4 firewall rule and removes it on teardown. Use the standard
graph, stock URRs and no diagnostic shim:

```sh
UPF_TARGET=graph F5GC_TAG=v4.3.0 LABEL=free5gc-quickstart DATAPLANE=1 \
  SECOND_UE=1 SHIM= KEEP= URR_PERIOD=10 URR_THRESHOLD=1000 ci/interop/run.sh
```

Look for a zero exit status and **`stage reached: c`**: PFCP association,
session establishment, 20 echoes per UE with matching per-direction counter
increases, and accepted session deletions. The lane tears down on exit;
after an interruption, run `ci/interop/down.sh` with the same lab environment.
Look under `build/run/interop/runs/free5gc-quickstart/` for the N4
capture, summary, decode and daemon logs. The [recorded two-UE run](interop.md)
reached stage (c) unshimmed and both daemons shut down cleanly (2026-11-29,
UPF `e625edb`, BESS `0229926a`). That result does not verify a different candidate.

### Observed: OAI v2.2.2

`CORE=oai` selects OpenAirInterface's simple (no NRF) core: MySQL 9.0, the
OAI AMF and SMF v2.2.2, and the two IMSI rows from
`deploy/interop/oai/auth.sql`; no free5GC certificates or WebUI are needed.
The lane compiles `ci/interop/oai/smf_recovery_time.c` (a test-only shim for
OAI SMF's moving Recovery Time Stamp; it is not in `upfd`). **The shim is not
a production fix:** its `LD_PRELOAD` freezes every `time()` caller inside the
OAI SMF process, not only the Recovery Time Stamp; a stock OAI SMF v2.2.2
without the shim sends a moving Recovery Time Stamp and hits an association
drop on the first heartbeat from strict `upfd`. Keep `upfd` strict; use the
shim only in this disposable lab. Run:

```sh
CORE=oai UPF_TARGET=graph LABEL=oai-quickstart DATAPLANE=1 \
  SECOND_UE=1 KEEP= ci/interop/run.sh
```

Look for **`stage reached: c`**, a zero exit status, and clean `upfd`/`bessd`
shutdown; evidence is under `build/run/interop/runs/oai-quickstart/` and the
[interop record](interop.md) gives the 2026-12-16 two-UE result. OAI's SMF
profile has `enable_usage_reporting: no`, so this lane covers association,
heartbeats, two sessions, both UEs' dataplane echoes and both releases, not
Session Reports (the free5GC lane covers URR reporting).

### Unverified: Open5GS 5G SA

**[INFERENCE] Configuration recipe, not an interoperability result.** The
repo does not yet record an Open5GS end-to-end run. Lack of an official image
in the earlier lab is not evidence of a wire incompatibility. Use an installed
core from the [Open5GS quickstart](https://open5gs.org/open5gs/docs/guide/01-quickstart/)
or a [source build](https://open5gs.org/open5gs/docs/guide/02-building-open5gs-from-sources/).
The YAML paths below match the [v2.7.7 stock profiles](https://github.com/open5gs/open5gs/tree/v2.7.7/configs/open5gs).

**Known blocker (Open5GS v2.7.7 and v2.8.0).** Open5GS creates a CP-to-UP
Router Advertisement PDR and a UP-to-CP Router Solicitation PDR for a PDU
session. Their PDI or FAR names the CP-function interface (TS 29.244 Table
8.2.2-1 value 3 / Table 8.2.24-1 value 3). `upfd` refuses both with cause 73
(Rule creation/modification Failure), so establishment fails before user
traffic. A 2026-12-16 probe of `gradiant/open5gs:2.8.0` ended with cause 73
for every Session Establishment Request; `upfd` logged "the PDI's Source
Interface value 3 is not one this UP serves". Do not expect this recipe to
complete until CP-function forwarding is implemented.

The example assumes packaged binaries and the 5G SA control-plane services,
including MongoDB and SCP/NRF, running on this same VM; it uses the stock
PLMN `999/70`, TAC 1, slice SST 1 (no SD) and DNN `internet`. Do not run
Open5GS's own UPF beside `upfd` at the same N4 address. No `ogstun` or host NAT
is needed for the lab data-network echo.

Create the same N3/N6 links used by the free5GC lane. Add the N2 firewall rule
if needed to reach a host AMF from the bridge. The UPF here uses loopback N4
`127.0.0.7`, distinct from its **N3** `10.77.88.2`. Leave that N3 address off
Linux kernel interfaces; the BESS graph owns it.

```sh
export LD_LIBRARY_PATH="$STAGE/lib${DPDK_LIB:+:$DPDK_LIB}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export LAB="$PWD/build/run/open5gs"
mkdir -p "$LAB"
docker network create --subnet 10.77.88.0/24 --gateway 10.77.88.1 \
  --ip-range 10.77.88.128/25 -o com.docker.network.bridge.name=upfinterop0 upf-interop-net
IX="$LAB" ci/interop/net.sh up
# Only if the host firewall blocks SCTP from the gNB to the AMF:
# sudo iptables -w -I INPUT -i upfinterop0 -s 10.77.88.20 -d 10.77.88.1 -p sctp \
#   --dport 38412 -m comment --comment upf-open5gs-n2 -j ACCEPT
python3 ci/interop/graph.py deploy/upf.yaml "$LAB/graph.yaml" \
  upfi-n3 upfi-n6 10.77.88.2 02:7f:00:00:03:01 10.77.88.20 \
  02:7f:00:00:06:01 10.99.0.1 10.99.0.254 "$LAB/marker.sock"
```

Prepare local copies of the SMF/AMF configs and the test radio configuration
(requires PyYAML). The SMF's N4 peer stays `127.0.0.7`; its UE pool is set to
match the N6 route installed by `net.sh`. Stop the default Open5GS UPF, SMF and
AMF on this VM, leaving the other core functions running.

```sh
python3 - "$LAB" <<'PY'
from pathlib import Path
import sys
import yaml

out = Path(sys.argv[1])
radio = Path('deploy/interop/free5gc')

def load(path):
    return yaml.safe_load(path.read_text())

def save(name, data):
    (out / name).write_text(yaml.safe_dump(data, sort_keys=False))

smf = load(Path('/etc/open5gs/smf.yaml'))
smf['smf']['pfcp']['client']['upf'] = [{'address': '127.0.0.7'}]
smf['smf']['session'] = [{'subnet': '10.60.0.0/16', 'gateway': '10.60.0.1'}]
smf['logger']['file']['path'] = str(out / 'smf.log')
save('smf.yaml', smf)
amf = load(Path('/etc/open5gs/amf.yaml'))
amf['amf']['ngap']['server'] = [{'address': '10.77.88.1'}]
amf['logger']['file']['path'] = str(out / 'amf.log')
save('amf.yaml', amf)
gnb = load(radio / 'gnbcfg.yaml')
gnb.update(mcc='999', mnc='70', linkIp='10.77.88.20', ngapIp='10.77.88.20', gtpIp='10.77.88.20')
gnb['amfConfigs'][0]['address'] = '10.77.88.1'
gnb['slices'] = [{'sst': 1}]
save('gnb.yaml', gnb)
ue = load(radio / 'uecfg.yaml')
ue.update(supi='imsi-999700000000001', mcc='999', mnc='70', gnbSearchList=['10.77.88.20'])
ue['sessions'][0]['slice'] = {'sst': 1}
ue['configured-nssai'] = ue['default-nssai'] = [{'sst': 1}]
save('ue.yaml', ue)
PY
sudo systemctl stop open5gs-upfd open5gs-smfd open5gs-amfd
```

Provision IMSI `999700000000001`, IPv4 `internet`, SST 1/no SD, AMF `8000`,
using the WebUI or the [v2.7.7 `open5gs-dbctl`](https://github.com/open5gs/open5gs/blob/v2.7.7/misc/db/open5gs-dbctl)
(with `mongosh` and access to the local Open5GS database). These are public test
credentials from the UE template; do not reuse them in production.

```sh
curl -fsSLo "$LAB/open5gs-dbctl" https://raw.githubusercontent.com/open5gs/open5gs/v2.7.7/misc/db/open5gs-dbctl
bash "$LAB/open5gs-dbctl" add 999700000000001 8baf473f2f8fd09487cccbd7097c6862 8e27b6af0e692e750f32667a3b14605d
bash "$LAB/open5gs-dbctl" type 999700000000001 1
```

Set the same `STAGE`, `PLUG`, `UPFD_BIN`, `LD_LIBRARY_PATH` and `LAB`
in each terminal. Start BESS in the first terminal:

```sh
# BESS needs access to the lab's AF_PACKET ports.
sudo env "LD_LIBRARY_PATH=$LD_LIBRARY_PATH" "$STAGE/bin/bessd" \
  -f --mem_backing=normal --grpc_url=127.0.0.1:10514 --modules="$PLUG" -i "$LAB/bessd.pid"
```

Check the lab daemon, apply the graph, and start `upfd` in a second terminal:

```sh
"$STAGE/bin/bessctl" -s 127.0.0.1:10514 status
"$STAGE/bin/bessctl" -s 127.0.0.1:10514 apply "$LAB/graph.yaml"
"$STAGE/bin/bessctl" -s 127.0.0.1:10514 resume
"$UPFD_BIN" -bess 127.0.0.1:10514 -n4 127.0.0.7:8805 \
  -fteid-address 'endpoint=1,reference=n3,transport-domain=1,source=access,ipv4=10.77.88.2'
```

For PFCP evidence, start a loopback capture before the SMF:

```sh
sudo tcpdump -ni lo -w "$LAB/n4.pcap" 'udp port 8805'
```

Start the SMF and AMF in separate terminals, using an account that can read
their installed config dependencies:

```sh
# SMF terminal
open5gs-smfd -c "$LAB/smf.yaml"
```

```sh
# AMF terminal
open5gs-amfd -c "$LAB/amf.yaml"
```

Start UERANSIM only after both core control-plane functions are ready. The
gNB's permanent neighbor sends GTP-U to the graph instead of waiting for a
kernel ARP response. Wait for NG Setup success before starting the UE and
wait for UE registration and an accepted PDU session before probing the tunnel:

```sh
IMAGE=free5gc/ueransim:v4.3.0
docker run -d --name upf-open5gs-gnb --network upf-interop-net --ip 10.77.88.20 \
  --mac-address 02:42:0a:4d:58:14 --cap-add NET_ADMIN \
  -v "$LAB/gnb.yaml:/ueransim/config/gnbcfg.yaml:ro" "$IMAGE" ./nr-gnb -c ./config/gnbcfg.yaml
docker exec upf-open5gs-gnb ip neigh replace 10.77.88.2 lladdr 02:7f:00:00:03:01 dev eth0 nud permanent
docker logs -f upf-open5gs-gnb  # stop following after NG Setup succeeds
docker run -d --name upf-open5gs-ue --network container:upf-open5gs-gnb \
  --cap-add NET_ADMIN --device /dev/net/tun -v "$LAB/ue.yaml:/ueransim/config/uecfg.yaml:ro" \
  "$IMAGE" ./nr-ue -c ./config/uecfg.yaml
docker logs -f upf-open5gs-ue  # stop following after PDU Session establishment succeeds
docker exec upf-open5gs-ue ip route replace 10.99.0.0/24 dev uesimtun0
docker exec upf-open5gs-ue ping -I uesimtun0 -c 20 10.99.0.1
docker exec upf-open5gs-ue ./nr-cli imsi-999700000000001 -e 'ps-release 1'
```

Check the capture for accepted Association Setup, Session Establishment,
Modification and Deletion responses and look for increases in both `cnt_ul`
and `cnt_dl` in `bessctl metrics`. An association alone does not establish
interop. Record the Open5GS version, the UPF and BESS commits, the pcap, logs and
last successful stage; if refused, keep the exact PFCP cause and IEs rather
than switching to a diagnostic shim or marking it passed. Stop the foreground
programs with Ctrl-C, then clean up the lab:

```sh
docker rm -f upf-open5gs-ue upf-open5gs-gnb
IX="$LAB" ci/interop/net.sh down
# Only if you added the SCTP rule above:
# sudo iptables -w -D INPUT -i upfinterop0 -s 10.77.88.20 -d 10.77.88.1 -p sctp \
#   --dport 38412 -m comment --comment upf-open5gs-n2 -j ACCEPT
docker network rm upf-interop-net
bash "$LAB/open5gs-dbctl" remove 999700000000001
# If these services were previously running, restore them now.
sudo systemctl start open5gs-upfd open5gs-smfd open5gs-amfd
```
