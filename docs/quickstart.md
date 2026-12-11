# Try the UPF with a 5G core

Use a disposable Linux x86-64-v3 lab VM and a checkout of the UPF commit you
want to test. Keep the checkout and lab state in a short absolute path (Unix
socket paths must fit in 108 bytes) accessible to the privileged dataplane
process. Use rootful Docker and passwordless `sudo` for the lab scripts, plus
Go 1.27.2 (also used by the lab's PFCP capture decoder), Python 3 with PyYAML,
curl, jq, iproute2, iptables, ethtool, tcpdump and `/dev/net/tun`. The free5GC
lane fetches images from Docker Hub and public lab certificates from GitHub.
The veth kit uses normal pages; it needs no physical NIC, VFIO or hugepages.
Ensure the 10.77.88.0/24 bridge, 10.99.0.0/24
data network, 10.60.0.0/16 subscriber pool and lab names do not overlap with
anything on this host. Run the two labs separately.

Build the [staged BESS, plugin and controller from source](../README.md#onboarding),
or [verify and unpack the native bundle](release.md#verify-and-install-operator)
for this commit, and install the bundled BESS `.deb`. The release binary's
`-version` identifies both commits. The examples below run from the checkout.
If you are using a source build, use the binaries from `build/bess/stage`, set
`DPDK_LIB` to the absolute `build/bess/dpdk/install/lib` path, set `PLUG` to
`$PWD/datapath/build`, and set `UPFD_BIN` to your absolute `upfd` path. For the
native bundle, export:

```sh
export BUNDLE  # absolute path set when unpacking; do not use the archive filename
export STAGE=/usr/local DPDK_LIB=  # the bundle's bessd links DPDK statically
export PLUG="$BUNDLE/lib/bess/modules" UPFD_BIN="$BUNDLE/bin/upfd"
```

## free5GC v4.3.0 (recorded interoperability)

No separately installed core or subscriber is needed. The existing lane starts
the official free5GC NF and UERANSIM images, MongoDB, stock `internet` DNN test
subscriptions and the veth graph. It inserts only a bridge-scoped N4 firewall
rule and removes it on teardown. Use the standard graph, stock URRs and no shim:

```sh
LABEL=free5gc-quickstart DATAPLANE=1 SECOND_UE=0 ci/interop/run.sh
```

Success means **`stage reached: c`**: PFCP association, UE establishment,
bidirectional UE traffic (20 echoed packets and corresponding graph counters),
accepted session deletion and clean shutdown. Leave `SECOND_UE` unset to repeat
the two-UE experiment. `build/run/interop/runs/free5gc-quickstart/` holds the N4
pcap, `n4.summary`, decoded `n4.txt` and daemon logs. To clean up an interrupted
run, use `ci/interop/down.sh` with the same environment. See the
[recorded two-UE result](interop.md#real-smf-interop-free5gc-v430-against-upfd)
(2026-11-29, UPF `e625edb`, BESS `0229926a`). That is evidence for those revisions,
not a substitute for rerunning the candidate.

## Open5GS (bring your own 5G SA core)

**[INFERENCE] Configuration recipe, not an interoperability result.** The
repo does not yet record an Open5GS end-to-end run. Lack of an official image
in the earlier lab is not evidence of a wire incompatibility. Use an installed
core from the [Open5GS quickstart](https://open5gs.org/open5gs/docs/guide/01-quickstart/)
or a [source build](https://open5gs.org/open5gs/docs/guide/02-building-open5gs-from-sources/).
The YAML paths below match the [v2.7.7 stock profiles](https://github.com/open5gs/open5gs/tree/v2.7.7/configs/open5gs).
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
export STAGE=${STAGE:-$PWD/build/bess/stage}
export PLUG=${PLUG:-$PWD/datapath/build}
export UPFD_BIN=${UPFD_BIN:-$PWD/upfd}
export DPDK_LIB=${DPDK_LIB:-$PWD/build/bess/dpdk/install/lib}
export LAB="$PWD/build/run/open5gs"
mkdir -p "$LAB"
docker network create --subnet 10.77.88.0/24 --gateway 10.77.88.1 \
  --ip-range 10.77.88.128/25 -o com.docker.network.bridge.name=upfinterop0 upf-interop-net
IX="$LAB" ci/interop/net.sh up
sudo iptables -w -I INPUT -i upfinterop0 -s 10.77.88.20 -d 10.77.88.1 -p sctp \
  --dport 38412 -m comment --comment upf-open5gs-n2 -j ACCEPT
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
save('smf.yaml', smf)
amf = load(Path('/etc/open5gs/amf.yaml'))
amf['amf']['ngap']['server'] = [{'address': '10.77.88.1'}]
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

Start BESS in its own terminal. After `bessctl status` works, apply the graph
and start `upfd` in a second terminal. Start the Open5GS SMF and AMF with the
rendered configs in separate terminals. For PFCP evidence, start a loopback
capture before the SMF.
Use the same exported lab paths in each terminal.

```sh
# Terminal 1
sudo env "LD_LIBRARY_PATH=$STAGE/lib:$DPDK_LIB" "$STAGE/bin/bessd" \
  -f --mem_backing=normal --modules="$PLUG" -i "$LAB/bessd.pid"
# Terminal 2
LD_LIBRARY_PATH="$STAGE/lib:$DPDK_LIB" "$STAGE/bin/bessctl" apply "$LAB/graph.yaml"
LD_LIBRARY_PATH="$STAGE/lib:$DPDK_LIB" "$STAGE/bin/bessctl" resume
"$UPFD_BIN" -bess 127.0.0.1:10514 -n4 127.0.0.7:8805 \
  -fteid-address 'endpoint=1,reference=n3,transport-domain=1,source=access,ipv4=10.77.88.2'
# Additional terminals
sudo tcpdump -ni lo -w "$LAB/n4.pcap" 'udp port 8805'
sudo open5gs-smfd -c "$LAB/smf.yaml"
sudo open5gs-amfd -c "$LAB/amf.yaml"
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
docker network rm upf-interop-net
sudo iptables -w -D INPUT -i upfinterop0 -s 10.77.88.20 -d 10.77.88.1 -p sctp \
  --dport 38412 -m comment --comment upf-open5gs-n2 -j ACCEPT
bash "$LAB/open5gs-dbctl" remove 999700000000001
# If these services were previously running, restore them now.
sudo systemctl start open5gs-upfd open5gs-smfd open5gs-amfd
```
