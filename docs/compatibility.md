# Hardware validation and NIC qualification

This page is the hardware-day checklist for the UPF and the place where a
measured NIC result becomes a compatibility claim. Software-only evidence is
in `docs/claims.md`, `docs/datapath.md`, and `docs/performance.md`. A hardware
claim is added only after the check below runs on the named device, firmware
and DPDK version.

## What software already verifies

- `ci/verify.sh` runs the claims register and the software lanes.
- `ci/graph-bindings.sh` validates every shipped graph and runs the
  `UpfOwnerDispatch` local-bypass, wrong-worker Queue handoff and live move
  cases on two workers.
- `ci/multiworker.sh` runs the full session-path lane on two workers for the
  graph, appliance and session-major targets; under `UPF_LANE=multiworker` that
  lane runs `TestLiveDatapathHasNoQueueHandoffs`, which allows handoff packets
  only on the fixture output Queues and rejects any datapath Queue handoff.
- `ci/veth-port.sh`, `ci/veth-transport.sh`, `ci/veth-layouts.sh`,
  `ci/subscriber-ipv6.sh`, and the mode benchmarks run against virtual PMDs and
  Sources; none claims a physical NIC result.

A physical NIC is still required for the checks below. The host workstation
has no physical NIC bound to DPDK.

## Certification matrix

Every row starts as **not run**. A row becomes **verified** only when its
evidence names the device, firmware, DPDK version, driver, queue count,
RETA size, key size, supported hash fields, and result. Record the result in
this table and add a decision record in `docs/design.md` (or the matching
decision document in BESS) that points to the run.

| Area | Device / driver | Status | Required evidence |
|---|---|---|---|
| Physical NIC, MTU/jumbo, scatter RX, queue count | Intel `ice` on `vfio-pci`; NVIDIA/Mellanox `mlx5` on its kernel driver | not run | BESS port up, link status, kernel driver in use, hugepage and normal-page run, RX/TX counters |
| RSS key, hash fields, RETA, IPv4/IPv6 destination offsets, `L3_PREn` | Intel and Mellanox | not run | `cmd/nic-qualify` report for n6 v4/v6; accepted and refused candidates recorded |
| N3 GTP-U TEID affinity and queue spread | Intel and Mellanox | not run | `cmd/nic-qualify -direction n3` report; same-TEID flows stay on one queue, different TEIDs spread |
| `rte_flow` per-pattern RSS, MARK, async/template, rule capacity | Intel and Mellanox | not run | Flow-rule owner lifecycle, rule count, MARK delivery, async/template API results |
| TX checksum and GTP-U TX offload | Intel and Mellanox | not run | Wire capture and BESS offload flags; checksum verification |
| AF_XDP zero-copy, `MBUF_FAST_FREE`, lockless TX | supported PMDs | not run | Single-port and two-port forwarding counters and CPU use |
| Live owner move under traffic | Intel and Mellanox | not run | Exact meter/URR totals, no drops or duplicates, photo of RETA/rule transition |
| Line rate, p99, handoff ratio, 10M-50M sessions | server-class NICs and hosts | not run | Throughput and p99 per direction, CPU, handoff observations, memory, topology |
| Compatibility matrix in BESS `docs/compatibility.md` | all supported NICs | not run | BESS decision record with firmware and DPDK version |

## Hardware-day prerequisites

1. Use a build from one named commit pair: UPF `main` (or a release tag) and
   the BESS commit recorded in its `.github/bess.sha`; verify the BESS checkout
   matches that SHA. Build `datapath/build/libupf_datapath.so` and `cmd/upfd` on
   that pair.
2. Give DPDK the DUT ports, and only those:
   - Intel `ice`: bind each DUT port to `vfio-pci`. First list its IOMMU group
     (`/sys/bus/pci/devices/<address>/iommu_group/devices`). VFIO takes a group
     as a whole, so do not bind when the group holds the port that carries SSH.
   - NVIDIA/Mellanox `mlx5`: do not bind. It is a bifurcated driver, and such
     ports "should not be unbound from their kernel drivers" (DPDK 25.11 Linux
     guide, 7.1); leave them on `mlx5_core`. DPDK builds this driver only where
     the `libibverbs` development files are installed.
   - Start `bessd` with `-pci_allow=<DUT addresses>`. Without it DPDK may probe
     every NIC it has a driver for, the management port included.

   Keep one port for N6 or loop back two ports with a cable. The runner needs a
   route from the transmit port to the receive port.
3. Keep one control CPU free for `bessd` and `upfd`. Keep the packet workers on
   another CPU set; do not pin workers to the CPU that runs the tool.
4. Have TRex available on the traffic host (or a second cabled port pair) for
   line-rate profiles. The queue-qualification runner can use a single cabled
   loopback and does not need TRex for its per-flow checks.
5. Record the host, load average, kernel, firmware, DPDK version, BESS commit,
   UPF commit, NIC model, PCI addresses, queue count, hugepage backing and
   power profile with the first result.

## NIC qualification runner

`cmd/nic-qualify` reads the RSS configuration BESS reports for the port,
applies one flow at a time through a BESS graph, and compares the observed
receive queue with the RETA index from `internal/steer`. BESS answers from the
configuration it accepted, not from a device readback; the per-queue packet
counts are the evidence that the NIC used it.

The runner replaces the daemon's whole pipeline and leaves its own workers
paused, including after a failure. Use a dedicated `bessd` for a run; do not
point it at a daemon serving live UPF traffic.

Build it on the host:

```sh
GOWORK=off mise x go@1.27.2 -- go build -o build/run/nic-qualify ./cmd/nic-qualify
```

Start a BESS daemon with the DUT ports available, then run one direction and
family. Use two cabled ports:

```sh
build/run/nic-qualify -bess 127.0.0.1:10514 \
  -direction n6 -family v4 -flows 32 -queues 8 \
  -tx pci=0000:03:00.0 -rx pci=0000:04:00.0 \
  -steer 'key=6d5a56da255b0ec24167253d43a38fb0d0ca2bcbae7b30b477cb2da38030f20c6a42b73bbeac01fa,index-bits=7,v4-offset=4,v6-offset=16,v6-prefix=64'
```

Use `-rx` equal to `-tx` with `-loopback` when the same port is in loopback
mode, or omit `-loopback` and connect an external loopback path. For N3, use
`-direction n3 -family v4` and set `-teid-offset` to the NIC's TEID offset.
For IPv6 N6, run `-family v6` and test one accepted `-v6-prefix` per run.

What the report contains:

- the requested steering configuration and the `rss_key`, `rss_hf` and
  `rss_reta` BESS reports back (`reported_rss_*`);
- each flow's `predicted_index`, `predicted_queue`, and per-Queue packet
  deltas (`q0`..`qN`);
- `pass` for a flow only when the predicted queue received packets and every
  other queue stayed at zero.

The runner's RETA is round-robin (`index % queues`). That tests the NIC's
hash-to-RETA mapping. To test a deployment's range mapping, compare the same
`predicted_index` values with the `upfd -steer-workers` layout.

If BESS refuses the requested RSS configuration, its error names the device
size:

- `rss_key has N bytes; the device needs M` gives the required key length;
- `rss_reta has N entries; the device has M` gives the RETA size;
- `rss_hf has bits the device does not advertise` rejects an unsupported hash
  field mask.

Record the accepted key length, RETA size, hash-field mask and hash offsets.
Run `-rss-hf` with candidate masks to report which `RTE_ETH_RSS_*` fields and
`L3_PREn` widths the NIC accepts. Run `-dry-run` first to print the corpus and
predicted indexes without opening a port.

`-dry-run` uses `internal/steer` for every prediction. It does not prove NIC
behaviour; only the live run does.

## TRex profiles

`ci/hardware/trex/packets.py` builds N3 GTP-U and N6 downlink frames with the
Python standard library. `gtpu_ul.py` and `n6_dl.py` are TRex stateless
profiles with `register()` and configurable `flows`, `pps`, `teid_base` and
`family` arguments. The TRex corpus is not byte-identical to the runner's
packets: it uses its own addresses, ports, payloads and IPv6 prefix. Use it for
line-rate, p99 and packet-capture tests that need more than the runner's
one-flow-at-a-time queue checks.

## Acceptance and recording

For each NIC and firmware:

1. Run the full software baseline first: `ci/verify.sh`, the veth lanes, and
   the quiet-host baseline in `docs/performance.md`.
2. Apply the explicit key, hash fields and RETA from `deploy/upf-steer.yaml`;
   verify the values BESS reports through `GetCapabilities`/`AppliedGraph`.
3. Run `cmd/nic-qualify` for N6 IPv4, N6 IPv6, and N3 TEID with enough flows
   to exercise every RETA entry. All flows must pass.
4. Rerun with a different RETA mapping. The runner uses a round-robin RETA and
   has no live RETA-update mode: test an update while packets run separately
   through the BESS control API and record the old and new queue counts.
5. Run one-flow-at-a-time or TRex line-rate tests for p99 and handoff ratio.
   Direct-steered traffic must show zero Queue handoff observations; fallback
   traffic must report `handoff_bursts` and `handoff_packets` with the producing
   worker.
6. Exercise the live owner move under traffic and check exact meter/URR totals
   and no drops or duplicates.
7. Check offloads, VFIO (`ice`), AF_XDP, `MBUF_FAST_FREE`, lockless TX and the
   `rte_flow` rules named in the matrix. Record each result with the device
   and firmware.

Do not mark a row verified from a software fake or from a virtual PMD. A failed
or refused candidate is a result too; record it with the error text.
