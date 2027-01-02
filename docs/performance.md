# Performance: baseline, attribution and improvement

Use this page to choose and assess performance changes. Preserve dated baselines;
append measured outcomes instead of replacing old evidence with a new claim.
The deployment and capacity record — including the
[final product dimensioning, floor vs. tradeoff verdict, and takeaways](design.md#final-product-dimensioning-and-floor-vs-tradeoff-verdict-2026-11-16)
— remains in [design.md](design.md#final-1m-session-churn-measurement-2026-11-05).
Follow the [measurement rules](engineering-guide.md#6-measurement).

## Cross-process transaction timeline

Use this diagnostic to see which `upfd` goroutine and `bessd` thread did work
for the same transaction. It joins requests by full ID, frame attempt and slot,
not by the order in which replies arrive.

1. Build `bessd` from a BESS checkout with the
   [transaction markers](https://github.com/krsna1729/bess/pull/157).
   Set `-Dtransaction_trace=true` (Meson; requires `sys/sdt.h`, from
   `systemtap-sdt-dev` on Ubuntu). Use its
   matching stage and UPF plugin. Use that checkout's Go SDK in an isolated
   workspace: `go work init /path/to/upf /path/to/bess/sdk/go` in a scratch
   directory, then set `GOWORK` to that absolute `go.work` path.
2. In UPF, build `upfd` with `go build -tags transactiontrace -o <upfd> ./cmd/upfd`.
   Build the normal churn driver. Run `ci/bench-churn.py` with its usual stage,
   binary, plugin and CPU flags, plus `--transaction-trace far-10000`. Set
   `--modes far --rates 10000` for one cell. The recorder needs GNU `readelf`,
   Linux `perf`, tracefs, and non-interactive `sudo` for `perf`, `tee` and
   `chown`. Use a local diagnostic machine and an evidence path without spaces.
   The harness arms one capture after fill, runs it for about one second, and
   removes only its own temporary probes. Do not combine this with `--perf`
   or `--instrumented`.
3. Run `python3 ci/trace-transactions.py <evidence-dir>` with the same Go tool
   available on PATH (or `--go /path/to/go`). Open `transactions/timeline.html`
   and select a request. Open `transactions/perfetto.json` in Perfetto for
   all scheduler tracks and wake edges. `transactions/quality.json` records
   join coverage, trace loss, clock agreement, observed commit rate and
   `n4_queue`: arrival to session-worker pickup keyed by PFCP sequence and
   message type (p50/p90/p99/max µs, arrivals, paired, unpaired). The marks are
   `pfcp_arrival` in the N4 read loop and `pfcp_enter` in the session worker.
   `unpaired` arrivals have no unique later worker entry: a queue-full refusal
   never enters a worker, and an arrival at the window edge can lose its entry.
   `n4_queue` also reports `dispatch` (worker enter to leave) and
   `arrival_to_leave` over requests that have a leave mark.

Only diagnostic builds have the markers. The timeline uses one host's
monotonic clock. `send` and `reply` mark the SDK's frame boundaries, not socket
operations. Scheduler arrows show observed wakes, which can carry more than
one frame. A BUSY retry can release the control lock inside the apply interval.
Blank or unmatched intervals remain unknown; duplicate frame keys are not
paired. If perf reports loss, both viewers omit inferred OS state bars
because a missing switch can invalidate a whole interval. Observed wake
events and Go runtime state remain visible. Re-run userspace timing without
the diagnostic build or recorder; only matching plain runs qualify a change.
Keep raw traces local: they contain request IDs, processes, thread names
and stacks.

The reply view draws synchronous BESS `Write` separately because it can
overlap client receive. The Go receive-queue boundary requires exactly one
`http2Client.handleData` wake on the SDK goroutine between BESS Write entry
and the decoded reply. A missing or ambiguous wake leaves this boundary
unknown; it does not mean there was no dispatch. The capture-quality file
reports how many joined requests had a receive-queue boundary.

## Power qualification correction — 2026-11-06

The laptop's power source changed during earlier work. The journal does not
identify a reliable disconnect/reconnect interval. Treat **all earlier timing
results as unqualified**, including partial release measurements; retain them
only as diagnostics. Functional pass/fail results are not capacity measurements.

Repeat the release baseline, candidate TCP/Unix comparisons and observer-overhead
arms after confirmed AC reconnection. Keep the power evidence with each local
campaign. Power checks belong in a disposable laptop-only runner, not the product
or the repository's measurement harness. The user's subsequent target is
**AC-powered with turbo disabled**, after CPU/fan cooldown; repeat the complete
matched sequence in that state. Keep the earlier AC-only runs separate.
No governor, EPP or RAPL change is part of this work.

## Build qualification correction — 2026-11-06

The earlier BESS tree named `fast` was configured with Meson `buildtype=plain`,
`optimization=plain` and no optimization flag in its actual C++ compiler
commands. `-DNDEBUG` was present; that does not enable optimization. The UPF
plugin was compiled with `-O3` and libstdc++ assertions. Preserve those
mixed-build runs as diagnostics, **not production capacity ratings**, including
the dated one-million-session profiles below and the first typed-churn passes.

The matched release builds use the project's production defaults:
`buildtype=release`, `-O3 -DNDEBUG`, x86-64-v3 and no LTO for both original and
candidate BESS. Keep their build-info JSON and actual compiler commands with
the binary hashes. A directory named `fast`, a release label, or assertion
settings alone are not build evidence. Do not attribute a compiler-setting
change to a source optimization.


## First-principles N4/compiler representation budget

This is **design arithmetic, not an implemented layout, a formal entropy
minimum, or a throughput claim**. Resident state is set by session/rule
cardinality; churn rate sets the work and the number of outstanding versions.
A fixed benchmark template could be compressed much further, but that would
not be a general N4 compiler.

Scope: the current workload has two PDRs, two FARs, one QER, one volume-quota
URR, one IPv4 SDF predicate and one uplink F-TEID per session. It has no BAR or
MAR. Rule IDs remain arbitrary protocol IDs; do not replace them with assumed
constants. Keep shared deployment/association data once and reference it by
integer handle. Variable-length and less common features need explicit side
storage, not silent omission.

### Resident canonical state

A concrete pointer-free Go layout was checked with `unsafe.Sizeof`:

| Record | Count | Bytes each | Bytes/session | Required contents |
|---|---:|---:|---:|---|
| Session header | 1 | 64 | 64 | Both SEIDs; association/native-slot handles; model/publication versions; slot generation; UE address; flags, counts and extension/timer handles |
| PDR | 2 | 96 | 192 | Protocol IDs and references; precedence/presence; endpoint/F-TEID; compiled handles; one 32-byte IPv4 predicate |
| FAR | 2 | 48 | 96 | ID, TEID, peer-address union, policy/instance/endpoint/next-hop handles, marking and flags |
| QER | 1 | 64 | 64 | Four 64-bit UL/DL MBR/GBR rates, window, ID/meter handles, gates/QFI/presence |
| URR | 1 | 224 | 224 | ID/UR-SEQN, triggers/period, six volume limits, two time limits, measured/queued/confirmed counter baselines, four wall/monotonic time pairs and pending/link handles |
| **Canonical core** | | | **640** | No per-record pointers, maps, strings or `time.Time` objects |

The URR budget retains the distinction between sampled, queued and confirmed
usage. Removing that distinction to save bytes risks lost or duplicate billing.
The PDR budget covers this fixture's single predicate/reference set; multiple
SDFs, QFIs, QERs/URRs, IPv6 selectors, BAR/MAR and linked-rule lists add storage.
Do not retain a second decoded PFCP IE tree merely to preserve optional fields:
retain the normalized values and explicit presence bits required by supported
semantics. Keep unknown-extension bytes only where the contract requires them.

Budget another 224 B/session for indexes and allocation/queue bookkeeping:
40 B for CP-F-SEID lookup, 80 B for two classifier-ownership entries, 40 B for
F-TEID ownership and 64 B for allocation/timer/queue bookkeeping. The hash
budgets assume 32-byte slots at 80% occupancy. Ownership fingerprints are only
shortlists: compare the complete predicate in the canonical record on a match;
a hash collision must not become a false ownership conflict or alias.

For one million sessions, the packed budget is 864 MB. At 80% canonical-slab
utilization it is 1.024 GB. Rounding the three indexes to power-of-two capacities
raises the example to 1,132,435,456 B, about 1.055 GiB. A reasonable engineering
target is therefore **1–1.25 KiB of retained control state per fixture session**,
not 3 KiB as an inherent language floor. This excludes BESS dataplane tables,
packet buffers, runtime overhead, extra rule features and bounded request/report
payload retention. The observed 3.09 GB UPF live heap includes other objects;
it is not a like-for-like proof of recoverable encoding overhead.

Use pointer-free slabs and flat handle indexes if implementing this layout.
Go can keep their contents outside its pointer scan; a million heap objects
and a million pointers are not required merely because the control plane is Go.

**Measured on perf/session-pointer-free (2026-11-20, after plan #2 steps 1,
1b+3a, 3b and 2; 20,000 counted sessions of this fixture,
`TestASessionHoldsAtMostItsBytes`,
`TestASessionIsFewObjectsTheCollectorBarelyScans`):** 1,318.9 B of live heap
per session (1,567 B heap per item), of which the collector scans 339.4 B, in
11.02 heap objects. Before the series: 1,511.6 B live, 894.5 B scanned, 17.03
objects. The records are still Go objects: `Session` 224 B, `pdr` 172 B × 2,
`far` 40 B × 2, `qer` 16 B, `urr` 112 B (`unsafe.Sizeof`), 776 B against the
640 B core above, plus 96 B of the four per-kind `idMap` slices that point at
them. Every record is pointer-free and noscan; the `Session` and those slices
account for 320 of the 339.4 scanned bytes [INFERENCE: from their sizes, the
rest being the session maps' groups]. The other ~447 B/session is the
store (rule key blobs, held-handle list, blob entries and index), the claim
and F-TEID indexes, the session maps and slot table [INFERENCE: split by
difference, not measured per structure]. At a million sessions this is about
1.32 GB of live control state [INFERENCE: index load factors differ at that
scale], against the 1–1.25 KiB/session target; the remaining structural gap is
the per-record objects and their pointers (plan #2 step 4).

**Measured on perf/session-slabs (2026-11-21, plan #2 step 4; same fixture
and tests):** 1,194.8 B of live heap per session (1,279 B heap per item), of
which the collector scans 94.1 B, in 2.03 heap objects: the `Session`
(144 B, pointers in its first 64) and its noscan record index (six 8-byte
(id, handle) pairs). The records live in per-kind segmented noscan slabs
(`internal/session/slab.go`) addressed by uint32 handles carrying a
generation; a slab costs its record size plus a byte of generation per slot
and grows by 1024-record segments that are never given back. At a million
sessions this is about 1.19 GB of live control state [INFERENCE: index load
factors differ at that scale].

**PFCP rule-list scratch (2026-11-21):** The common Create/Update rule lists
use caller-local storage; larger lists still grow through `append`. At 20K
benchmark iterations, `BenchmarkEstablish` went from 242 to 237 allocs/op
and the native `BenchmarkChangeLifecycle` from 331 to 324 allocs/cycle,
with four transactions per cycle before and after.

At 1M sessions, two power-guarded rounds (ABBA and BAAB, `GOGC=25`, BESS
`767725a6`, plugin `342eed6`) gave these combined medians at 10K/s offered:

| Mode | Goodput, baseline → scratch | `upfd` CPU µs per accepted PFCP message |
|---|---:|---:|
| FAR | 8,955 → 8,977/s (+0.2%) | 75.3 → 73.7 (−2.0%) |
| Replace | 1,927 → 2,085/s (+8.2%) | 124.6 → 117.3 (−5.9%) |
| Establish | 7,627 → 8,198/s (+7.5%) | 107.3 → 97.3 (−9.3%) |
| Delete | 6,317 → 6,767/s (+7.1%) | 95.4 → 86.0 (−9.9%) |

Establish met both the goodput and CPU gates in each round. Delete goodput
was −1.3% in ABBA and +12.4% in BAAB, so the combined result does not
establish a repeatable delete speedup. Median 1K/s p99 changes were between
−9.7% and +2.0%; median `upfd` cgroup peak was 1,780 → 1,769 MiB. After-fill
whole-process live heap was 1,311–1,330 B/session on the baseline and
1,300–1,320 B/session with scratch. All 64 cells reconciled with zero
timeouts, pending or uncertain outcomes, and one applied BESS transaction
per accepted PFCP message. Evidence: `.scratch/evidence/pfcp-create-scratch/`
and `.scratch/evidence/pfcp-create-scratch-r2/combined-score.txt`. One
control cell, BAAB run 3 replace at 1K/s (613.95 ms p99, 1,984 refusals),
overlapped the desktop collector described in
[Host confounder](#host-confounder-the-desktop-agent-usage-collector-2026-11-21).
It biases the replace 1K/s p99 median toward the candidate. The establish
and delete results come from cells without an overlap.

**Bound payload fields (2026-11-22):** `bess.encodeStruct` used to search
the Go struct for each descriptor field. It now binds the present Go fields
to descriptor indices in one pass, then emits them in descriptor order.
Both clean rounds (ABBA, then BAAB) used the collector-avoiding schedule;
the scorer found no overlapped cells. Combined medians of the eight runs,
against `0ea2b8f`:

| Mode | 10K/s goodput | 10K/s upfd µs/accepted | 1K/s p99 |
|---|---:|---:|---:|
| FAR | +2.7% | −12.3% | +4.3% |
| Establish | +3.2% | −8.5% | +8.0% |
| Replace | +5.4% | −4.3% | +4.5% |
| Delete | +8.4% | −14.4% | −2.1% |

Establish, replace and delete met both the goodput and CPU gates. Median
`upfd` cgroup peak was 1,775.1 → 1,772.4 MiB. All cells reconciled with
zero timeouts, pending or uncertain outcomes. The ABBA round alone failed
the FAR 1K/s p99 gate (+17.4%, one run at host load 7.7) and the peak gate
(+1.2 MiB); the combined score is the predeclared verdict. Evidence:
`.scratch/evidence/payload-field-binding-clean/` and
`payload-field-binding-clean-r2/combined-score.txt`.

**Direct native deletion (2026-11-22):** The native session entry owns its
classifier, F-TEID, meter, counter and tunnel records. Removal now erases
the independent records (ARP, buffering counter and flow, ATSSS policy),
then the session entry. It no longer builds the per-record erases that
folding discarded. Native `BenchmarkChangeLifecycle/session-major` fell
from 324 to 303 allocs and from 21,279 to 18,758 B per cycle;
`BenchmarkEstablish` stayed at 237 allocs and 9,864 B. The first,
unscheduled rounds had collector-overlapped cells
([Host confounder](#host-confounder-the-desktop-agent-usage-collector-2026-11-21)),
so the verdict comes from two clean rounds (ABBA, then BAAB) against
`0ea2b8f`, with combined medians of eight runs:

| Mode | 10K/s goodput | 10K/s upfd µs/accepted | 1K/s p99 |
|---|---:|---:|---:|
| FAR | +0.3% | −0.1% | −15.2% |
| Establish | −3.0% | +6.4% | −6.3% |
| Replace | +7.7% | −8.0% | −13.8% |
| Delete | +2.7% | −9.6% | +4.8% |

Replace met both the goodput and CPU gates; delete goodput rose. Median
`upfd` cgroup peak was 1,783.4 → 1,772.6 MiB. All cells reconciled with
zero timeouts, pending or uncertain outcomes. Establish does not call
removal and its allocations did not change; no mechanism was found for
its 10K/s change. Evidence: `.scratch/evidence/native-write-cost-clean/`,
`native-write-cost-clean-r2/combined-score.txt` and
`ship-checks/allocs.txt`.

**Combined confirmation (2026-11-22):** `b8b8b23` (#93 and #94) against
`0ea2b8f`, from two clean rounds (ABBA, then BAAB) with matched builds
(go1.27.2, `-trimpath`, CGO on, GOAMD64=v1). Combined medians of eight runs:

| Mode | 10K/s goodput | 10K/s upfd µs/accepted | 1K/s p99 |
|---|---:|---:|---:|
| FAR | −2.5% | −2.8% | −0.3% |
| Establish | −0.3% | −4.2% | −5.6% |
| Replace | +13.9% | −12.0% | −6.6% |
| Delete | +6.4% | −9.8% | −10.4% |

Replace and delete met both the goodput and CPU gates; no 1K/s p99 rose.
The median `upfd` cgroup peak was 1,779.6 → 1,784.3 MiB (+4.7 MiB). The
per-run peaks overlap: 1,767–1,783 MiB on `0ea2b8f` and 1,763–1,791 MiB on
`b8b8b23`. The ABBA round's +19 MiB did not repeat in BAAB (1,783.0 →
1,770.4 MiB), and each change lowered the peak on its own. This record does
not establish a peak regression, and it does not rule one out. Establish and
FAR CPU fell less here than in the per-change rounds. Evidence:
`.scratch/evidence/combined-main/` and
`combined-main-r2/combined-score.txt`.

Two more clean rounds (ABBA, then BAAB) took the record to 16 runs. All
gates pass on the combined medians. CPU per accepted message fell in all
eight cells:

| Mode | 10K/s goodput | 10K/s upfd µs/accepted | 1K/s p99 |
|---|---:|---:|---:|
| FAR | +0.4% | −9.6% | +9.3% |
| Establish | +2.2% | −7.7% | −1.5% |
| Replace | +5.1% | −7.5% | −6.5% |
| Delete | +0.8% | −6.8% | +2.1% |

The median `upfd` cgroup peak was 1,783.0 → 1,775.3 MiB. The earlier
+4.7 MiB median did not hold. The compiler's retained heap is identical on
both commits (1,194.6–1,195.3 B live and 94.1 B scanned per session). Within
the baseline arm, the cgroup file charge varies 44–69 MiB at the delete phase
edges. Evidence: `combined-main-r4/combined16-score.txt` and
`combined-main-r2/peak-composition.md`.

**Shared session counter readings (2026-11-22):** Before #104, native-layout
deletion read its last usage window with a `get_counts` round trip. It now
gets those counters with its erase, so the deletion measurements below apply
to the earlier path, not to current native-layout deletion. In the profile of
`b8b8b23`, that unary call was 20.6% of upfd CPU in the 10K/s delete window
and 9.6% in replace (`AppendRuleCounts`, inclusive). `windowsOf` now sends
a reading at once when no reading of that module is in flight. Readings that
arrive while one is in flight join one next round, which goes out when the
in-flight reading returns; the usage tick and `Evaluate` read as before.
Clean ABBA and BAAB against `b8b8b23`, combined medians of eight runs:

| Mode | 10K/s goodput | 10K/s upfd µs/accepted | 1K/s p99 |
|---|---:|---:|---:|
| FAR | −0.2% | +1.7% | −0.1% |
| Establish | +0.3% | +0.1% | +2.0% |
| Replace | +17.6% | −7.7% | −0.6% |
| Delete | +16.4% | −20.2% | −7.7% |

Delete and replace met both the goodput and CPU gates. Median `upfd` cgroup
peak was 1,773.8 → 1,770.0 MiB, and all cells reconciled. Each round alone
failed one tail gate:

- ABBA: FAR 1K/s +27.1%, from one candidate run at 4.74 ms (the others were 3.02–3.10 ms). FAR changes do not read counters.
- BAAB: replace 1K/s +10.5%.

The combined score is the predeclared verdict. Evidence:
`.scratch/evidence/coalesce-counter-reads/` and
`coalesce-counter-reads-r2/combined-score.txt`.

**One round trip for a counted deletion (2026-11-23):** A deletion must report
the counters measured before the session's rules go away, so it sent
`get_counts` before the erase: two round trips into bessd for one N4 message.
At 1M sessions the read was 62% of a delete worker's blocking (49% waiting for
a shared read round, 13% the call) and the erase's reply 38% (`go tool trace
-pprof=sync` over the delete trace of `358706b`). The session resource now
reads the session's own counter cells inside the entry erase's reservation,
bounded by `kMaxActions` per direction, and returns them as the operation's
`observed` bytes (BESS D-210, `krsna1729/bess#158`); upfd builds the same
termination windows from those bytes and sends no reading when the plugin
schema and the daemon's reflected control schema advertise support.
A non-native layout or a daemon without that evidence keeps the pre-erase
read. Until the fix that followed
(`a2c3916`'s review), the erase reply's downlink half named uplink actions
with zero counts and upfd folded both halves into one table, so this path
reported zero uplink usage; each half is now read for its own direction's
rules, and the plugin reports an action only in the direction it counts.

Clean ABBA and BAAB against `358706b` (eight runs per arm, collector-firing-free
cells), combined medians. Both arms are release trees, the perf build
`docs/benchmarking.md` prescribes: `--buildtype=release -Dcpu=x86-64-v3`
(`-O3 -DNDEBUG -march=x86-64-v3`); the datapath plugin is `-O3` as before.

| Mode | 10K/s goodput | 10K/s upfd µs/accepted | 1K/s p99 |
|---|---:|---:|---:|
| FAR | −0.2% | +0.3% | −0.3% |
| Establish | −0.7% | +1.0% | −1.1% |
| Replace | +63.1% | −23.6% | −38.1% |
| Delete | +8.2% | −24.8% | −23.5% |

Delete and replace met both gates, and no 1K/s cell rose at all (the fast tree's
`-O1` run, taken before the release build, had one FAR 1K/s candidate run at
4.74 ms and is archived with the same shape: delete +8.3%, replace +53.3%).
Median `upfd` cgroup peak fell 1,775.8 → 1,762.1 MiB, the heap fixture stays at
1,194.6 B/session, and all 64 cells reconciled with no timeouts or uncertain
outcomes; the over-offered rate is answered with cause 75 as before. Replace
gains most because its rotation removes and re-establishes a session each
cycle; FAR and establish do not read counters and stay within noise. Evidence:
`.scratch/evidence/erase-counts/` (`forward-o3`, `reverse-o3`,
`combined-o3.score.txt`), and the live lane passes against both release stages.

### Profile and reproduction

Every number in this file is measured on this profile. It is a control-plane
stress profile, not a packet-throughput rating: 1M resident sessions are
probed with 16 flows while N4 session changes are offered at a fixed rate.

**Host.** Intel i9-13900H, 14 cores / 20 threads, 15 GiB, Linux 7.2.15, AC
power, `no_turbo=1`. Threads are pinned: `bessd` control 6, `upfd` 4, session
workers 8, clients 10-11, harness 0-3 and 12-19; a guard checks the AC state and
turbo bit, and every campaign waits for a gap in the desktop agent-usage
collector that fires every 900 s (a firing stalls `upfd` for seconds; cells
that overlap one are refused by the scorer, not explained away).

**Builds.** `bessd` from the measured BESS tree (`b2fae109`, merged to
`develop` as `1147c393`) as a release tree:
`meson setup build/release --buildtype=release -Dcpu=x86-64-v3
-Dbuild_benchmarks=false -Dbuild_tests=false -Db_staticpic=false`
(`-O3 -DNDEBUG -march=x86-64-v3`). The datapath plugin is `-O3
-march=x86-64-v3`; `upfd` is a default Go build (`GOGC=25`). Both arms of a
comparison use the same profile; a fast-tree (`-O1`) run is not comparable.

**Population.** `ci/bench-churn.py --sessions 1000000 --cohort 65536
--probes 16 --transport tcp --rates 1000,10000
--modes far,replace,establish,delete`, eight `upfd` session workers and the
session-major layout with two action and two QER slots per direction. The population is
checked equal to 1,000,000 before any cell, and reconciled after each cell.
Establish and delete cells offer `min(rate x seconds, cohort)` distinct
sessions; replace cycles a session (erase plus establish, two N4 messages);
FAR changes the forwarding action only.

**Metrics.** Sustained N4 messages per measured second (`WireAccepted`
completed); p99 of the driver's cycle latency; `upfd` and `bessd` CPU from the
cgroup `cpu.stat` delta per accepted message and per wall second; memory from
the cgroup `memory.peak`; retained state from `TestASessionHoldsAtMostItsBytes`
(Go live heap per session, no daemon). Cores are cgroup CPU seconds per wall
second; per-message costs include the process baseline at low rates, so the
marginal figure (10K cell minus 1K cell) is reported where it matters.

**Verdict rule.** A change is judged on clean ABBA and BAAB campaigns combined
(eight runs per arm), with the gates in `docs/engineering-guide.md`: at least
+3% goodput at 10K/s and at most -3% CPU per accepted message in the same mode,
no 1K/s median p99 increase above 10%, no delete goodput drop, no median peak
increase, retained state below 1.25 KiB/session, every cell reconciled. A
single round's failure is recorded; the combined score is the predeclared
verdict.

**Reproduce.** `ci/bench-churn.py` with the flags above against a staged
`bessd`, the plugin and `upfd`; the ABBA/BAAB wrapper, the power guard and the
collector-overlap check used for the shipped numbers are in
`.scratch/evidence/erase-counts/` (`churn.sh`, `clean.py`). The staged daemon
must be a release tree; the harness records which stage and binary each arm
ran.

**Basis.** The dimensions follow 3GPP TS 28.552, clause 5.3.3 ("Performance
measurement for N4 interface": N4 session establishment/modification counts and
PDU session numbers), which is what an operator's N4 KPI set is defined from;
the method (fixed population, offered rate, completed changes, resource use per
change) follows the published 5G-core stress frameworks such as 5GC-Bench
(arXiv:2509.18443); the host isolation follows ETSI GS NFV-TST 009 (NFVI
benchmark and measurement methods). None of them is a certification, and no
external profile is claimed: this section is the profile the numbers use.

### Review with the transaction timeline (2026-11-22)

Historical builds use the same diagnostic overlay, plugin and trace-enabled
BESS. Each comparison is one approximately one-second trace at 1M live
sessions and 10K/s offered. All five cells reconciled. These runs locate
work; the uninstrumented campaigns above still decide whether to ship.

| Change | What the trace showed | Decision |
|---|---|---|
| #93: bind typed fields before encoding | FAR median encode wall time 19.26 → 11.39 µs (`0ea2b8f` → `26dc848`). | **Keep.** The trace supports the mechanism; the matched plain runs supply the gate verdict. |
| #94: skip discarded native-delete erases | Delete dispatch-to-encode median 666.50 → 599.42 µs (`26dc848` → `b8b8b23`). This interval includes counter reads, and the second capture lost 227 perf samples. | **Keep.** The trace does not isolate the savings. The allocation count and the 16-run combined plain confirmation are the stronger evidence. |
| #97: share concurrent counter readings | Delete recorded 6,377 `get_counts` returns per 6,375 joined commits before, 2,328 per 6,399 after. Median dispatch-to-encode did not fall (599.42 → 611.58 µs). | **Keep.** Fewer RPCs, not a proven reduction in each delete's pre-commit wait. Do not add a batching delay. |

These capture windows are not matched goodput samples: the observer perturbs
the scheduler, and commit joins and counter returns use independent window
edges. Evidence: `.scratch/evidence/transaction-timeline/<rev>/<mode>/`
(`campaign.json`, `transactions/quality.json`, `transactions/timeline.html`).
The earlier PFCP rule-list scratch (#91) and noscan slabs (#88) stay: their
allocation and retained-state fixtures measure effects that the transaction
timeline cannot establish. A revert needs evidence on those criteria.

### Transport-only comparison (2026-11-22)

Loopback TCP versus Unix-domain gRPC, same `358706b` binary, plugin, population
and CPU policy. Combined ABBA and BAAB; all 64 cells reconciled. At 10K/s,
Unix replace goodput rose 8.3%, but UPF CPU per accepted change fell only 1.8%.
Delete goodput rose 2.6% and CPU fell 2.1%. The 1K/s tail and peak gates held;
no mode met both win thresholds. Keep Unix sockets as a supported deployment
choice, not a new default. Evidence: `.scratch/evidence/txuds/score.txt`.

The four-stream experiment (delete −3.9%, worse low-rate tails) and the
extra binding cache (FAR +0.8% goodput / −5.4% CPU, delete −0.2% goodput)
also failed the full gates. Do not replace the shipped binding or stream
policy with either alone. Evidence: `.scratch/evidence/four-streams/` and
`.scratch/evidence/payload-binding-plan/`.

### Per-change staging and CPU budget

A 32-byte delta header can identify the session, expected version, request and
operation. Stage only changed fields plus their before-images; do not clone
every PDR/FAR/QER/URR on an eight-byte quota update. These are rounded logical
staging budgets, not measured allocations or gRPC wire sizes:

| Completed operation/cycle | Staged bytes | 1K/s, MB/s | 10K/s, MB/s | 100K/s, MB/s |
|---|---:|---:|---:|---:|
| FAR change: header + old/new FAR | 128 | 0.128 | 1.28 | 12.8 |
| PDR change: header + old/new PDR, rounded | 256 | 0.256 | 2.56 | 25.6 |
| QER change: header + old/new QER, rounded | 192 | 0.192 | 1.92 | 19.2 |
| URR quota-only change: header + old/new limit/presence | 64 | 0.064 | 0.64 | 6.4 |
| Establish: header + canonical core | 672 | 0.672 | 6.72 | 67.2 |
| Delete: identity/version and tombstone/undo metadata | 96 | 0.096 | 0.96 | 9.6 |
| Replace: delete plus establish | 768 | 0.768 | 7.68 | 76.8 |

These bytes can pass through reusable worker scratch; bytes touched are not
necessarily bytes allocated. Retain an old/candidate version until its outcome
is known, serialize same-session publication or check its version, and keep
uncertain outcomes quarantined. Reporting must not race a rollback.

The current session-major BESS API still replaces a complete native entry for
forwarding changes. A compact compiler delta does **not** imply a partial-field
RPC. Budget canonical reads, lowering and actual protobuf encoding separately.
Even a 1 KiB application payload per acknowledgement is 102.4 MB/s at 100K/s;
that alone is not a reason to introduce shared memory.

| Accepted cycles/s | CPU time available per separate control core | Cycles at nominal 2.6 GHz | 70%-utilization work budget |
|---:|---:|---:|---:|
| 1,000 | 1,000 µs | 2,600,000 | 700 µs |
| 10,000 | 100 µs | 260,000 | 70 µs |
| 100,000 | 10 µs | 26,000 | 7 µs |

These are budgets, not measured execution times; effective frequency can be
lower. UPFD control, BESS control and BESS dataplane need distinct physical
cores for the appliance comparison. Each control stage must meet its own
budget. Native RPC below already costs approximately 51–53 µs of BESS control
CPU/ack at concurrency eight for its small two-change payload: 100K such
acknowledgements/s would consume approximately 5.1–5.3 control cores at that
cost. That is not a prediction for larger UPF transactions. Replacement uses
two acknowledged operations per cycle; a model-only quota change can use no
BESS transaction while enforcement/forwarding remains unchanged.

### Outstanding work, retries and reporting

Little's law is `in_flight = accepted_rate × mean_ack_latency`. With 1 KiB per
outstanding context, a 1 ms mean acknowledgement needs 1, 10 or 100 KiB at the
three target rates. A five-second failure window instead exposes 5.12, 51.2 or
512 MB if that layer admits the full rate. A separate 256-byte dedup/reply-cache
entry retained for five seconds costs 1.28, 12.8 or 128 MB. Actual response
lengths, cache windows and admission bounds must be measured and recorded.

At 100K/s and 1 ms, 100 requests must be in flight on average. With only eight,
mean acknowledgement latency must be at most 80 µs to reach that rate; enough
memory is not enough concurrency or CPU. Bounded queues and explicit overload
handling remain required. Individual acknowledgements and safe retransmission
must not be removed to make the throughput number larger.

URR reporting adds its own rate and outstanding payloads. The current packet
witness activates 16 sessions, not one million one-second reporting sessions.
One million active one-second reports would add one million reports/s and
must be dimensioned separately. General state is
`sessions × core/index bytes + extra-rule bytes + rate × latency × in-flight bytes
+ rate × retention × dedup bytes + reporting + runtime`.

Arithmetic evidence: local `state-budget-layout.go` and
`state-budget-arithmetic.json`; the former verifies the proposed Go sizes,
not semantic completeness or product behavior.

## Appliance alternative before shared memory: embedded N4

**Candidate, not implemented or selected as the deployment contract.** An
embedded C++ PFCP frontend, canonical model and compiler could live in the UPF
plugin/control component and install typed native transactions without an RPC
boundary. Keep generic BESS free of PFCP/UPF policy. The existing separate
`upfd` deployment remains the implemented contract in `design.md`.

The framework already exposes the relevant owner capability:
`ModuleInitContext::resources().ApplyOwned(owned, ops)` in
`core/dataplane/resource_registry.h`. It is installed for plugins and gated by
`BESS_CAP_OWNED_APPLY`. Its contract preserves transaction-engine all-or-nothing
publication, referential consistency, ownership restrictions, retirement
budgets, BUSY/refusal handling and common outcome metrics. The UPF plugin
already uses it in `datapath/upf_appliance_selftest.cc` and its neighbor slow
path. It is not a direct mutable-table escape hatch.

The intended path would be PFCP → normalized session delta → native typed
operations → owned transaction → packet-visible publication. This can remove
the Go/C++ boundary, RPC serialization and some duplicate representations.
It removes Go GC for session state only if that state actually moves; retaining
Go and C++ copies would defeat much of the benefit.

Constraints that remain:

- Call on the control side with the control-plane lock held, never from packet
  workers or inside resource Reserve/Prepare/Publish callbacks.
- `ApplyOwned` applies only resources the caller registered. An appliance
  owner can use it for its session resources; a new sidecar module does not
  acquire ownership of another module's tables by knowing their names.
- It does not supply PFCP association identity, request deduplication, durable
  restart, report acknowledgement/accounting or application model versioning.
  These remain N4/compiler responsibilities. Owned apply also does not mean
  every gRPC receipt/event adapter behavior happens automatically.
- Socket receive, heartbeat/report timers and BUSY deferral must not block the
  control lock. Existing `TickEndpoint` callbacks have bounded maintenance
  slices; do not assume their polling cadence is a 100K/s N4 event loop.
- One model/writer owns a session. Admin reset, resource inspection and events
  must stay coherent; Go and embedded N4 must not both write the same sessions.
- An embedded C++ parser shares the dataplane's failure domain. Bounds checks,
  malformed-message handling, parser fuzzing and restart/HA parity are
  equipment-level acceptance criteria, not optional performance overhead.

For attribution, compare the same transaction workload at three boundaries:
remote gRPC; local `DataplaneTransactions::Apply` with the same request/receipt
semantics; then typed `ApplyOwned`. The second isolates RPC transport/dispatch
and wire decoding from the receipt/codec path. The third also removes adapter
work and is an engine-side floor, not a complete N4 measurement; account for
the embedded frontend's own PFCP deduplication and acknowledgement work.
Keep individual outcomes, bounded concurrency, packets and reporting.

The recommendation is to assess this architecture **before** introducing
shared-memory RPC, not to start a C++ protocol rewrite from the native RPC
throughput number. The compact representation budget applies in either
language. If selected, migrate the protocol/model/compiler with semantic
parity and avoid maintaining unrelated graph/appliance implementations.

## 2026-11-06: qualified release RPC comparison, turbo disabled

**Worker reuse gives a larger gain than switching TCP to Unix gRPC. Shared
memory remains deferred.** This is native RPC evidence, not an N4 capacity
rating or a forwarding/NIC qualification.

`rpc-release-nt-abba` completed all 16 cases: baseline/candidate/candidate/baseline
for each transport and concurrency. Each case ran 0, 1K, 10K, 100K and maximum
offered transactions/s for ten seconds each. A transaction contains one typed
`ExactMatch` upsert plus one erase, with an individual acknowledgement.
Persistent C++ SDK clients have one outstanding transaction each; eight clients
therefore bound aggregate pipelining at eight. Every arm uses the same client
binary, payload shape, 512 sessions per client and packet workload.

Both servers use matched release flags. One control P-core, one packet P-core
and three separate client P-cores are pinned on the non-exclusive i9-13900H
laptop. AC was online and turbo disabled in start/end and two-second local
policy samples; cooldown preceded the comparison. No sampler or product overlay.
Control CPU below is process-wide daemon CPU minus persistent packet-worker
CPU, divided by acknowledged transactions. It includes exited handler threads.

The table gives the range of the two **maximum-offer** repetitions, not a
confidence interval. Latencies are per-transaction, including busy retries.

| Clients | Transport | Server | Acknowledged transactions/s | p99, µs | Control CPU, µs/ack |
|---:|---|---|---:|---:|---:|
| 1 | TCP | Baseline | 5,780–5,889 | 215–219 | 109.7–110.4 |
| 1 | TCP | Candidate | 8,014–8,183 | 153–156 | 62.5–63.1 |
| 1 | Unix | Baseline | 6,361–6,442 | 207–209 | 114.1–115.9 |
| 1 | Unix | Candidate | 8,559–8,715 | 142–144 | 73.1–74.2 |
| 8 | TCP | Baseline | 8,503–8,572 | 1,294–1,316 | 109.2–110.0 |
| 8 | TCP | Candidate | 15,913–16,576 | 638–659 | 50.7–53.2 |
| 8 | Unix | Baseline | 9,561–9,614 | 1,166–1,175 | 100.0–100.5 |
| 8 | Unix | Candidate | 17,521–17,775 | 644–655 | 51.2–52.2 |

All cases preserved the expected half-matched packet witness and completed
administrative shutdown and scope cleanup. The `busy` output column counts
refused/busy transaction answers; it is **not CPU utilization**. Client process
CPU includes its gRPC threads; committer-thread CPU alone is not the client
cost. Raw logs and `cpu-attribution.json` preserve both.

Reproduce the comparison with `tests/perf/live_transaction_bench`, `--clients`
1/8, `--sessions 512`, `--duration 10`, `--rates 0,1000,10000,100000,max`,
`--daemon-pid` and the matching TCP/Unix endpoint. Keep the before/after worker
accounting and binary hashes. Evidence is under the local root named below.

### N4 remeasurement qualification limits

The first complete no-turbo N4 baseline is `nt2-base-tcp-1`, all 21 cells.
The corresponding candidate reached 17 cells before a **host-wide OOM**
killed UPF below its own scope cap. The kernel explicitly reports
`global_oom`; this is not a local memory-limit pass or a completed matrix.
Three unused 1 GiB hugepages remain reserved on the laptop; they are not
available to the normal-page run.

The explicit `GOMEMLIMIT=4GiB` attempt also stopped after 17 cells during
untimed reconciliation. A later preserved failure snapshot identified the
product's unchanged 70%-of-Go-limit heap admission boundary: live heap
3,018,422,936 bytes exceeded the approximately 3,006,477,107-byte threshold,
with `upf_sessions_unadmitted_total=33738` and zero rejected BESS transactions.
The original HTTP 500 body was not retained; the runner now preserves error bodies
and a failure snapshot before cleanup. Do not attribute every earlier kill
or unobserved HTTP failure to this later diagnosed cause.

The completed NT5 campaign instead retained the product's cgroup-derived
Go limit, **5,001,707,520 bytes**, and used **`GOGC=25` for every arm**.
This contains transient garbage without bypassing admission or increasing
hard budgets; it also increases GC work and is not a claim of optimal tuning.
Shared-control-core and incomplete matrices remain separate diagnostics.

## 2026-11-06–07: complete N4 comparison on independent control cores

**The candidate reduces common mutation work, but it does not sustain the
10K/100K offered rates across all churn types. Unix gRPC is not a universal
improvement. Shared memory remains deferred.**

### NT5 configuration and acceptance boundary

Nine arms completed: `nt5-base-tcp-1`, `nt5-cand-tcp-1`,
`nt5-cand-uds-1`, `nt5-cand-uds-2r`, `nt5-cand-tcp-2`,
`nt5-base-tcp-2`, `nt5-cand-perf`, `nt5-cand-overlay`,
`nt5-cand-tcp-3`. Exclude the interrupted `nt5-cand-uds-2`.
Each arm has all seven modes at 1K, 10K and 100K offered cycles/s.

- One million resident sessions; mutation/replacement selects that population.
  Establish/delete use an extra 65,536-session finite cohort. Sixteen resident
  sessions are synthetic UL/DL/reporting witnesses. Mutation/replacement offers
  have a nominal 30-second schedule; record actual offer/drain duration because
  driver catch-up can extend an overloaded offer. Finite establishment/deletion
  is not a 30-second high-rate steady-state qualification.
- Separate physical P-cores: UPFD CPU 4, BESS control CPU 6, packet worker CPU 8;
  driver CPU 10–11. Monitoring avoids these cores and their siblings.
- AC online and turbo disabled in every recorded two-second policy sample.
  The initial thermal gate requires package ≤55°C and fan ≤3,000 RPM for
  60 seconds. CPUs remain shared with ordinary host tasks.
- Native baseline/candidate use matched GCC 16.2.1 `-O3 -DNDEBUG
  -march=x86-64-v3`, no LTO/sanitizers; ordinary Go 1.27.2 product binaries
  use no profiling overlay or local SDK replacement.
- NT5 explicitly uses `GOMAXPROCS=2` despite UPFD affinity to one logical CPU.
  This is a recorded runtime configuration, not the default-affinity runtime
  floor. The corrected runner uses one Go P; keep its follow-up separate.
- Hard limits: BESS 3,000 MiB, UPFD 5,300 MiB, driver 512 MiB,
  aggregate 7,872 MiB, no swap. The perf arm reserves 192 MiB extra only
  inside the BESS role; its daemon limit and aggregate budget are unchanged.
- The first three arms ran November 6; resumed arms ran November 7. Observed
  PL1/PL2 changed from 58/82 W to 82/82 W between days without a write by this
  campaign. Preserve same-day comparisons and do not infer causation.

All **189 cells** reconcile to one million sessions, zero pending/uncertain
or busy sessions, with clean BESS/UPFD exits. Every cell has positive UL/DL
packet and report-acknowledgement deltas. No role/lane hard-limit or OOM event
was recorded. Aggregate peaks span 6,644.0–7,004.9 MiB; some
`sock_throttled` counters are nonzero. The perf BESS role peaks at 3,008.9 MiB,
above the plain role cap but within its explicit 3,192 MiB recorder reserve.

This is **not loss-free qualification**: overloaded cells have substantial
UPFD socket receive drops and PFCP timeouts. Reconciliation repairs uncertain
population outside the measured window. Report acknowledgements are traffic
witnesses, not a measurement of all-million-session reporting capacity.

### Plain-product completed cycles/s

Ranges retain both baseline TCP passes, all three candidate TCP passes and
both candidate Unix passes. Rate denominator includes drain; replacement
requires two successful PFCP messages per complete cycle. Latency quantiles
cover successful survivors only, excluding timeouts/refusals.

| Mode | Offered cycles/s | Baseline TCP | Candidate TCP | Candidate Unix |
|---|---:|---:|---:|---:|
| FAR | 1,000 | 699–999 | 999 | 999 |
| FAR | 10,000 | 1,055–2,213 | 2,966–4,123 | 3,169–3,269 |
| FAR | 100,000 | 2,440–2,457 | 2,907–4,173 | 2,981–3,322 |
| PDR | 1,000 | 999 | 999 | 999 |
| PDR | 10,000 | 1,915–2,383 | 2,805–3,557 | 750–1,961 |
| PDR | 100,000 | 1,300–2,477 | 2,740–3,632 | 1,092–2,834 |
| QER | 1,000 | 999 | 999 | 969–999 |
| QER | 10,000 | 2,201–2,775 | 3,209–4,000 | 1,107–3,102 |
| QER | 100,000 | 2,235–2,621 | 2,898–3,989 | 2,952–3,538 |
| URR | 1,000 | 999 | 999 | 999 |
| URR | 10,000 | 2,221–2,760 | 9,286–9,993 | 9,831–9,889 |
| URR | 100,000 | 2,375–2,605 | 18,401–24,129 | 16,467–17,748 |
| Replace | 1,000 | 765–976 | 466–999 | 811–818 |
| Replace | 10,000 | 390–505 | 135–1,085 | 759–830 |
| Replace | 100,000 | 211–251 | 259–446 | 393–424 |
| Establish | 1,000 | 996–999 | 775–999 | 999 |
| Establish | 10,000 | 927–1,559 | 743–2,159 | 1,160–2,069 |
| Establish | 100,000 | 937–995 | 908–1,118 | 898–1,465 |
| Delete | 1,000 | 999 | 999 | 999 |
| Delete | 10,000 | 868–908 | 1,922–2,315 | 1,928–2,097 |
| Delete | 100,000 | 396–449 | 285–923 | 251–760 |

Quota-only URR emits **zero native applied transactions in all 21 candidate
URR cells**, versus one per completed cycle in both baseline passes. That
gain removes unnecessary work; it is not a faster-RPC result.

Do not claim blanket non-regression. In the same-day second TCP pair,
replacement 1K/10K falls 52.2%/73.3%; establishment 100K falls 8.7% and
deletion 100K falls 28.2%. The later bare candidate recovers replacement but
establishment 1K/10K falls to 775/743 cycles/s, with survivor p99
1,409/1,268 ms. The second Unix PDR 10K cell reaches only 750 cycles/s
with survivor p99 about 2,940 ms. Run order, heap state and overload sensitivity
remain material; neither an all-mode 1K SLA nor a universal Unix speedup follows.

### Observer corroboration, not an overhead correction factor

Same candidate release, same placement/payloads/budgets; only the indicated
observer differs. Perf uses 99 Hz user cycles, native DWARF 8,192-byte stacks
and Go frame-pointer stacks, active from child startup. The heap/runtime
overlay uses forced-GC snapshots but **no Go CPU profiler**. Plain before/after
arms have neither overlay nor sampler. Values are completed cycles/s.

| Mode | Offered/s | Plain TCP 2 | Perf | Heap/runtime | Plain TCP 3 |
|---|---:|---:|---:|---:|---:|
| FAR | 1,000 | 999 | 999 | 999 | 999 |
| FAR | 10,000 | 2,966 | 3,866 | 4,142 | 4,123 |
| FAR | 100,000 | 2,907 | 4,050 | 4,099 | 4,173 |
| PDR | 1,000 | 999 | 999 | 999 | 999 |
| PDR | 10,000 | 2,805 | 3,505 | 2,155 | 3,557 |
| PDR | 100,000 | 2,740 | 3,556 | 2,643 | 3,632 |
| QER | 1,000 | 999 | 999 | 999 | 999 |
| QER | 10,000 | 3,243 | 3,892 | 4,150 | 4,000 |
| QER | 100,000 | 2,898 | 3,909 | 3,905 | 3,989 |
| URR | 1,000 | 999 | 999 | 999 | 999 |
| URR | 10,000 | 9,702 | 8,602 | 9,992 | 9,993 |
| URR | 100,000 | 18,401 | 24,007 | 24,425 | 24,129 |
| Replace | 1,000 | 466 | 993 | 996 | 999 |
| Replace | 10,000 | 135 | 438 | 1,162 | 1,085 |
| Replace | 100,000 | 446 | 449 | 488 | 416 |
| Establish | 1,000 | 999 | 999 | 999 | 775 |
| Establish | 10,000 | 2,159 | 2,230 | 2,238 | 743 |
| Establish | 100,000 | 908 | 945 | 1,492 | 1,036 |
| Delete | 1,000 | 999 | 999 | 999 | 999 |
| Delete | 10,000 | 1,922 | 2,195 | 2,354 | 2,159 |
| Delete | 100,000 | 285 | 367 | 983 | 923 |

For example, perf FAR 10K differs +30.4% from the preceding plain but −6.2%
from the following plain. Perf replacement 10K differs +225.2%/−59.6%.
Overlay PDR 10K differs −23.2%/−39.4%; perf URR 10K differs −11.3%/−13.9%.
These quantify **observed differences**, not isolated observer cost.
Plain-to-plain variability is too large to support one correction factor or
to interpret an apparent observer speedup as negative sampling overhead.

### Where the remaining work goes

Go attribution clips normal-release perf samples to explicit
`CLOCK_MONOTONIC` measured windows and weights by cycle period.
Exclusive precedence is GC/scavenging, BESS encoding/SDK/gRPC, compile/fold,
remaining model/lifecycle, other session/reporting, remaining N4/codec,
then other runtime. The table shows 10K-offer cells, not wall latency,
all-process CPU or a general PFCP cost distribution.

| Mode | GC/scavenging % | BESS encode/SDK/gRPC % | Compile/fold % | Remaining model % | Remaining N4/codec % |
|---|---:|---:|---:|---:|---:|
| FAR | 66.98 | 16.17 | 8.79 | 4.54 | 1.11 |
| PDR | 66.08 | 14.61 | 10.25 | 5.56 | 1.25 |
| QER | 67.97 | 15.21 | 9.67 | 3.77 | 1.37 |
| URR | 59.29 | 0.22 | 10.85 | 13.58 | 7.44 |
| Replace | 61.91 | 18.91 | 3.17 | 12.23 | 1.81 |
| Establish | 63.87 | 13.90 | 9.30 | 8.73 | 2.15 |
| Delete | 67.58 | 19.45 | 0.35 | 10.54 | 0.70 |

Unlisted other-session/runtime buckets complete the denominator. Inclusive
PFCP-library, allocation and map shares overlap these buckets; do not add them.
The profile contains no reported LOST record. Native unwinding has a separate
limitation described below.

The independent heap/runtime arm measures the following allocation ranges.
Numerator includes failed/partial work, reporting and observer allocation;
denominator is completed cycles, not all received messages or native writes.

| Mode | Allocated bytes/completed cycle | Mallocs/completed cycle |
|---|---:|---:|
| FAR | 22,734–23,107 | 285–293 |
| PDR | 24,886–25,294 | 313–321 |
| QER | 21,822–22,245 | 276–285 |
| URR | 3,357–3,743 | 38–43 |
| Replace | 49,253–106,559 | 675–1,514 |
| Establish | 30,194–30,438 | 389–396 |
| Delete | 22,107–22,397 | 322–333 |

Post-forced-GC live heap is 2.403–2.644 GiB and scan heap 1.676–1.839 GiB.
Each before→after runtime interval includes exactly one forced GC, while the
cgroup CPU window excludes those snapshots. Runtime GC CPU-class estimates
are not physical CPU counters and can exceed cgroup CPU under this two-P,
one-CPU configuration. Do not divide those mismatched numerators/denominators
to derive a GC percentage.

Allocation differentials identify concrete remaining work: URR 10K repeatedly
clones ID maps/records and parses PFCP; FAR 10K allocates meter changes,
compiled values, rule keys, snapshots and protobuf/gRPC objects. Eliminating
full snapshots requires preserving mutation/resolve/rollback/report ownership;
reusing mutable records without that proof would corrupt recovery.

For a first-principles scale check, holding FAR 10K's measured 22,784 B/cycle
constant at 100K accepted cycles/s implies 2.278 GB/s of allocation. With
roughly 2.49 GiB live state, `GOGC=25` allows about 0.62 GiB of growth before
the nominal heap goal; repeatedly scanning 1.74 GiB then implies roughly
6 GB/s of scan work. This is idealized arithmetic, excluding roots, pacing
and changed workload behavior, **not a measured 100K run**. Reducing retained
pointers and per-change garbage addresses that amplification; shared-memory
RPC alone does not.

Native perf excludes the packet-worker TID and retains 18,015 non-packet
samples across all 21 cells. Complete task metadata shows **one thread birth
and one exit across 1,280,079 applied native transactions**. Additional idle
poller tuning is not the supported next cut.

Independent sampled-IP buckets put 25.24% of native non-packet user cycles in
gRPC/gpr libraries and 38.34% in libc. These are instruction locations, not
complete transport costs. Native DWARF ancestry is incomplete and
decode-range sensitive; do not subtract observed engine/codec ancestry from
100% and label the remainder transport.

The periodic `mallinfo2` free-list walk alone has 21.57% observed inclusive
native non-packet cycles, 19.55% across the 14 high-offer cells. It belongs to
maintenance, not admission or metrics. Existing admission already uses a
conservative 1 MiB cache and refreshes/trims before refusal.

Do **not** remove or merely slow that allocator check: it reclaims unadmitted
garbage under a reserve/4 retention bound. RSS-growth-only gating misses
live-to-free transitions at unchanged RSS. A work-triggered or bounded-cost
replacement must preserve that bound, admitted-release reclamation, fresh
admission checks and strict-budget tests before acceptance.

### Evidence and equipment-rating limits

Local root: `.scratch/evidence/nonshm-control/`. Retain each named
`campaign.json`, 21 reconciliation files, `samples.jsonl`, role process/final
metadata, saved runner, `release-provenance.json`, compile commands and raw
perf/heap files. Summaries: `nt5-completion-audit.json` and
`nt5-go-cycle-attribution.json`; analysis also preserves every cell's latency,
counts, socket drops, resource peaks and observer comparison.

One million resident sessions is a demonstrated workload population, **not a
maximum session rating**. This is session-major appliance control qualification,
not graph forwarding equivalence, a NIC/Gbit/s rating, all-session charging
capacity, HA/failover performance, or formal 3GPP conformance certification.
The existing functional lanes separately cover graph/appliance enforcement,
quota reporting and restart/replay. Any equipment spec must state those limits,
rule mix, active-session/report load, memory/core allocation, accepted goodput,
loss and tail latency instead of presenting offered rate as capacity.

## 2026-11-07: one Go P is not an oversubscription cure

NT6 changes only UPFD `GOMAXPROCS=2` to 1 on the same CPU 4, retaining
binary hashes, payloads, `GOGC=25`, admission and budgets. **Five arms complete
all 21 cells:** two baseline TCP plains, two candidate TCP plains and one
separate candidate perf arm. The heap/runtime arm remains partial with 15 cells.
Both pair orders and all 105 complete plus 15 partial rows are retained.

**Do not infer a universal one-P improvement or blanket non-regression.**
Initial establishment 100K goodput falls 61.23%, with survivor p99 increasing
from 155.67 to 1,146.37 ms. The closing plain recovers to 1,218.83 versus
baseline 1,020.72 cycles/s, but p99 still worsens 37.20% and UPFD CPU/completion
18.14%. Closing deletion 100K improves goodput 5.26% while UPFD
CPU/completion worsens 579.33%. Short cohorts and differing GC/host state limit
causal attribution; unfavorable results are not averaged away.

### Finished one-P plain-product goodput

Completed cycles/s including drain; each range spans two passes, not a
confidence interval. Replacement requires both PFCP operations. Latencies
and CPU numerators remain in the companion JSON/CSV, including failed work.

| Mode | Target cycles/s | Baseline TCP | Candidate TCP |
|---|---:|---:|---:|
| FAR | 1,000 | 549–999 | 999 |
| FAR | 10,000 | 713–2,839 | 3,392–3,828 |
| FAR | 100,000 | 1,777–2,668 | 2,998–4,097 |
| PDR | 1,000 | 999 | 999 |
| PDR | 10,000 | 2,348–2,431 | 3,511–3,557 |
| PDR | 100,000 | 957–2,218 | 3,205–3,501 |
| QER | 1,000 | 999 | 999 |
| QER | 10,000 | 2,606–2,788 | 3,887–3,915 |
| QER | 100,000 | 2,378–2,690 | 3,550–3,895 |
| URR | 1,000 | 999 | 999 |
| URR | 10,000 | 2,668–2,731 | 8,092–8,699 |
| URR | 100,000 | 2,409–2,705 | 10,067–23,550 |
| Replace | 1,000 | 945–955 | 964–999 |
| Replace | 10,000 | 516–541 | 812–1,118 |
| Replace | 100,000 | 218–221 | 264–475 |
| Establish | 1,000 | 999 | 999 |
| Establish | 10,000 | 1,663–1,692 | 1,977–2,296 |
| Establish | 100,000 | 1,021–1,097 | 425–1,219 |
| Delete | 1,000 | 999 | 999 |
| Delete | 10,000 | 326–1,333 | 1,838–2,543 |
| Delete | 100,000 | 413–475 | 435–837 |

All completed arms reconcile after every cell, retain positive packet/report
witnesses, match frozen binary hashes and preserve sampled AC/no-turbo,
separate-core placement and hard budgets without OOM/max events. Overload
still causes substantial UPFD receive drops/timeouts. The final plains follow
a fresh thermal gate and fsync/`POSIX_FADV_DONTNEED` on four owned completed
perf files, not a global cache flush. Host/cache state is therefore not held
identical; neither runtime nor observer differences are isolated causal costs.

### Actual offers and observer corroboration

The frozen driver catches up nominal attempts: baseline PDR 100K offers for
80.584 seconds rather than 30; closing candidate URR 100K offers for 66.948
seconds. These are **not sustained 100K/s offered or accepted capacities**.
Across completed arms, the 100K-target cells actually send:

| Mode | Initial logical requests / actual offer second |
|---|---:|
| FAR | 58,081–81,732 |
| PDR | 37,228–72,967 |
| QER | 54,658–91,076 |
| URR | 44,811–99,781 |
| Replace | 33,479–33,651 |
| Establish, finite cohort | 24,413–54,324 |
| Delete, finite cohort | 99,838–99,886 |

Use `Sent / offer_seconds`, not replacement `WireSent`, which also includes
follow-up establishments during drain. Historical `BusySkips` combines busy
and uncertain slots; replacement shortfall is not purely a slow pacer.

Both final plain repeats corroborate the sampled arm. For example, perf
PDR 10K goodput differs −19.9%/−21.0% from the before/after plains; perf URR 100K
differs −47.7%/+22.4%. Full 21-cell comparisons retain goodput, latency and CPU
differences; the partial heap arm has six missing E/D cells, never zeros.
There is still no defensible scalar instrumentation correction.

### One-P profiles

The normal-product perf arm retains 39,611 UPFD samples in the exact 21
measured windows. Exclusive period-weighted **GC/scavenging is 66.88%**,
largest in 19 cells, versus 63.64% in the separate NT5 two-P profile.
Those mixed-workload fractions are not matched CPU-cost ratios.
All nine FAR/PDR/QER cells have 1.111–1.316× the prior profile's sampled
cycles/completion, including failed/background work. No large eliminated
oversubscription tax is demonstrated. Runtime/other falls 1.66%→1.00%,
but that residual is not a complete scheduling-cost counter.

Native profiling independently retains 21,959 non-packet samples. It observes
three births/three exits across 1,151,790 applied transactions; worker reuse
remains effective. `mallinfo2` maintenance has 26.07% observed inclusive
non-packet user cycles, 24.84% in high-offer cells. Native DWARF still has
range-sensitive missing ancestors; these fractions cannot establish a
transport share or predict a speedup from deleting maintenance.

The heap/runtime overlay is **partial and unqualified**: 15 timed cells,
then HTTP 500 timeout in the initial untimed resolve/re-establish batch after
replacement 100K. Server population is 1M; driver holds 999,990 with 128 uncertain
and zero pending. No admission rejection, native rejection, role/lane
hard-limit or OOM event explains it; daemons later exit cleanly. Significant
page reclaim/major faults and elevated load are observed, but cause is
unestablished. Do not treat cleanup as successful reconciliation or retry
until obtaining a favorable result and discard this failure.

Partial-overlay endpoints confirm one Go P and still scan about 1.81–1.88 GB
after forced GC. Per-cell runtime intervals again include one forced GC;
their CPU estimates are not divided by physical cgroup CPU.
Local evidence includes `nt6-final-analysis.{md,json}`, `nt6-final-rows.csv`,
`nt6-final-pairs.csv`, the preserved initial `nt6-campaign-analysis.{md,json}`,
`nt6-go-profile.{md,json}`, `nt6-native-profile.{md,json}` and reproducible
`nt6-go-profile-analyzer.py`, beside raw campaign/profile files.

## 2026-11-05: one-million-session control-plane baseline

**Conclusion:** PFCP wire parsing is not the main measured cost. The session
representation and GC, rebuilding BESS state, and the RPC machinery are larger
candidates. CPU consumption is not a partition of request elapsed time.

### Provenance and workload

- Host: Intel Core i9-13900H; one NUMA node. Control-plane campaign, not a
  server-class NIC or forwarding-capacity qualification.
- Layout: session-major appliance; 1,000,000 installed sessions, capacity
  1,165,536; two action slots and two meter slots per session; one counter plane;
  counter capacity 4,194,304; F-TEID capacity 2,097,152; 131,072 packet buffers.
- Each session: two PDRs, two FARs, one QER and one volume-quota URR. Only the
  UL PDR names the QER and URR; no BAR or MAR. Two configured meter slots do
  not mean two PFCP QER objects.
- Modification: change the DL FAR's tunnel endpoint. Replacement: delete plus
  establishment. Offered rates are not achieved rates or PFCP message rates.
- Each profiled window lasts 30 seconds. The normal-page profiles below contain
  12.16 CPU seconds (modify-10K), 12.22 (modify-100K), and 8.89 (replace-10K).
- Campaign metadata records UPF `96c69885` plus
  `paired-final-worktree.diff` and `harness-overlay.json`. The product changes
  were subsequently integrated through PR #66, merged as `bc92bf50`; do not
  describe the instrumented binary as a bit-identical build of that merge.
  BESS is `f5d947311601cb66e914b9adfeb7ea766ddac5bd`.
- Local evidence root, relative to the outer UPF checkout:
  `.scratch/evidence/urr-events/`. Preserve `binaries.sha256`,
  `bessd-paired-final.sha256`, the patch/overlay, campaign metadata, raw
  profiles, analysis and reconciliation records with any published result.
  These local artifacts are not part of this document or guaranteed to be in
  a fresh checkout.

### Non-overlapping upfd CPU attribution

Each raw CPU sample is assigned once, using the precedence below. Percentages
are of all sampled **upfd CPU**, not of a core, all process CPU, successful
handler CPU, or wall latency. These are normal-page, overloaded windows.

| Work | Modify, 10K/s offered | Modify, 100K/s offered | Replace, 10K/s offered |
|---|---:|---:|---:|
| N4 receive/decode/queue/reply | 5.7% | 6.5% | 5.4% |
| Remaining session-model/lifecycle work | 9.0% | 8.9% | 15.7% |
| Compile/fold/encode BESS state | 12.8% | 13.6% | 1.9% |
| BESS client/SDK/gRPC, including transport goroutines | 28.5% | 27.1% | 51.1% |
| GC and scavenging | 31.3% | 31.0% | 0.4% |
| Other session/usage work | 1.2% | 1.6% | 0.1% |
| Runtime/scheduler/other | 11.4% | 11.2% | 25.3% |

Rounding can prevent exact totals. A replacement window with little GC is not
proof that replacement is intrinsically GC-free. Background work and unsuccessful
requests remain in these denominators.

**Bucket precedence, highest first:**

1. GC/scavenging: a frame beginning with `runtime.gcBgMarkWorker`,
   `runtime.gcAssistAlloc`, `runtime.bgsweep`, `runtime.bgscavenge`,
   `runtime.gcStart`, `runtime.gcMarkDone`, or `runtime.sweepone`.
2. BESS client/SDK/gRPC: any frame in `upf/internal/bess`, `bess/sdk`, or
   `google.golang.org/grpc`. Includes counter reads and asynchronous transport
   work, not only transaction commits.
3. Lowering: any `session.(*Compiler).compile`, `.foldSession` or
   `.sessionValue` frame, including their generated/inlined variants.
4. Remaining model/lifecycle: any `session.(*Compiler).Modify`, `.Establish`
   or `.Delete` frame. Includes snapshots, merge, semantic validation, IDs,
   ownership and bookkeeping, excluding buckets already assigned.
5. Other session/usage: remaining frames in `upf/internal/session`.
6. N4: remaining frames in `upf/internal/n4` or `github.com/wmnsk/go-pfcp`.
7. Everything else remains runtime/scheduler/other; do not distribute it by
   guesswork. Allocator work inherits its caller's bucket unless rule 1 applies.

To reproduce, decode each `*-profile.cpu.pprof` with `go tool pprof -raw`,
expand every sampled location's inline frames, and sum `cpu/nanoseconds` using
this precedence. Check that assigned time equals the raw profile's total.
Use the recorded Go toolchain; the original profiles were decoded with Go 1.27.2.

For ordinary inspection:

```sh
go tool pprof -top -cum RUN/modify-100000-profile.cpu.pprof
go tool pprof -top -sample_index=inuse_space RUN/modify-100000-profile-after.heap.pprof
go tool pprof -top -sample_index=alloc_space \
  -base RUN/modify-100000-profile-before.heap.pprof \
  RUN/modify-100000-profile-after.heap.pprof
```

`RUN` is the preserved campaign directory. Cumulative rows overlap: for example,
`Compiler.modify` includes compilation and the foreground BESS client call.
Do not add cumulative percentages. The simple `message.Parse` entry accounts
for 0.3% of modify-100K CPU; PFCP-library frames anywhere account for 1.8%.
Those two figures overlap and are not extra rows in the table.

### Native BESS cost is additional

The matching `modify-100000-profile.bess-perf-callers.txt` reports these
inclusive **BESS cycle-sample** shares:

| Boundary | Inclusive share |
|---|---:|
| gRPC `ThreadManager::MainWorkLoop` | 53.8% |
| `ControlV2Service::ApplyTransaction` | 30.4% |
| `TransactionEngine::Apply` | 13.0% |
| Session-major `SessionResource::Reserve` | 6.2% |

These boundaries are nested, not additive. They do not form a disjoint BESS
breakdown. `MallocFreeCheck` also accounts for about 5.9% inclusive. The saved
native report records zero lost samples. Do not add native percentages to Go
percentages: the process denominators and sampling events differ.

Transacting includes client encoding, HTTP/2, server dispatch, request
conversion, validation, resource preparation, publication and the response.
The native transaction engine is only one part. CPU profiles do not measure
queueing, blocked RPC time or grace-period waits as elapsed latency.

### Memory and allocation pressure

At one million loaded sessions, normal backing:

- Go live heap after GC: 2,560.7 MiB; about 23 million heap objects.
- Scannable heap: 1,996.9 MiB, 78% of live heap.
- Peak upfd cgroup memory: 4,659.8 MiB; not the same as retained heap.
- Modification allocates about 30 KB per accepted PFCP request, amortized over
  the window; this includes background work, not just the accepted handler.

In the modify-100K allocation delta, three distinct flat sites are `pdr.ruleKey`
(16.3%), `pdr.variants` (7.0%) and `meterChange` (6.9%). These quantify repeated
construction, not irreducible protocol state. Retained `Compiler.merge`
allocation sites account for about half the retained profile; that does not
prove half the live objects can be deleted. GC serves both retained state and
transient construction and cannot be charged entirely to one stage.

### What this baseline does not establish

Neither 10K/s nor 100K/s was sustained. Completed modification cycles, including
drain, were about 1.7-1.8K/s. Replacement was about 69-159 cycles/s across the
final cells, with substantial timeouts/drops. These are overload observations,
not an SLA. There was no packet generator in the million-session campaign.
Do not transfer these figures to the graph or action-major appliance, arbitrary
QoS-flow density, all-active URRs, or a NIC forwarding rate.

## 2026-11-08: transaction-stage floors and cross-layer blockers

Start at the native in-process boundary, then add each layer. A stage is a
distinct resource-bearing pipeline module, not another operation in one table.
The generic fixture keeps all eight `ExactMatch` modules and 1,024 existing
entries per module at every point. One transaction replaces one entry in each
of the first 1, 2, 3, 4 or 8 resources. Gates change on every revisit to a key;
hot-key and 1,024-key spread runs are separate. There are no reference edges
between these resources, no active packet reader and no N4 session model.

The [portable record](performance-stage-floors.json) retains all native samples,
source/binary hashes, adverse results and the compiler/lifecycle evidence. Local
raw logs are under `.scratch/evidence/nonshm-control/layered-20261108/`, relative
to the outer UPF checkout. The source bases are merged BESS `43582ca8` and UPF
`709bc7b`, plus the recorded benchmark and directional-meter changes. Do not
label an edited benchmark binary a clean release build.

### Native in-process floor

Each value is the median of three one-second block means, in microseconds per
accepted transaction. Native control/caller affinity is CPU 6. The normal-page
policy is 512 MiB inside the unchanged 600 MiB benchmark guard. AC and turbo-off
hold throughout 271 host observations; package temperature is 49–62 C and CPU 6's
throttle count does not increase. The governor remains powersave, EPP remains
balance_performance and the frequency ceiling is 2.6 GHz; frequency is not fixed.
Affinity is not an exclusive cpuset. No sampler or concurrent build runs here.

| Boundary, hot key | 1 stage | 2 | 3 | 4 | 8 |
|---|---:|---:|---:|---:|---:|
| Typed `TransactionEngine::ApplyOwned` plus outer control lock | 0.550 | 0.753 | 0.995 | 1.196 | 2.000 |
| `DataplaneTransactions::Apply`: codec, digest and receipts | 2.881 | 4.076 | 5.361 | 6.518 | 11.465 |
| Direct public `ControlV2Service::ApplyTransaction` | 3.566 | 4.841 | 6.181 | 7.357 | 12.508 |
| Request/receipt protobuf round trip around that service | 4.375 | 6.040 | 7.806 | 9.487 | 16.105 |

All 180 measured native rows complete without transaction errors:
68,004,237 acknowledged transactions. The typed row deliberately excludes
public epochs, deduplication, receipts and events. The adapter and public rows
restore those contracts in steps; they are not direct mutable-table writes.
Only cold/last client examples are retained, while the normal bounded server
receipt ledger remains enabled.

The eight-stage public path already exceeds a single core's 10 us work budget
at 100K transactions/s, **before IPC or Go**. The adapter is the first measured
boundary that misses it. This does not price a complete UPF transaction: its
resource types, dependencies and payloads differ. It does not qualify packet
forwarding, a million residents, concurrent reports or a 100K N4 rate.

The native TCP/Unix cases run the real gRPC service in the benchmark process,
on the same core as their caller, and omit daemon maintenance. Their process
CPU includes both RPC ends. Do not subtract them from a separate-core Go client
against a real daemon and call the difference language overhead. TCP's
three-stage hot means are 151.465, 336.860 and 293.057 us; all remain in the
record. No fixed-plus-per-stage fit or transport conclusion discards them.
The separate real-daemon C++ SDK mode supplies the topology-matched comparison.

### Real-daemon SDK and UPFD adapter ladder

These are median block-mean wall times in us per acknowledged transaction,
three repeats, one outstanding transaction, 5,000 transactions per SDK block.
All eight stages and 8,192 resident entries remain present; these rows use the
1,024-key spread, the same key/value bytes and individually validated receipts.
Clients run on CPU 4 and BESS control on CPU 6, different physical P-cores.
There is no packet worker. TCP and Unix use fresh real daemons, not bufconn.
Go uses 1.27.2, GOAMD64=v3, GOMAXPROCS=1, GOGC=100 and a 448-MiB soft limit
inside its 512-MiB no-swap scope. This small fixture is not the GOGC=25,
automatically cgroup-limited one-million-session workload.

| Build through receipt, spread keys | 1 stage | 2 | 3 | 4 | 8 |
|---|---:|---:|---:|---:|---:|
| Go SDK, encoded, TCP | 84.266 | 88.752 | 94.050 | 96.360 | 111.782 |
| Go SDK, messages, TCP | 86.173 | 90.261 | 96.369 | 99.346 | 116.868 |
| C++ SDK, messages, TCP | 110.526 | 119.907 | 123.950 | 132.025 | 158.409 |
| UPFD `bess.Client.Apply`, TCP | 108.869 | 118.108 | 129.386 | 137.668 | 156.910 |
| Go SDK, encoded, Unix | 80.678 | 85.817 | 88.441 | 92.333 | 103.725 |
| Go SDK, messages, Unix | 82.107 | 89.969 | 91.887 | 94.517 | 116.447 |
| C++ SDK, messages, Unix | 100.699 | 105.697 | 114.927 | 122.827 | 145.540 |
| UPFD `bess.Client.Apply`, Unix | 100.360 | 108.807 | 112.695 | 114.292 | 142.130 |

The Go SDK validates 1,200,000 warm acknowledgements across separate prebuilt
Commit and combined Build+Commit arms; C++ validates 300,000. The UPFD adapter
uses three one-second Go benchmark blocks per shape/locality/transport, not a
fixed 5,000-call block. Its complete eight-stage TCP call allocates 9,660 B and
132 objects per transaction. These are this adapter's live allocations, not
the compiler's allocations or a million-session retained-state estimate.

For eight stages, Go's separate Build-only TCP blocks measure 12.291 us with
messages versus 3.352 us with encoded values. Values/messages are prepared
before these blocks; this does not price PFCP-to-map encoding. The SDK's
combined encoded TCP client process CPU is about 39.9 us/transaction. C++'s
message client process CPU is 88.0 us, while its daemon process CPU is 80.0 us,
with coarse 10-ms `/proc` accounting over each 5,000-call block. Unix reduces
wall latency but does not automatically reduce CPU: C++'s corresponding client
and daemon figures are 95.3 and 88.0 us.

This is not a Go-versus-C++ language limit: SDK implementations and API
construction differ. It does rule out assuming that replacing the Go caller
with this C++ SDK makes this workload faster. Single-outstanding latency is
not a bounded-concurrency saturation rate. Likewise, differences between
separate adapter and SDK benchmark loops are not exclusive per-layer costs.
No batching, shared memory, receipt suppression or weakened consistency is used.

Review found that the original prebuilt Go Commit arm retained each
transaction's cached Applied result. The final code clears each consumed
transaction reference and explicitly rejects replay; the full SDK campaign was
rerun, not corrected arithmetically. It also bounds iterations at 65,536 and
checks exact attached key/value populations plus absence of workers/tasks
outside timing. Live guards reject extra keys and oversized iterations without
purging caller contents. GraphOnly reports observed zero entries separately
from its intended target; C++ failure output is complete, parseable JSON.

The adapter's full final sweep is slower than its earlier 120.069-us TCP and
111.306-us Unix eight-stage spread results, despite the same production SDK and
9,660 B/132 allocation counts. Preserve that adverse result. An isolated
four-pair old/final-binary ABBA experiment, with the same reviewed provisioner,
finds median paired eight-stage spread ratios 0.9990 TCP and 0.9959 Unix.
Thus the benchmark rename does not reproduce a 30% regression in that
isolation; the full-sweep/isolated-condition gap remains unattributed.
Do not call the gap an exclusive UPFD layer tax or discard the slower sweep.


### Actual N4 and compiler shapes

PFCP fixtures produce 1/2/3/4/8 distinct graph resources, verified from actual
compiler output: downlink dropping classifier; uplink classifier plus F-TEID;
add an uplink meter; add an uplink counter; then both directions with meters,
counters, F-TEID and tunnel. These are mixed UPF resource payloads, **not** the
generic ExactMatch payload above. They establish and then delete sessions,
not replacements of existing generic entries.

Compiler-only blocks execute the real establishment+deletion model cycle
without a native consumer, with a zero-traffic CounterReader. Requests are
prepared before timing. Each iteration is **two transactions**, not one:

| Fixed compiler, per establish+delete cycle | 1 stage | 2 | 3 | 4 | 8 |
|---|---:|---:|---:|---:|---:|
| Median wall time, us | 7.710 | 11.765 | 14.279 | 19.493 | 30.300 |
| Allocated bytes | 5,463 | 7,577 | 9,651 | 13,443 | 22,216 |
| Allocated objects | 69 | 108 | 132 | 188 | 278 |

The real UDP N4 sweep uses 4,096 residents per cell, one outstanding PFCP
message, UPFD on CPU 4, BESS control on CPU 6 and the N4 driver on CPU 10.
Thirty cells (three repeats, two transports, five shapes) accept all 245,760
establishment/deletion responses and cleanly stop their daemons. There are no
active packets or usage-report witnesses in this floor campaign.

| Real N4 median of per-cell p50s, us | 1 stage | 2 | 3 | 4 | 8 |
|---|---:|---:|---:|---:|---:|
| Establish, TCP BESS | 117.27 | 134.68 | 162.86 | 172.03 | 242.26 |
| Delete, TCP BESS | 106.05 | 115.12 | 141.72 | 236.24 | 431.19 |
| Establish, Unix BESS | 112.91 | 125.92 | 156.76 | 165.10 | 255.90 |
| Delete, Unix BESS | 104.32 | 108.06 | 131.81 | 223.35 | 418.21 |

Delete becomes more expensive with measured URRs; final counter/report work
must be separated before calling that delta compiler, GC or transport cost.
Do not subtract compiler-cycle means from PFCP p50s or add either to the
generic RPC means. The later normal-policy loaded run reaches one million
sessions but fails its campaign reconciliation; its separate results follow.

### Sampling corroboration and blocker order

Separate 99-Hz user-cycle observations are bracketed by plain runs of the same
eight-stage case. Values below are medians of three block means:

| Case | Plain before, us | Sampled, us | Plain after, us |
|---|---:|---:|---:|
| Native public service, spread | 12.598 | 12.727 | 12.693 |
| Fixed compiler establish+delete | 29.732 | 29.849 | 29.745 |

Sampling changes these means by +0.27–1.03% and +0.35–0.39%, respectively,
relative to the two plain references. Keep both references; do not apply a
scalar correction to profiles. Native has 437 samples, compiler 350, neither
reports lost samples. Profiles include setup, calibration and teardown; their
symbol weights are diagnostic whole-process observations, not an exact warm
transaction partition. The plain campaign remains the performance evidence.

| Layer/blocker | Current evidence | Next isolation and acceptance gate |
|---|---|---|
| Native codec/receipt path | Eight-stage public service 12.812 us versus typed engine 2.052 us for spread keys. This crosses the 10-us/core budget before IPC; the difference also buys required semantics. Native samples include adapter, malloc/free, codec, hashing and mutex work. | Attribute decode, resource lookup, receipt reservation/digest and event work on the same requests. Reduce allocations/copies with bounded scratch; preserve admission, rollback, epochs, replay, individual receipts and ordered events. Do not remove semantics to match the typed row. |
| Real RPC and SDK | Encoded Go is faster here than message Go or the measured C++ SDK. Unix helps wall latency but does not erase client/server CPU. | Repeat at explicitly bounded concurrency with the same payloads and individual outcomes; measure client CPU, daemon CPU, queue wait and all-offered tails. Exhaust persistent/pipelined gRPC and Unix before shared memory. |
| UPFD materialization | Live eight-stage adapter uses 9,660 B and 132 allocations per call; separate SDK Build blocks expose a message-versus-encoded construction gap. | Separate map-to-wire, op construction, request encoding and response resolution on one compiled corpus. Preserve required/unknown fields, numeric bounds, caller ownership, refresh/epoch invalidation and error resolution. Do not credit already-fixed warm resource lookup twice. |
| N4/model compiler | Eight-stage lifecycle uses 22,216 B, 278 allocations and 30.300 us per two-transaction cycle without native apply. Whole-program compiler samples prominently include allocator/GC and map/byte-list work. | Compact transient representation and then retained state; measure bytes/scan/GC CPU per accepted operation at one million residents. A 100K lifecycle/s target implies 2.22 GB/s allocation at this fixture's present rate, not a universal N4 estimate. No language rewrite is justified by unlike workloads. |
| Lifecycle correctness | One-direction QER fixture exposed a real invalid erase. The ownership fix passes real deletion, rate transitions, compiler-refusal rollback and no-residual-resource checks. | Keep the behavioral regression in the live lane. Unknown completion retains possibly live IDs; no ignored erase, fake meter, premature ID reuse or widened memory budget. |
| Queueing, RCU and maintenance | Current small floor has no active reader. Session-major re-update within a grace period now answers BUSY instead of synchronizing under the control/resource/engine locks (BESS D-021 amendment 6), and `get_changes` answers busy instead of waiting; prior allocator/GC percentages are historical, not current cost shares. | Requalify corrected-driver churn with packets/reports; isolate hot versus spread, queue/lock/grace-period wait and allocator maintenance. Preserve packet/control/report tails, no-fail publication and strict memory/refusal behavior. |

At 100K acknowledged transactions/s each dedicated serial core has 10 us of
CPU work available per transaction. Separate UPFD and BESS cores pipeline;
their CPU demands are separate bottlenecks, not one shared-core sum. A
replacement/lifecycle may require multiple PFCP messages and native applies:
state the denominator before converting any floor into a spec-sheet rate.

### A real N4 lifecycle blocker found by the stage sweep

The three-stage PFCP fixture uses one uplink meter and no downlink rate cap.
Clean merged UPFD accepted all 16 establishments, then refused all 16 deletions
with cause 73: native operation 3 erased a meter key that never existed.
`merge` allocated both directional meter IDs, `compileModel` wrote only the
non-zero-rate direction, and `removal` erased every allocated meter ID.

The fix allocates a direction's ID only at its first non-zero rate. An existing
ID remains owned when the rate later becomes zero; its native record must still
be removed, and an uncertain write must not release a possibly live ID. Existing
definite-refusal rollback, unknown-outcome retention and ID reuse delay remain.
This is an ownership fix, not an ignored native error or a padded fixture.

`TestLiveQERDirectionalMetersRemainDeletable` passes against real BESS for
uplink-only, downlink-only, unpoliced, rate-transition and compiler-refused
activation paths, on graph, appliance and session-major backends. It checks
successful deletion and absence of residual session-owned entries. The graph
and alternate-backend live selectors include it. Full N4 smokes then accept
all 16 establishments and all 16 deletions at each of 1/2/3/4/8 graph stages.
The compiler-only check also verifies one upsert per distinct stage.

This defect does **not** explain the historical 1K replacement timeouts: that
campaign's QER capped both directions. Preserve that separate investigation.
Likewise, the historical NT6 `mallinfo2` and Go GC fractions retain their old
revision/workload labels; the new small stage floor does not requalify them.

The refused activation is model validation before native apply, not an injected
native rejection or lost reply. Those outcomes are distinct coverage boundaries;
successful later changes and empty native resources alone do not prove allocator
rollback returned an ID to its pool.

### Qualification exclusions and remaining blocker

The first large campaign accidentally exported `GOMEMLIMIT=off` from a
laptop-only launcher. It completed 16 cells before an orderly interruption;
all partial results remain diagnostic, not normal-policy qualification.
No product policy or machine power setting was changed.

With `GOMEMLIMIT` unset, the first automatic cgroup-derived policy attempt exits
137 during fill; its last progress record is 81,047 sessions. UPFD's retained
cgroup peak is 371,113,984 bytes against an unchanged 5,300-MiB cap; its own
and aggregate cgroup OOM counters are zero. There is no core or kill-time OOM
journal entry. These facts do not establish an OOM cause, Go limit or compiler
regression. Native BESS exits cleanly. The later plain attempt reaches a million
sessions without this kill, so 81,047 is not a demonstrated population ceiling.
The unexplained failed attempt still remains a stability observation. Do not
bypass it by disabling heap admission or raising any budget.

A separately labeled, bounded strace diagnostic with the same automatic policy
passes 363,200 sessions before its requested 90-second stop; BESS and UPFD exit
zero. The observed Go limit is 5,001,707,520 bytes, last-GC live heap is
1,019,671,184 bytes, and all observed threads use SCHED_OTHER. No unexpected
kill occurs under tracing. This is neither a fix nor throughput evidence and
does not identify the plain run's signal sender. Privileged kernel signal
tracing is unavailable through noninteractive sudo.

### Current loaded churn: ingress loss, not a blanket 10K rating

The plain corroboration uses the corrected driver, fixed UPFD, session-major
backend, 1,000,000 residents and 16 active packet/acknowledged-report witnesses.
UPFD/control/packet/driver physical cores remain separate (4/6/8/10–11).
Normal pages, GOGC=25, GOMAXPROCS=1 and automatic Go heap limit remain in use;
hard no-swap scopes remain 3,000 MiB native, 5,300 MiB UPFD and 7,872 MiB
aggregate. Across 586 host observations AC/turbo-off hold, temperature is 45–65 C
and CPU 6 throttle count remains 21,098. Native/UPFD/driver peaks are
2,835,783,680 / 4,347,392,000 / 196,513,792 bytes, with no cgroup OOM events.

Twenty cells complete before a reconciliation timeout correctly aborts the
campaign. The table is completed logical cycles/s **including bounded drain**,
not offered rate or a loss-free capacity rating:

| Churn | Target 1K/s | Target 10K/s | Target 100K/s |
|---|---:|---:|---:|
| FAR | 999.3 | 3,722.9 | 4,077.5 |
| PDR | 999.3 | 3,527.5 | 3,643.1 |
| QER | 999.3 | 3,982.0 | 4,075.3 |
| Quota-only URR | 999.9 | 8,685.9 | 27,565.0 |
| Replacement, delete+establish | 990.8 | 1,133.3 | 365.2 |
| Establish | 999.3 | 2,116.7 | 928.2 |
| Delete | 999.9 | 835.3 | Not reached in this campaign |

Establish/delete are finite 65,536-session cohorts, not steady 30-second
10K/100K operation. The portable record retains actual durations, scheduled,
sent, skipped, accepted and timed-out partitions. At 1K FAR/PDR/QER and
establish accept all 30,000 submitted operations; URR/delete each miss one
producer pacing deadline but accept every submitted request.

**The replacement exception is reproduced and located at ingress.** At 1K,
29,744 of 30,000 logical replacements complete; 256 requests time out.
UPFD's UDP receive-drop delta is exactly 256; the driver's is zero.
59,565 native applies match 59,565 accepted PFCP wire requests, with zero
native BUSY/rejection/retry deltas. This is not the fixed missing-meter erase.
It directly identifies socket receive loss; it does not yet divide the
receiver stall into GC, compiler locks, native waits or shard queueing.

`Server.Serve` calls `handle` synchronously, and `onSession` blocks sending to
one of eight 64-entry shard queues (`internal/n4/server.go:338–362,634–648`).
One full shard can therefore stop reading UDP, including heartbeat/report
answers for otherwise unrelated work. This is a concrete head-of-line boundary,
not proof of its exclusive CPU share. Isolate receive/parse, shard wait,
compiler lock and native completion before changing it; preserve per-session
ordering and bounded memory. Increasing buffers or queue depth alone is not
a demonstrated processing optimization.

The ingress review found a semantic prerequisite, not a safe queue-only fix.
The session-handler contract promises that every session message read before
association end is answered before teardown. Nonblocking enqueue plus counted
or logged drops would narrow that promise and could merely move the measured
loss out of the socket counter. No such patch was retained.

Before sending overload refusals, N4 needs bounded association-scoped
transaction ownership/replay: distinguish new requests from queued, executing
and completed duplicates before admission. In-flight duplicates must retain
their owned outcome; completed duplicates need the original response, including
usage reports, through an agreed retransmission horizon. Registry exhaustion
also needs explicit bounded admission rules; early eviction is not a solution.
Correct refusal addressing differs: establishment gets CP-SEID from CP F-SEID
and needs Node ID, whereas modification/deletion headers carry the UP's SEID.
Their CP-SEID lives in compiler-owned session state; successful deletion removes
it, so replay needs a retained response/tombstone. Redispatching a duplicate
deletion returns context-not-found, not its original termination usage reports;
modification can also reopen usage/reporting paths.

This is local design work, not an external blocker. Preserve FIFO, response-byte
ownership and the existing shutdown drain fix. First qualify the persistent
gRPC path through UPFD at the original all-offered 1K load; retain timeouts,
uncertain sessions, reconciliation failures and both RX/admission losses.
Faster native transactions may relieve that load but do not remove the ingress
contract prerequisite or establish 10K/100K capacity.

**Outcome (UPF `perf/n4-receive-buffer`, 7f11e0a).** A flight-recorder trace
of 1K replacement over 1M residents (`evidence/upfd-mem-20261113/
1m-lane5000-trace`) located the receiver stall: the read loop blocked on a
full shard queue 433 times for 1.8 s in a 20 s window, the longest 49.9 ms.
The workers it waited behind were waiting on bessd (commit p99 9.9 ms, max
52.9 ms; deletion's rule-count read p99 15.0 ms, max 49.9 ms) and on GC mark
assists (1.18 s). No single stall was long; the 208 KiB default socket buffer
could not hold the requests arriving during them. `-n4-receive-buffer`
(default 4 MiB) keeps FIFO, response ownership and the answer-everything
contract, and needs no refusal path. Same lane, 1M, replace 1K for 10 s:
239/307 timeouts (= UPFD receive drops), p99 350/371 ms before; 0/0, p99
115/230 ms after. The stalls remain; the overload-refusal design above is
still the prerequisite for loss-free operation above capacity.

**Complete 21-cell 1M campaign** (`evidence/upfd-mem-20261113/
1m-matrix-rcvbuf4m-u2900`; UPF session-memory series + N4 receive buffer;
lane 5,000 MiB with bessd 2,600 / UPFD 2,900 MiB scopes, 16,384 packet
buffers, UDS, GOGC=25, GOMAXPROCS=1; uninstrumented). It runs to the end with
every reconciliation passing and no cgroup OOM event; per-process peaks
bessd/UPFD/driver 2,285/2,658/172 MiB. Completed cycles/s including drain
(timeouts in brackets):

| Churn | Target 1K/s | Target 10K/s | Target 100K/s |
|---|---:|---:|---:|
| FAR | 997 (0) | 3,323 (50,123) | 3,499 (947,447) |
| PDR | 997 (0) | 3,274 (50,643) | 3,256 (950,832) |
| QER | 997 (0) | 3,584 (46,023) | 3,732 (943,976) |
| Quota-only URR | 997 (0) | 9,879 (0) | 15,477 (767,276) |
| Replacement | 997 (0) | 1,155 (82,579) | 522 (991,637) |
| Establish (65,536 cohort) | 997 (0) | 2,808 (32,941) | 2,025 (39,739) |
| Delete (65,536 cohort) | 997 (0) | 3,438 (25,567) | 2,256 (52,667) |

Every 1K cell accepts all 10,000 operations (p99 31-43 ms; replacement 381
ms), and URR at 10K now accepts all 100,000. Above 1K the native-transaction
modes are over capacity (~3.3-3.7K/s single-transaction changes, ~1.2K/s
replacement), and the excess times out at the socket: loss-free operation
there still needs the overload-refusal design. Not ABBA against the earlier
campaign, whose lane and scopes differ.

With a 2,700 MiB UPFD scope the same campaign stopped at replacement-1K: after
the 100K cells admission's live-heap reading stood at 1,708 MiB against its
1,701 MiB threshold, and refused establishments allocate too little to start
the collection that would refresh it, so all 10,000 were refused (cause 75)
while deletions proceeded (`1m-matrix-rcvbuf4m`). That historical binary kept
refusing until unrelated allocation refreshed the sample. The recovery worker
below addresses this stale-sample case; the historical throughput is unchanged.

**Loaded UPFD at 1M: unary vs persistent transaction streams.** Same lane and
binaries except `sdk.Dial` → `sdk.DialTransactionStreams(target, 32)` in UPF's
`internal/bess` via a measurement overlay (`binaries.sha256`). Eight runs in
adjacent pairs (B A, A B, A B, B A), each run gated on no_turbo=1, AC online and
package temperature (54–66 °C, all logged in `gates.txt`); every run exits 0.
Means of the four runs per arm; the pair range is each stream run against its
neighbouring unary run (`evidence/upfd-mem-20261113/abba2/`):

| Cell | Unary | Stream | Change | Pair range | Stream better |
|---|---:|---:|---:|---:|---:|
| FAR 10K, completed/s | 2,885 | 3,051 | +5.7% | +1 … +10% | 4/4 |
| Replacement 10K, completed/s | 822 | 1,008 | +22.7% | +9 … +31% | 4/4 |
| FAR 1K p99 | 42.5 ms | 36.0 ms | −15% | −10 … −29% | 4/4 |
| Replacement 1K p99 | 923 ms | 588 ms | −36% | −24 … −57% | 4/4 |
| Replacement 1K p50 | 34.8 ms | 14.4 ms | −59% | −12 … −84% | 4/4 |

Both arms complete every 1K operation (one stream run sent 9,999 of 10,000:
a client pacer skip, UPFD counted 9,999 modifications). The 10K cells are over
capacity in both arms (48–89% timeouts). Runs 1–4 are much slower than runs 5–8
in both arms (FAR 10K 2.3–2.8K versus 3.2–3.4K completed/s; replacement 1K p99
0.86–1.3 s versus 0.28–0.73 s); adjacent pairing cancels the drift, but its
cause is not assigned (package temperature fell 66 → 57 °C; light read-only git
commands ran during runs 4–5). Absolute 1K replacement tails are therefore not
rated from this campaign.

An earlier ungated four-run ABBA (`abba-{A1-unary,B1-stream,B2-stream,A2-unary}`,
turbo state uncertain) reported +22% for FAR 10K; the gated campaign does not
reproduce that, and replaces it. Streams raise capacity but do not reach 10K:
loss-free operation above capacity still needs the overload-refusal design.
BESS #151 merged (develop 733ddb19, tree-identical to the measured SDK), and
upfd now dials `DialTransactionStreams(target, kMaxInFlight)`, the measured
arm.

**Session action index (2026-11-14).**
Replace the session-major plugin's glibc action-id tree with a DPDK array,
admitted up front through the module memory scope. Action ids are now bounded
by `counters.capacity`; this changes only the UPF plugin, not BESS core.
`get_counts` keeps id-ordered pagination and bounds sparse scans per lock hold.
The session-store and datapath meson test targets both pass.

Accounting campaign (the collector overlaps the timed window):
Matched 1M-session ABBA on one vendored BESS 733ddb19 stage, one upfd binary,
UDS, FAR 1K/s for 10 s, no_turbo=1, AC online, no concurrent build or analysis.
Raw: `.scratch/evidence/session-action-index-1m-abba-run2/`; plugin hashes and
gates in `gates.txt`, per-run accounts in `bessd-memstatus.json`.

| Metric | Tree (A, mean of 2) | Array (B, mean of 2) |
|---|---:|---:|
| Session account, MiB | 1297.54 | 1229.88 |
| Session glibc, MiB | 468.04 | 391.75 |
| bessd RSS at fill, MiB | 2169.90 | 2061.97 |
| Lane peak, MiB | 4383.22 | 4265.78 |
| FAR-1K p99, ms | 35.40 | 39.23 |

The account saving is **67.7 MiB**, not the earlier 87 MiB estimate: 2M tree
nodes account for 76.3 MiB, replaced by an 8.6 MiB array. RSS falls 107.9 MiB;
allocator retention makes that different from the admitted-byte saving.
All sent modifications complete, with no timeouts, refusals, socket receive
drops or cgroup OOM events. A's last run has one client PacerSkip (9999 sent);
the other three send and complete 10000. The lane is capped at 4600 MiB;
the largest lane peak plus the tab's 1-second-sampled peak is 5540.3 MiB
(sampling is not a hard combined cap).

The accounting run's p99 is worse in both adjacent pairs (+18.2%, +2.4%;
mean +10.8%). File timestamps show the collector overlaps the first
0.9–2.3 seconds of each timed window. Retain those results as accounting
evidence, not as a clean timing comparison; they did not qualify the change.

**Observer-free timing qualification.** Repeat the same ABBA with the same
plugin hashes, stage, upfd, budgets and CPU pins, but no account collector:
`.scratch/evidence/session-action-index-1m-quiet-abba/`. Turbo off, AC online;
no concurrent build or analysis. Every run exits 0 and sends/completes 10000
modifications, with zero timeouts, refusals or cgroup OOM events.

| Metric | Tree (A, mean of 2) | Array (B, mean of 2) |
|---|---:|---:|
| FAR-1K p50, ms | 0.360 | 0.350 |
| FAR-1K p99, ms | 35.21 | 31.36 |
| Lane peak, MiB | 4355.99 | 4311.11 |

The p99 improves in both adjacent pairs (−0.8%, −19.6%; mean −10.9%).
p50 is mixed by pair (mean −2.8%); no consistent median improvement is claimed.
The maximum lane peak plus the 1-second-sampled tab peak is 5574.2 MiB.
The accounting campaign remains the memory proof; this separate campaign
clears its loaded-tail gate. Datapath code on the packet path is unchanged.

**Flat control mirrors and slot owners (2026-11-14).** Move the fixed mirror
records from a glibc vector to a DPDK array and give every session one fixed
`2·A + 3·Q` slot-owner slice. Remove the slot-owner vector from each mirror.
Transaction scratch slots are a bounded inline array; the action index is
published directly from prepared action configs, without an added-index vector.
Packet-visible strides, RCU publication and id-space limits are unchanged.

Matched 1M-session ABBA against #75, same stage/upfd/budgets/pins as above,
turbo off and AC online. The measurement-only runner completes account
collection synchronously before timed churn (23–50 ms before the baseline
snapshot), not concurrently. Raw: `.scratch/evidence/session-mirror-flat/abba/`;
the exact runner is retained as each run's `runner.py`.

| Metric | #75 (A, mean of 2) | Flat mirrors (B, mean of 2) |
|---|---:|---:|
| Session account, MiB | 1229.88 | 1208.99 |
| Session glibc, MiB | 391.75 | 215.53 |
| Session framework normal heap, MiB | 838.13 | 993.46 |
| bessd RSS at fill, MiB | 2074.48 | 2072.66 |
| Lane peak, MiB | 4312.32 | 4281.55 |
| FAR-1K p50, ms | 0.359 | 0.301 |
| FAR-1K p99, ms | 32.21 | 28.79 |

The admitted saving is 20.9 MiB: the 128-byte mirror becomes 104 bytes, and
slot owners now cover all 1,131,072 slots rather than just the 1M live sessions.
176.2 MiB leaves glibc while 155.3 MiB enters the framework heap. **RSS is
essentially unchanged** (−1.8 MiB); this is an accounting/layout cut, not a
176 MiB resident-memory saving. Unattributed working set averages 60.4 MiB
after the move versus 41.3 MiB before it, and remains an open attribution item.
p99 improves in both pairs (mean −10.6%). All 40000 modifications complete,
zero timeouts/refusals/OOMs; lane peak plus sampled tab peak ≤5486.5 MiB.
The session-store and datapath meson test targets pass; capped `-j1` build
peaks at 1272 MiB with no OOM events.

**Inline rule keys and single-owned F-TEID records (2026-11-14).** Store each
PDR's mask/value bytes inline in a 56-byte rule record (the longer DL key is
22 bytes); range lists are optional and remain fully supported. Retain only
25-byte F-TEID ids in a session, reading canonical records under the F-TEID
resource's control lock instead of keeping another record/relay copy.
This trades a control-side tree lookup for the eliminated duplicate record.
Replaced mirror vectors now release their capacity at publish, as the memory
account returns their bytes, rather than retaining capacity in receipt-owned
staged operations. Packet layout and RCU publication order are unchanged.

Matched 1M-session ABBA against #76, same stage/upfd/pins/budgets, turbo off,
AC online; synchronous account capture precedes each timed baseline.
Raw: `.scratch/evidence/session-inline-keys/abba/` (binary hashes, exact runner
and per-run accounts retained).

| Metric | #76 (A, mean of 2) | Compact records (B, mean of 2) |
|---|---:|---:|
| Session account, MiB | 1208.99 | 1124.11 |
| Session glibc, MiB | 215.53 | 130.65 |
| bessd RSS at fill, MiB | 2039.33 | 1962.01 |
| Lane peak, MiB | 4266.00 | 4154.00 |
| FAR-1K p50, ms | 0.399 | 0.323 |
| FAR-1K p99, ms | 29.04 | 10.23 |

The account saves **84.9 MiB** (89 B per live session in this image), RSS
77.3 MiB. p99 improves in both pairs, but candidate p99 spans 2.9–17.6 ms:
the −64.8% mean is this campaign's outcome, not a stable capacity claim.
Every sent modification completes (A1 has one client PacerSkip; 39999 sent
and completed overall), with no timeouts/refusals/OOMs. Maximum lane peak plus
the 1-second-sampled tab peak is 5876.2 MiB; this is not a hard aggregate cap.
Unattributed working set is still open (26.5 → 34.0 MiB in this campaign).
Both focused meson targets pass, including ranged-rule readback/replacement
and existing End Marker relay/readback coverage. The capped single-job build
peaks at 1194 MiB with zero OOM events.

Quota-only URR changes issue **zero native transactions**, yet target 10K has
147 timeouts and target 100K completes 965,751 of 3,000,000 scheduled cycles.
Thus transport removal alone cannot establish a 100K N4 rating. Current
large-state allocation/GC and dispatch costs must be assigned, rather than
relabeling historical GC percentages or assuming a language limit.
UPFD consumes 30.683 CPU-seconds in that 35.035-second URR window: 31.77 us per
completed cycle, inclusive of unsuccessful work, reports and background/GC work.
This is not an exclusive parser, compiler or GC cost.

After delete-at-10K, population reconciliation returns HTTP 500 timeout:
the driver has 64 uncertain sessions and 1,055,871 held instead of the intended
1,000,000. Native and UPFD still exit zero. The campaign does **not** continue
to delete-at-100K on an unreconciled population, and is not a completed
21-cell qualification.

The missing delete-at-100K cell is measured **separately on fresh daemons**,
with the same frozen binaries, automatic heap policy, caps and one million
residents. A finite 65,536-delete cohort offers for 0.656 s: 5,328 succeed,
60,208 time out, exactly 60,208 UPFD UDP receives drop, and the driver drops
none. Native records 5,328 applies and no BUSY/rejected transactions.
Drain-inclusive completion is 932.8 cycles/s over 5.712 s; this is not sustained
100K service or an all-offered latency measurement. All 48 observed usage
reports receive acknowledgements. Bounded post-cell reconciliation succeeds
and returns to 1,000,000 held, zero uncertain and zero pending sessions.
All 141 power observations are valid, temperature is 43–62 C, throttle count
stays 21,098 and cgroup OOM counters stay zero. This completes measurement
coverage, **not** the aborted 21-cell campaign or its loss-free qualification.

The final C++ CLI (including optional counter-window support) passes actual
one-transaction smoke runs for all five stage counts. The full selected
packet/report/meter live-test pattern passes 12 top-level tests in each of
appliance and session-major modes, including all four directional-meter cases.
Earlier graph-mode live tests and focused race/full ordinary tests remain
separate evidence; these functional runs are not performance measurements.

### Persistent-client idle regression checks

The initial 40-arm external-CLI diagnostic had 263–328 ms of endpoint timing
uncertainty per ten-second window. Its midpoints do not establish small
regressions or parity. The existing C++ live benchmark now optionally brackets
its **existing persistent Metrics calls** with `--counter-window`, adding no
RPC or per-packet clock, and records raw packet deltas, both elapsed bounds,
the old denominator and idle process/worker CPU deltas.

The precision-corrected experiment uses one identical new C++ client and
libraries for both frozen native revisions, fresh daemons, four adjacent ABBA
pairs per retained shape, and ten-second idle windows. Forty native comparison
arms plus eight plain/off-on observer-reference arms all exit cleanly. Total
RPC endpoint bounds are about 1.1–2.2 ms, not hundreds of milliseconds.
The observer's median paired legacy-rate shift is -0.258%, range
-1.075% to +0.172%; no scalar correction is applied.

| Retained idle shape | Original 1-s paired delta | Persistent 10-s paired delta | Negative pairs | Existing 3% gate |
|---|---:|---:|---:|---|
| TCP/P, 1 client, later 2 ops | -3.175% | -4.112% | 4/4 | Fails |
| TCP/E, 8 clients, later 2 ops | -1.328% | -3.664% | 3/4 | Fails |
| Unix/P, 1 client, later 2 ops | -1.427% | -1.652% | 4/4 | Below threshold, sign retained |
| Unix/P, 1 client, later 8 ops | -1.619% | -0.839% | 3/4 | Below threshold |
| Unix/P, 8 clients, later 2 ops | -2.231% | -1.443% | 3/4 | Below threshold |

The two TCP regressions remain open at this point, not waived by the
control-rate gains; the matched retake below closes the E gate and keeps the P
gate open.
Packet workers use almost a full core in both arms and sampled CPU 8 frequency
is generally near the same 2.6-GHz ceiling; these observations do not attribute
instruction, cache/TLB, allocation-layout or frequency-residency effects.
Source inspection of the treatment finds control-poller retention changes, not
a packet algorithm change. Next isolate worker cycles/instructions/cache
behavior and poller 1/2/16 diagnostic ablations on the same payload/setup,
with separate plain corroboration. Do not conclude idle spinning, scheduler
steal, timing bias or a causal packet-path fix without that evidence.

### Same-binary poller diagnostic: controls do not qualify attribution

A temporary startup-only interposer changes MAX_POLLERS to 1/2/16 in the
identical frozen daemon; MIN_POLLERS remains 1. Actual daemon dynamic-binding
logs prove calls pass through the interposer to libgrpc++, with the requested
effective values. No BESS production default or host power policy changes.
The same client/library and fresh-daemon method measures 56 ten-second arms:
four adjacent ABBA pairs per comparison, including counter off/on, plain versus
pass-through shim, and pass-through versus explicit 16 (the same policy).

| Comparison, B/A | Shape | Median paired shift | Negative pairs |
|---|---|---:|---:|
| Counter on / off, same legacy denominator | TCP/P c1 | +3.958% | 0/4 |
| Pass-through shim / plain | TCP/P c1 | +0.644% | 2/4 |
| Forced 16 / pass-through 16 | TCP/P c1 | -9.073% | 2/4 |
| Max 16 / max 1 | TCP/P c1 | -2.647% | 3/4 |
| Max 16 / max 2 | TCP/P c1 | -0.753% | 3/4 |
| Max 16 / max 1 | TCP/E c8 | -0.819% | 3/4 |
| Max 16 / max 2 | TCP/E c8 | +1.061% | 1/4 |

All 719 power observations are valid, package temperature is 47–67 C and CPU 6
throttle count stays 21,098. However, **the controls fail to establish a clean
causal effect**: counter off/on shifts in all four pairs, and identical-policy
arms include two approximately 20% losses followed by two near-flat/positive
pairs. Preserve these adverse data; do not apply a scalar observer correction,
waive the earlier native regression gates, or claim poller count is/no longer
is the cause. Worker task time stays near a full core, while sampled frequency
varies; effective PMU cycles/ref-cycles and IPC isolation remain unperformed.
The user prioritizes gRPC overhead decomposition before further idle experiments.

### Idle control CPU is unchanged between the frozen retention revisions (2026-11-16)

The retained TCP/P and TCP/E idle regressions needed the worker cycles,
instructions and frequency evidence the section above names. This run compares
`f5d94731` with `529e5374` (`control: reuse RPC workers and cached SDK
resources`, #149), the revision the source inspection named as the
control-poller retention treatment. The two trees differ in `core/api_server.cc`,
`core/control/api_v2.{cc,h}`, the Go/C++/Python SDK clients, `docs/limits.md`
and live test helpers. **Every packet-path source file is identical**, and both
builds use the same meson options (`release`, `x86-64-v3`, no LTO).

Method: one fresh daemon per arm from each frozen tree, one identical current
C++ client and SDK library for both, 32,768 sessions pre-established, rate 0
(no transactions during the window), ten-second steady-idle windows, and the
palindrome before/after/after/before repeated four times per cell and mode.
The PMU arm brackets the single worker TID with `perf stat --all-user
cycles,ref-cycles,instructions,cache-misses`; the plain arm omits both PMU and
clock overlay. All 32 arms have AC on and turbo off, package temperature
52–57 C, CPU 6 throttle count 38, load average at most 1.19. Endpoint window
bounds differ by at most 1.4 ms.

| TCP shape | Control CPU ms/s, before → after | Idle packet rate, paired median | Negative pairs | Cycles/packet | Instructions/packet | IPC | Cycles/ref-cycle |
|---|---|---:|---:|---:|---:|---:|---:|
| P, 1 caller (plain) | 10.0 → 10.2 | 23.925 → 22.900 (-3.66%) | 4/4 | - | - | - | - |
| P, 1 caller (PMU) | 10.2 → 10.2 | 23.980 → 23.495 (-2.11%) | 3/4 | 107.79 → 109.89 (+1.95%) | 278.68 → 278.79 (+0.04%) | 2.585 → 2.537 (-1.89%) | 0.8643 → 0.8634 |
| E, 8 callers (plain) | 15.0 → 15.0 | 23.295 → 22.940 (-1.95%) | 3/4 | - | - | - | - |
| E, 8 callers (PMU) | 15.1 → 15.0 | 22.605 → 22.805 (+0.89%) | 1/4 | 114.16 → 113.13 (-0.90%) | 278.71 → 278.77 (+0.02%) | 2.442 → 2.464 (+0.90%) | 0.8640 → 0.8638 |

What this establishes, and what it does not:

- **No idle control CPU cost.** The control threads consume 10.0–10.2 ms CPU/s
  in both revisions of the P shape and 15.0 in both of the E shape, profiled
  and plain. The reuse of RPC workers and cached SDK resources adds no idle
  CPU, so control-side spinning or retained pollers are excluded as the
  mechanism.
- **Worker task time cannot separate the arms.** The packet worker uses
  997–998 ms of every second in all 32 arms: the poll loop keeps a core by
  design, in both revisions.
- **The retained TCP/P regression reproduces; the TCP/E one does not.** The
  P-shape plain delta (-3.66%, 4/4 negative) matches the retained -4.112%
  (4/4) and stays over the 3% gate. Its PMU arm (-2.11%, 3/4) is under the
  gate. The E shape gives -1.95% (3/4) plain and +0.89% (1/4) PMU, against the
  retained -3.664%, so that gate does not reproduce.
- **Not more work, not frequency.** Instructions per packet are equal within
  0.04% in both shapes, and the cycle/ref-cycle ratio is 0.864 in all four
  arms, so neither extra instructions nor frequency residency explains the
  P-shape shift. It appears as +1.95% cycles per packet, that is IPC -1.89%,
  in an identical packet loop.
- **The miss counter does not attribute it.** `cache-misses` counts 411k–570k
  events in roughly 231M forwarded packets (0.0017–0.0024 per packet); L1/L2
  miss events were not collected.
- **Arm spread exceeds the effect.** P-shape cycles/packet spans 107.5–111.7
  before and 109.1–112.1 after. The paired design removes the drift; the arms
  themselves overlap.

Conclusion: the control-poller retention revision carries no measurable idle
control cost and no extra instructions per packet. The TCP/P c1 rate delta is a
per-instruction throughput shift in identical code. That is consistent with
binary layout, but an A/A same-binary repeat is the missing control that would
show it, so layout is not claimed. No poller policy, engine or packet change
follows. The TCP/P c1 gate stays open and non-blocking, with the E gate closed
by this retake.

### Same-binary A/A control closes the TCP/P c1 gate (2026-11-19)

The section above left one control open: the same binary in both arms. This
run repeats the TCP/P c1 cell (control CPU 6, 1 caller, worker CPU 8, client
CPUs `2,4,10`) with the release `529e5374` bessd in **both** arms
(`aa-control.py`, the `idle-isolation.py` method with one binary). Each arm
starts a fresh daemon. The client is the release `live_transaction_bench`
from `bess/develop` `e38f36d1`. The palindrome a1/a2/a2/a1 runs twice per
mode, giving 16 arms. All 3,121 power observations have AC on and turbo off;
package temperature is 52–62 C.

| Mode | Control CPU ms/s, a1 → a2 | Idle packet rate median, a1 → a2 | Paired median | Pair deltas | Cycles/packet | Instructions/packet | IPC | Cycles/ref-cycle |
|---|---|---:|---:|---|---:|---:|---:|---:|
| plain | 9.8 → 8.6 | 23.110 → 22.860 | +0.24% | +0.35, +0.13, +17.75, -6.32% | - | - | - | - |
| PMU | 9.4 → 9.3 | 22.530 → 23.040 | +2.05% | +1.31, +6.71, -0.88, +2.78% | 114.92 → 112.27 (-2.31%) | 278.16 → 278.15 (-0.01%) | 2.421 → 2.478 (+2.35%) | 0.8629 → 0.8638 |

- **The same binary shows the same shift.** With no code difference, the PMU
  arm moves by +2.05% (paired median), with cycles/packet -2.31% and IPC
  +2.35%. Instructions/packet are equal within 0.01%, and cycles/ref-cycle is
  0.863–0.864. This is the signature of the A/B result (IPC -1.89%,
  cycles/packet +1.95%), but with the opposite sign.
- **Plain pairs spread wider than the A/B effect.** One plain a1 arm ran at
  19.16 Mpps at 62 C. That gives pair deltas from -6.32% to +17.75%. The
  A/B plain effect (-3.66%, 4/4) is inside that range.
- **The variance is per daemon, not per revision.** Each arm starts a fresh
  daemon, so its heap and page placement differ. `[INFERENCE]` Physical
  placement per daemon is the likely source; this run does not isolate it.

Conclusion: an IPC shift of about 2% at constant instructions/packet occurs
between fresh daemons of one binary. The `f5d94731` → `529e5374` TCP/P c1
delta is not attributable to the revision. **The TCP/P c1 gate is closed as
within fresh-daemon variance.** No code change follows. Evidence:
`.scratch/evidence/remeasure-20261117/aa/`, `aa-table.txt`, `aa.log.power.jsonl`
and `remeasure-binaries.sha256`.

### Locality-aware cross-language API shortlist

This is source review, **not measured performance of replacement libraries**.
Keep schema/encoding, RPC semantics and transport selection separate:
protobuf does not require gRPC/HTTP/2, and zero-copy decoding does not imply
a cross-process shared-memory transport.

| Candidate | Locality-aware transport | Schema and Go/C++ fit | Qualification / limitation |
|---|---|---|---|
| Zenoh | Negotiated SHM domain, transparent normal-payload conversion beyond it | Existing protobuf bytes; query/reply plus pub/sub; Go binding uses CGo/Zenoh-C | Explicit SHM API list omits Go. Prove actual Go-to-C++ SHM and fallback. Implicit optimization is thresholded/opportunistic. |
| UCX/UCP + protobuf | Selects local SHM and network transports, including TCP | Existing protobuf schemas; C/C++ and official CGo active-message bindings | Transport library, not generated RPC. Dispatch, deadlines, admission and commit receipts remain application work. |
| Fast DDS | Same-host detection and default SHM alongside network transports | DDS IDL/generated types, not protobuf wire compatibility | Go integration and RPC/API packaging require qualification; not a drop-in control API. |
| eCAL | Automatic SHM/local and network/remote for pub/sub | Protobuf support | Documented service RPC uses TCP. Pub/sub SHM is not evidence of SHM commit RPC. |
| Cap'n Proto RPC | Standard socket-based RPC; automatic SHM remains upstream work | Typed Go/C++, asynchronous RPC and promise pipelining | Go bindings identify themselves as beta. Useful non-HTTP/2 comparison without SHM, not a turnkey adaptive SHM transport. |
| FlatBuffers + gRPC | Retains gRPC transport and HTTP/2 | Typed Go/C++, direct serialized-buffer access | Codec experiment, not an automatic local SHM/network RPC solution. |
| Flow-IPC + Cap'n Proto | Implemented local SHM-backed Cap'n Proto RPC, sessions and cleanup | C++ | Current documentation puts Go and networked sessions in future work. Useful implementation precedent, not a Go/C++ drop-in. |

Sources checked:
[Zenoh SHM](https://raw.githubusercontent.com/eclipse-zenoh/roadmap/main/rfcs/ALL/SHM.md),
[Zenoh Go](https://github.com/eclipse-zenoh/zenoh-go),
[UCX transport selection](https://openucx.readthedocs.io/en/master/faq.html),
[UCX Go active messages](https://github.com/openucx/ucx/blob/master/bindings/go/src/ucx/endpoint.go),
[Fast DDS SHM](https://fast-dds.docs.eprosima.com/en/3.x/fastdds/transport/shared_memory/shared_memory.html),
[eCAL transport layers](https://eclipse-ecal.github.io/ecal/stable/advanced/transport_layers.html),
[eCAL services](https://eclipse-ecal.github.io/ecal/stable/getting_started/services.html),
[Cap'n Proto SHM status](https://github.com/capnproto/capnproto/issues/2174),
[Go Cap'n Proto status](https://github.com/capnproto/go-capnp),
[FlatBuffers/gRPC](https://grpc.io/blog/grpc-flatbuffers/),
[Flow-IPC scope](https://flow-ipc.github.io/doc/flow-ipc/versions/main/generated/html_public/about.html).

The generic request is 177 bytes at one stage and 1,094 bytes at eight.
UDS phases below are separately timed block medians, **not additive stages**:

| Encoded-value Go path, us | One stage | Eight stages |
|---|---:|---:|
| Build only | 0.935 | 3.268 |
| Complete build + RPC | 80.678 | 103.725 |

The fixed RPC/dispatch/wakeup path is a candidate, not an assigned exclusive
cost. A large-message SHM optimization need not improve this small-message
workload. No cross-library latency winner follows from serialization benchmarks.

Before changing protocols, exercise asynchronous/pipelined gRPC dispatch:
[gRPC's own guidance](https://grpc.io/docs/guides/performance/) explicitly
discourages the synchronous C++ server API for performance-sensitive servers.
The frozen baseline uses it; the callback candidate below is not yet latency
qualified. Then compare Cap'n Proto and FlatBuffers in their intended efficient
Go/C++ modes, on the same native transactions, before considering SHM.
Keep one BESS control implementation and preserve epochs, exact replay,
individual APPLIED/REJECTED/UNKNOWN outcomes, snapshots, events, admin calls
and bounded memory. Transport send completion is not commit acknowledgement.
Actual local SHM use, forced network mode, incompatible/isolated SHM domains,
client/server restart, cancellation, backpressure and Go buffer lifetimes must
be proved before a cutover. This shortlist is not a product dependency change
or a waiver of the existing packet/N4 gates.
Automatic discovery/fallback is not required: an explicitly configured SHM
transport is acceptable when both endpoints can access the same SHM domain.
Cap'n Proto is not excluded for lacking automatic selection; its Go/C++ SHM
integration remains the qualification gap. An explicitly required SHM mode
must fail clearly if unavailable, rather than silently benchmark a socket path.

### gRPC decomposition and first cuts — 2026-11-09/10

The [gRPC qualification record](performance-grpc-cuts.json) keeps the paired
SDK results, recovered diagnostic windows, hashes and current candidate gates.
Raw evidence stays under `layered-20261108/grpc-*` in the local evidence root
named above. These are generic idle transaction floors, not PFCP capacity.

The warm eight-stage profiles used 65,536 transactions, client CPU 4 and native
control CPU 6. Plain-before / sampled / plain-after build+RPC means were
118.587 / 143.247 / 116.462 us for encoded Go and
163.056 / 188.099 / 164.270 us for message C++. The observer adds approximately
15–23% latency here: use profiles to locate work, never as acceptance timings.
C++ protobuf packing accounts for 18.78% inclusive client cycles; request-ID
`random_device` initialization accounts for 2.50% leaf cycles. Native public
ApplyTransaction accounts for 11–12% inclusive server cycles. The remainder
is **not** an exclusive RPC bucket; inclusive stacks overlap.

The two sampled arms retain their original failed wrapper verdicts. The guard
misclassified the intentionally requested sampler SIGINT (`returncode=-2`).
Client outputs contain all accepted transactions, perf output finalized, and
the retained warm-window reports parsed successfully. The derived record
annotates this recovery instead of rewriting the adverse raw verdict.

First SDK cuts: keep the C++ request-ID entropy source thread-local and add
`Transaction::UpsertEncoded` plus C++ `--stage-mode message|encoded`. Prepared
bytes are copied by the C++ SDK, not borrowed. Native schema validation,
atomic rejection, epochs, retries and individual receipts remain in force.
Three fresh-daemon ABBA pairs per comparison, with reversed stage sweeps,
accepted all 600,000 measured transactions without profiling:

| Modified stages | Request-ID cut: paired median wall reduction | Prepared bytes: paired median wall reduction |
|---|---:|---:|
| 1 | -0.78% | 0.77% |
| 2 | -0.65% | 5.74% |
| 3 | 3.09% | 5.94% |
| 4 | 2.04% | 8.64% |
| 8 | 1.01% | 10.22% |

At eight stages, the request-ID comparison's median paired-arm means are
169.779 → 166.632 us; client CPU is 102.151 → 99.709 us/transaction.
The separate packing comparison is 164.897 → 148.694 us, with client CPU
100.150 → 82.693 us/transaction. Each eight-stage wall reduction has the same
sign in all three pairs. Small-prefix wall gains are not established: the
request-ID comparison is adverse in two of three one/two-stage pairs.
Do not chain these separate comparisons or compare absolute times across boots.

The callback-server and reusable C++ completion-queue experiments built and
passed functional checks before timing:

- Experimental Native ApplyTransaction used callback dispatch. The ordinary call
  used the default reactor; reclamation BUSY retries used timers. The direct
  in-process handler shared the same attempt implementation. Epoch trailers,
  bounded BUSY retry policy, replay and events were retained.
- Experimental C++ SDK unaries reused one completion queue per caller thread,
  across methods and channels, preserving the blocking SDK contract, deadlines
  and typed error trailers. WatchEvents was unchanged; no private UPFD-only API
  was introduced.
- UDS and TCP smoke runs complete all five stage prefixes for Go and C++,
  comparing the frozen sync server, callback server and C++ queue-reuse path.
  The native transaction/retry suite passes 16 tests; four API boundary tests
  and the server shutdown test also pass.
- A separate actual-daemon C++ proof accepts 67 transactions per transport,
  including two concurrent callers. It verifies malformed-second-op atomic
  rejection, owned input lifetime, an empty/default encoded value, typed epoch
  trailers and an expired unary deadline. Both daemons shut down cleanly.

After passwordless sudo became available, turbo-off was restored and cooldown
completed. The within-boot plain campaign finished all 36 fresh-daemon arms:
three ABBA pairs per comparison, all five prefixes, one outstanding transaction,
client CPU 4 and native control CPU 6. All 1.2 million measured transaction
receipts passed; all daemons exited cleanly; power guards reported no failures.
Functional turbo-enabled smoke timings remain excluded.

| Modified stages | Callback server, encoded Go: wall reduction | Callback server, encoded C++: wall reduction | Reused C++ CQ on callback server: wall reduction |
|---|---:|---:|---:|
| 1 | -2.59% | 9.36% | -0.35% |
| 2 | 1.81% | 4.06% | -0.81% |
| 3 | 0.36% | 5.19% | 0.12% |
| 4 | -1.74% | 4.22% | 0.44% |
| 8 | -4.28% | 2.05% | 0.85% |

These are medians of three paired ABBA reductions, not ratios of independently
pooled medians. Positive means faster. Go callback latency is adverse in all
three one-stage pairs; neither callback dispatch nor queue reuse closes the
Go/UPFD gap. Queue reuse has no consistent material win in the measured case.
The original synchronous server and C++ unary transport are therefore restored,
not made configurable production alternatives. Frozen candidate source/binaries
and adverse raw results remain available. Restored defaults pass real Go/C++
UDS/TCP smoke at all five prefixes. The measured request-ID/prepared-byte SDK
cuts remain.

Bounded unary qualification then completed 24 fresh-daemon arms: TCP/UDS,
caller windows 1/2/4/8, all five prefixes, three reversed-order repetitions.
All 1.2 million warm transactions received checked individual receipts.
The Go scheduler uses disjoint strided key lanes and preserves each key's
alternating replacements; its boundary/order/cancellation tests pass under
the race detector. Encoded and message paths also pass actual-program smoke.

| Modified stages | UDS, window 1, K transactions/s | UDS, window 8 | TCP, window 1 | TCP, window 8 |
|---|---:|---:|---:|---:|
| 1 | 12.112 | 20.454 | 11.740 | 20.672 |
| 2 | 11.473 | 18.848 | 11.129 | 19.207 |
| 3 | 11.101 | 17.823 | 10.728 | 17.738 |
| 4 | 10.888 | 16.194 | 10.354 | 16.234 |
| 8 | 9.769 | 14.045 | 9.011 | 13.852 |

These are medians of three complete build+Commit blocks. At parallel windows,
wall time divided by accepted transactions is inverse throughput, not request
latency. Client CPU, all window sizes and raw blocks remain in the portable
record. The 118 host observations retain AC/turbo guards, 42–49 C package
temperature and zero core-throttle counts. No sampling ran in these arms.
Four rebuilt native service/UDS cases also pass a one-iteration functional
smoke; those smoke times are not performance results.

Saturated eight-stage/window-eight profiling uses 65,536 transactions per block,
with explicit warm `CLOCK_MONOTONIC` bounds:

| Arm | Wall/accepted operation, us (inverse throughput) | Go process CPU/accepted operation, us |
|---|---:|---:|
| Plain before | 72.864 | 30.250 |
| Sampled | 87.133 | 32.381 |
| Plain after | 72.775 | 31.211 |

The observer adds 19.66% wall/op relative to the mean plain controls. Treat
the 99 Hz profiles as diagnostic: only 216 Go and 565 native warm samples,
zero lost samples. Inclusive Go ancestry includes gRPC Invoke (46.46%) and
background GC marking (19.03%); native ancestry includes EventEngine work
stealing (36.56%), ExecCtx flush (34.33%) and public ApplyTransaction (18.50%).
These overlap; never sum them or call the complement exclusive RPC cost.
Several native libc frames remain unresolved. Named native leaf samples include
malloc, adapter/engine work, Abseil locking, hashing and typed key decoding.
This profiler campaign has boundary AC/turbo checks, not the continuous host
trace used by the plain throughput campaign.

Persistent public gRPC transaction leases are now implemented, opt-in in both
SDKs; ordinary Dial remains unary. Each lease has one outstanding attempt;
parallel callers use separate persistent streams, not multiple requests queued
on one stream. The protobuf transaction body and native admission, epoch, replay,
rollback and event paths are unchanged. Correlated per-attempt replies preserve
full transaction records or typed status/details. The ordinary complete
management/action/snapshot/reporting API remains available.

The matched plain comparison completed **72 fresh-daemon arms and 3,000,000
checked warm transaction receipts** across TCP/UDS, Go windows 1/8 and C++
window 1. Each cell has three unary/stream/stream/unary pairs, reversed prefix
sweeps and identical binaries/payloads within its campaign. All eight tables and
8,192 entries remain resident. Separate physical P-cores: client 4, native 6;
affinity, not exclusive cpusets. AC connected, turbo off, throttle counters zero;
continuous read-only host trace. No profiler or per-call clocks.

Median paired wall/op reduction; every cell improved in all three pairs:

| Stages | Go W1 UDS | Go W1 TCP | Go W8 UDS | Go W8 TCP | C++ W1 UDS | C++ W1 TCP |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 35.99% | 31.80% | 43.85% | 41.10% | 24.92% | 30.99% |
| 2 | 33.98% | 30.23% | 43.99% | 39.33% | 22.01% | 27.82% |
| 3 | 33.39% | 31.10% | 40.58% | 38.39% | 21.65% | 32.40% |
| 4 | 31.95% | 29.87% | 39.75% | 39.18% | 22.88% | 29.24% |
| 8 | 25.80% | 25.01% | 30.64% | 28.13% | 30.59% | 27.49% |

At Go W8 UDS, stream wall/op is 28.385 us at one stage and 51.109 us at eight
(about 35.2K/19.6K accepted transactions/s). These are inverse-throughput
figures, not acknowledgement latencies or PFCP session rates. Corresponding
client CPU/op is 11.666/19.497 us versus unary 20.994/30.137 us. Do not chain
these pairs with earlier campaigns or infer that TCP/UDS differences are causal.

Native-backed Go tests over both transports prove that a lost real APPLIED
acknowledgement resolves through the native replay record and table, and closing
the stream client preserves its borrowed connection. C++ native-state proof
checks 67 individual applied receipts per transport, explicit same-ID replay,
atomic rejection of malformed second operations, encoded input ownership,
empty defaults, two concurrent callers, typed epoch refusal and expired
attempts. A separate ASAN/UBSAN-instrumented C++ driver exercises an unresponsive
network peer, active/waiting/expired deadlines and completion-queue drain.
The Go cancellation regression initially failed: lease cancellation changed an
active caller's DeadlineExceeded into Canceled. The SDK now preserves the caller
context cause; the SDK/bench race suites and actual native tests pass.

Budgets start when the native service reads the frame; client cancellation
retires only its leased stream. Neither implies rollback. EOF, missing/mismatched
acknowledgement or transport loss remains UNKNOWN, with unchanged GetTransaction
resolution and exact request-ID/payload retry rules. Pool size and existing
message limits bound outstanding wire payloads; this is not a decoded-memory
reservation. Raw evidence: `grpc-persistent-{uds,tcp}-abba-20261110`,
`grpc-stream-live-recovery-20261110`, `grpc-stream-cpp-native-20261110-r2`,
and `grpc-stream-cpp-deadline-20261110`. The retained initial C++ proof failure
was a harness mistake: reusing a completed Transaction returns its cached
result; wire replay requires a second transaction with the original request ID.
TCP uses the Go binary with the error-only deadline-cause fix; UDS retains its
original frozen binary. No shared memory or alternate codec was introduced.

The opt-in acknowledgement observer then completed all five prefixes over
TCP/UDS at windows 1/8: 12 fresh-daemon plain/observed/plain arms, each with
5,000 transactions per block. All receipts and observer sample counts pass.
Representative combined-phase **SDK Commit** latency, not inverse throughput:

| Transport | Window | Stages | p50, us | p99, us |
|---|---:|---:|---:|---:|
| UDS | 1 | 1 | 74.704 | 242.745 |
| UDS | 1 | 8 | 90.647 | 284.968 |
| UDS | 8 | 1 | 351.098 | 899.534 |
| UDS | 8 | 8 | 533.649 | 1119.079 |
| TCP | 1 | 1 | 77.177 | 256.476 |
| TCP | 1 | 8 | 99.595 | 342.742 |
| TCP | 8 | 1 | 349.961 | 1354.381 |
| TCP | 8 | 8 | 540.117 | 1055.353 |

Per-call clocks are absent in the surrounding plain arms. Observed wall/op
deviations span -11.22% to +3.59% across the 20 cells: one bracket per cell
does not isolate clock cost from run/phase variability, and negative values
are not a clock-induced speedup. Keep these p99s diagnostic. They include
SDK retries and individual receipt validation, exclude combined-phase build,
and do not measure an offered-arrival N4 queue. The larger window improves
throughput while increasing individual request latency.

#### Follow-up cuts and acceptance gates — 2026-11-11

Bounded-load stream profiles also have plain-before/plain-after controls.
C++ W1 observer wall/op increases 19.98%; Go W8 increases 21.87%. Warm samples
are small (C++ client/native 397/427, Go 159/392; lost zero), with unresolved
libc/native frames. Diagnostic C++ ancestry includes EventEngine work stealing
31.95%, CQ wait 9.06%, operation destruction 8.49%; mutex lock is 12.47% leaf.
Go background marking is 21.50% inclusive. These overlap and are not exclusive
costs or proof that W8 saturates either CPU. Raw:
`grpc-persistent-profile-20261110`.

The measured native key decoder now writes directly into the owned dense key
(maximum 64 bytes), removing intermediate field vectors, protobuf field copies
and packed-buffer copying. No thread-local cache or retained scratch. Native
module/control tests pass, including input ownership, integer truncation/byte
order, unset fields and atomic rejection of short/long binary fields.
Three old/new/new/old plain pairs cover every 1/2/3/4/8 prefix:

| Eight-stage boundary | Before, us | After, us | Median paired reduction |
|---|---:|---:|---:|
| Typed owned control (unchanged path) | 2.043 | 2.037 | 0.29% |
| Framework adapter | 11.603 | 10.862 | 6.39% |
| Public transaction service | 12.982 | 12.032 | 7.32% |
| Protobuf encode/decode | 16.428 | 15.806 | 3.88% |

All paired signs improve, but small-prefix typed controls also move 1.86–3.47%;
do not attribute all cross-binary change to decoding. Eight-stage service and
protobuf floors still exceed the 10 us/core budget for 100K transactions/s,
before N4 or separate-process RPC. Raw: `native-direct-keypack-abba-20261111`.

Further C++ SDK candidates are **not accepted**. Transient operation borrowing
plus receipt moves improves eight-stage TCP streams 7.03%, but worsens UDS
5.71% (3/3 adverse pairs). Direct-owned requests plus overlapped CQ and receipt
moves again improve TCP 5.93%, but worsen UDS 8.42% (3/3 adverse).
An isolated receipt-copy/move comparison (24 arms, 480K checked receipts)
does not explain it: copy effect is +0.93% UDS, +0.024% TCP, mixed signs.
Restore the original transaction representation and serial write/read strategy,
not a protocol- or stage-specific workaround. Keep bounded CQ draining and
borrowed-envelope lifetimes correct. Candidate client/library ABIs were matched;
do not load a layout-changing candidate library into an older C++ client.
Raw: `grpc-cpp-{owned,direct-overlap}-abba-20261111`,
`grpc-cpp-receipt-isolate-20261111`. Do not chain independent percentages.

The actual native daemon also passes 64 idle transaction streams over TCP/UDS:
ordinary capability RPCs still progress, Admin.Shutdown closes all 64 while
the caller context remains live, and native exit is zero. This is lifecycle/
administrative progress proof, not a loaded transaction rate. Raw:
`grpc-idle-stream-admin-shutdown-20261111`.

The plain stream caller ladder then completes all five prefixes at windows
1/2/4/8/16/32/64, three repeats over TCP/UDS: 42 fresh daemons and 2,100,000
checked warm receipts, reversed transport/window/prefix orders, valid AC/turbo
guards. Representative combined-phase median accepted transactions/s:

| Callers/leases | UDS, 1 stage | UDS, 8 stages | TCP, 1 stage | TCP, 8 stages |
|---|---:|---:|---:|---:|
| 1 | 18,550 | 13,368 | 17,066 | 12,608 |
| 2 | 24,898 | 15,761 | 22,683 | 15,530 |
| 4 | 30,579 | 19,208 | 30,428 | 18,187 |
| 8 | 36,312 | 21,142 | 35,104 | 19,861 |
| 16 | 38,955 | 21,536 | 37,811 | 20,440 |
| 32 | 41,054 | 21,474 | 39,604 | 20,675 |
| 64 | 40,172 | 21,656 | 41,585 | 21,263 |

Eight-stage UDS has little useful throughput gain beyond eight callers; the
single-stage boundary benefits more. A larger window is not a latency win;
measure its acknowledgement/queue cost separately. These are distinct native
table transactions, not N4 session transactions. Raw:
`grpc-stream-window-sweep-20261111`.

Go gRPC buffer tuning is now measured: 144 fresh-daemon ABBA arms, 7,200,000
checked warm receipts, three repeats for TCP/UDS x W1/W8 x write0/read0/both0.
No profiler or per-call clocks. Default buffering is retained. Eight-stage
median paired wall/op reduction (negative means slower):

| Transport/window | Write buffer off | Read buffer off | Both off |
|---|---:|---:|---:|
| UDS W1 | -4.32% | -2.83% | -9.56% |
| UDS W8 | -5.83% | +2.05% | -5.78% |
| TCP W1 | -20.91% | -4.99% | -26.52% |
| TCP W8 | -9.73% | -0.97% | -10.26% |

The isolated UDS W8/read0 eight-stage gain does not justify a default: its other
prefixes regress. Across all 60 cells, 59 median effects are adverse; both-off
reaches 36.95% slowdown. No application/SDK special case or new buffer setting
was added. Raw: `grpc-go-buffers-abba-20261111`.

The bounded native request-arena candidate completed 96 ABBA arms and
4,200,000 checked warm receipts, with the same memory caps and passing
epoch/replay/error/lifetime/large-seed/64-idle-shutdown proof. It is **not
accepted**: eight-stage Go W8 improves 7.82% UDS/9.08% TCP, but unchanged
TCP unary controls regress 3.26–7.05%, and several C++ TCP cells regress.
Those controls do not qualify a portable causal gain. Restore ordinary heap
frames; retain the candidate and adverse results rather than applying an
observer correction or a stage-specific workaround. Raw:
`grpc-native-frame-arena-abba-20261111`.

Independent code review then found and fixed three correctness defects:

- Initial Go stream creation used only the client-wide context until after
  NewStream returned. A context-blocked real dialer reproduced cancellation
  hanging for the five-second watchdog. Register attempt cancellation before
  creation and preserve its cause; the race regression now passes.
- A matching frame ID did not validate its nested record. Faults on actual
  native APPLIED replies reproduced an ordinary missing-record error and
  cached success for a foreign request ID. Both SDKs now classify those as
  UNKNOWN, retire the lease and resolve the original request ID.
- A locally oversized ACK was misclassified as native refusal. A real native
  60-byte ACK with a 16-byte stream receive limit reproduced InvalidRequestError
  after APPLIED. Untyped RESOURCE_EXHAUSTED now remains ambiguous in both
  shared SDK classifiers; a valid typed transient-status refusal stays known.

Full Go SDK/bench race tests and C++ SDK/protocol-model tests pass. Native
TCP/UDS fault tests resolve dropped, missing-record, foreign-record and oversized
ACKs through the real record and table; borrowed-channel Close remains correct.
C++ actual-network malformed-record tests also pass. Raw before/after:
`grpc-stream-{record-guard-before,recv-limit-before,review-fixed}-20261111`.
The specialist review requests stalled; independent working agents performed
the scoped audits. No review/merge or CodeQL approval is implied by these tests.

Pipelining alone does not remove the per-frame cost. A throwaway probe with K
frames in flight on one real UDS stream stops at 26.6 us (1 stage) and 48.6 us
(8 stages) per transaction at K=16, from 54.1/75.6 us at K=1 (median of 3; TCP
30.9/48.7 us). The native service is 3.6/13.0 us, so about 23-35 us per frame
is gRPC per-message cost. BESS PR #151 commit 5 therefore lets one frame carry
1..64 **independent** transactions, each applied atomically on its own with
its own result in order; a refusal does not stop later transactions, and a
refused frame applies nothing. No independent session transactions merge into
one atomic transaction. The Go client sends whatever commits are already
queued behind a busy stream, without a timer; a lone caller sends at once.

Matched ABBA plain runs, parent versus commit 5 (each arm its own bessd and
bessbench, 4,096 commits per stage count, client CPU 4 GOMAXPROCS=1, native
CPU 6, AC, turbo off, valid power), median commit wall per transaction:

| Callers/streams | UDS 1 stage | UDS 8 stages | TCP 1 stage | TCP 8 stages | Pairs better |
|---|---|---|---|---|---|
| 32/8 | 31.4 -> 19.3 | 52.3 -> 41.7 | 39.1 -> 21.4 | 56.5 -> 44.0 | 3/3 each |
| 64/8 | 31.7 -> 17.9 | 53.5 -> 40.4 | 33.2 -> 17.5 | 53.4 -> 42.2 | 3/3 each |
| 64/2 | 44.2 -> 17.9 | 65.6 -> 38.9 | 55.3 -> 16.9 | 70.4 -> 38.9 | 3/3 each |

Client CPU falls too (UDS 64/2: 19.2 -> 8.3 and 26.8 -> 14.7 us). At 1/1 and 8/8
nothing combines: 15/32 pairs better, no consistent wall effect, client CPU
+0-6%. A first per-stream worker-goroutine version cost a lone caller 2-24% and
was replaced before commit. The 8-stage floor stays near 27 us even at 64 per
frame, about 1.7x the in-process protobuf service; that server-side remainder
is the next gRPC target. Raw: `.scratch/evidence/pipe-probe-20261111/`
(`{uds,tcp}-r*`, `batch-smoke-uds`, `ab-combining2-{low,high}-callers-plain`).

UPFD functional smoke on commit 5 (unary versus 32 stream leases, all seven
modes, offered 1K cycles/s): UDS completes every offered cycle in both arms.
TCP needed four runs; three stopped on a single `PacerSkip` (driver shortfall at
the offer deadline, Sent = Completed, no timeout/refusal/error), once in the
unary arm and twice in the stream arm, and the fourth completed every offered
cycle in both arms. Raw: `.scratch/evidence/upfd-grpc-20261111/{uds,tcp}-smoke-c5`
and `tcp-smoke-c5-pacerskip-r{1,2,3}`.

#### Cap'n Proto and FlatBuffers on the same native transactions — 2026-11-11

A benchmark-only C++ server (not in BESS) builds the same eight-table stage
fixture and answers each RPC system through the same
`ControlV2Service::ApplyTransaction`: gRPC + protobuf (the real service and
commit-5 `TransactionChannel`), gRPC + FlatBuffers (bidi stream of batched
frames: only the codec differs), and Cap'n Proto RPC v1.5.0 (one call per
batch, D calls outstanding on one connection, its intended mode). Every arm
fills a reused protobuf request from its own message and returns the same
receipt content (request ID, outcome, generation, replayed, epoch, visibility,
per-op status, per-op error when set). One Go client (go-capnp v3.1.0-alpha.2,
flatbuffers v25.12.19, raw generated stubs) sends B transactions per frame/call
with D outstanding and checks every receipt. UDS; client CPU 4 GOMAXPROCS=1;
server CPU 6; AC, turbo off, valid power; fresh server per system run, rotated
order, 3 repeats. Server CPU is the server scope's cgroup usage around each
single-cell client run. Median us per transaction, wall (client CPU / server CPU):

| Stages | B/D | gRPC + protobuf | gRPC + FlatBuffers | Cap'n Proto | Native Service |
|---|---|---|---|---|---|
| 1 | 1/1 | 57.0 (24.5 / 55.0) | 53.8 (21.9 / 51.9) | 39.2 (27.9 / 20.2) | 3.6 |
| 1 | 1/4 | 33.0 (17.9 / 32.0) | 31.2 (16.9 / 30.3) | 23.9 (19.6 / 12.5) | |
| 1 | 16/4 | 11.0 (4.5 / 10.6) | 8.1 (2.7 / 8.3) | 7.9 (3.4 / 6.4) | |
| 1 | 64/4 | 8.1 (3.0 / 7.8) | 5.5 (1.6 / 6.0) | 6.3 (2.4 / 5.4) | |
| 8 | 1/1 | 79.3 (33.5 / 74.2) | 63.1 (25.6 / 60.5) | 52.3 (31.8 / 29.4) | 13.0 |
| 8 | 1/4 | 56.7 (27.3 / 54.6) | 44.9 (21.6 / 44.0) | 36.6 (23.6 / 22.4) | |
| 8 | 16/4 | 27.6 (10.5 / 26.2) | 16.8 (5.0 / 17.1) | 18.2 (7.2 / 14.6) | |
| 8 | 64/4 | 25.4 (9.0 / 24.1) | 14.7 (3.9 / 14.8) | 16.6 (5.5 / 13.9) | |

Findings:

- One transaction per message: the gRPC server spends about 50 us of CPU per
  message whatever the codec; Cap'n Proto's transport costs 20-29 us, so its
  wall is 28-35% lower, at slightly higher client CPU.
- Batched: transport cost amortizes and the codec dominates. On the same gRPC
  transport FlatBuffers is 26-42% faster than protobuf; server CPU at 8 stages
  is 14.8 versus 24.1 us. The ~10 us/transaction difference is the remote
  protobuf request/response codec (two `Any` per op, per-message allocation),
  much more than the in-process round trip suggested (16.4 - 13.0 us).
- Batched FlatBuffers/Cap'n Proto server CPU is 1.1-1.7x the native service.
  Neither alternative is a drop-in: Cap'n Proto Go is alpha, and both would
  need the full control surface (discovery, events, snapshots, admin), SDK
  recovery and a second schema.

Allocation counts, rerun on AC with the same binaries, cooldown and power
checks (the first pass ran on battery; counts agree within 1.1 per
transaction). Go client allocations per transaction from `runtime.MemStats`
(harness transaction building, identical for all arms, included; median of 3);
server libc `malloc` calls per transaction from a temporary uprobe over each
whole client invocation:

| Cell | Client allocs: protobuf / FlatBuffers / Cap'n Proto | Server mallocs: protobuf / FlatBuffers / Cap'n Proto |
|---|---|---|
| 1 stage, B1/D1 | 42.4 / 34.0 / 48.0 | 57.7 / 45.7 / 67.1 |
| 1 stage, B64/D4 | 19.7 / 8.3 / 8.7 | 37.5 / 23.4 / 22.4 |
| 8 stages, B1/D1 | 78.5 / 39.1 / 55.0 | 176.6 / 91.1 / 114.0 |
| 8 stages, B64/D4 | 57.7 / 15.3 / 15.8 | 156.8 / 69.5 / 68.5 |

The AC timing rerun (`three-way-uds-alloc-plain`) keeps every ordering of the
table above; some batched gRPC cells read 10-20% higher (1 stage B16/D1 16.5
versus 13.5 us), so treat that much as run-to-run spread.

About 69 server mallocs per 8-op transaction are the shared native path (both
alternative handlers add almost nothing). The protobuf transport adds about 88
more: the batched request parses into heap messages (op, two `Any`, strings per
op).

Arena parse of each `TransactionChannel` frame (BESS commit "Parse each
transaction channel frame into an arena"): server mallocs 156.8 -> 87.7 per
8-op batched transaction (176.6 -> 112.5 unbatched). Real bessd + bessbench
persistent streams, matched ABBA versus `afa7963c`, two campaigns of 3 pairs:
8 stages 43/48 pairs better, median -2% to -13% in 15 of 16 run-cells (UDS
64/8: 41.0 -> 35.7 us; TCP 64/8: 40.5 -> 36.4 us); 1 stage 28/48 pairs, no
consistent effect. The earlier rejected arena trial used one-transaction frames.
Raw: `pipe-probe-20261111/ab-arena-vs-heap-plain{,-r2}`,
`rpcalt-20261111/server-malloc-counts-ac`.

Go client allocations (BESS commit "Cut Go SDK allocations on the transaction
stream path"): an alloc profile of the SDK path (8 stages, 64 callers on 8
streams) showed ~37 allocations per transaction in acknowledgement decoding
(a fresh message per result, response, record and op result) and ~25 in op
building (one `packedOp` per op plus list growth); the per-attempt deadline
and per-member cancellation hooks (~20) are contract semantics and stay. Op
blocks plus a stream codec that keeps the protobuf wire format but decodes
all-records acknowledgements in a few allocations per frame (falling back to
`proto.Unmarshal` for anything else): 102.4 -> 56.8 allocations per
transaction, bytes +2.9%. Same arena bessd in both arms, two campaigns of 3
ABBA pairs: client CPU 81/96 pairs better (-2% to -12% at 8 stages); wall
66/96, mostly 0% to -7%. The decoder alone against the op blocks alone:
client CPU 38/48. Raw: `pipe-probe-20261111/ab-gocodec-plain{,-r2}`,
`ab-gocodec-decoder-only-plain`, `go-client-allocs-20261112`.

gRPC transport knobs, screened against the current guidance (grpc.io
performance guide: callback/async server over sync, raw `ByteBuffer` when
serialization dominates; grpc-go v1.83.2: shared write buffer already
default, read/write buffers measured adverse earlier). Same rpcalt server
binary, env-set channel args; UDS; 3 ABBA pairs. Wall change versus defaults:

| Arm | Unbatched cells (B1) | Batched cells (B64) |
|---|---|---|
| Go client static 1 MiB windows (BDP off) | -5% to -8%, 3/3 in 4 of 4 | -0% to -4% |
| Server `minimal_stack=1`, `bdp_probe=0`, `enable_channelz=0` | -2% to -6% | -3% to +2% |
| Both | -3% to -15% | -5% to +1% |

Isolated on top of client static windows: server `bdp_probe=0` alone has no
effect; adding `enable_channelz=0` is noise (+7% to +13% in 8-stage batched
cells); the server gain is `minimal_stack`, -5% to -8% unbatched at D4, mixed
batched. `minimal_stack` turns optional filters off and may drop the
message-size limit BESS relies on, so none is adopted: each is under 8% and
only for unbatched traffic, which frames already remove. Raw:
`rpcalt-20261111/grpc-knobs-plain`, `grpc-knobs-isolate-plain`.

The next gRPC lever after the arena is the remaining protobuf codec cost
(an encoded-op form without `Any`; FlatBuffers on the same transport is the
floor: 69.5 server mallocs and 14.8 us at 8 stages batched). Raw:
`.scratch/evidence/rpcalt-20261111/three-way-uds-servercpu-plain` (and the
earlier client-CPU-only `three-way-uds-plain`, consistent);
`sources.sha256` lists the schema, server, client and build-script hashes.

Offered-arrival queue tails and cancellation under load are recorded in the
2026-12-26 entry below. The 2026-12-25 entries record the current
plain-controlled gRPC profiles, bounded windows 1/2/4/8 plain and bracketed
acknowledgement tails, and the UPFD unary/stream ABBA with loaded packets,
reporting and reconciliation; the 2026-12-26 control-lock trace entry records
control-lock contention under far-10000 load. Native idle regression gates are
closed above. No loss-free 1K/10K/100K N4 rating or universal asynchronous-gRPC
win follows.

### Next changes, in order

Native idle regression gates are closed: the same-binary A/A control closed
TCP/P c1 (2026-11-19, above) and the matched retake closed the E gate. Keep the
original short windows and adverse long windows as historical evidence; do not
reopen them as pending work.

1. The reviewed gRPC build's matched unary/stream UPFD ABBA and bracketed
   acknowledgement tails are recorded in the 2026-12-25 entry below; persistent
   streams stay UPFD's constructor and unary is not adopted. The TCP/UDS
   W1/2/4/8/16/32/64 sweep and buffer trials above are complete; default buffers
   stay. Offered-arrival queue tails and cancellation under load are recorded
   in the 2026-12-26 entry below. Bounded windows 1/2/4/8 plain and bracketed
   tails are recorded in the 2026-12-25 entries below, and control-lock
   contention under far-10000 load in the 2026-12-26 control-lock trace entry.
   The current profile
   exposed per-transaction C++ request-ID construction/formatting; BESS #221
   (merged 5628b904) removed it, with evidence in the 2026-12-25 request-ID
   entry below.
   Callback/CQ, C++ ownership/overlap and native arena candidates are not defaults.
2. Resume N4 receive/shard/compile/native-wait and failed-reconciliation work.
   Preserve bounded memory, per-session ordering and heartbeat/report-answer
   progress; expanding a socket/queue alone is not a fix. The tested N4 Close
   fix releases enqueue/drain/report waiters on shutdown; it is not an overload
   fix or a capacity measurement.
3. Compact Go transient/retained representation in `compile.go`,
   `sessionmajor.go` and `internal/bess/client.go`; assign current allocation,
   scan and GC CPU per accepted operation using separately corroborated profiles.
   Do not optimize the already-fixed warm resource-cache clone again.
4. Cut measured native codec/materialization work in
   `core/framework/resource_codec.h` and
   `core/control/dataplane_transactions.cc` with bounded scratch/ownership.
   Preserve admitted receipts, exact replay, epochs, rollback, reference ordering
   and allocation-free publication; the typed-only floor omits some of them.
5. Rerun N4 with packets/reports and strict reconciliation at 1K/10K/100K offers;
   publish the updated blocker ledger. RPC microbenchmarks do not replace these
   equipment-level gates.
6. Cap'n Proto and FlatBuffers have a first comparison recorded on 2026-11-11
   (above). Adoption stays deferred until the gRPC acceptance gates are exhausted
   and both carry the complete native transaction semantics; shared memory and a
   language rewrite remain deferred.




## Improvement loop

For every performance change:

1. Pick one observed cost and state the expected affected bucket. Separate a
   transport change from compiler/model changes so attribution remains useful.
2. Pin UPF/BESS revisions and dirty patches, binary hashes, build options,
   hardware/topology, affinity, layout, capacity, session template, active
   fraction, traffic mix, URR interval, checkpoint policy and memory limits.
3. Establish a loss-free accepted-rate point, with latency, as well as the
   saturation curve. Report scheduled, sent, accepted, refused, timed-out and
   completed counts separately. A replace cycle is two PFCP operations.
4. Pair baseline/candidate runs in ABBA order on the same isolated resources.
   No concurrent build or analysis. Repeat enough to expose run-to-run spread;
   a single short smoke is not a performance acceptance result.
5. Measure unprofiled goodput and p50/p99 first; profile a separate matching
   window. Capture both processes, per-role CPU, alloc bytes/objects, post-GC
   live/scan heap, cgroup peaks/events, queue pressure, retries, retire backlog
   and lost samples. Add stage elapsed timing when deciding a latency claim.
6. Exercise real packets with meters/counters and concurrent updates. Reconcile
   installed state between cells. Preserve refusal, shutdown, accounting and
   uncertain-completion correctness; a faster wrong result fails.
7. Append an outcome here: date, hypothesis, exact change, baseline/candidate
   evidence, distributions, correctness result, decision and remaining bottleneck.
   Keep inconclusive and negative results. Do not repin an old baseline as if
   it measured the new implementation.

### Candidate status at this cutover

| Work | Status | Remaining gate |
|---|---|---|
| Skip unchanged graph/appliance publications | Implemented; known-baseline checks retain full replacement semantics | Preserve rollback, enforcement and unknown-outcome coverage |
| Reuse RPC workers and avoid SDK catalog copies | Implemented; matched TCP/Unix release results recorded above | Keep complete control/admin/event behavior |
| Compact retained model and changed-field staging | Duplicate identity state reduced; whole snapshots and pointer-rich retained state remain | Lower allocation and scanning without losing supported N4 state |
| Native allocator maintenance | Expensive free-list traversal measured; reclamation policy unchanged | Preserve admitted and unadmitted memory bounds |
| Unix gRPC | Supported; not a universal end-to-end winner | Select on matched complete-workload evidence |
| Shared-memory RPC | Deferred | Demonstrate a remaining IPC bottleneck after the steps below |

### Next optimization design

**Design only, not an implemented store, allocator policy or N4 frontend.**
Keep the separate Go N4 process and complete gRPC API as the current contract.
Implement one measured change per branch; do not combine a representation
change and a transport change into one speedup claim.

#### 0. Establish the post-merge, corrected-driver reference

Pin merged BESS/native SDK revisions and rebuild both products with the recorded
release options. The corrected producer, its deadline/uncertainty counters and
its binary hash become the new reference; NT5/NT6 are historical observations,
not timings of that producer.

- Exercise all seven churn types at the 1K/10K/100K targets, one million
  resident sessions, the declared rule mix and explicit active/reporting load.
  Keep finite establishment/deletion bursts separate from steady-state churn.
- Establish a loss-free accepted-rate curve as well as overload points. Ramp
  offered rate, bracket the first failure, then refine the bracket. A capacity
  point requires the producer to achieve its offer without producer/window/
  busy/uncertain skips, timeouts or unexpected refusals. A skipped offer is
  producer/state-limited evidence, not UPF capacity.
- Report latency tiers rather than inventing an equipment SLA: successful
  response/cycle p50/p99, the failed fraction and timeout censoring separately.
  Expected packet drops from QER/URR policy are not forwarding failures.
- Use separate physical UPFD-control, BESS-control and packet cores. Treat
  Go parallelism and GC policy as explicit independent variables, not assumed
  wins. Keep laptop power/thermal helpers outside the repository.
- Use ABBA plain-product pairs; profile separate matching runs with plain
  corroboration before and after. No concurrent build or heavy analysis.
  Preserve actual offers, CPU numerators, socket drops, memory events,
  reconciliation, reporting and restart evidence.

**Exit:** repeatable accepted-rate/latency distributions for every mode, a
producer that is not the limiting stage at those points, and no unexplained
population or accounting divergence. Keep failed/inconclusive cells.

#### 1. Stage changed configuration, not whole-session snapshots

Primary files: `internal/session/session.go`, `compile.go`, `idmap.go` and
`report.go`. Replace whole-record cloning with a per-change before-image of
touched normalized configuration and an immutable candidate publication.
This is not safe as a shallow-copy substitution: resolving one FAR/QER/URR
can change derived PDR fields.

The private write contract must carry session identity, expected local
model/write-history version, touched rule IDs, before-images and retained
references. Build derived values in candidate scratch, not by mutating the
committed baseline. Preserve the current full native entry replacement when
forwarding changes, and zero native transactions for a proven model-only change.

One session writer owns configuration publication. A known refusal releases the
candidate and restores only its uncommitted configuration; accepted usage,
queued/confirmed reports and acknowledgement progress must not roll back.
An unknown outcome retains/quarantines its candidate and references until
resolved and invalidates incremental lowering. A late completion cannot
publish over a newer write.

**Exit:** existing graph/appliance enforcement, handover, overlap, refusal,
reporting and restart cases pass; add deterministic report-ack-during-refused-
write and delayed-completion cases where the new ownership boundary requires
them. Measure allocation per accepted operation, including failed work in the
separate numerator. A provisional full-path quota-update target is at most
2 KiB allocated per accepted operation for this fixture, not merely a
64-byte logical delta. Accept measured improvement beyond paired-run spread,
not allocation moved into an unmeasured pool.

#### 2. Move canonical session state to pointer-free segmented storage

Keep one model/compiler shared by graph and appliance lowering. The private
storage boundary is a session/rule handle plus generation and model version,
not a retained Go IE tree or a pointer into a mutable session object.

- Use segmented pointer-free record arrays and flat handle indexes. The
  640-byte canonical core and 1–1.25 KiB/session indexed budget above are
  engineering targets for the stated fixture, not universal feature limits.
- Retain arbitrary protocol IDs, association identity and explicit presence.
  Put variable IPv6/SDF/BAR/MAR/linked-rule data in bounded side storage;
  do not omit less common supported semantics to meet the compact budget.
- Ownership indexes resolve collisions by comparing complete canonical keys.
  A fingerprint alone must never establish classifier/F-TEID ownership.
- Separate configuration versions from measurement/queued/confirmed accounting
  state. Reporting and native publication consume stable views under the
  existing synchronization contract.
- Reuse a slot or release an empty segment only after pending writes, reports
  and borrowed views release it. Generation/version checks prevent late
  callbacks from accessing a replacement session. Specify generation-wrap
  handling rather than assuming it cannot occur.
- Preserve checkpoint/restart semantics. Migrate compiler, reporting,
  ownership and checkpoint callers together; remove the obsolete object model
  rather than retaining parallel canonical copies.

**Exit:** account for core, index capacity/slack, side storage, pending versions
and runtime memory separately at one million sessions and after mass
delete/re-establish. Canonical backing must be non-scannable; report descriptor/
side-object scanning explicitly. Demonstrate the indexed fixture budget or
explain its measured excess. Paired plain runs must improve GC CPU/service cost
without lifecycle, accounting, refusal or hard-budget regressions.

**Status (perf/session-pointer-free, steps 1, 1b+3a, 3b and 2 done;
perf/session-slabs, step 4 done, see below):** the leaf records (`pdr`,
`far`, `qer`, `urr`) hold no Go pointers. Shared provisioning (PDI/FAR
extensions, QER policy, URR limits, tunnel local end, SDF filters) is a uint32
handle into a refcounted, deduplicating per-compiler table with open-addressing
index and lock-free segmented reads (`internal/session/store.go`); ≤2 QER/URR/
SDF ids live inline in the PDR, longer lists and each session's held-handle
list in a noscan byte-segment pool. A session holds one reference per distinct
handle; snapshots and stale forms take none, and handles a session stopped
naming are given back at quiescent points (`trim`, deferred while a
modification's snapshot is outstanding) and at session end (`drop`). Measured
at 20,000 counted sessions (`TestASessionHoldsAtMostItsBytes`,
`TestASessionIsFewObjectsTheCollectorBarelyScans`): live 1,511.6 → 1,403 B,
scanned 894.5 → 567 B, objects 17.03 → 14.03 per session; heap per item
1,894 → 1,747 B. Mass delete returns every table entry and blob, and
re-establishment reuses them without segment growth
(`TestDeletedSessionsGiveTheStoreBack`). Establish/Delete/ChangeLifecycle
allocs/op are unchanged (251/27/203).

**Step 1b+3a (rule identities and their owners):** each PDR's rule keys are
store blobs (one byte naming the table, then the key's masks, values and
ranges) listed by handle in the PDR (`pdr.rules`, ≤2 inline), so `pdr` holds
no pointer at all. `Compiler.rules map[string]uint64` is replaced by a noscan
open-addressing index of 16-byte slots (fingerprint, key blob handle, owner
SEID; `store.claims`) that confirms a fingerprint match by comparing the whole
key, holds its own reference to the key, and shrinks by half below 1/8 full.
ARP claims share it. The keys a session claims are listed in the tail of its
held-handle blob (`kindClaim`), not a `[]string`. Claim, refusal, give-up-in-
settle and release semantics are unchanged; the existing collision, ARP and
rollback tests pass. Measured at 20,000 counted sessions, parent → this step:
live 1,402.9 → 1,395.5 B, scanned 566.5 → 431.3 B, objects 14.03 → 11.03 per
session, heap per item 1,776 → 1,660 B; allocs/op Establish 250 → 246, Delete
26 → 26, ChangeLifecycle graph/appliance/session-major 203/203/356 →
194/194/347 (`-benchtime=2000x`, same machine, both arms).

**Step 3b (F-TEID owners):** `byFTEID map[fteidKey]fteidOwner`, whose owner
held a `*Session`, is a noscan open-addressing index of 40-byte slots (the
whole key, the context shifted left over the direction bit, the owner's local
SEID; `fteidIndex`) compared by whole key, shrinking by half below 1/8 full.
SEIDs are never reissued, so the owner needs no session lookup; the TEID and
context reference counts (`teidClaimed`, `contextOf`) are unchanged. Measured
at 20,000 counted sessions, previous step → this step: live 1,395.5 →
1,368.9 B, scanned 431.3 → 339.5 B, objects 11.03 → 11.03 per session, heap
per item 1,660 → 1,631 B; allocs/op unchanged (246/26/194/194/347).

**Step 2 (per-session work sets):** `measured`, `buffering` and the usage
tick's `pending`/`spare`/`enforce` sets were `map[uint64]struct{}` by SEID:
noscan, but 27.3 B per entry at 20,000 entries and 37.7 B at a million
(`HeapAlloc` delta of such a map, 2026-11-20), and a counted session sits in
two of them. Each session now takes a dense slot (`sessionSlots`: slot →
SEID array and a free list, slot taken on first joining a set, freed in
`releaseSession`), and the sets are bitsets over slots (`sessionSet`). The
usage tick pages its private work set and resolves slots to SEIDs a page
(`tickHold`) per lock hold; a slot released after the take selects at most one
unnecessary evaluation of its next holder, and a gone session's bits are
cleared only while the slot is still its own. This did not need step 4: the
slot is the index step 4's session slab would use. Measured at 20,000
counted sessions, previous step → this step: live 1,368.9 → 1,318.9 B,
scanned 339.5 → 339.4 B, objects 11.03 → 11.02 per session, heap per item
1,631 → 1,567 B; allocs/op unchanged (246/26/194/194/347).

**Step 4 (records into segmented slabs): design.** A record's lifetime was
the collector's, and four owners copy or hold records past the model: a
modification's snapshot (copies rollback publishes), a replaced PDR's stale
form and the removed lists (`sessionChanges`, kept until `settle`), and
`removal`, which walked `s.PDRs` without `c.mu` (the deletion and the
association end; `foldSession` takes the lock itself). A slab slot freed and
reused under any of them reads another session's record silently, where a Go
object stays alive. The design (`internal/session/slab.go`):

- *Layout.* One slab per kind (`records`: `slab[pdr]`, `slab[far]`,
  `slab[qer]`, `slab[urr]`) of 1024-record segments, each a noscan array that
  never moves, with a parallel one-byte generation array. Segments are kept
  for reuse, never given back, like the store's tables.
- *Handle.* uint32: the slot index in the low 24 bits (index 0 unused, so 0
  names nothing; 2^24−1 records of a kind per compiler, past which an
  allocation is refused with cause 75, not a panic) and the slot's
  generation in the top byte. A free zeroes the record and moves the
  generation on; a read or free through a handle whose generation no longer
  matches panics.
- *Session index.* A session lists its records in one noscan slice
  (`recIndex`): the PDRs', FARs', QERs' and URRs' (id, handle) pairs in turn,
  each run sorted, copy-on-write like the `idMap`s it replaces, moving to a
  map per kind past 16 records of one kind. `s.PDRs()` and its kin are views
  that resolve a handle to a `*pdr` borrowed for the current lock hold.
- *Owners and free points.* Every handle has one owner, which frees it. The
  model (index, `pending.removed`/`stale`, removed QERs): `merge` frees a FAR
  or URR it removes and a removed PDR a create of the same id makes live
  again (`forgetRemoval`); `settle` frees the removals and stale forms once
  the dataplane took the transaction; `releaseSession` frees everything and
  empties the index (so a late compile of a released session reads none).
  A snapshot copies every record the model names into slots of its own:
  `rollback` frees the failed model's and hands the snapshot's to the model
  (or frees them, when the session was released meanwhile); a modification
  that stands (`settle`, or an unknown outcome) frees the snapshot's.
- *Readers.* Every record read and every free holds `c.mu`, and a record
  pointer is never kept across an unlock, so no reader can hold a slot while
  it is freed. `removal` now walks the records under the lock (it costs the
  session's own records per hold, and the association end takes one hold per
  session). The generation is the check on this rule, not its mechanism: it
  catches a stale read for 255 reuses of a slot and wraps after; tests also
  run with every record read checking that the lock is held
  (`slabLockCheck`, a `TryLock` that must fail). The lock moved over three
  other unlocked reads: a modification's queried and removed URRs
  (`requestedURRs`), the PDRs it reports created, and the counts the
  deletion and the log lines read. A merge or compile of a released session
  is refused (`errSessionGone`, cause 65): a modification the association
  end overtook would otherwise add records nobody frees.
- *The `Session`.* It stays a Go object: it is what the lock-gap holders
  keep (a modification, a tick's `judge`, the association end's batch) and
  what their `c.sessions[seid] == s` checks compare, so a slab slot would make
  every such holder a reuse hazard. Step 4c puts its pointer fields first, so
  the collector scans only that prefix, and makes `byCP` map a CP SEID to
  the local SEID, a noscan map, instead of holding a second `*Session`.

**Step 4b measured (records in slabs, all users migrated).** 20,000 counted
sessions, main → this step: live 1,318.9 → 1,194.6 B, scanned 339.4 →
163.6 B, objects 11.02 → 2.03 per session, heap per item 1,567 → 1,276 B;
allocs/op Establish 246 → 241, Delete 26 → 26, ChangeLifecycle
graph/appliance/session-major 194/194/347 → 178/178/331. A refused
modification restores every record and leaves the slabs as they were
(`TestARefusedModificationRestoresItsRecords`); three rounds of
establish/modify/delete return every slot and reuse it without new segments
(`TestSessionChurnGivesBackEverySlabSlot`); a freed handle is refused before
and after its slot is reused (`TestAFreedRecordHandleIsRefused`); and
deletions racing a tick's enforcement, which frees the forms an
unknown-outcome modification left pending, never name another session's
rules (`TestARemovalNeverReadsAnotherSessionsRecord`, also under `-race`;
with `removal`'s lock taken out it panics on the lock check).

**Step 4c measured (pointer-first `Session`, noscan `byCP`).** The
`Session` (144 B) now ends its pointer prefix at byte 64 instead of 104, and
`byCP` is `map[uint64]uint64`. 20,000 counted sessions, step 4b → 4c:
scanned 163.6 → 94.1 B per session; live 1,194.6 → 1,194.8 B, objects 2.03,
heap per item 1,276 → 1,279 B and allocs/op (241/26/178/178/331) unchanged.
The ~30 B scanned beyond the `Session`'s 64 is the `sessions` map's groups
[INFERENCE: by difference].

**1M churn, paired (2026-11-20).** `ci/bench-churn.py`, 1M resident sessions,
10K/s offered, `GOGC=25`, normal backing, one BESS stage (`dd22783d`), order
main `2a600a4` / branch / branch / main, AC power, turbo off, no builds
(`.scratch/evidence/session-20261120`; the two values per arm are its two
runs):

| | main | steps 1–3 |
|---|---:|---:|
| live heap after the fill (MiB) | 1,503 / 1,602 | 1,370 / 1,369 |
| `upfd` memory.peak (MiB) | 2,332 / 2,323 | 2,062 / 2,068 |
| FAR: completed/s | 6,118 / 5,973 | 7,721 / 7,733 |
| FAR: p99 (ms) | 280.9 / 261.2 | 140.4 / 140.2 |
| FAR: GC CPU share of `upfd` | 46.0% / 44.6% | 36.2% / 36.4% |
| replace: completed/s | 1,505 / 1,563 | 1,827 / 1,871 |
| replace: p99 (ms) | 329.4 / 333.2 | 212.4 / 215.4 |
| establish: p50 / p99 (ms) | 1.34, 1.34 / 1,468, 1,387 | 2.39, 2.25 / 312, 321 |
| delete: completed/s, p99 (ms) | 5,414, 276 / 5,210, 287 | 6,105, 171 / 6,063, 174 |

All four runs were overloaded at 10K/s (cause 75 refusals in every cell; on
the branch fewer for FAR, replace and delete, equal for establish), so
completed/s is the capacity a single `upfd` CPU reaches.
The one regression is establish p50 (1.3 → 2.3 ms) while its p99 falls 78%;
interning shared provisioning on establish is the likely cost [INFERENCE].

**Step 4 at 1M, paired (2026-11-21).** `ci/bench-churn.py`, one upfd CPU,
10K/s offered, `GOGC=25`, normal backing, BESS `767725a6`, and order
`342eed6` / `978c9ac` / `978c9ac` / `342eed6`. All four power guards
passed (AC on, turbo off); no concurrent builds. Raw runs:
`.scratch/evidence/slabs-20261121/churn-*`. Ranges cover both runs per arm.

| Metric | Steps 1–3 | With slabs |
|---|---:|---:|
| Live heap after fill (MiB) | 1,412–1,413 | 1,233–1,252 |
| upfd cgroup peak (MiB) | 2,062–2,090 | 1,786–1,791 |
| FAR completions/s | 6,339–7,296 | 9,262–9,316 |
| FAR p99 (ms) | 161–244 | 101 |
| FAR GC share of upfd CPU | 38.3–42.0% | 18.2% |
| Replace completions/s | 1,306–1,744 | 2,351–2,385 |
| Replace p99 (ms) | 233–331 | 164–166 |
| Establish completions/s | 5,021–5,317 | 8,438–8,494 |
| Establish p99 (ms) | 416–610 | 137–149 |
| Delete completions/s | 5,216–5,953 | 7,384–7,386 |
| Delete p99 (ms) | 178–188 | 150–154 |

Every cell reconciled to 1M sessions with zero timeouts and no pending or
uncertain requests. All modes still had refusals. Establish median latency
rose from 3.48 to 5.24 ms in the first pair and fell from 9.11 to 4.58 ms in
the second; there is no consistent median change in this run.

#### 3. Reduce native allocation and reclamation cost without hiding memory

Primary files: BESS `core/runtime/malloc_policy.*`,
`core/control/maintenance_loop.cc`, and UPF native session decoding/reservation.
This work can be developed independently of the Go store, but measure the
changes separately.

First prototype budgeted, bounded reusable codec/reservation scratch using
existing framework allocation/ownership patterns. Cap both per-request capacity
and aggregate retained idle capacity; an oversized request must not permanently
inflate every worker. Reduce fragmented transient glibc objects before replacing
the free-list observation policy.

Admitted-release trimming, fresh measurement/trim before admission refusal and
the reserve/4 unadmitted-garbage retention contract remain mandatory. Any
work-triggered reclamation design must identify all covered allocation/release
lifetimes. Keep a conservative fallback for untracked gRPC/protobuf garbage.
RSS-growth-only gating misses live-to-free transitions at unchanged RSS;
simply slowing or deleting `mallinfo2` is not an accepted design.

**Exit:** strict-budget and unadmitted-garbage cases, unchanged-RSS frees,
fragmented-heap churn, idle retention and packet/control tail latency all pass.
Show lower allocator-maintenance CPU under the same budget. If the proposed
policy cannot preserve the bound, retain the old policy and record the result.

#### 4. Isolate lowering, encoding and RPC before changing architecture

After re-profiling the compact paths, compare identical transaction payloads
from Go and C++ at the same bounded concurrency with individual outcomes.
Record encode/decode, queue/lock wait, transaction service and acknowledgement
time separately; sampled user cycles alone cannot partition wall latency.

Compare remote persistent TCP/Unix gRPC against local
`DataplaneTransactions::Apply` with equivalent codec/receipt semantics, then
typed owned apply as an engine-side floor. The last comparison also removes
adapter work and is not a pure transport speedup. Reuse existing framework
benchmark paths; do not add an unrelated flow-only protocol.

Preserve validation, deduplication/receipts, epochs, ownership, admission,
backpressure, atomic publication, events, inspection and administration.
Then repeat through full N4 with packets, reporting and restart.

**Exit:** identify the stage that misses its own per-core service budget:
100 µs at 10K/s or 10 µs at 100K/s, before utilization margin. Do not turn the
historical native microbenchmark or VPP routes/s into a session-rate prediction.

#### 5. Architecture decision, only if a measured stage still misses budget

Evaluate the embedded UPF-owned C++ frontend described above before shared
memory. Require the same PFCP/model/report/restart cases and supported-feature
matrix as the separate frontend, parser bounds/fuzzing, one writer per session
and explicit shared failure-domain treatment. Use owned typed transactions,
never direct mutable-table writes. Do not keep unrelated graph/appliance
semantics or duplicate Go/native canonical models.

Shared memory remains last: require evidence that residual IPC, rather than
retained state, allocation, compilation, transaction-engine work or the
producer, prevents the target after these cuts. Compare with the complete
existing API and identical acknowledgement/backpressure/restart semantics.
Without that evidence, keep gRPC and stop the transport work.

## 2026-11-05: VPP-inspired local transport investigation

**Decision:** shared-memory RPC is technically viable for co-located upfd and
BESS, and the profiles justify a controlled transport experiment. It is not yet
an implemented product transport or a demonstrated end-to-end speedup. Compare
worker reuse and persistent pipelined RPC before choosing the more complex IPC
implementation. Keep the model/compiler optimizations independent.

### What the VPP evidence actually says

The historical [programmability text](https://my-vpp-docs.readthedocs.io/en/what-is-vpp/overview/whatisvpp/programmability.html)
says it is "reasonable to expect performance yields of 500k routes/second" using
shared memory/message queues. The fetched source belongs to the
`javierfernandezvalles/vpp-docs` documentation fork, not a current official
performance result. This verifies the remembered wording, not a reproducible
500K/s benchmark, hardware configuration, atomic multi-resource transaction
rate, or PFCP session rate.

Official [VPP API-handler documentation](https://s3-docs.fd.io/vpp/26.02/_sources/interfacing/binapi/writing_api_handlers.rst.txt)
describes global/private shared memory and sockets, transport-independent
handlers, ring allocation, request/reply context, and barriers around
thread-unsafe handlers. This is not a claim that every handler can run
concurrently or without affecting packet workers.

Source checked at VPP `01448359f2c19a2502a3aa7776e84649235f721e`:

- [memory_client.c](https://github.com/FDio/vpp/blob/01448359f2c19a2502a3aa7776e84649235f721e/src/vlibmemory/memory_client.c):
  client registration creates a reply queue, sends its address, and exchanges
  message pointers through shared-memory queues.
- [socket_api.c](https://github.com/FDio/vpp/blob/01448359f2c19a2502a3aa7776e84649235f721e/src/vlibmemory/socket_api.c):
  `sock_init_shm` creates a private memfd-backed segment and sends the FD over
  the Unix socket with `SCM_RIGHTS`; the segment contains shared heap/queue
  structures. Do not copy the pointer-bearing representation into a Go/C++
  protocol that assumes independent virtual addresses.
- [client/test.c](https://github.com/FDio/vpp/blob/01448359f2c19a2502a3aa7776e84649235f721e/src/vpp-api/client/test.c):
  the message performance test asynchronously sends 10,000 `show_version`
  requests, then waits for a final control-ping reply. It is not a route
  transaction or UPF-state benchmark.
- [GoVPP perf-bench](https://github.com/FDio/govpp/blob/master/examples/perf-bench/perf-bench.go):
  uses the Unix `socketclient`, with synchronous/asynchronous `ControlPing`
  requests. A high GoVPP API rate is not, by itself, shared-memory evidence.

Transfer the bounded queues, reusable message storage, correlation and pipelining
ideas. Do not transfer a throughput number or VPP's worker-barrier policy.

### Existing BESS work, not a new prototype requirement

In BESS, `core/dataplane/ingress_bench.cc` already compares unary protobuf,
unary packed records, client-streaming packed records, and a forked two-process
`MAP_SHARED` SPSC ring. Records are 16 bytes; shared-memory publication uses
acquire/release atomics. It can decode only or update an `rte_hash`.

BESS D-005 records historical results of about 20M raw operations/s for packed
streaming batches of 256 and 78-275M/s for shared-memory decode. Its wording
about a production streaming API must not be treated as implementation evidence:
the checked `protobuf/control_v2.proto` still declares **unary**
`ApplyTransaction`; the ingress benchmark uses a separate test service.

The benchmark skips real transaction validation, request receipts, reference
checks, admission and RCU publication. Its streaming case acknowledges the
whole stream, not each transaction. It is a useful transport comparison, not a
replacement for the production transaction contract.

### Runtime smoke performed

No implementation was changed. Existing benchmark executables were built at
BESS `aade599a089838378a6cb169e23264db951341a9` (clean, plain build,
x86-64-v3, no LTO). The daemon in the live transaction smoke was `f5d94731`.

1. `live_transaction_bench`: 512 exact-match sessions, one upsert plus one
   erase per transaction, generated packets, one client; two seconds at each
   of 0, 1000 and maximum transactions/s. Daemon control CPU 9, packet worker
   11, client mask 2,3; normal pages, 16,384 buffers, 512 MiB memory policy.
   Both TCP and Unix gRPC achieved 1000 transactions/s, about 0.50 classifier
   hit fraction and zero BUSY answers. Both daemons exited zero after SIGTERM.
2. `ingress_bench --benchmark_min_time=0.001s`: normal pages,
   `BESSD_MEM_LIMIT_MB=512`, launch mask 9,11. This selects 0.05-second gRPC
   cases, batch 16, and 100,000 operations per shared-memory case. It exited
   zero and removed its Unix socket.

Selected outputs from these **short, unpaired smokes**, not acceptance ratings:

| Live transaction transport | Maximum observed tx/s | p50 | p99 |
|---|---:|---:|---:|
| TCP gRPC | 4,583 | 184 us | 253 us |
| Unix gRPC | 5,027 | 166 us | 240 us |

| Raw ingress variant | Publish/batch size | Observed hash-apply operations/s |
|---|---:|---:|
| Unary packed, Unix gRPC | 16 | 0.206M |
| Streaming packed, Unix gRPC | 16 | 2.257M |
| Shared-memory ring | 1 | 8.344M |
| Shared-memory ring | 64 | 21.002M |

The shared-memory cases busy-spin on two CPUs and have no per-transaction
receipt path. The comparison changes framing, encoding and acknowledgement
behavior, not only transport. Do not derive an UPF speedup or an advantage for
Unix sockets from these samples. The checks establish that existing mechanisms
run on this host and that we can reuse this benchmark for isolation experiments.

### Conditional future design — not implemented

Use an authenticated Unix-domain bootstrap to pass a BESS-owned memfd, then
bounded request/completion queues and a byte arena. Use offsets and lengths,
not Go objects, C++ pointers or a fixed shared virtual address. Keep the current
protobuf request/response payload initially: remove per-RPC HTTP/2/dispatch
overhead without changing serialization and transaction semantics at once.
Prefer batched drain with idle notification over a mandatory spinning core.

The BESS Go SDK has a package-private `transport` interface, but public `Dial`
and `NewClient` are gRPC-specific. UPF also uses the generated `Control()` client
for streamed resource reads and reset. This is an SDK/server integration, not
an interchangeable socket address. Hot `InvokeAction` calls include URR reads;
moving only `ApplyTransaction` would leave those costs on gRPC. Cold metadata,
administration and remote management can keep the existing gRPC transport.

The native seam is `ControlV2Service::ApplyTransaction` ->
`DataplaneTransactions::Apply` -> `TransactionEngine::Apply`. Extract and reuse
the transport-neutral service behavior, not a direct ring-to-engine shortcut:

- Check daemon epoch before side effects; preserve expected-generation and
  requested consistency semantics.
- Preserve request ID plus content-digest deduplication and receipt lookup.
  Timeout/disconnect after submission means uncertain completion, not failure
  or permission to replay under a new ID.
- Preserve the common control-plane lock and single-writer ordering against
  module actions, maintenance and administrative changes. Do not add another
  writer or execute control changes on packet workers.
- Preserve deadline-aware BUSY handling outside the control lock, typed errors,
  events, resource validation, reference checks, memory admission and retirement.
- Reserve outcome-record memory before applying a transaction, as the current
  `DataplaneTransactions` implementation does.
- Bound descriptors, in-flight bytes and large replies; account the IPC mapping
  and prefault ownership in the memory budget. A full queue must exert bounded
  backpressure, never cause unbounded buffering or silent loss.
- Validate descriptor bounds and the stable request snapshot; seal the memfd
  against resizing. Define alignment and cross-language publication ordering.
- Define producer/client death, restart, segment ownership and teardown without
  waiting forever on a dead process. Reconnect is a new connection/epoch check,
  not reuse of stale queue contents.

The existing handoff channels are in-process objects with their own lifetime
contract; they are not a cross-process, crash-safe transport to reuse unchanged.

### Experiment and adoption gate

Compare unchanged unary RPC, worker/poller reuse, persistent pipelined RPC, and
shared memory with the **same encoded ApplyTransaction payload, native service,
individual acknowledgements and bounded concurrency**. Network batching must
not merge independent session transactions into one larger atomic transaction.

First isolate transport with the existing ingress benchmark, then use real
session transactions at the intended population, then N4 with packets and
reporting. Record both processes' CPU, thread births, allocation, p50/p99,
accepted goodput, queue pressure, memory and packet interference. Run duplicate
IDs, queue-full, deadlines, disconnect-after-submit, stalled readers and daemon
restart through the same semantics.

Adopt shared memory only if that matched end-to-end comparison improves the
chosen operating point over the simpler alternatives without losing safety or
spending an unacceptable extra core/memory budget. There is no measured 500K/s
UPF or production BESS-transaction claim from this investigation.

## 2026-11-05: non-shared-memory first, typed churn

**Decision:** keep the complete gRPC control plane. First remove worker lifecycle
overhead, unnecessary representation/compilation work and client allocations;
qualify Unix-domain gRPC alongside TCP. `upfd` already reuses its gRPC client
and permits bounded concurrent unary calls; individual transaction receipts
remain intact. Shared memory is not implemented and is not the next default
step. It needs a matched end-to-end result that simpler paths cannot provide,
with the same transaction and failure semantics.

### Implemented cuts and safety boundaries

- BESS configures one minimum and sixteen maximum **idle** synchronous pollers
  per completion queue for TCP and Unix listeners. Threads start on demand;
  this bounds idle retention, not active handlers or streams. The first
  two-idle-poller candidate still created about 0.22–0.24 threads per
  acknowledged modification in overloaded FAR/URR windows.
- Go, C++ and Python single-resource cache hits no longer copy the complete
  resource map. Public resource listings remain caller-owned copies. C++
  lookup also avoids constructing a temporary string for its cached lookup.
- UPF compilation resolves a PDR once and caches its canonical selector IDs
  in one immutable length-prefixed string. General graph/appliance updates
  skip unchanged classifiers, meters, usage counters, tunnels and F-TEID
  records. Session-major publishes a complete entry when its resolved state
  changes, but preserves a known unchanged entry for model-only updates.
  That decision travels with the compiled plan, so a later enforcement write
  cannot turn an earlier no-op into an empty or stale replacement.
- Delta baselines are invalidated after unknown/refused writes, overlapping
  writes and interleaved enforcement. This is not permission to skip
  reconciliation or to replay an uncertain transaction under a new ID.
- A dropping/buffering model is not proof that its resolved tunnel was
  published. Reopening forwarding restates the tunnel; the quota-spend,
  handover-while-dropping, then quota-grant regression fails before this guard
  and passes afterward for graph and masked-appliance targets.
- Small rollback snapshots use bounded contiguous value backing. Collections
  above 16 entries keep independent value allocations, so one surviving rule
  cannot retain a formerly large, mostly removed collection after rollback.
- Model field packing recovered allocator size classes without removing
  safety state. The initial candidate failed the existing retained-memory
  guard at 2,631 B/session versus 2,550 B allowed. The corrected model passes
  that guard unchanged; derive exact campaign memory from runtime/cgroup
  snapshots, not from nominal struct-size arithmetic.

The transaction schema, all Control/Admin methods, receipt/digest semantics,
generation/epoch checks, admission, reference checks and retirement remain
unchanged. Unix gRPC is an endpoint selection, not an UPF-only command channel.
`upfd` exercises discovery, transactions, actions, streamed reads and reset;
native live qualification covers the wider management surface.

### Reusable typed workload

`cmd/churnbench` is an open-loop PFCP driver. `ci/bench-churn.py` starts a real
BESS appliance, `upfd` and the driver under bounded no-swap scopes, supplies
generated UL/DL packets, records metrics/cgroups, and reconciles populations.
Build before measuring; do not run builds or other benchmarks during a paired
performance campaign.

Choose each CPU role explicitly. `--bess-control-cpu` controls native BESS RPC
threads; `--upfd-cpu` controls the N4/compiler process; `--worker-cpu` controls
the BESS packet worker. The former combined `--control-cpu` interface is
removed. For an appliance comparison these are distinct physical P-cores,
not SMT siblings. Shared-control-core campaigns are separate constrained
experiments, not appliance capacity ratings.

On this laptop, the corrected layout is UPFD 4 (physical core 2), BESS control
6 (core 3), BESS dataplane 8 (core 4), and driver 10–11 (core 5).
Monitoring uses 0–3,12–19, avoiding all four workload cores and their siblings.
This pins the campaign; it does not isolate those CPUs from other host tasks.

The runner defaults UPFD to `GOMAXPROCS=1` for its one-logical-CPU affinity.
Use `--upfd-gomaxprocs` to record a different runtime policy explicitly; one P
is not a demonstrated universal speedup. N4 worker concurrency remains eight,
not the number of available CPUs. Keep the one-P and two-P experiments separate.

`campaign.json` records `bessd_build` with the daemon's build metadata (beside
`--bessd`, falling back to the stage): buildtype, optimization, commit and
build-info path plus the daemon sha256. The runner warns when that metadata is
missing or not optimized.

After building, set `BESS_STAGE`, `UPFD`, `CHURNBENCH` and a fresh `OUT` to the
chosen artifacts/evidence directory:

```sh
taskset -c 0-3,12-19 python ci/bench-churn.py \
  --stage "$BESS_STAGE" --upfd "$UPFD" --driver "$CHURNBENCH" \
  --evidence "$OUT" --bess-control-cpu 6 --upfd-cpu 4 \
  --worker-cpu 8 --client-cpus 10-11
```

Record any local GC policy, power/thermal conditions and sampler reserves
with the run. Child metadata includes the actual launch affinity. Power and
turbo checks remain outside this repository.

| Mode | Actual change | Rate unit |
|---|---|---|
| `establish` | New distinct CP F-SEIDs in an extra finite cohort | establishments/s offered |
| `delete` | Delete the prepared extra cohort | deletions/s offered |
| `replace` | Delete then establish each selected resident session | complete replacement cycles/s offered; two PFCP requests per successful cycle |
| `far` | Change the DL FAR's GTP-U TEID | modifications/s offered |
| `pdr` | Change the DL PDR's exact UDP destination port | modifications/s offered |
| `qer` | Alternate the UL gate and change its MBR | modifications/s offered |
| `urr` | Change the UL volume quota | modifications/s offered |

Defaults: 1,000,000 resident sessions, an extra 65,536-session cohort, targets
1K/10K/100K cycles/s and nominal 30-second modification/replacement schedules.
The current driver stops new attempts at the offer deadline, allowing one
pacing tick, and records producer shortfall in `PacerSkips` rather than
extending the offer indefinitely. Frozen NT5/NT6 driver `1d9132e4…` used the
older catch-up policy; do not apply the new semantics retroactively.
Each session has two PDRs, two FARs, one UL QER and one UL volume-quota URR. Only 16 resident
sessions are active traffic/reporting witnesses: this does **not** qualify
one million simultaneously active UEs or forwarding capacity. Witnesses have
one-second periodic reports; the driver acknowledges them, and the server's
`upf_usage_reports_total{outcome="sent"}` confirms accepted acknowledgements.
Reported wire volume is not a deduplicated charging total.

Establishment/deletion are bounded bursts of
`min(rate × seconds, cohort)` distinct sessions. At high offered rates, their
offer is shorter than 30 seconds and can be shorter than one reporting period.
Keep their actual offer/drain duration and report deltas visible; do not call
them sustained 30-second churn. Preparation, restoring witness PDR/QER policy
and reconciling missing/uncertain sessions happen outside measured cells.

Results distinguish scheduled opportunities, initial requests sent, complete
cycles, accepted PFCP messages, refusals, timeouts, busy/uncertain/state/window
skips and producer-deadline skips. The current scheduling partition is
`Scheduled = Sent + BusySkips + UncertainSkips + StateSkips + WindowSkips + PacerSkips`.
`sent_cycles_per_offer_second` reports achieved initial-request load; replacement
follow-up requests are not counted again in that rate. Latency includes
successful-response and whole-cycle p50/p99; goodput includes drain. A cell
with outstanding requests after its bounded drain is invalid.

Each saved cell also has `all_offered_count`, `all_offered_p50_us`,
`all_offered_p99_us` and `all_offered_max_us`: time from request start to
completion for every finished request, including refusals and timeouts.
`all_offered_count` equals `WireSent` in a fully drained cell. In a saturated
cell refusals finish much sooner than accepted requests, so an all-offered
percentile can be below the accepted-only `p50_us`/`p99_us`; keep both.
Quantiles use the same lower-index convention as the existing fields.

### Post-NT6 driver correction and verification

The frozen driver scans every pending request each 100 ms. At 500K future
outstanding requests, a disposable, plain algorithm fixture measures the old
idle scan against the new ordered queue:

| Future pending requests | Old idle scan/tick | Ordered queue/tick |
|---:|---:|---:|
| 1 | 59.02–59.15 ns | 20.17 ns |
| 500,000 | 23.06–24.50 ms | 20.16 ns |

Three repeats, zero allocation per idle tick, same future records, one physical
client core/SMT pair, `GOMAXPROCS=4`, `GOGC=25`. This is algorithm cost, **not an
end-to-end UPF speedup**. Source/output provenance is retained in
`driver-expiry-cost-smoke.{go,json}`; the temporary benchmark is removed.

Requests share a fixed timeout and are timestamped under the insertion lock,
so an intrusive deadline-ordered queue avoids scanning future requests.
Acknowledgements/send failures unlink in constant time; expiry detaches only
the due prefix and completes it outside the lock. Boundary/ownership tests
cover head/middle/tail acknowledgement, modify/delete timeout accounting and
uncertainty. No request timeout, payload or reconciliation retry policy changes.
Reconciliation still fails visibly if uncertainty remains; the earlier failed
overlay is not erased by new retries.

Actual-program verification completes all 21 cells with the final plain driver
over TCP, then all 21 with its race build over Unix gRPC and explicit UPFD
`--upfd-gomaxprocs 2`. The runtime endpoint confirms two Ps in that second run.
Both use 256 resident sessions/cohort 128 and nominal two-second schedules,
preserve exact scheduling partitions, reconcile populations and exit daemons
cleanly. Producer skips and overload timeouts are recorded, not hidden.
These small functional smokes are not new million-session ratings.
Evidence: `smoke-fifo-final-plain`, `smoke-fifo-final-race-p2` and
`driver-fifo-final-smoke-audit.json`.

Snapshots include actual driver socket buffer sizes, client/server socket
receive drops, aggregate UDP loss counters, packet-gate metrics, acknowledged
reports, CPU and memory. Client socket drops must not be attributed to UPF
processing. With the measurement-only profiler overlay, snapshots also include
Go allocation/live/scan counters and heap profiles. The `-baseline` suffix
means no CPU sampler in that arm, not necessarily the old product or a plain
binary: a heap-overlay arm is still instrumented. Historical selective-perf
arms also used that suffix for sampling-disabled cells.

Current `--perf` runs are **separate always-on sampled arms**, including startup,
fill and reconciliation. Attribute samples only within the recorded per-cell
`CLOCK_MONOTONIC` windows. Keeping the recorder on preserves library mappings,
worker names and thread-lifecycle records; the earlier initially-disabled
recorder missed loaded shared libraries. Native BESS uses DWARF CFI with an
8,192-byte user-stack capture, while Go uses its normal frame pointers. This
does not require profiling compiler flags in either product binary, attach
to a live process, or arm Go profiling timers. Samplers share their workload's
scope; CPU, buffering, stack-copy and tracking costs remain in that arm.
Interpret user-cycle samples as on-CPU attribution, not latency or syscall
time. Exclude packet-worker threads before attributing BESS control costs.
Short-lived handlers can exit before their first sample, so thread-lifecycle
records and process-wide CPU deltas must corroborate a thread-reuse claim.
In the 2,000-modification baseline sampler smoke, the measured interval
contained 2,010 BESS thread births/exits but only five control-side cycle
samples after packet-worker exclusion. That smoke validates the observer and
exposes its blind spot; it is not a representative CPU-cost distribution.

### Mandatory observer-overhead corroboration

Use a **plain product binary** as the throughput/latency reference. No
measurement overlay, pprof endpoint, forced-GC snapshot, sampling process or
extra profiling flags. Production metrics and the same external load/state
checks remain enabled. Merely omitting CPU sampling from an overlay build does
not meet this requirement.

Run matching instrumentation-only and sampled arms separately. Preserve the
same source, workload, resident population, graph capacities, packet/report
load, transport, concurrency, CPU placement and resource limits. Record any
sampler-specific reserve separately. Compare accepted goodput, p50/p99,
refusal/timeouts, packets/reports, CPU and memory against the plain arm; report
the measured overhead rather than assuming it is negligible. Historical
sampling-disabled cells are not substitutes for plain product runs.
Repeat paired runs with reversed order before attributing small differences.

The first matched-source reference passes demonstrate why a scalar observer
correction is unsafe. `base-matrix` used the heap/runtime overlay and
forced-GC snapshots; `base-plain` used the plain product, without either.
Both offered 10K modifications/s with the same million-session population:

| Mode | Plain accepted cycles/s, including drain | Overlay accepted cycles/s, including drain |
|---|---:|---:|
| FAR | 1,812.0 | 1,879.3 |
| QER | 868.1 | 1,890.7 |

These are single passes, not causal overhead estimates or capacity ratings.
Forced-GC state and run history are confounders; an observer can appear to
improve results. Do not correct a sampled result by an assumed fixed
percentage. Retain the plain result and repeat in reversed order.

On this host, attempts to start Go's runtime CPU profiler ended the baseline
with SIGKILL, including a 256-session case whose scope peaked near 40 MiB with
zero OOM events. `profile-signal-trace.*` records successful `setitimer` and
per-thread SIGPROF timer setup immediately before termination; the kill's
origin is unconfirmed. The aborted `base-tcp` campaign contains only two
completed FAR cells, not a full matrix. Keep it as partial evidence, not a
capacity or performance rating. Do not invoke that observer during the
corroborating product campaign.

### Qualification evidence

Local evidence: `.scratch/evidence/nonshm-control/`, relative to the outer UPF
checkout. Baseline binaries are frozen separately from the candidate; campaign
JSON records binary SHA-256 values, capacities, endpoints, results, before/after
snapshots, role exits and aggregate-slice cleanup.

- `base-matrix`: complete 1M-resident, 21-cell instrumentation-only reference;
  not an uninstrumented product baseline.
- `base-plain` and `cand-tcp`: complete 1M-resident, 21-cell plain-product TCP
  passes, with no measurement overlay, forced-GC snapshot or sampler.
  Both reconciled after each cell, recorded zero lane OOM events and exited
  BESS/UPF normally. The first candidate pass is not yet reversed-order
  speedup evidence; its URR overload cells require follow-up profiling.
- `smoke-baseline`: all 21 typed rate/mode cells completed through baseline TCP.
- `smoke-uds`: all 21 cells completed through candidate Unix gRPC.
- Both used 256 resident sessions, cohort 128 and two-second steady offers.
  They proved forwarding, nonzero reported usage, accepted report responses,
  empty pending/uncertain sets after reconciliation and clean daemon exits.
  These small, short functional smokes are not performance ratings or paired
  speedup evidence.
- Matched candidate release: **250/250 functional native tests passed** with
  `BESS_TEST_RPC=unix`, including all 14 live suites, C++/Go conformance,
  administration/SDK lifecycle, transactions, events and HTTP.
- The separate unrestricted 304-case release attempt reached its outer deadline.
  Two benchmark memory guards failed: `classifier_shared_writer_bench` peaked
  at 129.4 MiB against 120 MiB; `l2_fdb_bench` at 174.9 MiB against 160 MiB.
  No budgets were raised. Do not describe that partial run as an all-green suite.
- All nine existing UPF `session-path`, `session-report` and `n4-path` lanes
  passed across graph, masked appliance and session-major against release BESS.
  These cover packet enforcement, reporting, quota handling and restart/replay.
- Full ordinary `GOWORK=off` UPF tests passed after pinning the published Go SDK;
  targeted session delta/enforcement/unknown-completion cases also passed under
  the race detector. The dropping-PDR tunnel-handover regression failed before
  the fix and passed after it for graph and appliance.
- After the final driver changes, the complete capped Go pass and focused
  churn-driver race tests pass. The synchronized budget gate has 35 rows:
  nine Go packages plain/race, two meson tests and fourteen lanes. The new
  driver-test rows are calibrated 32 MiB each; no existing budget is raised.
- Compiler/model changes are committed as `32ffaa3`; the measured product
  binaries remain the frozen pre-commit builds recorded by SHA256, not
  relabeled as new bit-identical builds.
- [BESS PR #149](https://github.com/krsna1729/bess/pull/149) merged as
  `529e53742273036417d9e2d584c6d3c0fb834ccd`. The final native pin and public Go
  SDK `v0.0.0-20261107173432-529e53742273` replace the provisional branch pins
  from `c2541fd`; the dependency merge blocker is cleared.
- Independent merge review found no compiler/model blockers. Harness review
  identified request-controlled evidence names, overwritten prepare records
  and incomplete resident selection for populations sharing the old stride.
  Result paths are now server-owned unique `driver-*.json` files returned as
  `record_file`; HTTP `Name` is removed. Prepare mode and its returned record
  stay with the cell. A coprime stride visits every resident. Historical file
  names and measurements above remain unchanged.

### Final merged-pin verification — 2026-11-07 UTC

These are functional checks, not a new capacity or timing qualification.
Release BESS was rebuilt from clean merged `529e5374` into a separate installed
stage; the frozen NT5/NT6 stage was not overwritten. Ordinary UPFD and plain/
race churn drivers were built from clean `486748d` with the public merged SDK,
without a local module replacement or profiling overlay.

- All nine capped ordinary Go packages, the isolated message-bound case,
  churn-driver race tests and targeted session compiler/enforcement race cases
  passed. Both native UPF tests and the 35-row budget declaration gate passed.
- The merged BESS non-benchmark run passed 249 of 250 selected Meson cases.
  Its remaining Go conformance case first lacked the Go executable, then
  inherited the outer UPF workspace. It passed with explicit `BESS_GO` and
  `GOWORK=off`; no product fix or `BESS_SKIP_GO` was used. The earlier native
  benchmark memory overruns remain recorded above, not waived or relabeled.
- All nine `session-path`, `session-report` and `n4-path` lanes passed across
  graph, masked appliance and session-major, including packet bytes, usage
  acknowledgement, quota enforcement and checkpoint/restart.
- `final-pin-tcp-smoke` and `final-pin-uds-race-smoke` each completed 21 cells
  with 256 residents, cohort 128 and two-second nominal offers. Each retained
  49 distinct driver records; all 27 run/prepare response records matched their
  own files. All six prepare records retained the correct mode and cell link.
  Both original `loaded.json` snapshots remained intact.
- TCP's URR 100K-offer cell recorded 35 request timeouts; the Unix/race arm
  recorded none. Neither arm recorded refusals. Both reconciled after every
  cell and shut down cleanly. The timeout cause was not attributed in this
  smoke. These small-population offers, run during functional verification,
  are not loss-free capacity points or a TCP-versus-Unix performance comparison.


## Fixed-budget audit: Go SDK and upfd

The allocation comparisons below were retaken on AC power with turbo disabled.
The guard samples power continuously, listens for power-supply events and
invalidates a run if either setting changes. Earlier unverified retention
measurements were moved to `discarded-power-unverified`; they are not evidence.
Artifacts: `.scratch/evidence/cross-stack-budget-audit/`.

### Powered directional allocation evidence

One lifecycle cycle is establish, FAR-only modification, selector replacement
and deletion: four transactions, one live session, a discard applier. ABBA,
three samples per arm, 2000 cycles/sample, `GOGC=100`, `GOMEMLIMIT=512MiB`,
`GOMAXPROCS=2`, fixed CPU affinity. This isolates typed-payload construction;
it excludes SDK encoding, RPC, native work and packet delivery. The measured
typed arm predates the separate hard-session-capacity guard, so it is not a
bit-identical qualification of every later audit change.

| Target | Baseline B/cycle | Typed B/cycle | Byte reduction | Baseline allocs/cycle | Typed allocs/cycle |
|---|---:|---:|---:|---:|---:|
| Graph | 23549 | 16596 | 29.5% | 274 | 203 |
| Masked appliance | 23533 | 16581 | 29.5% | 273–274 | 203 |
| Session-major | 46459 | 25140 | 45.9% | 546 | 356 |

An independent guarded ABBA retained 64 completed SDK transactions with 1 MiB
inputs each. Clearing successful operation payloads reduced retained Go heap
from 67,189,336 B to 12,760–12,776 B while a second Commit still returned the
cached result. This is a synthetic ownership test, not an RSS or latency claim.

The separate SDK `BenchmarkBuild` ABBA used 10000 iterations/sample, three
samples per arm, with the same powered GC/CPU settings. Bytes and allocations
were unchanged across all 1/2/8/11/32-operation shapes. The bounded weak cache
cost about 8–9% in the 8/11/32-operation warm protobuf-build shapes. This is an
explicit memory-ownership/CPU tradeoff, not a generic SDK speedup; raw prepared
payload construction and full RPC latency are different paths.

### Applied boundaries and remaining limits

- The shared Go SDK now reserves transaction count and aggregate wire bytes
  before encoding. Queued cancellation detaches payload/context ownership;
  active drivers own an immutable snapshot. Scatter/gather avoids another
  full-frame copy. Packers and type URLs have bounded memoization; weak packers
  do not pin descriptor graphs. Optional-cache bypass retains validation.
- An unanswered send stays UNKNOWN through later local/native refusals or a
  newer rejected record after resending. A definite native busy releases upfd
  reservations without changing its retryable PFCP cause. These distinctions
  prevent capacity reuse from overwriting possibly committed state.
- upfd reserves hard session capacity independently of the sampled heap check.
  N4 worker count and per-worker queues are bounded; full queues return cause
  75 instead of blocking all socket reads. Single-worker mode remains inline.
- Native EventHub ring/registry/retention allocations now participate in
  runtime accounting. Refused operational observations consume sequence
  numbers and increment `bess_events_memory_lost_total`; readers get explicit
  gaps. Transaction commands and durable replay records are not this loss
  policy. Read-batch copies and producer temporaries remain separate exposure;
  count bounds and admitted hub storage are not a process-wide RSS proof.
- The Go memory target is soft. Shared parent cgroup capacity is not an
  exclusive per-process allowance. Leave measured headroom for native memory,
  packet pools, mappings, sockets, decoded messages and temporary work.
  With explicit approval, closed heap admission now has one background recovery
  worker: at most one collection per second, and only after new successful
  deletion progress. It keeps watching an idle closed node without another
  request; repeated refusals and elapsed time alone do not trigger collection.
  Collection holds no compiler/session lock, and shutdown joins it. Race-tested
  recovery/cancellation contracts and a disposable real-runtime collection
  probe passed. This is not a promise that deletion always releases enough
  live heap. No universal GOGC setting is inferred.
- Measure protocol response tails, throughput/refusals, queued work, allocation
  rate, GC assist/total CPU and cgroup peak together. The new GC CPU counters
  expose work that pause duration misses. Allocation-only results above do not
  close the loaded end-to-end latency gate.

The ownership and batching decisions follow the same mechanisms described in
Tailscale's [throughput work](https://tailscale.com/blog/throughput-improvements)
and [later allocation/queue work](https://tailscale.com/blog/making-tailscale-faster):
batch where ordering permits, shorten measured queues, avoid concatenation
copies, and make shared-buffer lifetimes explicit. UDP GRO/GSO, multi-message
syscalls or a C rewrite are not applied without a profile proving that boundary
is the bottleneck. The [Go GC guide](https://go.dev/doc/gc-guide) explains soft
limits, assists and collection headroom.


### Powered full-path qualification at 1M residents

Ordinary binaries, common rebuilt native runtime/plugin, Unix transport,
eight N4 workers, one Go execution slot, `GOGC=25`, 1000 FAR updates/s for
10 seconds per arm. Resident state remained at 1M and packet forwarding plus
acknowledged usage reports were checked. Native memory accounting was collected
synchronously before each measured before-snapshot, never during the window.

| Arm | Sent/completed | p99 ms | upfd CPU seconds | Lane peak bytes |
|---|---:|---:|---:|---:|
| Baseline A1 | 10000 | 18.778 | 3.465 | 4262162432 |
| Candidate B1 | 10000 | 3.286 | 1.211 | 4298600448 |
| Candidate B2 | 9999 | 3.243 | 1.181 | 4239683584 |
| Baseline A2 | 10000 | 3.466 | 1.094 | 4309880832 |

All sent requests completed: no timeout, refusal, uncertain remainder or UDP
socket drop. B2 had one pacer skip: it did not send every scheduled offer.
All four power traces ended valid; all lane OOM counters stayed zero and both
daemons exited cleanly. The sum of independently observed tab/lane maxima was
5,725,569,024 B (5460.3 MiB), below the 6144 MiB combined budget. This is a
sampled bound for these runs, not an arbitrary-input RSS guarantee.

The variable baseline tail/CPU forbids a stable percentage-speedup claim.
Candidate GC CPU/assist counters had zero deltas in these short windows, with
about 115 MB allocated per window. Thus these cells do not measure collection
cost under sustained churn; they cannot establish that GC assists improved.
Loaded upfd RSS also varied, so no stable RSS reduction is inferred.

The shared runtime charged about 11.8 MB to EventHub at the loaded point.
Its signed RSS reconciliation remainder ranged from -3.4 MB to +23.7 MB:
admitted allocations and resident pages are not identical quantities. This
improves ownership accounting but is not an exact every-byte attribution.


### Sustained GOGC comparison under a fixed budget

Six powered ordinary runs in order 10/25/50/50/25/10, each with 1M residents
and 90 seconds of 1000 FAR updates/s. `GOMEMLIMIT=2400MiB` was identical in
every arm; native/upfd/aggregate caps remained 2600/2900/4600 MiB. This compares
collection policy, not differently sized memory targets.

| GOGC | p99 range ms | upfd CPU seconds | GC CPU seconds | upfd peak MiB | Aggregate lane peak MiB |
|---|---:|---:|---:|---:|---:|
| 10 | 16.06–16.70 | 26.76–29.31 | 15.82–18.37 | 1866–1897 | 3888–3906 |
| 25 | 12.73–13.80 | 18.44–19.78 | 6.91–9.05 | 2051–2058 | 4082–4089 |
| 50 | 9.83–10.72 | 15.28–16.56 | 4.58–4.60 | 2328–2329 | 4366–4370 |

All six completed all 90,000 scheduled requests with no skip, timeout,
refusal, UDP socket drop or uncertain remainder. All power verdicts were valid;
OOM counters stayed zero. One GOGC=25 repeat counted one socket-throttle event,
not a dropped request. The conservative sum of independent tab/lane maxima was
5755.3 MiB, below 6144 MiB.

Allocations were about 1.036 GB per 90-second window across settings. Allocating-
goroutine assists consumed only 0.12–1.47 **milliseconds** per window; total GC
CPU consumed 4.58–18.37 **seconds**. Concurrent collection CPU, not just assists
or stop-the-world pauses, must therefore remain in the response-cost budget.
This does not uniquely attribute every tail sample to GC.

For this exact resident/FAR workload, GOGC=50 bought lower CPU and response tails
at roughly 275 MiB more upfd peak than GOGC=25 and roughly 440 MiB more than 10.
Use that setting only with the measured headroom; it is not a universal default.
The daemon's default policy and its stale-live-heap admission behavior are not
changed by this experiment.


### Dormant native capacity and overload retake (2026-11-15)

Powered serial A B B A, ordinary pages, the same recovery-enabled upfd binary,
GOGC=25 and GOMEMLIMIT=2400MiB. Before/after use their own matched native daemon
and plugin. All four fills accepted 1M residents with the same spaces:
1,131,072 sessions, 2,262,144 ActionIds, 2,097,152 F-TEIDs, two actions/two QERs
per session and one counter plane. No buffer rule was provisioned.

| Quantity | Eager before | Paged/compact after |
|---|---:|---:|
| Dormant buffer directories/cells/stamps/limits, excluding unchanged live-ID bitmap | 113,107,218 B | 53,040 B |
| Activity tracking, each direction | 1,697,280 B | 1,185,024 B |
| Total native admitted | 1868.8 MiB | 1760.0 MiB |
| Loaded native RSS range | 1929.3–1955.7 MiB | 1823.3–1849.4 MiB |
| FAR-1K accepted-response p99 range | 4.604–4.629 ms | 3.975–4.287 ms |

Admitted savings are about 108.8 MiB at unchanged spaces. RSS falls 132.4 and
79.9 MiB in the two adjacent pairs; paired FAR p99 falls 7.4% and 13.7%.
These two pairs are not a universal latency or dense-buffering claim. Native
forwarded packet counters continue advancing; the main output-gate rates are
0.922–0.930 Mpps before and 0.941–0.980 Mpps after in these FAR windows.
Native contract targets cover sparse page boundaries/refusal, packet-visible
grace, historical counts, abort/reuse and charged teardown. Actual N4 packet,
checkpoint/restart and buffer hold/report/release/expiry lanes pass. Benchmark
capacity-slack changes are not included in these same-space savings.

The first B arm then offers above-capacity work. Every sent operation receives
an accepted result or explicit PFCP cause 75; none times out. The table reports
actual offers, not a promise that every offered operation can be accepted:

| 10K/s target mode | Sent cycles | Completed cycles | Explicitly refused cycles | Timed out |
|---|---:|---:|---:|---:|
| FAR | 100,000 | 34,612 | 65,388 | 0 |
| PDR | 100,000 | 38,563 | 61,437 | 0 |
| QER | 100,000 | 41,131 | 58,869 | 0 |
| URR | 100,000 | 100,000 | 0 | 0 |
| Replacement | 100,000 | 10,072 | 89,928 | 0 |
| Establish, finite cohort | 65,536 | 16,720 | 48,816 | 0 |
| Delete, finite cohort | 65,536 | 15,377 | 50,159 | 0 |

Replacement is a delete followed by an establishment, not one atomic protocol
operation: it sends 124,358 wire requests here. Accepted deletion followed by
refused establishment leaves a known absent session; the timed population
ends at 985,714, then untimed reconciliation restores exactly 1M. Every cell
reconciles, with zero pending/uncertain remainder and zero client/server UDP
receive-drop increments. The finite establish/delete cohorts shorten their
offer windows; the 1K establishment cell has one unsent pacer skip.

At overload, accepted-response p99 reaches 0.465–2.206 seconds in native
transaction modes; refusal latency is not separately sampled by this driver.
Loss-free refusal is not a low-tail-latency or 10K accepted-capacity rating.
The earlier socket-timeout result above remains historical, not current
behavior. One socket-throttle event is recorded, with no dropped request.
Aggregate product-lane peak is 4259.5 MiB; OOM counters remain zero. This peak
excludes the terminal/editor, whose concurrent maximum was not recorded in
this retake. Every run's continuous AC/turbo verdict is valid.

Raw: `.scratch/evidence/cross-stack-budget-audit/sparse-{A1,B1,B2,A2}/`,
`sparse-derived.json` and corresponding power traces. The separate ordinary
glibc allocator diagnostic is not a timing reference.

### Transport comparison: Tachyon RpcBus against streaming gRPC on the actual daemon (2026-11-15)

**This is a two-arm comparison: streaming gRPC versus the Tachyon RpcBus
(futex and polling modes) on the same daemon. It is not a four-arm ranking.**
The Cap'n Proto and FlatBuffers numbers come from a different fixture and stay
in their own section; the marked comparison block at the end of this section
states exactly what may and may not be compared.

Tachyon v0.5.1 (`bddcf0f017b85db9d45dc53260cfe390c3d737ba`) is a
measurement-only Go cgo/C++ arm, not a production dependency change. The new
scratch daemon keeps bessd's real entry point, maintenance loop, pipeline and
one `ControlV2Service` instance; a scratch API-server overlay adds Tachyon
listeners sharing that instance. The same daemon binary serves both measured
transports. The earlier Cap'n Proto/FlatBuffers numbers used a BESS-linked
fixture, so they are not combined with these results into a four-way ranking.

Seventy-two powered runs cover one/eight native ExactMatch stages, one/sixteen
transactions per frame and 1/8/32 independent Go processes. Each process owns
one stream or SPSC RpcBus, with one frame outstanding; 32 callers do not write
one SPSC arena concurrently. Each run seeds the same 1024 resident keys per
stage and warms callers before an untimed gate, connected idle and measured
32,768 transactions. Native control is CPU6; clients share CPU10/11, the two
logical threads of one P-core. This is an oversubscribed fixed-CPU comparison,
not 32 dedicated cores. The control fixture has no packet source.

For every cell the order is gRPC, futex, polling, polling, futex, gRPC:
both comparisons therefore retain adjacent A B B A arms. Every individual
receipt checks request identity, daemon epoch, outcome, visibility and each
operation status. All 72 runs complete with clean daemon/client shutdown and
a valid continuous AC/turbo verdict. Native/client roles share an 1800 MiB
hard aggregate scope, no swap.

Representative one-stage, one-transaction-frame ranges over the two repeats:

| Callers | Transport | Frame RTT p99 us | Native CPU us/transaction | Client CPU us/transaction |
|---|---|---:|---:|---:|
| 1 | Streaming gRPC | 201.2–208.0 | 115.7–119.1 | 50.1–52.6 |
| 1 | Tachyon futex | 96.1–154.3 | 43.2–50.9 | 8.2–9.0 |
| 1 | Tachyon max-threshold polling | 66.5–66.9 | 37.5–37.7 | 37.9–38.1 |
| 8 | Streaming gRPC | 1774.2–1774.3 | 97.1–97.9 | 64.8–66.6 |
| 8 | Tachyon futex | 379.9–461.2 | 42.4–44.2 | 12.9–13.0 |
| 8 | Tachyon max-threshold polling | 19,892.8–19,936.3 | 207.8–212.3 | 411.0–419.6 |
| 32 | Streaming gRPC | 10,288.4–10,523.2 | 99.8–104.5 | 90.8–92.4 |
| 32 | Tachyon futex | 4760.5–4981.7 | 46.2–47.1 | 22.8–24.3 |
| 32 | Tachyon max-threshold polling | 111,221.0–111,694.3 | 760.6–771.7 | 1497.6–1521.1 |

Native CPU includes normal daemon maintenance during the completion window.
Polling uses `UINT32_MAX` as the spin threshold with wake suppression; this
is not an infinite-spin guarantee. In the approximately three-second idle
windows it consumes 99.5–99.6% of the native control CPU, versus 7.2–8.6% for
gRPC/futex, including the common maintenance work. Idle clients sleep with no
outstanding call; their idle CPU does not represent a blocked spinning wait.
At 8/32 callers, polling's oversubscription cost reverses its single-caller
RTT benefit.

Batching narrows the transport-only opportunity. Across all twelve cells,
the futex/gRPC ratio of paired-cell mean native CPU is 0.401–0.888, but p99
is not universally better: at 32 callers and sixteen transactions/frame,
futex frame p99 is 11.2% worse for one stage and 11.5% worse for eight.
The eight-stage cell also uses 13.4% more client CPU. These adverse cells
remain in the evidence; none is corrected by a scalar factor or hidden by
the representative table.

Ownership remains explicit: protobuf encoding allocates an owned Go payload,
RpcBus copies it into the bounded arena, native parsing uses a per-frame
protobuf arena, and Go decodes an owned reply before releasing its SHM guard.
There is no claimed end-to-end zero copy. Each direction reserves 8 MiB per
caller; this prototype is not the production API's full 64 MiB contract.

The published v0.5.1 Go module failed to build because its `_core_local`
headers/sources were absent. This study uses a scratch workspace and core
symlink from the exact pinned upstream clone, not a product SDK replacement.
Tachyon lacks per-call cancellation/deadlines in this binding; failed peers
are bounded only by the experiment supervisor. Graceful peer closure must
precede daemon shutdown. Restart/recovery, typed error parity, authentication,
permissions and deployment compatibility are not qualified by successful
transaction receipts. These limits block a production cutover.

#### Marked comparison: which arms are comparable

| Arm | Where measured | Fixture and scope | What it answers | Result |
|---|---|---|---|---|
| Streaming gRPC | this study | actual bessd, one `ControlV2Service`, maintenance loop and packet path live | transport cost of the production API | baseline |
| Tachyon futex | this study | same daemon binary, same service, scratch listener overlay | can a local RpcBus replace gRPC's transport? | native CPU 0.401–0.888 of gRPC; p99 lower in 10 of 12 cells, 11.2–11.5% worse in two adverse cells |
| Tachyon max-threshold polling | this study | same | does a spinning transport pay off? | only at 1 caller; 19.9 ms and 111 ms p99 at 8 and 32 callers |
| Cap'n Proto RPC v1.5.0 | the Cap'n Proto / FlatBuffers section above (2026-11-11) | benchmark-only C++ server, **not bessd**, 8-stage fixture, no maintenance loop | transport cost without gRPC's server | 28–35% lower wall than gRPC+protobuf at one transaction per message |
| gRPC + FlatBuffers | same section | same benchmark server, gRPC transport kept | codec cost at the same transport | 26–42% faster than gRPC+protobuf when batched |

**No four-way ranking exists, and none is implied.** The Cap'n Proto and
FlatBuffers arms time a benchmark server that has no maintenance loop, packet
path, retained streams or real daemon entry point; the Tachyon arms time bessd
itself. Their CPU and latency figures therefore answer different questions and
must not be placed in one table or ratio. The valid Tachyon comparison is the
gRPC column of the table above, where daemon, service, CPUs, frame contents and
receipt checks are identical. A four-way table would need either the
benchmark-only server rebuilt to serve Tachyon or the Tachyon listener added to
that fixture; neither was run.

Raw: `.scratch/evidence/cross-stack-budget-audit/rpc-real/`,
`rpc-real-derived.json`, `rpc-real.log.power.jsonl`; sources remain in
`.scratch/rpcalt/`. This is a measured transport option, not a claim that
rewriting the dataplane in C/C++ fixes a network bottleneck.

### Native allocator capacity is not an RSS partition (2026-11-15)

The earlier remaining-86-MiB observation is not a fixed allocation bucket.
`GetResourceStatus` subtracts admitted allocator capacity and a startup baseline
from the current working set. With an explicit memory limit and ordinary pages,
this run's working set is process RSS. Automatic cgroup discovery instead uses
the cgroup working set; those scopes must not be mixed.

The powered, ordinary-glibc diagnostic in `native-attribution/` retained these
snapshots before correcting cold allocation estimates (MiB):

| Snapshot | RSS | Admitted capacity | Normal-backend resident pages | glibc live chunks | Signed residual |
| --- | ---: | ---: | ---: | ---: | ---: |
| Before population | 1200.754 | 1294.411 | 1027.453 | 43.012 | -162.430 |
| 1M sessions | 1849.391 | 1760.012 | 1383.188 | 331.296 | 20.606 |
| After `malloc_trim(0)` | 1849.277 | 1760.012 | 1383.188 | 331.306 | 20.492 |

The baseline is 72,113,889 bytes. The negative initial residual already disproves
an interpretation as unexplained resident bytes. Backend residency uses
`mincore` over ordinary heap segments, including free pages and metadata;
allocator charges need not all be faulted. Neither it nor glibc live chunk
capacity is an exclusive partition of process RSS. Trimming removed only
118,784 RSS bytes, so retained free glibc chunks do not explain the loaded gap.

Source inspection and actual glibc size-class probes found 55,000,000 omitted
capacity bytes at 1M sessions: 16 bytes per F-TEID map node, 16 per two-rule
snapshot vector, and 23 per one-F-TEID snapshot vector. The node allocator now
charges actual chunks through `AdmittedGlibcAllocator`; snapshot vectors and
optional range storage likewise charge `MallocBytes`, not element payloads.
Refusal must leave the index/session unpublished. Seven F-TEID/counter contracts
and thirteen session-store contracts pass, including refused-node admission.

For corroboration, loaded-minus-initial RSS grew 680,144,896 bytes; normal-backend
residency grew 373,014,528 and glibc live capacity grew 302,287,520. Their growth
sum differs from RSS growth by 4,842,848 bytes, but the quantities have different
semantics and sampling times. That difference is **not** a proven physical
allocation bucket. Neither a small nor a negative residual means every byte has
been attributed; no 100%-attribution claim is made.

The powered `native-exact/` retake validates the corrected allocator path at
the same 1M population and configured spaces. Loaded glibc admission is
325,110,560 bytes, up 55,006,368 from the diagnostic above; normal admission is
unchanged at 1,575,401,985. This is corrected accounting, not an RSS saving.
The F-TEID index charges exactly 112,000,000 glibc bytes, and session snapshots
charge 176,005,472. Loaded RSS is 1,938,608,128; total admission is 1,900,512,545
and the baseline is 71,978,721, yielding a **negative** 33,883,138-byte residual.

Glibc live capacity grows 302,197,280 bytes from initial to loaded, while glibc
admission grows 299,602,752. The remaining 2,594,528-byte growth difference is
not yet assigned to individual control/transport allocations. It is neither
zero nor proof of that many resident pages. The actual capacity-accounting bug
is fixed without inventing a complete physical-RSS partition.

All 1000 FAR modifications complete, with zero refusals/timeouts and exact
1M reconciliation; daemon/upfd shutdown succeeds. The driver is deliberately
terminated after its completed workload. Lane peak is 4,185,968,640 bytes with
zero OOM events. Lane peak plus the 100ms-sampled terminal maximum is
5734.1 MiB; this is not a hard aggregate cap. All 2356 power-trace records have
AC on and turbo disabled. The allocator observer makes this a diagnostic,
not another latency reference.

### Packet candidates do not clear the landing gate (2026-11-16)

The two queued packet candidates were measured against their common parent
(`e339f5e0`) with the format-preserving `live_perf` ABBA: eight palindromic
rounds, two seconds each, worker on CPU 8, control on CPU 6, buffers 32768,
ordinary pages. Each candidate is one commit on `e339f5e0`: `f2f09179`
(head ownership per batch, D-204) or `b86fe273` (two-store `PacketRef::reset`).
Both trees predate `--mem_backing`; the launcher maps that harness flag to
`-m 0`. Module rows are ns/packet above `M.base`, so a framework shift does not
appear nine times.

| Test | develop | D-204 tip | Change | Pairs | develop | Reset tip | Change | Pairs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| M.base | 10.47 | 10.43 | -0.4% | 4/8 | 10.74 | 12.73 | +18.5% | 8/8 |
| M.macswap | 1.58 | 1.55 | -1.9% | 5/8 | 1.88 | 2.56 | +36.5% | 8/8 |
| M.ipswap | 5.18 | 5.59 | +7.9% | 7/8 | - | - | - | - |
| M.update_ttl | 6.42 | 7.10 | +10.6% | 7/8 | - | - | - | - |
| M.static_nat | 11.48 | 11.55 | +0.7% | 6/8 | - | - | - | - |
| M.ip_checksum | 9.02 | 9.36 | +3.8% | 6/8 | - | - | - | - |
| M.ip_checksum/verify | 9.16 | 9.24 | +0.9% | 3/8 | - | - | - | - |
| M.l4_checksum | 12.92 | 13.11 | +1.5% | 6/8 | - | - | - | - |
| M.l4_checksum/verify | 7.70 | 8.05 | +4.6% | 6/8 | - | - | - | - |
| F.floor | - | - | - | - | 4.18 | 2.75 | -34.3% | 4/8 |
| F.size/1500 | - | - | - | - | 4.15 | 2.75 | -33.7% | 3/8 |
| F.flowgen | - | - | - | - | 109.84 | 112.67 | +2.6% | 8/8 |

In D-204 (`f2f09179`), `M.base` and `M.macswap` do not call `HeadsOwned`; all
five modules modified to call `HeadsOwned` before their packet loop (`IPSwap`,
`UpdateTTL`, `StaticNAT`, `IPChecksum`, `L4Checksum` non-verify) regress by
0.7–10.6%, with `M.update_ttl` (+10.6%) and `M.ipswap` (+7.9%) slower in 7/8
pairs. Walking the `rte_mbuf*` batch a second time while `WritableHead` still
checks length per packet costs more than the inline `RTE_MBUF_DIRECT && refcnt == 1`
check when mbuf headers are already in L1. In `PacketRef::reset` (`b86fe273`),
`F.floor` and `F.size/1500` (`Source -> Sink`) never call `PacketRef::reset()`;
their apparent -34.3% / -33.7% delta is four `base` rounds stepping to
`5.54–5.78 ns` while four match `cand` at `2.74–2.76 ns` (4/8 and 3/8 pairs).
Every cell that calls `PacketRef::reset()` regresses in 8/8 pairs: `F.flowgen`
(`FlowGen`) +2.6%, `M.base` (`Rewrite`) +18.5%, and `M.macswap` +36.5% above
`M.base` (`12.62 -> 15.29 ns` total), where storing two 16-byte vectors right
before `Rewrite` scalar-writes `pkt_len` and `data_len` inside the second
16-byte region loses to `rte_pktmbuf_reset`. Both candidates were queued under
the rule that each lands only on a measured gain; **neither lands**, and both
branches are archived as bundles before deletion.

### Applying the Tailscale lessons to this stack

[Tailscale's wireguard-go work](https://tailscale.com/blog/more-throughput)
separates three costs: syscalls, per-packet kernel-stack traversal, and checksum
work. `sendmmsg`/`recvmmsg` reduce the first; UDP GSO/GRO also reduce the second.
Batching must survive the whole pipeline, not stop at one interface.

For the SDK, bounded transaction batches and outstanding windows amortize
transport overhead without making queues or retained payloads unbounded.
The real-daemon transport experiment above also shows why caller count,
batch size, tails and idle CPU must be measured together: a cheaper syscall
path does not guarantee better tails under oversubscription.

For the dataplane, retain existing packet batches and qualify ownership/reset
changes on actual busy-worker paths. TUN/socket GSO is not automatically an
optimization for a DPDK path. Kernel UDP offloads additionally require the
correct checksum/segmentation contract; enabling GRO without splitting the
received segments correctly would break datagram framing. No PFCP socket
offload or language rewrite is introduced by this audit.

## Final product dimensioning, floor vs tradeoff verdict, and takeaways (2026-11-16)

The complete dimensioning tables (per-account 1M memory ledger, 0-to-1.494M
session scaling matrix, throughput/churn/overload matrix, and 4-quadrant
floor-vs-tradeoff table) live in
[design.md](design.md#final-product-dimensioning-and-floor-vs-tradeoff-verdict-2026-11-16).
Summary of the landed state on `upf/main` (`33208e5`) + `bess/develop`
(`e38f36d1`):

1. **1M-session memory fits inside 4.1 GiB (`< 6 GiB` tab+lane envelope):**
   `bessd` loaded RSS is **1,848.8 MiB** (`1,812.5 MiB` admitted: `1,575.4 MB`
   normal/DPDK + `325.1 MB` glibc, startup baseline `68.6 MiB`, signed residual
   `−32.3 MiB`, unassigned glibc growth `2.59 MB / 0.86%`). `upfd` holds
   **1,511 B/session** of live heap (`1,441 MiB` at 1M, down 40% from
   `2,518 B/session`) and peaks at **1,866–1,897 MiB (`GOGC=10`)**,
   **2,051–2,058 MiB (`GOGC=25`)**, or **2,328–2,329 MiB (`GOGC=50`)**, for a
   combined product lane peak of **3,888–4,089 MiB** at `GOGC=10/25` with zero
   OOM events.
2. **Minimum floor to maximum scale:** Empty floor is **125–180 MiB** on **2
   cores** (`upfd` 20–48 MiB + `bessd` 68.6 MiB baseline + 33.6 MiB at 8,192
   buffers); the 65,536-session sizing profile is **~425 MiB** (`[INFERENCE]`); marginal
   slope is **~3.7 GiB per 1M sessions** at `GOGC=25`, with a power-of-two step
   in `upf/fteids` (`SharedExactIndex`, $72\text{ B} \times 2^k$) at 747,094 and
   1,494,204 keys and a fixed **100.3 MiB per route domain** when destination
   routing is enabled.
3. **Hotpath and control-plane capacity:** One worker core forwarded **7.25 Mpps
   per direction (14.5 Mpps total)** with the October graph; today's costs more
   ([2027-01-02](#2027-01-02-where-the-session-graphs-cycles-went)). On 1 `upfd` P-core + 1 `bessd` control
   P-core (`no_turbo=1`), 1M sessions sustain **1,000/s** modifications at
   **3.24–4.29 ms p99** (12–22% of one `upfd` core) and saturate at **10,000/s
   URR**, **3,461–4,113/s FAR/PDR/QER**, and **1,007/s replacements**, refusing
   excess load above capacity (10K–100K/s) with **PFCP cause 75** and zero
   timeouts or UDP drops.
4. **Floor vs. optimal tradeoff:** `bessd` packet hotpath (allocations and layout;
   its cycles were not, see [2027-01-02](#2027-01-02-where-the-session-graphs-cycles-went))
   and `bessd` memory accounting are **at their structural floor**; `upfd` N4 overload/tick
   handling and `upfd` session memory (`GOGC=25`, pre-encoded wire payloads,
   persistent transaction streams) are **at their optimal Go tradeoff point**,
   sitting **427–647 B/session** above the theoretical `864–1,084 B/session`
   pointer-free slab floor.

## Re-measurement: 2 MiB hugepages, grpc 1.85.0 and the TCP/P A/A control (2026-11-19)

Three re-measurements follow the 2026-11-16 dimensioning. All runs have AC on
and turbo off, checked by `power_guard.py` (every observation valid). They use
the release builds listed with sha256 in
`.scratch/evidence/remeasure-20261117/remeasure-binaries.sha256`. The host
now reserves 1,024 × 2 MiB hugepages (2 GiB) at boot, and no 1 GiB pages.

### Hugepage tables were charged by an unmapped 1 GiB page size (fixed in bess #153)

The first 1M `--bess-mem-backing hugepages` run on `bess/develop` `e38f36d1`
did not fill: bessd refused 813,222 of 1,000,000 establishments from session
186,778 onward. Each refusal said `refusing 1073741824 bytes (1024 MB) ...
1436 MB in use`. The cause: under `--in-memory`, DPDK lists every page size
the kernel offers, including 1 GiB with no pages reserved, largest first
(`eal_hugepage_info.c`). The charge took the first list's page size, so every
hugepage table charge rounded up to 1 GiB. Bess #153 (`dd22783d`) charges by the page size
of the lists that hold segments. The same 1M hugepage fill then completes with
0 refusals. The discarded runs are kept in `discarded-1gib-charge-bug/`.

### 1M sessions: normal vs 2 MiB hugepages × grpc 1.83.2 vs 1.85.0

Setup: 1,000,000 sessions, FAR modification at 1,000/s for 10 s over UDS,
`GOGC=25 GOMEMLIMIT=2400MiB`, bessd/upfd/lane limits 2,600/2,900/4,600 MiB,
16,384 buffers, CPUs 6 (bessd control), 4 (upfd), 8 (worker), 10–11
(driver). One bessd (#153 build, tree `8972ee53` = `dd22783d`), plugin and driver in every arm. upfd is
built from `bd34d7d` (grpc 1.83.2, x/net 0.60.0) or `9a8007f` (grpc 1.85.0,
x/net 0.62.0). Order: palindrome N32 N50 H50 H32 H32 H50 N50 N32.

| Run | p99 ms | bessd RSS MiB | `hugetlb` MiB | bessd admitted MiB | bessd cgroup peak MiB | upfd peak MiB | Lane peak MiB | upfd CPU ms/s | GC CPU in window s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 01 normal, 1.83.2 | 16.8 | 1,832.0 | 0 | 1,832.0 | 1,813.9 | 2,089.1 | 4,031.2 | 306.0 | 1.97 |
| 02 normal, 1.85.0 | 1.6 | 1,837.6 | 0 | 1,837.6 | 1,823.4 | 2,035.1 | 3,970.5 | 113.3 | 0 |
| 03 hugepages, 1.85.0 | 0.4 | 371.8 | 1,486.0 | 1,857.8 | 1,831.8 | 2,057.6 | 4,006.1 | 110.5 | 0 |
| 04 hugepages, 1.83.2 | 0.6 | 371.9 | 1,486.0 | 1,857.9 | 1,831.5 | 2,078.1 | 4,020.5 | 111.3 | 0 |
| 05 hugepages, 1.83.2 | 0.4 | 372.5 | 1,486.0 | 1,858.5 | 1,831.5 | 2,107.2 | 4,056.2 | 111.0 | 0 |
| 06 hugepages, 1.85.0 | 0.4 | 372.3 | 1,486.0 | 1,858.3 | 1,830.0 | 2,074.8 | 4,020.8 | 107.5 | 0 |
| 07 normal, 1.85.0 | 1.8 | 1,837.2 | 0 | 1,837.2 | 1,813.1 | 2,085.6 | 4,014.2 | 110.8 | 0 |
| 08 normal, 1.83.2 | 1.6 | 1,837.1 | 0 | 1,837.1 | 1,812.6 | 2,075.1 | 4,002.5 | 111.3 | 0 |

Every run completed 997.8–999.8 cycles/s, with 0 timeouts, 0 refusals and 0
OOM kills. `HugePages_Free` was 1,024 before and after every run.

- **Hugepages do not change the memory budget.** The same 1.49 GB of DPDK
  tables moves from anonymous memory into `hugetlb`, and the cgroup charges
  both (`memory_hugetlb_accounting`). bessd cgroup peak is 1,830–1,832 MiB
  with hugepages against 1,813–1,823 MiB normal (+13 to +18 MiB: the heap
  maps whole 2 MiB pages, 1,486.0 MiB mapped for 1,481.1 MiB allocated). The
  lane peak is 4,006–4,056 against 3,971–4,031 MiB. RSS drops from
  1,832–1,838 to 372 MiB only because RSS does not count `hugetlb`.
- **Hugepages lower the FAR-1K tail.** p99 is 0.4–0.6 ms in all four
  hugepage runs. In the three normal runs without a GC cycle it is
  1.6–1.8 ms. The ranges do not overlap. bessd CPU is 1,126–1,128 ms/s
  against 1,131–1,134 ms/s (the worker polls one full core in both).
  `[INFERENCE]` Fewer TLB misses on the 1.49 GB session tables is the likely
  mechanism; no TLB counters were collected.
- **grpc 1.85.0 / x/net 0.62.0 is neutral.** With run 01 excluded, upfd CPU is
  107.5–113.3 ms/s and p99 differs by at most 0.2 ms between gRPC versions at
  the same backing. upfd peak is 2,035–2,086 MiB (1.85.0) against
  2,075–2,107 MiB (1.83.2). Run 01 (p99 16.8 ms, upfd 306 ms/s) holds the
  only Go GC cycle in any measured window (1.97 s GC CPU). It is GC phase,
  not the gRPC version: run 08, the same binary, shows 1.6 ms and 111 ms/s.

Evidence: `.scratch/evidence/remeasure-20261117/0[1-8]-*`, `analysis-1m.txt`,
`campaign-1m.sh`, `analyze-1m.py`.

### TCP/P c1 A/A

See [the A/A control](#same-binary-aa-control-closes-the-tcpp-c1-gate-2026-11-19):
fresh daemons of one binary differ by about 2% IPC at equal
instructions/packet, so the TCP/P c1 gate is closed.

## Backlog-only session-write grouping: rejected (2026-11-21)

Fixed-lane batching ([#89](https://github.com/krsna1729/upf/pull/89))
improved FAR goodput but regressed light-load p99 and delete goodput.
The follow-up used no timer and grouped only upserts under N4 backlog.
The final control used one `upfd` binary with grouping off/on, in two
power-guarded ABBA rounds: 1M sessions, `GOGC=25`, BESS `767725a6`,
plugin from `342eed6`. Each cell reconciled to 1M with no pending or
uncertain outcomes and no timeouts. With grouping off, applied BESS
transactions equaled accepted PFCP messages in every cell.

| Mode | Goodput at 10K/s offered, off → on | p99 at 1K/s offered, off → on |
|---|---:|---:|
| FAR | 8,996 → 9,114/s (+1.3%) | 5.32 → 8.13 ms |
| Replace | 1,728 → 1,898/s (+9.9%) | 7.98 → 12.25 ms |
| Establish | 7,796 → 8,281/s (+6.2%) | 7.81 → 8.85 ms |
| Delete | 6,082 → 6,506/s (+7.0%) | 10.06 → 15.09 ms |

Each value is the median of four runs. At 10K/s, FAR used 0.824 applied
BESS transactions per accepted message with grouping on, below the 0.9
gate. Its goodput gain missed the +3% gate, and all four light-load p99s
exceeded the +10% limit. One grouping-on replace run reached 408.46 ms
p99 with 818 refused messages; that cell overlapped the desktop collector
(see the next section), so it is not evidence against grouping. The FAR,
establish and delete tail failures come from cells without an overlap.
Deletes were never grouped and recorded
no commit-queue waits in the 1K/s delete cells; the delete tail's cause
was not isolated. Do not ship either batching design.

Evidence: `.scratch/evidence/grouping-paired/results.txt`, `harness.sh`
and `churn-*/run/campaign.json`.

## Host confounder: the desktop agent-usage collector (2026-11-21)

The desktop shell (`quickshell -n -p /usr/share/omarchy/shell`) runs its
agent-usage collectors every 900 s, at :12:37, :27:37, :42:37 and :57:37
on this host (journal: `qml: agent-collectors`). On the cells it overlaps,
`upfd` refuses work with "session worker queue full" for about 4–5 s. The
refusals start about 1 s after the firing. The effect reaches the next cell.

Every churn cell in this session that overlapped a firing (in
[start − 2 s, end]) was the extreme outlier of its campaign:

| Campaign | Run | Cell | p99 | Refused |
|---|---|---|---:|---:|
| backlog-batch | 3-B | replace 1K/s | 414.56 ms | 935 |
| dispatcher-only | 1-A | FAR 1K/s | 65.42 ms | 0 |
| grouping-paired | 2-B | replace 1K/s | 408.46 ms | 818 |
| establish-allocs | 2-B | FAR 10K/s | 680.54 ms | 180,542 |
| pfcp-create-scratch-r2 | 3-A | replace 1K/s | 613.95 ms | 1,984 |
| native-write-cost-r2 | 1-B | replace 10K/s | 889.65 ms | 279,237 |
| native-write-cost-r2 | 3-A | delete 10K/s | 1,246.68 ms | 43,572 |
| fteid-key-allocs | 4-A | replace 10K/s | 863.02 ms | 258,608 |
| payload-field-binding | 1-A | replace 1K/s | 521.93 ms | 1,646 |
| payload-field-binding-r2 | 1-B | replace 1K/s | 465.11 ms | 808 |

A firing hits one or two cells per 25-minute campaign, in either arm, so
it can flip a four-run median of the 1K/s p99 gate. The ABBA harness now
starts each pair of arms 15 s after a firing. The scorer refuses a campaign
with any cell within [start − 15 s, end] of a firing; that window also
covers the spill into the next cell. Evidence:
`.scratch/evidence/collector_overlap.py`, `collector-instants.txt`,
`backlog-batch/churn-abba.sh` (`wait_for_gap`) and
`establish-allocs/score.py`.

[INFERENCE] The mechanism is CPU or memory-bandwidth contention from the
collector on the shared cores. No scheduler trace was taken.

## Deletion worker time: the counter read is the largest wait (2026-11-23)

The transaction timeline above splits the reply path. The same trace of commit
`358706b`'s delete mode, read with Go's blocking profile
(`go tool trace -pprof=sync`), shows where a session worker's time goes. It is
a diagnostic build: its markers add CPU, so the shares transfer and the
absolute times do not.

Window: 1,000.7 ms, 6,399 joined requests, 6,398 commit returns/s, 6,405
server frames. The eight session workers spent 6.871 s of their 8.006 s of
wall time blocked inside `sessionWorker` → `answerSession`; the rest is their
own CPU work and the worker loop. Inside that handler:

| Wait | s | Share of the 6.871 s |
|---|---:|---:|
| `terminationReports` → `windowsOf` → `readBatch.read` | 4.262 | 62.0% |
| — waiting for a round (`<-start`, `<-done`) | 3.379 | 49.2% |
| — its own `get_counts` RPC (`InvokeAction`) | 0.882 | 12.8% |
| `remove` → `Apply` → `Transaction.Commit` → gRPC `RecvMsg` | 2.609 | 38.0% |

The daemon's apply is inside the second row, not beside it: the timeline's
apply median is 17.6 µs against 408 µs of mean commit wait, so the erase's
38% is almost all the reply crossing the transport.

`readBatch` sends one `get_counts` per round, and the round's first member
sends it; the other members wait on the round's channels. The marker
therefore counts rounds, not readers: 2,324 sends/s against 6,398
deletions/s. [INFERENCE] Most deletions join another worker's round and wait
without a marker of their own.

Consequences:

- At eight workers a deletion is blocked about 62% on its usage read and 38%
  on the erase reply. Both are round trips to bessd.
- A change that only moves CPU does not move this ceiling; one that removes a
  round trip does. Removing the read would leave the erase reply as the only
  wait, and the apply probe already measured a delete commit ceiling of
  13.2K/s at higher concurrency, so the transport reply would then bind.
- The round barrier belongs to `readBatch` (one round in flight per module),
  not to the datapath read. `Counts` takes one bounded hold
  (`kEntriesPerHold`) and reports at most the session's own action cells.

Evidence: `.scratch/evidence/transaction-timeline/358706b/delete/`
(`transactions/quality.json`, `transactions.go.trace`), and
`go tool trace -pprof=sync transactions.go.trace`.
`.scratch/evidence/workers-probe/findings.md` holds the apply-probe numbers.

**Bound on removing the read.** A throwaway binary that skips
`terminationReports` (its answers then carry no usage — diagnostic only, not
a candidate) ran delete at 20K offered, ABBA, the same 1M stage: goodput
7,306 → 14,376/s (+96.8%), p99 205.8 → 103.7 ms, median peak 1,673.9 →
1,667.8 MiB, no timeouts or refusals. That is an upper bound: the skip also
drops the usage IEs from the PFCP answer, which a real change keeps. Removing
the read alone is therefore worth about twice the delete goodput, and the
erase reply becomes the limit. Evidence: `.scratch/evidence/read-skip/`
(`run.sh`, `churn-*/run/campaign.json`).

## Deletion worker time after the counted erase (2026-11-25)

#104 removed the usage read: the erase returns the session's counters as its
operation's observed bytes (BESS D-210), so one N4 delete makes one round
trip. The same transaction-timeline capture, one cell at 1M resident sessions
and 10K/s offered deletes, shows the new split. Diagnostic build: shares
transfer, absolute times do not.

Window: 1,003.4 ms, 9,446 joined requests, 9,421 commit returns/s, 9,461
client frames, 9,454 server frames; no perf loss, clock drift 30 ns. The
eight session workers spent 6.666 s of their 8.027 s (83.0%) blocked inside
`sessionWorker` → `answerSession`, all of it in `removeWithUsage` →
`ApplyObserved` → `Transaction.Commit` → gRPC `RecvMsg`. The window recorded
one `get_counts` return: the usage read is gone (2,328/s before), and the
erase reply is the only round trip left in the handler.

| Timeline edge (median) | µs |
|---|---:|
| PFCP decode to encode | 2.62 |
| encode | 1.34 |
| send to the daemon's frame read | 280.54 |
| control lock | 0.97 |
| apply | 18.4 |
| daemon `Write` (the reply) | 205.41 |
| `Write` to the Go receive dispatch | 160.58 |
| receive dispatch to the decoded reply | 94.02 |
| `Write` to the decoded reply | 291.32 |

The edges overlap: the daemon's write and the Go receive cross in the
transport, so the rows are not added. The reply's daemon write is the largest
single interval. The cell completed 61,114 deletes in 6.57 s (9,302/s) at
the same 10K offer where the 2026-11-22 capture completed 50,891 (7,669/s);
the higher completed rate also means its transport medians are not a
before/after comparison with the table above.

**Chosen next cut: a second control connection, not batching.** The SDK
keeps up to 32 persistent transaction streams on one HTTP/2 connection; in
this window every frame carried one transaction (`frame_sizes {1: 9454}`),
and a commit waits on its own stream's reply. Filling frames would need a
batching delay, which the 2026-11-22 review already refused and which adds
latency to the wait being removed. The remaining wait is the reply crossing
one transport, so the candidate is a second gRPC connection carrying half
the streams: a second HTTP/2 transport, reader and flow-control window, with
no daemon change. Screen it first at the documented CPU allocation on delete
alone; only a clean ABBA/BAAB campaign above can ship it, and a screen with
no lower delete wait drops it.

Evidence: `.scratch/evidence/transaction-timeline/main-trace/delete/`
(`campaign.json`, `transactions/quality.json`, `transactions.go.trace`), and
`go tool trace -pprof=sync transactions.go.trace`.

## 2026-12-16: session decode allocations and WatchEvents filtering

**Observed cost.** The current BESS/UPF combination regressed the far-churn
point at 100k sessions and 10k offered cycles/s. In `docs/performance.md`'s
recorded diagnostic, BESS `WatchEvents` copied every `bess.transaction` into
a filtered stream's read buffer and woke its reader, while upfd's filtered
watcher discarded those events; the UPF plugin's `DecodePdr` also allocated
mask/value vectors and range flags for every PDR and `DecodeSession` grew its
vectors by `push_back`. The control worker was mostly blocked in the reply
transport; both avoided copies and allocations sit on the control path.

**Changes.**
- BESS `EventHub::Read` filters event types in place without copying skipped
  events, and only matching hashed reader bits (or unfiltered readers/losses)
  wake a reader. `WatchEvents` passes its request filter to the hub.
- UPF `SessionValue::Pdr` stores fixed 48-byte key arrays (44 UL, 48 DL) instead
  of vectors; `DecodePdr` uses a 32-bit range-field mask, `DecodeSession`
  reserves its vectors, and lookups take byte spans.

**Measurements.** Same machine, 100k resident sessions, 10k offered far cycles/s
for 10 s, 8 session workers, control CPU 6, upfd CPU 4, worker CPU 8, clients
CPUs 10-11; `--bess-mib 3000 --upfd-mib 5300 --lane-mib 7872`, normal backing,
131072 buffers.

| Arm | Completed cycles | p50 cycle | completed cycles/s | load |
|---|---:|---:|---:|---:|
| old baseline (A), before fixes | 99,660 / 99,920 | 4.09 / 4.48 ms | 9,945 / 9,972 | 2.95 / 4.63 |
| pre-fix candidate (B) | 91,432 / 91,855 | 44.79 / 46.14 ms | 9,105 / 9,131 | 4.17 / 3.62 |
| fixed candidate / baseline, ABBA | A 99,994 / B 99,928 / B 100,000 / A 99,988 | A 1.10 / B 1.31 / B 1.12 / A 1.15 ms | 9,972-9,979 | 2.31 / 2.76 / 3.20 / 3.12 |

The 14:07 ABBA pair had both arms complete the 10k offered rate within the
single-run spread. Isolated component pairs:
- Plugin-only ABBA (5,000 sessions, 20k offered, 3 s, same pre-final BESS):
  old completed 33,979 / 34,960 versus new 36,237 / 35,715 (+4.4% average;
  both new runs above both old), completed cycles/s 11,102 / 11,422 versus
  11,837 / 11,667.
- BESS-only ABBA (same plugin/upfd, 100k sessions, 10k offered, 10 s): old
  stage `db74b6d7` p50 2.52 / 3.34 ms versus fixed 1.14 / 1.26 ms; completed
  99,982 / 99,998 versus 100,000 / 99,731 at load 2.0-3.2.

**Decision.** Keep both. The 100k point recovered from the 8.0-8.5
percentage-point completion gap (8,145-8,568 refused versus 80-340) to
baseline parity; the remaining control cost is the reply crossing the
transport, not these decode or watcher paths.

Evidence: `.scratch/evidence/latest-20261216/diag-stack/{A1,B0,A2,B1}`,
`plugin-abba/{old-1,new-2,new-3,old-4}`, `bess-abba/{old-1,new-2,new-3,old-4}`,
and `final-abba/{A-1,B-2,B-3,A-4}` under `latest-20261216/`.

## 2026-12-17: datapath mode dimensioning and the three-way graph reference

**Question.** Which of the three UPF datapath targets should carry a session
population, and what does per-session state cost per packet as the population
grows, the per-session action/QER limits change, the SDF masks multiply, or the
memory backing changes? The three targets are the module graph (`deploy/upf.yaml`),
masked `UpfAppliance` (`UPF_TARGET=appliance`) and session-major
`UpfSessionAppliance` (`UPF_TARGET=session-major`).

**Method.** `datapath/bench/upf_ab.cc` runs two datapaths on identical seeded
traffic in alternating ABBA rounds, with a byte-identical stream digest and
per-rule packet/octet check before either arm's timing is reported. The
appliance matrix compares masked against session-major through
`ci/bench-modes.py`; the graph reference uses the same client with the graph arm
against each appliance layout (`ci/bench-ab.sh --layout masked|session`). Worker
CPU 11, control CPU 9, 32-packet bursts, normal memory unless noted, 0.5 s
warmup, 1 s rounds, and `perf stat` counters on the appliance cells. The
recorded cells are the set covered by phases 1, 2, 4 and 5 of
`ci/bench-modes.py` (`--phases 1,2,4,5`); the 100k-session stride sweep (phase
3) was not run. Those cells were collected before the driver existed by the
scratch runner `build/run/perf-dim-evidence/run_matrix.sh` (not committed),
which set the performance governor and used the `perf-latest` staged bessd;
the driver now records the same commands. The graph reference run came from
the same scratch runner with the graph baseline and logged `cpu11=powersave`,
so its absolute ns is not directly comparable with the matrix cells. The host was the
i9-13900H workstation with turbo disabled. The timer numbers are
load-sensitive, so the ABBA round wins and the instruction/cycle counters carry
more weight than a single nanosecond value.

**10,000 sessions, 2 actions and 2 QERs per session (768 B stride).**

| target | UL ns/pkt | UL Mpps | DL ns/pkt | DL Mpps | VmHWM |
|---|---:|---:|---:|---:|---:|
| graph (single worker, reference run) | 328.7 | 3.04 | 338.3 | 2.96 | 358.5 MiB |
| masked appliance (`p1-n10k-2x2`) | 242.5 | 4.12 | 274.3 | 3.65 | 404.4 MiB |
| session-major appliance (`p1-n10k-2x2`) | 206.4 | 4.84 | 226.2 | 4.42 | 404.4 MiB |

Graph numbers come from the separate reference run (scratch runner, graph
baseline; no PMU counters; four ABBA rounds, both directions IDENTICAL,
governor powersave);
the appliance rows are the `p1-n10k-2x2` cell under the performance governor.
The graph run's own appliance arms were 240.0/274.5 masked and 203.8/222.6
session-major, close to the matrix cell; the graph row is not a controlled
apples-to-apples comparison with the performance-governed appliance rows.

**Population sweep.** `masked` / `session-major` ns per packet; ratio is
session/masked, and a value below 1 is faster session-major.

| sessions | UL masked | UL session | ratio | DL masked | DL session | ratio |
|---:|---:|---:|---:|---:|---:|---:|
| 1,000 | 194.8 | 175.2 | 0.90 | 209.2 | 203.4 | 0.97 |
| 10,000 | 242.5 | 206.4 | 0.85 | 274.3 | 226.2 | 0.83 |
| 100,000 | 903.6 | 771.4 | 0.85 | 946.1 | 739.5 | 0.92 |

The session-major stride is 768 B at 2/2, so 100k sessions occupy about
75 MiB of hot state; the masked tables grow independently. Memory VmHWM at 100k
was 627.5 MiB masked and 560.9 MiB session-major (normal pages).

**Per-session stride at 10,000 sessions.** Only the same two actions and two
QERs per session are programmed in every row; the columns are the session
table's configured limits (`--max-actions/--max-qers`), and stride is
`256 * max_actions + 128 * max_qers` bytes. This measures the cost of a sparse
session table with a large capacity stride, not the cost of 16 active rules.

| max A/Q | stride B | UL masked | UL session | DL masked | DL session | session IPC UL/DL |
|---|---:|---:|---:|---:|---:|---:|
| 2/2 | 768 | 242.5 | 206.4 | 274.3 | 226.2 | 3.35 / 3.56 |
| 4/4 | 1,536 | 243.5 | 217.3 | 279.7 | 228.5 | 3.17 / 3.52 |
| 8/4 | 2,560 | 246.8 | 227.8 | 275.1 | 234.1 | 3.03 / 3.44 |
| 16/4 | 4,608 | 245.4 | 228.9 | 273.6 | 238.9 | 3.02 / 3.37 |
| 16/16 | 6,144 | 246.3 | 236.1 | 716.0 | 634.1 | 2.93 / 3.62 |

The 16/16 DL-cell ns value (session 634 ns, masked 716 ns) is not a cache
cliff: the ABBA interval was 325–775 ns and both arms had the same cycle and
instruction counts as the 2/2 cell (session 550 vs 568 cycles; masked 631 vs
693; instructions 1,994 vs 2,022). We infer a host frequency/load excursion in
that timing window [INFERENCE; not measured directly]. The real cost of the
large capacity stride is memory: session-major VmHWM rose from 404.4 MiB at
2/2 to 534.6 MiB at 16/16, while masked stayed near 404.4 MiB. The chart uses
cycles per packet for this reason.

**Mask shapes and backing.** Sixteen distinct SDF mask shapes at 2/2 raised
both arms to about 500 ns/packet (UL 502.4 session / 552.9 masked; DL 489.7 /
584.4) and roughly doubled instructions (3,307 / 3,412 UL; 3,400 / 3,472 DL):
the shape diversity, not the layout, is the cost. Huge pages at 16/16 moved
most of the memory into hugetlb pages instead of reducing total footprint:
masked VmHWM 74.0 MiB + 104.0 MiB hugetlb = 178.0 MiB, session-major 73.3 MiB
+ 158.0 MiB = 231.3 MiB, vs 404.4 MiB masked and 534.6 MiB session-major on
normal pages at 16/16. The timing cells were close (session UL 224.5, DL 242.4;
masked UL 238.4, DL 264.8; cycle counts mixed), so the timing does not show a
TLB benefit; the total-memory reduction is the measured result.

**Decision.** Keep all three targets. Session-major is the best default for
session-dense, modest-stride deployments (2–4 actions/QERs): it beats masked by
roughly 10–18% in packet time and has the same standing memory at 10k, while
its stride cost is explicit and measurable. Masked is the fallback when
per-session capacity limits are large and the stride would dominate memory
(16/16: 404.4 vs 534.6 MiB), and session-major remained faster in every
measured cell, including 16 mask shapes. Graph remains the deployment that
uses separate modules, arbitrary features and multiple workers (its packet
worker count is a graph placement choice; the `feat/appliance-workers` change
adds `counters.worker_planes` to the two appliance targets). Do not use the
1,000-session numbers as a capacity rating; they show the fixed instruction
floor (about 1.75k UL / 2.0k DL instructions per packet) that dominates when
the table fits in cache.

**Reproduce.** Build the plugin with `-Dbench=true`, then run the appliance
matrix. `--set-governor` needs write access to cpufreq and restores the old
governors on exit; drop it if the host is managed externally. The script writes
one log per cell, `results.json`, and `results.md`:

```sh
PLUG="$PWD/build/run/perf-dim-plugin"
ci/bench-modes.py --out "$PWD/build/run/perf-dim-results" --plugin "$PLUG" \
  --set-governor --phases 1,2,4,5
```

The graph reference is the same A/B client without `--baseline-plugin`, with
absolute paths because `ci/bench-ab.sh` changes to `$TMPDIR` before it starts:

```sh
TMPDIR="$PWD/build/run" PLUG="$PWD/build/run/perf-dim-plugin" \
ci/bench-ab.sh "$PWD/build/run/graph-masked.log" \
  --sessions 10000 --rounds 4 --duration 1 --warmup 0.5 --verify 200000 \
  --dirs ul,dl --layout masked --max-actions 2 --max-qers 2 --counters
```

![Mode benchmark](mode-benchmark.svg)

## 2026-12-22: graph p50/p99/p99.9 latency next to throughput

**Question.** Report packet-path tail latency next to the graph composition
rate, and measure the instrumentation's own cost.

**Build caveat.** This reading used `build/bess/stage` after the 2026-12-21
vendor refresh (`buildtype=plain`, `optimization=plain`, bessd `5fa26054`).
The daemon was not compiler-optimised; its throughput and latency are a
plain-build observation, not a release-stage baseline.

**Instrumentation.** `ci/bench-graph.sh` adds two metadata attributes, each
written by a `Timestamp` after `set_n3_endpoint` (after every uplink ingress
branch merges) and after `tag_n6` (the downlink ingress tag), with one
`Measure` per direction immediately before its exit `Dump`. Every upstream path
to a reader has a writer; otherwise Measure is best-effort, gets no offset and
records no samples. Separate attributes keep the two reader scopes independent.
The histogram has 100 ns resolution and 10 ms range; the lane also prints the
sample count above that range (`ul_above`, `dl_above`), so a clipped percentile
is visible. The measurement window starts after the ingress tag and ends just
before the exit Dump (includes decap, PDR, meter, packet-rate, counter, router,
encap and transport modules; excludes ingress `Rewrite`/`SetMetadata` and exit
`Dump`). `LATENCY=0 ci/bench-graph.sh` applies the matching graph without
timestamps or Measures.

**Three 5 s rounds, one worker core, shared host load 0.6--1.3.** The
instrumented graph carried 1.68--1.83 Mpps uplink and 1.68--1.71 Mpps downlink
(3.35--3.54 Mpps input together). Latency below is the median of the three
rounds, with the round range where it matters:

| Direction | input Mpps (range) | p50, ns | p99, ns (range) | p99.9, ns (range) | above 10 ms, samples (range) |
|---|---:|---:|---:|---:|---:|
| uplink, delivered to N6 | 1.71 (1.68--1.83) | 6500 | 18800 (17800--23000) | 1028400 (51400--10000000*) | 0 (0--64) |
| downlink, delivered to N3 | 1.71 (1.68--1.71) | 10000 | 21700 (17600--22300) | 36300 (35600--36600) | 0 (0--32) |

\* The uplink round with 64 samples above 10 ms clips p99.9 at 10,000,000 ns;
the other two rounds' p99.9 were 1,028,400 and 51,400 ns. The uplink exit is
the QER MBR's 1000 kbit/s delivered flow (`0.003 Mpps`), so its histogram has
roughly 3,000 packets/s and p99.9 is a handful of packets; these tails are
scheduler stalls on the shared host, not per-packet chain cost. The downlink
exit is unmetered but had 32 above-range samples in one round; its p99.9 was
still below 40 us. These are lab observations on a shared host, not a
deployment latency claim.

**Observer overhead (ABBA).** Two 3 s rounds per arm, plain / instrumented /
instrumented / plain, load average 0.7--1.0. Input Mpps were:

| arm | round 1 | round 2 | mean |
|---|---:|---:|---:|
| plain (control) | 3.433 | 3.748 | 3.591 |
| instrumented (first) | 3.514 | 3.523 | 3.519 |
| instrumented (second) | 3.481 | 3.528 | 3.505 |
| plain (control) | 3.678 | 3.649 | 3.664 |

The instrumented arms were 2.0% and 4.3% below their neighboring plain arms
(about 3.2% mean overhead from the four `Timestamp` and two `Measure`
modules). Keep the plain control when comparing throughput with older
uninstrumented runs.

**Reproduce.**

```sh
ROUNDS=3 SECONDS_RUN=5 ci/bench-graph.sh
LATENCY=0 ROUNDS=1 SECONDS_RUN=3 ci/bench-graph.sh
```

Use the script of `cf4bcf8` or before for these numbers. Later ones leave out two
sources and let the uplink through its meter
([2027-01-02](#2027-01-02-where-the-session-graphs-cycles-went)), so their rates and
uplink latencies are not comparable with the ones here.

## 2026-12-22: one-million-session scale gate

**Question.** What does the session-major datapath pay per packet when every
session sends at the same long-run rate, and how do cache and TLB misses change
from 10K to 1M resident sessions?

**Build caveat.** The pinned BESS `25c92299` was the 2026-12-21
`build/bess/stage` (`buildtype=plain`, bessd `5fa26054`); its static BESS
archives were not compiler-optimised. These scale numbers are plain-build
observations, not a release-stage baseline.

**Method.** `datapath/bench/upf_ab.cc` at base `a36076b` plus this PR's bench
change ran against the pinned BESS (`25c92299`) with the UPF plugin built from
the same tree (`-Dbench=true`, `release`, normal memory). The session-major
layout has the default 2/2 stride; the seeded `UpfBenchGen` selects
`(state >> 16) % N`, so every session receives the same long-run share, with
32-packet bursts and 0% misses. Worker CPU 11 and control CPU 9, one 1 s window
after 0.5 s warmup, 100K-session and 10K runs with `K=20,000` exact-stream
checks and the 1M run with `K=100,000`; every run reported `exact stream and
per-rule counters PASS`. `perf stat` on the worker CPU counted the events below
per input packet (out/in was 1.0000 in all runs). The host was shared and the
runs were not isolated; these are scale observations, not an absolute
deployment rating. The 1M load was 290 s (3,449 sessions/s); VmHWM after load
was 2,106,432 kB (2057 MiB; 2.01 GiB), rising to 2,175,796 kB (2125 MiB)
after verification.

| sessions | load, s | VmHWM, MiB | ns/pkt | Mpps | L1-dcache-load-misses/pkt | LLC-load-misses/pkt | dTLB-load-misses/pkt | cycles/pkt | instructions/pkt |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 10,000 | 2.95 | 289 | 1040.71 | 0.96 | 11.89 | 0.20 | 0.51 | 1498.55 | 4705.38 |
| 100,000 | 27.65 | 445 | 1224.39 | 0.82 | 17.98 | 1.60 | 5.56 | 1776.29 | 4717.45 |
| 1,000,000 | 289.98 | 2057 | 1279.82 | 0.78 | 23.10 | 2.83 | 8.61 | 1992.61 | 4686.09 |

**Observation.** The instruction count stays flat (4.69K--4.72K per packet),
while the 1M run records 2.83 LLC-load misses and 8.61 dTLB-load misses per
packet against 0.20 and 0.51 at 10K. Cycles per packet rose 33% and ns/packet
23% between 10K and 1M; the cycles-per-ns implied by the logs differs across
runs (1.44, 1.45, 1.56), so these two ratios include host clock and contention
variation. The miss counts and flat instruction count are the stable
comparison. These counters cover the whole packet path, not one isolated
lookup, and do not establish that each miss is a dependent load. The pass
criterion used here was: load 1,000,000 sessions, pass exact-stream and
per-rule counter verification at `K=100,000`, and complete a 1 s window with
out/in 1.0000. No absolute ns/packet threshold was set.

**Reproduce.** The single-arm timing mode is `--only appliance --rounds 1`.
On a host where `perf stat -C` is permitted, run:

```sh
PLUG="$PWD/build/run/scale-plugin" ci/bench-ab.sh "$PWD/build/run/scale-1m.log" \
  --sessions 1000000 --rounds 1 --only appliance --layout session \
  --dirs ul --duration 1 --warmup 0.5 --verify 100000 --counters \
  --mem-backing normal --bessd-arg --mem_limit_mb=3000
```

On this workstation `perf_event_paranoid=2` requires root for the CPU-wide
counter, so the recorded run invoked `upf_ab` through `sudo -n env` with the
plugin's runtime library path.

### F-TEID lookup misses per lookup (2026-12-22)

**Question.** Can the F-TEID admission lookup be isolated from packet parsing,
meters, and routing to count cache and TLB misses per lookup?

**Build caveat.** `lookup_bench` was built with `-Dbuildtype=release`; its
measured `SharedExactIndex::LookupBatch` loop is inline in the header, but the
hashing step behind `hash_batch_` links the 2026-12-21 plain-build BESS
static archive (`build/bess/stage`, `buildtype=plain`, bessd `5fa26054`).
Compare these numbers only with plain-build runs until rebuilt against an
optimized stage.

**Method.** `datapath/bench/lookup_bench.cc` (new) drives
`bess::flow::SharedExactIndex::LookupBatch` over 1,000,000 distinct 25-byte
`FteidId`-width keys with a 1,048,576-key uniform hit stream and 4,000,000
lookups. `--batch 1` calls one lookup at a time; `--batch 32` is a full
32-packet burst (`kMaxBurst`; the actual burst size `n` can be smaller).
`--chain` (with `--batch 1`) stores a single-cycle permutation of all keys as
the returned values and builds each query key from the previous lookup's
returned value; the next lookup cannot issue until the previous lookup
returns. A check refuses a permutation that is not one cycle. The
benchmark initializes EAL with its normal-page test heap, sets up its table
and lookup input, then waits on `SIGUSR1`. With `--perf-ctl PATH --perf-ack PATH` it
writes `enable` to the perf control FIFO and waits for the `ack` before the
lookup loop, then writes `disable` and waits for that `ack`; the counters
therefore cover only the lookup loop. Worker CPU 11; a separate unprofiled
run gives `ns_per_lookup`. Host load average was not recorded and the run was
not isolated.

| mode | batch | ns/lookup | cycles/lookup | instructions/lookup | LLC-load-misses/lookup | dTLB-load-misses/lookup |
|---|---:|---:|---:|---:|---:|---:|
| stream | 1 | 451.01 | 612.27 | 693.83 | 0.439 | 2.337 |
| chain | 1 | 524.02 | 619.27 | 794.82 | 0.442 | 2.349 |
| stream | 32 | 108.11 | 204.80 | 464.62 | 0.046 | 2.346 |

**Observation.** Batching 32 lookups reduces cycles per lookup from 612 to
205 and LLC-load misses from 0.439 to 0.046, while dTLB misses stay near 2.34
per lookup. `--batch 1` issues one lookup per call; consecutive stream calls
are independent loop iterations. The chain row is the dependent path: each
iteration constructs its key from the previous result, and its LLC and dTLB
misses per lookup are nearly the same as the independent batch-1 stream
(0.442 vs 0.439 and 2.349 vs 2.337); its extra instructions (about 101)
include the in-loop key construction (four SplitMix64 calls and a copy);
stream mode also performs checksum work. [INFERENCE: the `rte_hash`
bulk path software-prefetches buckets and key slots for the batch and
overlaps independent per-key loads, so a line fetched by a prefetch is not
counted as a demand LLC miss; the LLC drop is not evidence of fewer memory
accesses.] The counters count misses per lookup, not proof that each
individual miss is a dependent load; the chain mode establishes the
inter-lookup dependency. `ns/lookup` comes from an unprofiled run and
`cycles/lookup` from the perf-controlled run, whose clocks differed; the
instruction and miss counts are the stable comparison. These numbers cover
the F-TEID admission lookup only; the `DirectionRecord` read that
`FteidOutputGate` performs, the masked PDR lookup and session configuration
access are separate stages and are not included.

**Gate definition (manual until a CI lane runs it).** Pin an i9-13900H P-core
(CPU 11), use the normal-page DPDK test heap, 1,000,000 keys of 25 bytes and
4,000,000 lookups. Stream batch 1 and batch 32 use the 1,048,576-key uniform
hit stream; chain batch 1 uses a single-cycle permutation of all 1,000,000
keys for the 4,000,000 lookups. All lookups and the value checksum must pass.
Take the median of
five runs for LLC and dTLB misses per lookup; fail when the median is more
than 10% above the recorded baseline. No absolute ns/lookup threshold is set.
The single-run values above are the initial baseline.

**Reproduce.** Build with `-Dbench=true`, then run each case once without
profiling (for `ns/lookup`) and once with the perf control FIFO:

```sh
meson setup build/run/lookup-build datapath -Dbench=true -Dbuildtype=release
ninja -C build/run/lookup-build lookup_bench
BIN=build/run/lookup-build/lookup_bench
# Add the stage and DPDK library directories to LD_LIBRARY_PATH as needed.
while read -r -u 3 name batch extra; do
  rm -f "build/run/lookup-$name.direct" "build/run/lookup-$name.out" \
    "build/run/lookup-$name.err" "build/run/lookup-$name.stat" \
    "build/run/lookup-$name.perf" "build/run/lookup-$name.ctl" "build/run/lookup-$name.ack"
  taskset -c 11 "$BIN" --keys 1000000 --batch "$batch" $extra --lookups 4000000 \
    >"build/run/lookup-$name.direct" 2>"build/run/lookup-$name.err" || \
    { cat "build/run/lookup-$name.err"; exit 1; }
  grep '^lookup:' "build/run/lookup-$name.direct"
  mkfifo "build/run/lookup-$name.ctl" "build/run/lookup-$name.ack"
  taskset -c 11 "$BIN" --keys 1000000 --batch "$batch" $extra --lookups 4000000 --wait \
    --perf-ctl "build/run/lookup-$name.ctl" --perf-ack "build/run/lookup-$name.ack" \
    >"build/run/lookup-$name.out" 2>"build/run/lookup-$name.err" &
  bg=$!
  while ! grep -q '^ready pid=' "build/run/lookup-$name.out"; do
    kill -0 "$bg" 2>/dev/null || { cat "build/run/lookup-$name.err"; exit 1; }
    sleep 0.1
  done
  sudo -n perf stat -p "$bg" --delay=-1 \
    --control=fifo:"build/run/lookup-$name.ctl","build/run/lookup-$name.ack" \
    -e cycles,instructions,LLC-load-misses,dTLB-load-misses \
    -o "build/run/lookup-$name.stat" -- sleep 10 2>"build/run/lookup-$name.perf" &
  pp=$!
  kill -USR1 "$bg"
  while kill -0 "$bg" 2>/dev/null; do
    kill -0 "$pp" 2>/dev/null || { kill "$bg" 2>/dev/null; cat "build/run/lookup-$name.perf"; exit 1; }
    sleep 0.1
  done
  wait "$bg" || { cat "build/run/lookup-$name.err"; exit 1; }
  wait "$pp" || { cat "build/run/lookup-$name.perf"; exit 1; }
  rm -f "build/run/lookup-$name.ctl" "build/run/lookup-$name.ack"
  grep -q 'cycles' "build/run/lookup-$name.stat" || { echo "perf stat failed"; exit 1; }
  cat "build/run/lookup-$name.out" "build/run/lookup-$name.stat"
done 3<<'CASES'
stream-1 1
stream-32 32
chain-1 1 --chain
CASES
```

This records one direct and one profiled pass per case; the five-run median
in the gate definition is a manual procedure.

### 1M hugepage-backed comparison (2026-12-22)

**Build caveat.** This comparison used the same 2026-12-21 plain-build BESS
stage (`buildtype=plain`, bessd `5fa26054`) as the normal-page run above.

The normal-page 1M run above did not use hugepages. A matching run with
`--mem-backing hugepages --mem-hugepage-mb 1800` on the host (same plugin and
BESS stage, worker CPU 11) loaded 1,000,000 sessions in 429.93 s and reported
`HugetlbPages: 1,435,648 kB` (1,402 MiB) after load and `VmRSS`/`VmHWM:
530,528/595,072 kB` after updates. `exact stream and per-rule counters PASS`
at `K=100,000`; the 1 s window had out/in `1.0001` (the normal run had
`1.0000`; both passed exact-stream verification).

| backing | load, s | HugetlbPages, MiB | ns/pkt | Mpps | cycles/pkt | instructions/pkt | LLC-load-misses/pkt | dTLB-load-misses/pkt |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| normal | 289.98 | 0 | 1279.82 | 0.78 | 1992.61 | 4686.09 | 2.83 | 8.61 |
| 2 MiB hugepages | 429.93 | 1402 | 1862.15 | 0.54 | 1777.40 | 4663.27 | 2.99 | 0.06 |

**Observation.** Hugepages reduce dTLB-load misses from 8.61 to 0.06 per
packet; the LLC miss counts are too close on one shared-host run to call
unchanged or changed. The normal and hugepage runs were not under the same
host clock/contention (the cycles-per-ns implied by the logs was 1.56 and
0.95), so their ns/packet, cycles/packet and load times are not a performance
comparison. The host pool has 1,024 x 2 MiB pages; the hugepage run used
1,435,648 kB and `HugePages_Free` returned to 1,024 after it exited. The
command was the normal 1M reproduce command with `--mem-backing hugepages
--mem-hugepage-mb 1800` in place of `--mem-backing normal`.

## 2026-12-24: Queue handoff gate

**Build note.** This gate is correctness-only and has no timing threshold.
The 2026-12-22 scale and latency sections above used the 2026-12-21
plain-build `build/bess/stage` (`buildtype=plain`, bessd `5fa26054`).

The steering gate reads BESS's per-producing-worker Queue observations
(`bess_module_observations_total{module,observation,worker}`, observation
`handoff_packets` or `handoff_bursts`) from the live daemon. There is no timing
threshold in this gate; it proves that software and direct-owner paths do not
enter a handoff Queue.

- **Owner dispatch.** `ci/graph-bindings.sh` runs `TestLiveOwnerDispatch` on two
  workers. Before a move, only the wrong-worker source records Queue handoffs,
  and only on q0 from worker 1; the source on each owner worker takes gate 0 and
  records zero Queue packets. After moving owner 0 to worker 1, q1 records
  handoffs only from worker 0 and the local hold Queue h1 records packets only
  from worker 1; h0 is unused. The test fails if a local source enters a Queue
  or a Queue names an unexpected producing worker.
- **Software targets.** `ci/multiworker.sh` runs the graph, appliance and
  session-major fixtures on two workers. `TestLiveDatapathHasNoQueueHandoffs`
  reads the same observations and fails if any Queue records a handoff except
  the fixture's output Queues (`q_n6` and `q_n3`); on the graph the per-worker
  End Marker relay Queues (`em_relay_0`, `em_relay_1`) must each be fed only by
  their same-numbered worker. The fixture output Queues must have recorded
  traffic, so the check cannot pass because the lane carried no packets. There
  is no datapath Queue handoff on the appliance targets, whose tables are
  shared across workers.
- **Scale and latency evidence.** The 1M-session scale gate (2026-12-22, 2057
  MiB VmHWM after load and 2125 MiB after verification, 0.78 Mpps, exact-stream
  verification) and the graph tail latency measurement (2026-12-22, p99 18.8 us
  uplink and 21.7 us downlink) stay in the sections above. Owner dispatch is
  opt-in in `deploy/upf-steer.yaml` and does not change those default graphs or
  the session-major appliance.

## 2026-12-24: transient F-TEID key slices

**Observed cost.** Go allocation profiles of `BenchmarkEstablish` and
`BenchmarkChangeLifecycle/graph` put `(*Compiler).fteidKeysOf` at 4,000 objects
per 2,000 establishes (two per operation) and 8,000 per 2,000 graph cycles.
Each call built a one- or two-element `[]fteidKey` for a PDR whose family set is
already one of four fixed slices (`familiesIPv4`, `familiesIPv6`,
`familiesIPv4IPv6`, `familiesNone`).

**Change.** Return a fixed `[2]fteidKey` and count from `fteidKeysOf`; callers
slice the valid prefix. Equality, order, family selection and all claim/release
behavior are unchanged.

**Before/after.** Same host, `GOWORK=off GOMAXPROCS=2`, Go 1.27.2,
`go test ./internal/session -run '^$' -bench '^Benchmark(Establish|Delete|ChangeLifecycle)$'
-benchmem -benchtime=2000x`; after is the median of three runs (alloc counts
were identical in all three):

| Benchmark | Before B/op | After B/op | Before allocs/op | After allocs/op |
|---|---:|---:|---:|---:|
| `BenchmarkEstablish` | 10,134 | 10,069 | 237 | 235 |
| `BenchmarkDelete` | 2,942 | 2,878 | 26 | 24 |
| `ChangeLifecycle/graph` | 13,020 | 12,891 | 172 | 168 |
| `ChangeLifecycle/appliance` | 13,613 | 13,484 | 160 | 156 |
| `ChangeLifecycle/session-major` | 19,821 | 19,660 | 292 | 287 |

The count reductions are exact across the median runs; bytes are reported from
the same runs and are not a timing claim (the host's ns/op moved between
sessions). Package tests passed (`go test ./internal/session -count=1 -skip
'^TestTheSlabsHoldNoPointers$'`); that scan-accounting test also flakes on
`origin/main` on this host, with negative `/gc/scan/heap` deltas, and is not
caused by this change. No retained layout, wire field or memory row changes.

## 2026-12-24: fixed-size change identities

**Observed cost.** The allocation profile showed `changeID` at 48,486
objects over the three `BenchmarkChangeLifecycle` targets and `BenchmarkDelete`
(2,000 iterations each). Most dedupe keys are fixed-size Action, ID, Policy,
Session, ARP or F-TEID identities; only RuleKey needs canonical bytes. Every
call formatted and allocated a string even when the map key only needed
equality.

**Change.** `changeKeyOf` builds a comparable struct for fixed-size keys
(and stores a 4- or 16-byte F-TEID address inline). Rule keys keep one
canonical string, without the resource prefix. `changeID` retains the prior
canonical bytes as a test oracle; `changeKeyOf` is used by the three
transaction dedupe maps. Equality is checked against `changeID` over every
key shape in `TestChangeKeyMatchesChangeID`.

**Before/after.** Same host, `GOWORK=off GOMAXPROCS=2`, Go 1.27.2,
`go test ./internal/session -run '^$' -bench '^Benchmark(Establish|Delete|ChangeLifecycle)$'
-benchmem -benchtime=2000x -count=3`; before is the median of three runs on
`afdbf83` and after is the median of three runs on the change (alloc counts
were identical in all three):

| Benchmark | Before B/op | After B/op | Before allocs/op | After allocs/op |
|---|---:|---:|---:|---:|
| `BenchmarkEstablish` | 10,068 | 10,067 | 235 | 235 |
| `BenchmarkDelete` | 2,877 | 2,696 | 24 | 20 |
| `ChangeLifecycle/graph` | 12,892 | 12,699 | 168 | 164 |
| `ChangeLifecycle/appliance` | 13,484 | 13,307 | 156 | 152 |
| `ChangeLifecycle/session-major` | 19,660 | 19,660 | 287 | 287 |

The allocation counts are exact; ns/op moved with host load and is not a
timing claim. No retained layout, wire field or memory row changes.

## 2026-12-24: per-field key buffers and session action pointers

**Observed cost.** Allocation profiles of `BenchmarkChangeLifecycle` showed
`matchValue` allocating `ones` for every constrained field and a separate
value slice before `ruleKey` copied both into its own key buffer. In
session-major, `packedKey` made two buffers per rule, each action allocated
several `*uint32` fields separately, and an action with a tunnel copied its
`TunnelEntry` once.

**Change.** `matchValue`, `host`, `pref` and `portMatch` write their masked
value and mask directly into the field's slices of `ruleKey`'s existing key
buffer; no per-field values or `ones` masks escape. `packedKey` shares one
buffer between the packed value and mask with disjoint caps. Session-major
allocates one numeric pool sized to the exact number of action pointers it
will set and one tunnel pool sized to the tunnel ids, then points
`SessionAction` at those slice elements before returning the entry; the
`actions` slice starts with room for the rules it expects. `numeric` counts
every rule result's four numbers (next hop, route domain and the two QER
positions) plus the optional downlink steering policy, so neither pool
reallocates and no pointer becomes stale.

**Before/after.** Same host, `GOWORK=off GOMAXPROCS=2`, Go 1.27.2,
`go test ./internal/session -run '^$' -bench '^Benchmark(Establish|Delete|ChangeLifecycle)$'
-benchmem -benchtime=2000x -count=3`; before is the median of three runs on
`53f99e4` and after is the median of three runs on the change (allocation
counts were identical in all three runs):

| Benchmark | Before B/op | After B/op | Before allocs/op | After allocs/op |
|---|---:|---:|---:|---:|
| `BenchmarkEstablish` | 10,069 | 10,021 | 235 | 223 |
| `BenchmarkDelete` | 2,696 | 2,696 | 20 | 20 |
| `ChangeLifecycle/graph` | 12,699 | 12,635 | 164 | 144 |
| `ChangeLifecycle/appliance` | 13,309 | 13,275 | 152 | 144 |
| `ChangeLifecycle/session-major` | 19,660 | 19,173 | 287 | 243 |

The allocation counts are exact; ns/op moved with host load and is not a
timing claim. No retained layout, wire field or memory row changes.

## 2026-12-24: success-path log attributes

**Observed cost.** The profile after the key/action cuts still showed
`publishEstablishment` at 65,536 sampled objects for the establishment log
call: the variadic `slog.Info(msg, args...)` boxes every key and value. The
success paths also log each modification and deletion.

**Change.** The established, modified and deleted success logs use
`LogAttrs` with `slog.Uint64`, `slog.String` and `slog.Int` attributes.
Log levels, messages, keys and values are unchanged; only the argument
representation does not box each value.

**Before/after.** Same host, `GOWORK=off GOMAXPROCS=2`, Go 1.27.2,
`go test ./internal/session -run '^$' -bench '^Benchmark(Establish|Delete|ChangeLifecycle)$'
-benchmem -benchtime=2000x -count=3`; before is the median of three runs on
`78adce1` and after is the median of three runs on the change (allocation
counts were identical in all three runs):

| Benchmark | Before B/op | After B/op | Before allocs/op | After allocs/op |
|---|---:|---:|---:|---:|
| `BenchmarkEstablish` | 10,021 | 9,991 | 223 | 221 |
| `BenchmarkDelete` | 2,697 | 2,683 | 20 | 20 |
| `ChangeLifecycle/graph` | 12,635 | 12,561 | 144 | 138 |
| `ChangeLifecycle/appliance` | 13,275 | 13,216 | 144 | 138 |
| `ChangeLifecycle/session-major` | 19,173 | 19,112 | 243 | 237 |

The allocation counts are exact; ns/op moved with host load and is not a
timing claim. No retained layout, wire field or log format changes.

## 2026-12-24: sessionValue change slices

**Observed cost.** The session-major profile still showed `rules` and
`fteids` appends growing from nil in `sessionValue` once per compile, and
the numeric action-pointer count was repeated in the same pass.

**Change.** A counting pass sizes the `fteids` and `rules` slices exactly
and counts the action numbers while scanning rule results; the second pass
fills the maps and appends without growth. Session-major only: graph and
appliance do not call `sessionValue`.

**Before/after.** Same host, `GOWORK=off GOMAXPROCS=2`, Go 1.27.2,
`go test ./internal/session -run '^$' -bench '^BenchmarkChangeLifecycle$/session-major$'
-benchmem -benchtime=2000x -count=3`; before is the median of three runs on
`a5eb33c` and after is the median of three runs on the change (allocation
counts were identical in all three runs):

| Benchmark | Before B/op | After B/op | Before allocs/op | After allocs/op |
|---|---:|---:|---:|---:|
| `ChangeLifecycle/session-major` | 19,112 | 18,969 | 237 | 234 |

The allocation counts are exact; ns/op moved with host load and is not a
timing claim. No retained layout, wire field or log format changes.

## 2026-12-24: sessionValue map and ordering allocations

**Observed cost.** The session-major allocation profile after the slice
preallocation still showed per-compile `slices.Sorted(maps.Keys(...))`
allocations for QERs and tunnels, the `qerAt` and `at` maps, and two separate
backing allocations for the `fteids` and `rules` change slices.

**Change.** QERs are collected into their final slice and sorted in place;
their position is found by binary search instead of `qerAt`. Action positions
are found by scanning the action list instead of the `at` map, and the
policy-tunnel position lookup scans the same list; both scans run before the
layout check, so the list is bounded by `MaxPDRs` plus the session's tunnels.
Tunnel-only actions are collected and sorted only when an orphan tunnel
exists. FTEID and rule changes share one exact-capacity backing allocation,
and `SessionEntry.FTEIDs` is sized directly instead of appended.

**Before/after.** Same host, `GOWORK=off GOMAXPROCS=2`, Go 1.27.2,
`go test ./internal/session -run '^$' -bench '^BenchmarkChangeLifecycle$/session-major$'
-benchmem -benchtime=2000x -count=3`; before is the median of three runs on
`0764127` and after is the median of three runs on the change (allocation
counts were identical in all three runs):

| Benchmark | Before B/op | After B/op | Before allocs/op | After allocs/op |
|---|---:|---:|---:|---:|
| `ChangeLifecycle/session-major` | 18,969 | 17,952 | 234 | 201 |
| `Establish` | 9,991 | 9,991 | 221 | 221 |
| `Delete` | 2,683 | 2,683 | 20 | 20 |
| `ChangeLifecycle/graph` | 12,576 | 12,576 | 138 | 138 |
| `ChangeLifecycle/appliance` | 13,216 | 13,216 | 138 | 138 |

The allocation counts are exact; ns/op moved with host load and is not a
timing claim. No retained layout, wire field or log format changes.

## 2026-12-24: flow words and Created PDR children

**Observed cost.** `parseFlowDescription` built a `strings.Fields` slice for
each PDR, and `createdPDR` started its children slice at capacity one, so
each extra child reallocated it.

**Change.** Split the flow description with a stack buffer over
`strings.FieldsSeq`, which yields the same whitespace-separated words without
the intermediate slice. Start the Created PDR children slice at capacity four.

**Before/after.** Same host, `GOWORK=off GOMAXPROCS=2`, Go 1.27.2,
`go test ./internal/session -run '^$' -bench '^Benchmark(Establish|Delete|ChangeLifecycle)$'
-benchmem -benchtime=2000x -count=3`; before is the median of three runs on
`6c6b91d` and after is the median of three runs on the change (allocation
counts were identical in all three runs):

| Benchmark | Before B/op | After B/op | Before allocs/op | After allocs/op |
|---|---:|---:|---:|---:|
| `Establish` | 9,991 | 9,846 | 221 | 219 |
| `Delete` | 2,683 | 2,682 | 20 | 20 |
| `ChangeLifecycle/graph` | 12,576 | 12,304 | 138 | 135 |
| `ChangeLifecycle/appliance` | 13,216 | 12,943 | 138 | 135 |
| `ChangeLifecycle/session-major` | 17,952 | 17,680 | 201 | 198 |

The allocation counts are exact; ns/op moved with host load and is not a
timing claim. No retained layout, wire field or log format changes.

## 2026-12-24: plain-build 1M-session diagnostic

**Build caveat.** This run used `build/bess/stage`, installed from
`build/bess/fast` with `buildtype=plain` and `optimization=plain`; its
compile commands carry no `-O` flag (bessd `5fa26054`). It is a plain-build
diagnostic, not a release-stage performance reference. The optimised release
stage and the stage ABBA comparison are in the next section.

**Setup.** `ci/bench-churn.py` at UPF commit `3850fe7` (main after #221/#222),
the locally vendored plain-build `build/bess/stage` (BESS `25c92299`,
predating the `.github/bess.sha` `a2f2bd4c` pin); binary sha256 prefixes:
plugin `1480a58a`, upfd `b3573a84`, bessd `5fa26054`, driver `9164ba75`;
1,000,000 resident sessions, 65,536 cohort, 16 traffic/report probes, TCP,
30-second offers, and all seven modes at 1,000/10,000/100,000 cycles/s.
Operator-recorded launch conditions (not all in `campaign.json`): CPU pins
upfd 4, BESS control 6, BESS worker 8, driver 10-11; parent and monitor
`taskset 0-3,12-19`; AC online, `no_turbo=1`, `platform_profile=balanced`;
`GOGC=25`. Memory caps: BESS 3,200 MiB, UPFD 4,000 MiB, lane 7,300 MiB, 65,536
buffers. cgroup peaks were lane 4.923 GiB, bessd 2.298 GiB, upfd 2.625 GiB and
driver 0.127 GiB; no OOM or max events. A companion run with the same
arguments and default GOGC had lane peak 5.875 GiB and upfd peak 3.545 GiB; it
is kept separate and is not a GC verdict. Host load average during the
GOGC=25 run ranged 2.83-7.53 (1 min), 4.68-5.97 (5 min), and 4.65-5.28
(15 min); a resident agent and desktop remained, so this is a single-arm
reference on a non-quiet host, not an ABBA change verdict.

**Result.** `complete=true`, and the harness reconciled every row back to
1,000,000 sessions. Only replace left sessions missing before repair:
Replace-10K left 951,329 (101,887 deletes, 53,216 re-establishments) and
Replace-100K left 993,855 (13,211 deletes, 7,066 re-establishments); Far,
PDR, QER and URR stayed at 1,000,000. Establish/delete use the 65,536 finite
cohort, ending above or below 1M before reconciliation; their high-rate
offers last shorter than 30 seconds. `Sent` is the actual initial request
count; `Refused` is the cause-75 overload count and `TimedOut` the transport
timeout count, both per wire request. For non-replace rows request and cycle
latencies coincide; for replace, p50/p99 and Completed are whole
delete-plus-reestablish cycles while Refused/TimedOut count requests.

| Mode | Offered/s | Sent | Completed/s | p50 ms | p99 ms | Refused | TimedOut |
|---|---:|---:|---:|---:|---:|---:|---:|
| `far` | 1000 | 30000 | 999.3 | 0.39 | 55.33 | 0 | 0 |
| `far` | 10000 | 300000 | 4791.4 | 92.80 | 235.50 | 155475 | 0 |
| `far` | 100000 | 2913780 | 137.9 | 3681.08 | 4304.90 | 2076752 | 832201 |
| `pdr` | 1000 | 30000 | 999.3 | 0.42 | 57.39 | 0 | 0 |
| `pdr` | 10000 | 300000 | 4518.0 | 98.52 | 241.41 | 163621 | 0 |
| `pdr` | 100000 | 2707463 | 142.6 | 3583.70 | 4113.87 | 2053647 | 648910 |
| `qer` | 1000 | 30000 | 999.3 | 0.39 | 58.44 | 0 | 0 |
| `qer` | 10000 | 300000 | 4863.5 | 92.15 | 211.54 | 153697 | 0 |
| `qer` | 100000 | 2999435 | 143.1 | 3460.00 | 4215.19 | 2136161 | 858260 |
| `urr` | 1000 | 30000 | 999.3 | 0.08 | 0.73 | 0 | 0 |
| `urr` | 10000 | 300000 | 9986.4 | 0.31 | 14.05 | 0 | 0 |
| `urr` | 100000 | 3000000 | 10937.4 | 137.05 | 380.79 | 1453124 | 1163148 |
| `replace` | 1000 | 30000 | 999.3 | 0.81 | 67.51 | 0 | 0 |
| `replace` | 10000 | 300000 | 1753.6 | 176.98 | 385.28 | 246784 | 0 |
| `replace` | 100000 | 2682057 | 225.8 | 462.28 | 3447.02 | 2407377 | 267614 |
| `establish` | 1000 | 30000 | 999.3 | 0.41 | 55.96 | 0 | 0 |
| `establish` | 10000 | 65534 | 4678.6 | 92.79 | 236.49 | 34391 | 0 |
| `establish` | 100000 | 35303 | 438.2 | 114.60 | 572.91 | 32469 | 352 |
| `delete` | 1000 | 30000 | 999.3 | 0.33 | 60.54 | 0 | 0 |
| `delete` | 10000 | 65536 | 6232.7 | 72.62 | 158.09 | 24182 | 0 |
| `delete` | 100000 | 65536 | 1938.5 | 277.85 | 416.76 | 64106 | 0 |

**Producer skips.** Several cells did not send their full offer:
Far-100K skipped 86,220 (PacerSkips), PDR-100K 292,537, QER-100K 565,
Establish-10K 2, Establish-100K 30,233 (35,303 of 65,536 sent), and
Replace-100K 311,860 UncertainSkips plus 6,083 StateSkips. A skipped offer is
producer/state-limited evidence, not UPF capacity.

**Reading.** Every mode sustained the 1K offer; only URR sustained 10K
(9,986/s). On this plain build, Far/PDR/QER modifications saturated around
4.5-4.9K/s at the 10K offer with cause-75 refusals; replace completed 1.75K
cycles/s; 100K offers were overloaded in every mode, with the producer skips
above. All outputs stayed bounded and the harness reconciled them; the
release-stage result in the next section shows the effect of the missing
compiler optimisation. Raw runs: `build/run/churn-1m-20261224` (GOGC=25)
and `build/run/churn-1m-20261224-gogc100` (default GOGC).

## 2026-12-25: optimised-stage 1M churn reference and stage ABBA

**Why this section exists.** The 2026-12-24 table came from
`build/bess/stage` built from `build/bess/fast` (`buildtype=plain`,
`optimization=plain`; bessd `5fa26054`). On the same host, the signed
release stage (`build/run/rel-v1.0.0/stage`, BESS `a2f2bd4c`, bessd
`f8cca936`, plugin `a59b4144`) sustains 8,236 far-10K cycles/s instead of
4,791, so the plain build's throughput is not a release-binary result.
In the plain far-10K cell upfd used 0.517 cores and bessd 1.854 cores per
wall second, so upfd was not pinned at its 1.0-core budget. The
release-stage far-10K cell used 0.666 upfd cores and 1.627 bessd cores.

**Release-stage setup.** `ci/bench-churn.py`, 1,000,000 resident sessions,
65,536 cohort, 16 traffic/report probes, TCP, 30-second offers, all seven
modes at 1,000/10,000/100,000 cycles/s; UPF binary `b3573a84` (built at
`3850fe7`; main `3e6ff0f` adds only docs #223 and SDF #224), release-stage
BESS `f8cca936` (`a2f2bd4c`), release plugin `a59b4144`, driver `9164ba75`;
`GOGC=25`; CPU pins upfd 4, BESS control 6, worker 8, driver 10-11
(`GOMAXPROCS=1`); AC online, `no_turbo=1`, `platform_profile=balanced`.
Memory caps: BESS 3,000 MiB, UPFD 5,300 MiB, lane 7,872 MiB, 131,072
buffers. `complete=true`; all 21 cells completed. cgroup peaks: lane
5.38 GiB, bessd 2.45 GiB, upfd 2.91 GiB, driver 0.125 GiB; no OOM or max
events. Host load average (1 min) in `samples.jsonl` ranged 1.69-5.96, so this
is a single-arm reference on a non-quiet host, not a loss-free 10K/100K
verdict.

**Stage ABBA, far-10K.** A is the historical full stack (BESS `767725a6`
release stage, plugin `342eed6`, upfd `978c9ac`, the 2026-11-21 runner);
B is the current release stack above with the current runner. Both used
the same driver, pins, caps, buffers and `GOGC=25`; A used DPDK 25.11
libraries, B DPDK 26.11. Order A/B/B/A, each arm one 1M-session fill and
one 30-second far-10K cell:

| Arm | Completed/s | p50 ms | p99 ms | upfd cores | bessd cores |
|---|---:|---:|---:|---:|---:|
| A | 7971.4 | 41.52 | 156.87 | 0.701 | 1.603 |
| B | 8122.0 | 2.42 | 221.28 | 0.662 | 1.630 |
| B | 8135.1 | 2.99 | 202.75 | 0.663 | 1.627 |
| A | 8197.0 | 32.95 | 146.09 | 0.698 | 1.609 |

Median B/A is 8128.5/8084.2 = +0.5% throughput; total upfd CPU per
completed cycle was 81.8 µs (B) against 86.8 µs (A), -5.8%. The old stack
did not reproduce the 2026-11-21 9,262-9,316/s row on this host (median
8,084/s, 12.7-13.2% below that row); the 2026-11-21 row used driver
`8c469c8f`, so the residual comes from the producer change and/or host
state, not from a current-UPF regression. The earlier 4,791/s plain-build
result is consistent with the missing compiler optimisation; the plain run
also used different buffer and memory caps, so the exact split is not
isolated. It is not a UPF code regression.

**Release-stage 1M result.** All 21 cells completed; reconciliation
restored 1,000,000 sessions. Replace-10K left 963,760 (156,127 deletes,
119,887 re-establishments) and Replace-100K left 993,671 (18,948 deletes,
12,619 re-establishments); Far, PDR, QER and URR stayed at 1,000,000.
Establish/delete use the 65,536 finite cohort and ended above 1,000,000
before reconciliation: establish 1,030,000 / 1,048,269 / 1,003,945 and
delete 1,035,536 / 1,004,316 / 1,064,516 at 1K/10K/100K. Their high-rate
offers last under 30 seconds; Establish-100K's 0.66-second offer completed
in a 0.72-second measured window including drain, so its 5,498.5/s is a
short-window capacity number, not steady state. Ten-thousand-rate rows had
zero transport timeouts.

| Mode | Offered/s | Sent | Completed/s | p50 ms | p99 ms | Refused | TimedOut |
|---|---:|---:|---:|---:|---:|---:|---:|
| `far` | 1000 | 30000 | 999.3 | 0.25 | 56.01 | 0 | 0 |
| `far` | 10000 | 300000 | 8236.1 | 5.67 | 173.86 | 52245 | 0 |
| `far` | 100000 | 2899619 | 198.1 | 2509.77 | 3777.74 | 2002816 | 889864 |
| `pdr` | 1000 | 30000 | 999.3 | 0.27 | 57.93 | 0 | 0 |
| `pdr` | 10000 | 300000 | 7883.1 | 4.66 | 208.48 | 62709 | 0 |
| `pdr` | 100000 | 2702867 | 158.4 | 3316.41 | 4035.97 | 2045324 | 652061 |
| `qer` | 1000 | 30000 | 999.3 | 0.26 | 59.63 | 0 | 0 |
| `qer` | 10000 | 300000 | 7981.9 | 2.64 | 170.63 | 60380 | 0 |
| `qer` | 100000 | 2999132 | 175.2 | 2845.98 | 3581.87 | 2084421 | 908573 |
| `urr` | 1000 | 30000 | 999.3 | 0.08 | 0.87 | 0 | 0 |
| `urr` | 10000 | 300000 | 9993.0 | 0.32 | 13.65 | 0 | 0 |
| `urr` | 100000 | 3000000 | 11419.6 | 129.82 | 324.85 | 1470812 | 1128909 |
| `replace` | 1000 | 30000 | 999.3 | 0.48 | 66.62 | 0 | 0 |
| `replace` | 10000 | 300000 | 3977.3 | 82.59 | 286.46 | 180113 | 0 |
| `replace` | 100000 | 2655846 | 360.3 | 241.70 | 2290.69 | 2313432 | 329795 |
| `establish` | 1000 | 30000 | 999.3 | 0.28 | 53.35 | 0 | 0 |
| `establish` | 10000 | 65536 | 7207.7 | 8.22 | 202.22 | 17267 | 0 |
| `establish` | 100000 | 34316 | 5498.5 | 87.11 | 163.06 | 30371 | 0 |
| `delete` | 1000 | 30000 | 999.3 | 0.21 | 59.61 | 0 | 0 |
| `delete` | 10000 | 65536 | 9311.5 | 0.89 | 112.02 | 4316 | 0 |
| `delete` | 100000 | 65536 | 1464.9 | 366.09 | 655.44 | 64516 | 0 |

**Producer skips.** Far-100K skipped 100,381 (PacerSkips), PDR-100K
297,133, QER-100K 868, Establish-100K 31,220 (34,316 of 65,536 sent) and
Replace-100K 338,163 UncertainSkips plus 5,991 StateSkips.

**Reading.** Every mode sustained 1K; URR sustained 10K (9,993/s).
Far/PDR/QER modifications reached 7.9-8.2K/s at the 10K offer with
cause-75 refusals; replace reached 3,977 cycles/s with zero 10K timeouts;
100K offers were overloaded in every mode. The release build improves every
10K mode over the plain-build diagnostic (far 4,791->8,236/s, replace
1,754->3,977/s, delete 6,233->9,312/s; far p99 235.50->173.86 ms, replace
p99 385.28->286.46 ms), but these are single-arm reference numbers on a
non-quiet host and do not replace a paired quiet-host verdict. Raw runs:
`build/run/churn-1m-release-20261225`; ABBA:
`build/run/abba-far/{1-A,2-B,3-B,4-A}`.

## 2026-12-24: SDF filter value

**Observed cost.** `parseFlowDescription` returned a `*sdfFilter`, allocated
one object per filter, and its sole caller immediately copied it into the
session's slice.

**Change.** Return `sdfFilter` by value and append it directly; the bare
bidirectional-ID path also uses a value.

**Before/after.** Same host, `GOWORK=off GOMAXPROCS=2`, Go 1.27.2,
`go test ./internal/session -run '^$' -bench '^Benchmark(Establish|Delete|ChangeLifecycle)$'
-benchmem -benchtime=2000x -count=3`; before is the median of three runs on
`3850fe7` and after is the median of three runs on the change (allocation
counts were identical in all three runs):

| Benchmark | Before B/op | After B/op | Before allocs/op | After allocs/op |
|---|---:|---:|---:|---:|
| `Establish` | 9,846 | 9,773 | 219 | 218 |
| `Delete` | 2,682 | 2,683 | 20 | 20 |
| `ChangeLifecycle/graph` | 12,304 | 12,133 | 135 | 133 |
| `ChangeLifecycle/appliance` | 12,943 | 12,790 | 135 | 133 |
| `ChangeLifecycle/session-major` | 17,680 | 17,528 | 198 | 196 |

The allocation counts are exact; ns/op moved with host load and is not a
timing claim. No retained layout, wire field or log format changes.

## 2026-12-25: vendored release stage, bracketed acknowledgement tails and UPFD unary/stream ABBA

**Build.** The benchmark stage was rebuilt from BESS pin
`a2f2bd4c14de4961123c2a33f5683cdfc7d59243` in a detached worktree with Meson
`--buildtype=release -Dcpu=x86-64-v3 -Daf_xdp=auto -Dcpp_std=c++23`, GCC
16.2.1 and DPDK 26.11 with the local FIB patches, installed and vendored with
`ci/vendor-bess.sh` (fast optimization 3, stage buildtype release; the
checkout-path check passed). bessd sha256 `1d91e976`; plugin
`datapath/build/libupf_datapath.so` sha256 `03d667ed`, built against that
stage. This locally built stage differs from the release bundle used in the
section above (bessd `f8cca936`); do not mix the two builds' absolute numbers.

### Bracketed acknowledgement tails (Go SDK stage fixture)

**Method.** `bessbench` sha256 `85ac3e7f` was built from the pinned BESS Go
SDK with Go 1.27.2. Each arm starts a fresh, worker-free bessd; `bessbench`
installs all eight ExactMatch modules, seeds 1,024 entries per table, and
runs spread keys in encoded mode over stage prefixes 1, 2, 3, 4 and 8, with
5,000 transactions per block. Persistent stream leases equal the bounded
callers (1 or 8). Each transport/window cell runs fresh-daemon
plain-before, observed (`-stage-measure-acks`), and plain-after arms; the
observed arm alone adds per-Commit clocks. The p50/p99 values include SDK
retries and individual-receipt validation; combined build work is outside
the acknowledgement clocks. Client CPU 4 (`GOMAXPROCS=1`, `GOGC=100`,
`GOMEMLIMIT=448MiB`), daemon CPU 6; 512 MiB client and 600 MiB daemon scopes
with no swap. All 12 arms exited 0; every measured block accepted 5,000 fresh
applied receipts, and observed `commit_ack_latency.samples` is 5,000 in all
20 cells. AC online, turbo disabled, balanced platform profile.

| Transport | Window | Stages | Plain before µs | Plain after µs | Observed µs | Observer vs bracket | Commit p50 µs | Commit p99 µs | Combined p99 µs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| TCP | 1 | 1 | 68.7 | 68.8 | 66.3 | -3.57% | 57.4 | 167.6 | 193.9 |
| TCP | 1 | 2 | 69.6 | 67.1 | 68.7 | +0.44% | 60.2 | 143.5 | 297.9 |
| TCP | 1 | 3 | 71.4 | 71.4 | 71.4 | -0.01% | 62.3 | 181.0 | 214.2 |
| TCP | 1 | 4 | 77.9 | 73.2 | 73.7 | -2.41% | 64.5 | 156.9 | 247.3 |
| TCP | 1 | 8 | 83.9 | 86.2 | 89.4 | +5.03% | 77.3 | 248.5 | 262.2 |
| TCP | 8 | 1 | 34.0 | 45.2 | 34.2 | -13.71% | 222.8 | 908.1 | 959.3 |
| TCP | 8 | 2 | 35.4 | 36.8 | 36.2 | +0.37% | 246.2 | 851.5 | 985.7 |
| TCP | 8 | 3 | 38.9 | 39.3 | 38.6 | -1.32% | 261.8 | 1015.0 | 1003.8 |
| TCP | 8 | 4 | 40.6 | 41.7 | 39.9 | -3.02% | 273.4 | 931.4 | 1355.8 |
| TCP | 8 | 8 | 53.0 | 54.7 | 54.5 | +1.11% | 391.7 | 1562.3 | 1156.3 |
| UDS | 1 | 1 | 60.2 | 59.2 | 59.8 | +0.03% | 53.5 | 133.7 | 166.6 |
| UDS | 1 | 2 | 67.3 | 61.8 | 60.2 | -6.76% | 55.3 | 107.7 | 186.9 |
| UDS | 1 | 3 | 63.3 | 69.7 | 62.6 | -5.85% | 56.6 | 131.2 | 742.8 |
| UDS | 1 | 4 | 67.3 | 66.9 | 70.7 | +5.32% | 59.6 | 279.2 | 207.0 |
| UDS | 1 | 8 | 78.0 | 76.4 | 76.0 | -1.53% | 68.1 | 146.6 | 252.4 |
| UDS | 8 | 1 | 33.1 | 32.6 | 32.1 | -2.40% | 213.0 | 888.3 | 948.2 |
| UDS | 8 | 2 | 33.6 | 39.5 | 34.6 | -5.40% | 234.5 | 938.3 | 931.9 |
| UDS | 8 | 3 | 36.0 | 37.5 | 36.7 | -0.21% | 250.3 | 1128.5 | 905.7 |
| UDS | 8 | 4 | 38.1 | 38.4 | 40.0 | +4.63% | 265.5 | 1110.2 | 973.4 |
| UDS | 8 | 8 | 49.5 | 48.2 | 48.6 | -0.40% | 354.0 | 968.1 | 1219.2 |

**Reading.** Observer wall/op versus the mean of its two surrounding plain
arms has median -0.86%, range -13.71% to +5.32%, and 7 of 20 cells positive.
Plain-before/plain-after spread reaches 11.1 µs in one cell (TCP W8 1 stage:
34.0 vs 45.2 µs) and the single bracket does not isolate clock cost from
run/phase variability. Keep the p50/p99 values as diagnostic closed-loop
caller latency; do not subtract an assumed observer constant, and do not
read them as offered-arrival queue tails. Raw:
`build/run/grpc-ack-brackets-20261225` (`method.json`, `summary.json`,
and per-arm `record.json`).

### Bounded windows 2/4 and plain unary/stream comparison (Go SDK stage fixture)

**Method.** Same vendored stage and `bessbench` as above (bessd `1d91e976`,
`bessbench` `85ac3e7f`). Each arm starts a fresh, worker-free bessd, installs
all eight ExactMatch modules, seeds 1,024 entries per table, and runs spread
keys in encoded mode over stage prefixes 1, 2, 3, 4 and 8 with 5,000
transactions per block. Two sequential campaigns ran on the same host:

- **Plain unary/stream.** Three unary/stream/stream/unary ABBA brackets per
  transport and window (TCP and UDS, W2 and W4), with persistent leases equal
  to the bounded callers for the stream arms; 48 fresh-daemon arms. Each cell
  has six paired Commit wall/op ratios (two adjacent pairs per bracket).
- **Bracketed acknowledgement tails.** Fresh-daemon plain-before, observed
  (`-stage-measure-acks`) and plain-after arms for TCP and UDS at W2 and W4;
  12 arms, with the observed arm alone adding per-Commit clocks.

Client CPU 4 (`GOMAXPROCS=1`, `GOGC=100`, `GOMEMLIMIT=448MiB`), daemon CPU 6;
512 MiB client and 600 MiB daemon scopes with no swap. AC connected and turbo
disabled throughout. Host load (1-minute) ranged 3.4-5.52 and CPU pressure
`some avg10` 4.09-29.7% during the plain campaign, and 1.36-4.57 and 0.0-26.9%
during the bracketed campaign. The host was not quiet; this is one campaign,
not an isolated rating. All 60 arms exited 0; every Commit and combined block
recorded 5,000 transactions and passed per-transaction receipt checks, and all
20 observed cells have 5,000 samples.

**Plain unary/stream.** Median paired Commit wall/op reduction; positive means
persistent streams are faster. Every one of the 20 cells favored streams in
all 6 of 6 pairs.

| Stages | TCP W2 | TCP W4 | UDS W2 | UDS W4 |
|---|---:|---:|---:|---:|
| 1 | 32.1% | 36.7% | 36.1% | 37.0% |
| 2 | 32.4% | 38.3% | 34.5% | 39.0% |
| 3 | 37.7% | 38.1% | 34.8% | 40.4% |
| 4 | 35.5% | 38.4% | 35.1% | 39.9% |
| 8 | 31.9% | 34.6% | 34.6% | 35.7% |

Absolute median Commit wall/op was 65.3-108.8 us for unary and 41.1-73.8 us
for streams across these cells; per-cell median client CPU reductions were
21.6-40.3% (6/6 pairs in every cell). These are inverse-throughput figures,
not acknowledgement latency.

**Bracketed acknowledgement tails.**

| Transport | Window | Stages | Plain before µs | Plain after µs | Observed µs | Observer vs bracket | Commit p50 µs | Commit p99 µs | Combined p99 µs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| TCP | 2 | 1 | 57.5 | 56.3 | 53.3 | -6.26% | 87.4 | 568.4 | 444.0 |
| TCP | 2 | 2 | 56.3 | 56.3 | 56.7 | +0.75% | 94.3 | 528.1 | 513.5 |
| TCP | 2 | 3 | 58.3 | 56.2 | 58.6 | +2.42% | 100.0 | 473.8 | 518.4 |
| TCP | 2 | 4 | 60.0 | 59.1 | 63.4 | +6.47% | 103.7 | 673.9 | 634.4 |
| TCP | 2 | 8 | 80.8 | 76.3 | 79.5 | +1.19% | 133.3 | 968.6 | 1095.3 |
| TCP | 4 | 1 | 46.8 | 44.0 | 45.1 | -0.64% | 137.2 | 968.1 | 1010.5 |
| TCP | 4 | 2 | 44.6 | 45.7 | 51.6 | +14.35% | 151.3 | 1152.0 | 571.3 |
| TCP | 4 | 3 | 50.8 | 49.3 | 48.2 | -3.74% | 157.0 | 847.4 | 1269.9 |
| TCP | 4 | 4 | 48.2 | 50.8 | 50.5 | +2.03% | 169.1 | 740.3 | 1120.0 |
| TCP | 4 | 8 | 61.6 | 61.9 | 64.1 | +3.84% | 225.3 | 1027.7 | 695.8 |
| UDS | 2 | 1 | 50.9 | 50.6 | 54.6 | +7.60% | 84.5 | 756.0 | 301.1 |
| UDS | 2 | 2 | 58.8 | 52.3 | 58.1 | +4.72% | 89.5 | 910.4 | 463.9 |
| UDS | 2 | 3 | 52.5 | 53.5 | 54.9 | +3.57% | 93.5 | 558.8 | 811.6 |
| UDS | 2 | 4 | 56.1 | 62.8 | 56.4 | -5.13% | 99.2 | 415.7 | 689.7 |
| UDS | 2 | 8 | 64.3 | 67.3 | 63.4 | -3.64% | 113.5 | 443.9 | 454.4 |
| UDS | 4 | 1 | 39.8 | 42.4 | 42.2 | +2.76% | 132.7 | 851.4 | 834.9 |
| UDS | 4 | 2 | 42.4 | 41.7 | 44.2 | +5.04% | 142.8 | 933.2 | 661.6 |
| UDS | 4 | 3 | 43.8 | 52.0 | 46.8 | -2.34% | 148.2 | 1023.6 | 681.4 |
| UDS | 4 | 4 | 51.8 | 58.3 | 49.5 | -9.98% | 160.2 | 839.4 | 1268.8 |
| UDS | 4 | 8 | 60.2 | 57.3 | 57.1 | -2.76% | 200.4 | 935.8 | 904.8 |

**Reading.** Observer wall/op versus the mean of its two surrounding plain
arms has median +1.61%, range -9.98% to +14.35%, and 12 of 20 cells positive;
plain-before/plain-after spread reaches 8.14 µs (median 2.35 µs). The single
bracket does not isolate clock cost from run/phase variability. Keep p50/p99
as diagnostic closed-loop caller latency; they include SDK retries and
individual-receipt validation, exclude combined build work from the clocks,
and do not measure an offered-arrival N4 queue. W2/W4 complete the bounded set
next to W1/W8 above; offered-arrival queue tails and cancellation under load
are recorded in the 2026-12-26 offered-arrival entry and cancellation lane,
separately from this closed-loop comparison. Raw:
`build/run/grpc-unary-stream-w24-20261225-r2`
(`method.json`, `summary.json`, per-arm `record.json`) and
`build/run/grpc-ack-brackets-w24-20261225` (`method.json`, `summary.json`,
per-arm `record.json`).

### UPFD unary vs persistent-stream 1M-session ABBA

**Binaries.** Stream `bench-upfd-stream` sha256 `0cdba0f8` was built from UPF
main `cd8e9d0` with SDK v1.0.0's persistent stream constructor; unary
`bench-upfd-unary` sha256 `28632921` was built from the same tree with the
one-line `sdk.NewClient` constructor patch (raw
`unary-constructor.patch`). Both use Go 1.27.2, the stage/plugin build above,
and `churnbench` sha256 `9164ba75`. Order: stream, unary, unary, stream over
TCP.

**Method.** `ci/bench-churn.py`: 1,000,000 resident sessions, 65,536 finite
cohort, 16 traffic/report probes, 30-second offers (establish/delete at
10K/100K are cohort-bounded: 6.55 s and 0.66 s), all seven modes at 1,000,
10,000 and 100,000 cycles/s. UPFD CPU 4, BESS control CPU 6, worker CPU 8,
driver CPUs 10-11; `GOMAXPROCS=1`, `GOGC=25`; caps 3,000/5,300/7,872 MiB and
131,072 buffers. Host load average (1 min) ranged 3.04-7.71 across cells; AC
online, turbo disabled, balanced profile. All four campaigns have
`complete=true` and 21 rows; bessd and upfd exited 0 (driver 143 is the
harness stopping the driver). Every cell reconciled to 1,000,000 sessions
with zero pending or uncertain; each arm acknowledged every report it logged
(5,308 / 5,190 / 5,252 / 5,433 reports and acknowledgements) and carried
22.1-23.2M report packets. No OOM or max events; cgroup peaks: bessd
2.44-2.47 GiB, upfd 2.31-2.72 GiB, driver 0.11-0.13 GiB. All 1K cells held
the offer; all 10K cells had zero transport timeouts; all 100K cells were
overloaded in every arm.

| Phase | Stream median/s | Unary median/s | Unary vs stream | Stream p99 ms | Unary p99 ms |
|---|---:|---:|---:|---:|---:|
| `far-1000` | 1000 | 999 | -0.0% | 11.23 | 34.39 |
| `far-10000` | 8064 | 7518 | -6.8% | 161.46 | 174.51 |
| `far-100000` | 149 | 158 | +6.1% | 4143.64 | 3840.81 |
| `pdr-1000` | 999 | 999 | +0.0% | 9.72 | 33.16 |
| `pdr-10000` | 6987 | 6493 | -7.1% | 172.70 | 189.21 |
| `pdr-100000` | 188 | 153 | -18.5% | 4033.13 | 3960.61 |
| `qer-1000` | 999 | 999 | -0.0% | 8.82 | 42.53 |
| `qer-10000` | 7966 | 6076 | -23.7% | 152.25 | 219.73 |
| `qer-100000` | 163 | 173 | +5.6% | 3886.76 | 4095.45 |
| `urr-1000` | 999 | 1000 | +0.0% | 0.96 | 0.78 |
| `urr-10000` | 9993 | 9993 | +0.0% | 11.50 | 13.65 |
| `urr-100000` | 11520 | 11111 | -3.6% | 286.75 | 317.37 |
| `replace-1000` | 999 | 999 | -0.0% | 12.73 | 52.09 |
| `replace-10000` | 3587 | 2333 | -35.0% | 254.94 | 326.03 |
| `replace-100000` | 338 | 255 | -24.5% | 2871.07 | 3042.79 |
| `establish-1000` | 999 | 999 | -0.0% | 7.85 | 36.87 |
| `establish-10000` | 8150 | 6120 | -24.9% | 146.91 | 180.71 |
| `establish-100000` | 4773 | 4110 | -13.9% | 294.35 | 206.51 |
| `delete-1000` | 999 | 999 | +0.0% | 6.68 | 42.49 |
| `delete-10000` | 9671 | 8728 | -9.8% | 79.65 | 151.79 |
| `delete-100000` | 2971 | 1586 | -46.6% | 387.73 | 603.77 |

**Reading.** Persistent streams stay UPFD's constructor. At 10K, unary is
6.8-35.0% slower in six of seven modes (URR is equal); the establish and
delete cells in that range are cohort-bounded 6.55-second windows, and the
1K cells hold the offer. The 100K cells are overloaded and mixed (-46.6% to
+6.1%), and establish/delete are short 0.70-0.90 s windows including drain, so
they give no capacity claim. Across all 21 cells, median unary-vs-stream is
-3.6%; 6 of 21 favor unary, four of them within +0.03% (ties). p99 values
are medians of each arm's two runs. Raw:
`build/run/abba-unary-20261225` (`summary.json`, per-arm `campaign.json`);
unary patch: `build/run/abba-unary-20261225/unary-constructor.patch`.

### Current profiles with plain controls (Go/C++ stage fixture)

**Method.** UDS, encoded mode, eight distinct stages, 1,024 keys/table spread
(8,192 entries), 65,536 accepted transactions per arm; Go W8 with eight
persistent leases, C++ W1 with one lease. Each language ran fresh-daemon
plain-before, sampled, plain-after arms. The sampled arm attached `perf record`
at 99 Hz user cycles (`cpu_core/cycles/u`): Go client frame pointers, C++
client and native server DWARF 8192. Client CPU 4 (`GOMAXPROCS=1`, `GOGC=100`,
`GOMEMLIMIT=448MiB`), daemon CPU 6, worker CPU 2. The client perf recorder runs
inside the 512 MiB client scope on CPU 4; the daemon scope is 600 MiB, and the
server perf recorder is a separate 192 MiB scope on CPUs 0-3,13-19. All six
clients and daemons exited 0 and accepted all 65,536 transactions. No per-call
acknowledgement clocks are enabled in the plain arms.

| Arm | Plain before | Sampled | Plain after | Sampled vs plain mean |
|---|---:|---:|---:|---:|
| Go commit wall, µs | 55.80 | 67.27 | 54.47 | +22.01% |
| Go build+Commit wall, µs | 58.01 | 69.91 | 57.73 | +20.80% |
| Go commit client CPU, µs | 19.54 | 20.99 | 19.60 | +7.26% |
| Go build+Commit client CPU, µs | 23.60 | 26.24 | 24.51 | +9.11% |
| C++ wall, µs | 118.89 | 141.98 | 115.69 | +21.06% |
| C++ client CPU, µs | 71.03 | 84.51 | 70.86 | +19.12% |
| C++ daemon CPU, µs | 74.46 | 101.01 | 73.70 | +36.35% |

Host observations (53 at 1 Hz): AC online, turbo disabled, balanced profile;
1-minute load 3.47-5.05. CPU pressure reached `some avg10=37.98%` and
`full avg10=0.00%` during the run. The host was not quiet; treat these as
diagnostic profiles, not acceptance timing. The 21% wall observer overhead is
consistent with the earlier campaign and likewise not corrected away.

**Perf samples.** Go client/server 412/886 samples, C++ client/server 487/506;
zero lost samples in all four captures. Inclusive percentages overlap; do not
sum them as exclusive buckets. Unresolved libc/native frames remain.

- **Go client:** background GC marking 14.94% inclusive (leaf
  `runtime.tryDeferToSpanScan` 8.97%, `runtime.scanObject` 3.62%); protobuf
  `MarshalOptions.marshal` 12.18%; gRPC `RecvMsg` 12.02%;
  `channelCodec.Unmarshal` 7.46%; `typeURL` 2.18%; `mallocgc` 9.90%.
- **Go server:** `TransactionChannel` 25.32%; EventEngine work-stealing
  `Step()` 24.03%; `DataplaneTransactions::Apply` 22.31% inclusive (5.20%
  self); `ExecCtx::Flush` 19.81%; protobuf `TcParser::FastMtR1` 11.96%;
  `operator new` 10.72%; leaf `malloc` 5.09%.
- **C++ client:** EventEngine work-stealing `Step()` 41.60%;
  `ExecCtx::Flush` 20.63%; `PosixEndpointImpl::HandleRead` 18.08%;
  `operator new` 12.70%; Abseil `Mutex::lock` 9.39% leaf; `Lease::Wait`
  7.53%; protobuf `Arena::CopyConstruct<Any>` 6.47%. **`std::random_device::_M_init`
  is 3.73% leaf** (18 samples): BESS `sdk/cpp/src/client.cc:180` constructs a
  fresh `std::random_device` in every `NewRequestId()` call. The earlier
  qualification text described a thread-local entropy cut, but the current
  code does not have it; the earlier decomposition profile exposed the same
  symbol at 2.50% leaf. BESS #221 removes this cost (see the request-ID entry
  below).
- **C++ server:** EventEngine work-stealing `ThreadBody()` 39.00%;
  `TransactionChannel` 28.40%; `ExecCtx::Flush` 20.87%;
  `PosixEndpointImpl::HandleRead` 19.04%; `ApplyTransaction` 18.65% inclusive
  (4.29% self); protobuf `TcParser::FastMtR1` 9.39%; leaf Abseil
  `Mutex::lock` 6.82%, `Mutex::unlock` 3.23%, `malloc` 3.35%.

The plain controls close the current-profile gate for these two configurations.
They do not measure offered-arrival queue tails or cancellation under load;
bounded windows 1/2/4/8 and control-lock contention are recorded in this file.
Portable record:
[performance-grpc-profiles-20261225.json](performance-grpc-profiles-20261225.json).
Raw: `build/run/grpc-current-profiles-20261225` (`method.json`, per-arm
`record.json`, `host.jsonl`, perf data and inclusive/flat reports).

### C++ request-ID construction cut (BESS #221)

**Change.** `NewRequestId()` kept a fresh `std::random_device` and four
`std::format` calls per transaction. BESS #221 (`5628b904`) keeps one
`std::random_device` per thread and writes the 32-character lowercase-hex
request ID directly from four 32-bit draws. Request IDs remain 128 bits drawn
from `random_device`; no API or wire change.

**Evidence.** Plain ABBA: six blocks (24 fresh-daemon arms, A B B A), same
bench binary `ea19a196` and bessd `1d91e976`, eight stages, 8,192 entries,
65,536 accepted transactions, C++ W1/1 lease, UDS; A library `85304ae9`, B
library `67171f5b`; host load 1.86-3.57. Median paired wall ratio 0.9832
(-1.68%, range 0.806-1.029, 9/12 pairs favor B); median paired client-CPU
ratio 0.9878 (-1.22%, range 0.937-0.996, 12/12 pairs favor B); daemon CPU
unchanged (74.59 -> 74.44 us). perf stat ABBA: two blocks (8 fresh-daemon
arms, same setup), client-process user counts divided by 65,536: instructions
210,687 -> 207,837 per transaction, median paired ratio -1.35% (4/4 pairs);
cycles 103,478.5 -> 98,687.1 per transaction, median paired ratio -4.13%
(pairs -6.39, -3.80, -4.06, -4.21%, 4/4 pairs favor B). The plain wall and
client-CPU medians are inside ±3%; the perf-stat arms' own wall/CPU medians
leaned slightly toward A (wall +1.42%, 1/4 pairs favor B), so the counter and
pair-agreement counts carry the claim, not those clocks.
`GeneratedRequestIdsAreUniqueAcrossThreads` covers 8 threads x 1,024 IDs and
checks uniqueness, 32 characters and lowercase hex; it also passes with the
old baseline library, and `sdk_cpp_client_test` passes 49/49 on the change.
Raw: `build/run/abba-request-id-20261225` (plain ABBA) and
`build/run/abba-request-id-stats-20261225` (perf stat).

## 2026-12-26: control-lock contention under far-10000 load

**Build.** Fresh BESS worktree at origin/develop `5628b904` built with DPDK
26.11.0 and Meson `--buildtype=release -Dcpu=x86-64-v3
-Dtransaction_trace=true -Dbuild_tests=false -Dbuild_benchmarks=false
-Dbuild_sample_plugin=false`; bessd sha256 `01e94f65`. The UPF plugin was
rebuilt against that stage (sha256 `2bc6dce2`). `upfd-trace` sha256 `4e71dcd5`
was built from UPF `83ee09d` with Go 1.27.2 `-tags transactiontrace` against
the worktree's Go SDK in an isolated `go.work`; driver `churnbench` sha256
`9164ba75`. Only the trace binaries carry the diagnostic markers.

**Method.** One `ci/bench-churn.py` cell: 1,000,000 resident sessions, 65,536
finite cohort, 16 traffic/report probes, TCP, 30-second offer at 10,000
cycles/s (`far`), UPFD CPU 4 (`GOMAXPROCS=1`), BESS control CPU 6, worker CPU
8, driver CPUs 10-11, 3,000/5,300/7,872 MiB no-swap scopes. The
`--transaction-trace far-10000` capture overlapped 1,000.17 ms after fill.
`ci/trace-transactions.py` joined 4,482 requests of 4,498 sender frames (16
skipped duplicate or incomplete client attempts), with zero perf loss, zero
out-of-order records, one clock anchor, zero clock drift, and one-transaction
frames. These are diagnostic-build timings with the recorder on; the traced
second completed 4,489 commits/s against a 7,404/s cell average. The cell
completed: 300,000 scheduled/sent, 223,014 accepted, 76,986 refused (cause 75),
zero timeouts; all 288 reports were acknowledged. Population was 1,000,000
before and after. Host 1-minute load was 5.16-5.52 during the traced cell; the
lane peak was 4.09 GiB with no OOM.

| Phase | p50 µs | p90 µs | p99 µs | max µs |
|---|---:|---:|---:|---:|
| `wait_for_control_lock` | 1.11 | 261.39 | 577.05 | 7331.69 |
| `apply` | 32.72 | 119.72 | 257.72 | 7188.80 |
| `frame_read -> lock_request` | 1.09 | 1.54 | 49.50 | 317.85 |

Percentiles take the sorted value at index floor((n−1)·p) over the 4,482 joined
rows (the churnbench convention); `quality.json` reports upper medians
(`apply` p50 32.73 µs).

**Reading.** Lock wait is short at the median but tailed: 1,223 of 4,482
requests (27.3%) waited more than 100 µs, 39 (0.87%) more than 1 ms, and none
more than 10 ms. The p99 lock wait (577.05 µs) is above p99 apply (257.72 µs),
while `frame_read -> lock_request` stays at 49.50 µs p99, so the tail is time
waiting for the control lock, not frame parsing before it. This records the
control-lock half of the gate under far-10000 load; client cancellation under
load was not exercised. Raw: `build/run/grpc-control-lock-trace-20261226`
(`campaign.json`, `transactions/quality.json`,
`transactions/timeline.html`, `transactions/perfetto.json`,
`trace-transactions.log`).

## 2026-12-26: offered-arrival queue tails and cancellation under load

**Why this section exists.** The gRPC profile comparison above named two
missing tails -- offered-arrival queue tails and cancellation under load -- and
the control-lock trace measured only the lock half. This records both with the
driver fields, diagnostic queue-wait summary and cancellation lane added in the
same change.

**Plain offered-arrival run.** `ci/bench-churn.py` ran from the
`perf/offered-arrival` worktree based on main `7a30e896`, with release stage
`build/bess/stage` (BESS `a2f2bd4c`, bessd `1d91e976`), plugin `e5cde32a`, upfd
`3794e44d` and driver `ff512aee`. The cell setup was 1,000,000 resident
sessions, a 64-session finite cohort (capacity 1,065,600), 16 probes, TCP,
30-second offers at `far` 1,000 and 10,000 cycles/s, 16,384 buffers, UPFD CPU 4
(`GOMAXPROCS=1`), BESS control CPU 6, worker CPU 8, driver CPUs 10-11, and
3,000/5,300/7,872 MiB no-swap scopes. Both cells completed and reconciled to
1,000,000 sessions; all 288 and 336 reports were acknowledged; zero timeouts.
Lane peak was 3.7647 GiB with no OOM or max events. The host's 1-minute load
was 2.02-5.13 across the samples (non-quiet host).

| Offer/s | WireSent | Accepted | Refused | Accepted p50/p99 µs | All-offered p50/p99/max µs | Completed/s |
|---:|---:|---:|---:|---:|---:|---:|
| 1,000 | 30,000 | 30,000 | 0 | 266.1 / 10,279.3 | 266.1 / 10,279.3 / 25,863.3 | 999.3 |
| 10,000 | 300,000 | 271,577 | 28,423 | 4,826.4 / 115,412.4 | 4,329.5 / 113,892.3 / 166,858.6 | 9,046.4 |

**Reading.** At 1,000/s every request was accepted and the two tails coincide.
At 10,000/s 28,423 of 300,000 offers were refused. The refused completions are
fast enough that the all-offered p50/p99 sit below the accepted-only p50/p99;
the all-offered max is 166,858.6 µs. The new fields make the refused and
timed-out completions visible without changing the accepted-only fields.

**Diagnostic queue-wait trace.** A fresh BESS worktree at origin/develop
`5628b904` was built with `-Dtransaction_trace=true` (bessd `01e94f65`); its
plugin was `38282239` and `upfd-trace` was `1732b34d`, built with Go 1.27.2
`-tags transactiontrace` against that worktree's Go SDK; driver was `ff512aee`.
The same 1M-session setup ran one 30-second `far-10000` cell with 16,384
buffers and a 64-session cohort. The trace capture overlapped 1,000.269 ms
after fill. `ci/trace-transactions.py` joined 7,124 of 7,140 sender frames
(16 skipped duplicate or incomplete client attempts), with 7,132 server
frames, zero perf loss, zero out-of-order records, one clock anchor, zero
clock drift and one-transaction frames. The sampled second saw 7,130 commit
returns/s against 8,747/s over the whole cell. The cell completed: 300,000
sent, 262,598 accepted, 37,402 refused, zero timeouts; all 304 reports were
acknowledged; population was 1,000,000 before and after; lane peak 3.7663 GiB;
host 1-minute load was 4.58-4.70. Whole-cell all-offered p50/p99/max were
6,991.9 / 128,864.3 / 186,685.5 µs; accepted-only p50/p99 were 9,215.8 /
131,134.2 µs.

`quality.json` `n4_queue` records 10,027 arrivals in the window: 6,780 paired
and 3,247 unpaired. Unpaired arrivals have no unique later worker entry: a
queue-full refusal never enters a worker, and an arrival at the window edge can
lose its entry; this does not claim all 3,247 were refusals. `n4_queue` also
reports `dispatch` and `arrival_to_leave` over the 6,772 requests with a leave
mark.

| Interval | n | p50 µs | p90 µs | p99 µs | max µs |
|---|---:|---:|---:|---:|---:|
| arrival -> worker enter (`n4_queue`) | 6,780 | 57,771.65 | 112,432.00 | 168,130.37 | 185,617.66 |
| worker enter -> leave (dispatch) | 6,772 | 872.64 | 1,334.46 | 7,368.64 | 18,884.03 |
| arrival -> leave | 6,772 | 58,688.70 | 114,558.40 | 170,114.94 | 186,636.93 |

The dispatch and arrival-to-leave rows use the 6,772 requests that also have a
leave mark. Within the sampled trace window, queue wait dominates dispatch:
p50 57.8 ms against 0.87 ms, p99 168.1 ms against 7.37 ms. The trace build and
recorder were active and the sampled second's commit rate was lower than the
cell average, so these are diagnostic timings, not replacement acceptance
numbers; the plain all-offered tail remains the acceptance measurement.

**Cancellation under load.** `ci/cancel-under-load.sh` applies
`ci/idle-stages.yaml` and runs
`TestTransactionStreamCancellationUnderLoad` (`internal/bess/cancel_live_test.go`).
In the final lane run on base `7a30e896`, 48 healthy callers completed all
9,600 transactions while 16 cancelled callers issued 1,280 attempts; the 1,280
cancels returned (1,277 `canceled`, 3 `canceled-unknown`), with cancellation
return p50 36 µs, p99 1.823 ms and max 4.281 ms in 628 ms elapsed (15,276
healthy transactions/s); the test fails a cancellation that returns after
1 s. Admission slots were empty after the storm, a post-storm apply succeeded,
`internal/bess` peaked at 16.1 MiB (declared 40), bessd peaked at 167.7 MiB
(declared 472), and the daemon shut down cleanly.

Raw: `build/run/offered-arrival-plain-20261226` (`campaign.json`,
`samples.jsonl`, per-cell records, `driver-*.json`),
`build/run/offered-arrival-trace-20261226` (`campaign.json`,
`transactions/quality.json`, `transactions/timeline.html`,
`transactions/perfetto.json`), and `build/run/cancel-under-load-20261226`
(`cancel-test.log`, `meta.json`).

## 2026-12-26: N4 session messages stop waking liveness

**Observed cost.** `Server.handle` called `noteActivity` for every parsed
message, and `noteActivity` always signalled the liveness loop. A peer sending
session traffic therefore woke `plan`, stopped its timer and allocated a new
one for every message. Session handling then took the association lock a second
time to find the same peer. `handle` also cloned every datagram whenever
session workers were configured, although only queued session requests and
Session Report Responses keep bytes past the read loop.

**Change.** `onSession` records the peer's activity under the association lock
it already takes. `noteActivity` signals liveness only when it clears a pending
heartbeat; otherwise liveness wakes at its existing timer and recomputes the
next deadline from the updated `lastSeen`. `handle` clones only a Session Report
Response or a session request that workers will answer. The expected bucket is
N4 receive/read-loop CPU, not the session compiler or native transaction path.

**Diagnostic microbenchmark.** `BenchmarkHandleDeleteWithLiveness` in
`internal/n4/server_bench_test.go` runs inline deletes with the liveness loop
active. Go 1.27.2, `GOMAXPROCS=2`, i9-13900H, `-benchtime=0.5s -count=3`:

| Tree | ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| base `c68affb` | 7,278–7,739 | 513–525 | 10 |
| this change | 5,816–6,656 | 320 | 8 |

This is a single-process diagnostic of the receive/liveness boundary, not an
N4 campaign timing or a new acceptance rating. The N4 queue refusal and
per-session ordering behavior are unchanged.

## 2027-01-02: where the session graph's cycles went

**Question.** With turbo on, one core of this host carries 18.2 Mpps of October's
`deploy/session-path.yaml` and 8.1 Mpps of today's (8.6 without the two sources left
out below; the uplink still metered at 1000 kbit/s in all three). What does each added cycle buy?

**Method.** October is UPF `b746fad` on BESS `0fb10e55` and DPDK 25.11.3; today is
UPF `cf4bcf8` on BESS `6b5a13cf` and DPDK 26.11. Both are release builds
(`-O3 -march=x86-64-v3`, GCC 16.2.1). One worker on an i9-13900H P-core, turbo
off (at most 2.6 GHz; the clock was not fixed and the windows ran at about 1.6 to
2.5 GHz), power-saver profile, not isolated; one session, one flow per direction,
packets from BESS `Source` modules, no NIC. `perf stat` counted the worker thread's
user-space cycles in 1 s windows with the worker paused between them, one direction
at a time. Cycles per packet do not depend on the clock. The Error Indication and
End Marker sources were left out and the session's MBR was raised, as
`ci/bench-graph.sh` now does: with the 1000 kbit/s MBR nearly all uplink packets
stopped at the meter, in October too. Samples with the branch stack charge each
shared function to the module that called it.

**Cycles per packet by module.** "With fixes" is this graph on bess#250 and with
`GtpuDecap` parsing in place.

| Uplink | October | today | with fixes |
|---|---:|---:|---:|
| GTP-U decap; F-TEID lookup (a classifier of its own in October) | 44 | 143 | 107 |
| classifiers and action | 130 | 118 | 104 |
| meter | 61 | 101 | 89 |
| Router (N6) | 8 | 70 | 42 |
| usage count, packet rate | 0 | 12 | 12 |
| generator, metadata, sinks, scheduler | 28 | 55 | 53 |
| **total** | **272** | **499** | **408** |

| Downlink | October | today | with fixes |
|---|---:|---:|---:|
| classifier and action | 78 | 146 | 115 |
| outer transport Router | 0 | 92 | 47 |
| GTP-U encap | 71 | 85 | 74 |
| Router (N6 next hop) | 9 | 60 | 45 |
| meter | 11 | 55 | 35 |
| N6 interface check | 0 | 35 | 24 |
| EtherType sort | 0 | 31 | 24 |
| usage count, packet rate, steering, IPv6 fragments | 0 | 23 | 27 |
| generator, metadata, sinks, scheduler | 24 | 49 | 53 |
| **total** | **193** | **576** | **444** |

The module rows come from one sampled run per column, the last one on a prototype of
the two changes; a few cycles between columns are noise. The A/B medians (8 windows, 4 alternating passes) are 500 to 400 uplink
and 569 to 441 downlink.

**Rates.** Short `LATENCY=0 ci/bench-graph.sh` rounds of today's graph gave 2.3 to
4.7 Mpps of input in this power profile. The script neither fixes the clock nor pins
the worker, so compare cycles, not these rates.

**What was waste.** About 114 of the 302 cycles added per packet (the mean of the two
directions) bought nothing:

- Headers, keys and costs were stored in pieces and read back at once as wider
  words, which waits for the stores: the decap's copies, the meter's byte count,
  the interface check's MAC key and the outer IPv4 checksum. Blocked store forwards
  fell from 8.8 to 0.4 per uplink packet.
- The Router walked the whole buffer chain to test the one segment it writes, and
  hashed flows in a router that can hold no next-hop group.
- The classifiers chose each field's copy width again for every packet.

**What the rest buys.** Routing and neighbor resolution for the outer packet, TTL and
hop-limit handling, two meter levels, rules keyed by F-TEID
context, QFI and route domain, the N6 interface check, and usage, rate and steering
records.

**The fused targets.** They repeated two of these costs: a copy of each F-TEID key,
and the walk of the buffer chain before the first write. The session-major layout also
built a whole tunnel record per downlink packet. All three are gone. Same host and
method, on BESS `6b5a13cf`, 8 windows in 4 alternating passes, median cycles per packet:

| Target, direction | before | after |
|---|---:|---:|
| appliance, uplink | 429 | 380 |
| appliance, downlink | 518 | 497 |
| session-major, uplink | 413 | 366 |
| session-major, downlink | 549 | 498 |

**A meter only where there is one.** The graph's meter measured every packet, read the
clock and looked ids up even for packets without a meter (bess#252). Same host and
method, with rates on the IP packet, on BESS `a2fffde7` before and with the change
after, 8 windows in 4 alternating passes, median cycles per packet:

| Target, direction | before | after |
|---|---:|---:|
| graph, uplink (one of two levels metered) | 409 | 404 |
| graph, downlink (no meter) | 449 | 417 |

**The outer header is not read back.** The fused targets parsed the outer header they had
just written, to route it. They now give the router the tunnel's IPv4 peer (bess#253).
An IPv6 tunnel, or a transport router with next-hop groups, still parses. Same method,
downlink, both on a BESS `a2fffde7` daemon; the plugin "after" was built with bess#253's
header:

| Target | before | after |
|---|---:|---:|
| appliance | 461 | 445 |
| session-major | 459 | 447 |

**No EtherType tables on the traffic.** The graphs looked every packet up to take ARP and
neighbor discovery out of it: two tables each way in `deploy/upf.yaml`, one on the
session graph's downlink. The Vif reads the type already and now sends those frames to a
gate of their own (bess#255). Same method, on BESS `6ac45439` before; the last two rows
give the session graph the ingress of `deploy/upf.yaml`:

| Graph, direction | before | after |
|---|---:|---:|
| session graph, uplink (no table to remove) | 402 | 405 |
| session graph, downlink | 416 | 386 |
| with the production ingress, uplink | 491 | 432 |
| with the production ingress, downlink | 449 | 380 |

**The PDR key in whole words.** The fused targets and `UpfPdrParse` copied a packet's
addresses into a parse record and from there into the key: stored as 4 bytes, loaded as
32, a blocked store forward per packet. An untagged IPv4 packet without options now goes
straight into the key. Same method, on BESS bess#255; blocked store forwards fell from
about 1.4 to 0.4 per packet:

| Target, direction | before | after |
|---|---:|---:|
| appliance, uplink | 376 | 368 |
| appliance, downlink | 444 | 430 |
| session-major, uplink | 360 | 350 |
| session-major, downlink | 447 | 434 |

A first version built the addresses in an array and copied that: the same stall in
another place, and no gain. `UpfPdrParse` itself, in `deploy/upf.yaml`, is not in the
session graph and was not measured.

**Per burst, not per packet.** The fused targets called the ARP and Neighbor Discovery
handler for every packet and looked its interface up again each time. They now test the
type first, and try the previous packet's interface first. They also ran passes over the
burst that no packet needed: the other direction's classification and usage count, and
the buffering pass. Same method, after the change above:

| Target, direction | before | type test, interface | and passes |
|---|---:|---:|---:|
| appliance, uplink | 366 | 347 | 345 |
| appliance, downlink | 432 | 409 | 399 |
| session-major, uplink | 352 | 331 | 327 |
| session-major, downlink | 435 | 408 | 406 |

**Many sessions.** 16,384 sessions, a random one per packet, so that the tables no longer
fit the nearest caches. The same method, but one run no longer gives one figure: what a
start puts where in memory moves it, in one run by up to a fifth. Each row is therefore
the run's two medians, and the instructions, which do not move, show what is left to do.
Graph: BESS `a2fffde7` against bess#252 to #255 with this graph. Appliances: UPF before
and after #269, on one BESS, one run each.

| Target, direction | before | after | instructions |
|---|---:|---:|---:|
| graph, downlink, run 1 | 718 | 655 | 1,992 to 1,721 |
| graph, downlink, run 2 | 680 | 567 | |
| graph, downlink, run 3 | 644 | 600 | |
| graph, uplink, run 1 | 554 | 536 | 1,646 to 1,591 |
| graph, uplink, run 2 | 568 | 550 | |
| appliance, downlink | 683 | 665 | |
| session-major, downlink | 552 | 534 | |

The downlink is faster in every run. The uplink's and the appliances' 18 cycles are smaller
than one run's spread, and agree only in sign.

**IPv4 and IPv6 tunnels in one burst.** Since the fused targets stopped parsing their own
outer header (#269), such a burst takes two route lookups, one per family. It is not
slower for it: two sessions, one of each, a random one per packet, cost 734 cycles before
#269 and 722 after in the appliance, 730 and 723 in session-major.

**Not covered.** A NIC. This host has none that DPDK drives.
