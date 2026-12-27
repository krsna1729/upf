# Subscriber IPv6 and GTP-U path reporting

Design and limits. This page is not itself a conformance claim; the evidence is
in [claims.md](claims.md). UPF owns PFCP, GTP-U path state, configuration and
interoperability tests. BESS changes are limited to generic primitives if
existing ones cannot express the required behavior. Control-plane TLS is
separate ([pq-deployment.md](pq-deployment.md)).

## Status and evidence

- **Subscriber IPv6** is implemented (`status-46`): unit tests cover prefix
  forms, precedence, update and deletion, and `ci/subscriber-ipv6.sh` runs the
  dual-stack arm on graph, appliance and session-major.
- **GTP-U path failure and recovery** are implemented (`status-47`): probes are
  per path, and Node Reports go to the associated SMF. Unit tests cover path
  scope, membership, probe count and report delivery; `ci/gtpu-path-echo.sh`
  covers the routed Echo round trip.

The peer handling and limits below describe implemented behavior; the
extensions listed at the end are open.

## Subscriber IPv6 design

1. Parse SMF-provisioned IPv6 UE prefixes from the UE IP Address IE. TS 29.244
   V16.9.1 §5.21.1 says “The support of UE IP address/prefix allocation by the
   CP function is mandatory.” The default is /64; §8.2.62 says to “only use the
   IPv6 prefix part and ignore the interface identifier part.” Keep UPF-side
   address allocation and the full IP6PL feature separate.
2. Keep address family explicit from PDI and SDF parsing through rule
   compilation and packet classification. Install both families for an
   IPv4v6 PDU session without duplicating its meters, counters or action.
   Keep precedence over overlapping prefix matches. IPv4 must not gain a
   second lookup or a second installed rule just because IPv6 is enabled.
3. Route subscriber prefixes on N6. Distinguish routed N6, where the peer
   routes a prefix via the UPF, from on-link N6, where the UPF needs subscriber
   Neighbor Discovery behavior. Existing outer next-hop resolution is not
   evidence for either subscriber case. Keep family changes atomic with the
   PDR update; removal releases both families' state.
4. Tests cover dual-stack N3↔N6 traffic and IPv6-only PDIs, addresses with
   different interface identifiers in the same prefix, a neighboring prefix
   that must not match, precedence, modification and deletion. Each datapath
   target that claims support is exercised and keeps the IPv4 live witness;
   cost is counted in operations per changed rule and packet lookups, not
   elapsed time.

## GTP-U path failure design

1. Use GTP-U Echo for liveness, keyed by local endpoint, remote address and
   transport domain. Do not key probes by TEID or walk sessions on a tick.
   Probe at most once every 60 s per path, apart from same-sequence retries
   (TS 29.281 V16.2.0 §§7.2.1, 11–12). Correlate responses to an outstanding
   request on that path; the Recovery IE is not a restart signal (§7.2.2).
2. Count consecutive T3 expirations. TS 23.007 V16.1.0 §20.3.1 says the path
   “shall be considered to be down if the counter exceeds N3-REQUESTS.”
   Send the associated SMF a node report with the remote GTP-U peer, and
   correlate the PFCP response to track delivery (TS 29.244 V16.9.1 §§6.2.9,
   6.4, 7.4.5, 8.2.69–70). Keep the transport scope where peers can share an
   address. Report recovery within the configured window after a reported
   failure. The SMF owns session cleanup (TS 23.527 V16.7.0 §5.4).
3. Tests cover Echo request, retry and matching response on the transport used
   by the deployment, then a PFCP failure report and acknowledgement; also
   wrong-path, late and duplicate responses, sustained outage, and recovery.
   Probe and report work is bounded by monitored paths and outstanding
   requests. GTP-U Echo is not peer authentication; protect the link separately.

### Peer handling and known limits

Path monitoring is on by default whenever upfd has a datapath (`-bess`).
Startup requires an applied graph with Echo Response tracking and routed
injection sockets; `-gtpu-path-monitor=off` turns monitoring off for the
whole node. It treats every GTP-U peer the same way, as TS 29.281 does: a path
is the transport domain, local IP and remote IP of a FAR's outer header,
whether the peer is a gNB, an eNB, an N3IWF or another UPF, over IPv4 or
IPv6. Forwarding-only (Access to Access) tunnels and multicast peers are not
probed (§7.2.1).

The timing settings (`-gtpu-echo-interval`, `-gtpu-echo-t3`, `-gtpu-echo-n3`,
`-gtpu-path-recovery-window`) apply to every path. This leaves three known
limits:

1. A peer that does not answer Echo Requests, against §7.2.1, is reported to
   the SMF as a failed path. The SMF can then delete its sessions under its
   own policy (TS 23.527 §5.4). The only workaround today is to turn
   monitoring off for the whole node.
2. A peer that answers from an IP address other than the one probed, against
   §4.4.3.2, looks the same as case 1.
3. One T3 and N3 apply to N3 and N9 alike, even when their transport delays
   differ.

The spec leaves when and how often to probe to the implementation (§7.2.1),
so two compliant extensions are open, each without per-packet or per-session
cost:

- Per-peer exclusion (for example a list of excluded peer prefixes), checked
  once when a path is added. This covers cases 1 and 2.
- Per-transport-domain timing on each `-fteid-address` endpoint, falling back
  to the global flags. This covers case 3.

Echo Requests use the fixed UDP source port 2152. §4.4.2.0 says the port
"should be set dynamically" for transport load balancing, so this is
permitted, but it gives up ECMP spreading of Echo traffic.
