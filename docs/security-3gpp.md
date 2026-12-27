# 3GPP security for the UPF's interfaces

**Status:** analysis and deployment guidance, not a conformance claim. Nothing
here is claimed in `docs/claims.json`. No NDS/IP or IPsec endpoint is implemented
in `upfd` or `bessd`; N4, N3 and N9 protection is outside the UPF
([pq-deployment.md](pq-deployment.md)). See the interface boundary below.
Requirement text is quoted from the Release 16 excerpts in
[spec/](spec/README.md) (TS 33.501 V16.20.0, TS 33.210 V16.5.0, TS 33.310
V16.16.0, TS 33.513 V16.3.0, TS 33.117 V16.10.0). Lines marked `[INFERENCE]`
were not checked against a running system.

The control link from upfd to bessd is not a 3GPP reference point. It is secured
separately (mutual TLS 1.3, BESS D-214). This page is about N3, N4 and N9, and the
general assurance requirements for the product's management interfaces.

## What 3GPP requires, and where this tree stands

| Interface or rule | Requirement (clause) | Today |
|---|---|---|
| N3 (gNB to UPF, GTP-U) | "The transport of user data over N3 shall be integrity, confidentiality and replay-protected." IPsec ESP and IKEv2 certificate authentication are "mandatory to implement on the gNB"; "On the core network side, a SEG may be used to terminate the IPsec tunnel." NOTE: "The use of cryptographic solutions to protect N3 is an operator's decision." (TS 33.501 9.3) | Plaintext GTP-U on DPDK ports. No IPsec. |
| N9 (UPF to UPF) | N4 and N9 "shall be confidentiality, integrity, and replay protected". "NDS/IP shall be used as specified in [3], unless security is provided by other means, e.g. physical security. A SEG may be used to terminate the NDS/IP IPsec tunnels." (TS 33.501 9.9) | Plaintext. No IPsec. |
| N4 (SMF to UPF, PFCP) | Same clause as N9 (TS 33.501 9.9). | Plaintext PFCP on a kernel UDP socket, `-n4` default `0.0.0.0:8805`. Any peer may set up an association; there is no SMF allow-list. A Linux XFRM/strongSwan recipe is in [pq-deployment.md](pq-deployment.md); no automated IPsec lane yet. |
| IPsec profile | "IPsec ESP implementation shall be done according to RFC 4303 [4] as profiled by TS 33.210 [3]. For IPsec implementation, tunnel mode is mandatory to support while transport mode is optional." IKEv2 certificate authentication per TS 33.310. (TS 33.501 9.1.2) | No inline IPsec; [pq-deployment.md](pq-deployment.md) has an N4 XFRM recipe and the N3/N9 SEG/GTP-firewall boundary. |
| IPUPS (roaming N9) | "The IPUPS shall only forward GTP-U packets that contain an F-TEID that belongs to an active PDU session and discard all others. The IPUPS shall discard malformed GTP-U messages." (TS 33.501 5.9.3.4) | `[INFERENCE]` The datapath already behaves this way, but it is not claimed against this clause. Decap admits a G-PDU only on an installed, endpoint-scoped local F-TEID (`status-39`). An unknown G-PDU is answered with an Error Indication and not forwarded (`status-22`). Malformed frames drop at decap (engineering guide §3.5). |
| SCAS: N3, N9, N4 protection | Test cases `TC_UP_DATA_CONF_UPF`, `_INT_`, `_REPLAY_`, `_CONF_UPF_N9` and `TC_CP_DATA_CONF _UPF_N4`. Their pre-condition: "The tunnel mode IPsec ESP and IKE certificate authentication is implemented." The replay test runs "if UPF supports IPsec". (TS 33.513 4.2.2.1–4.2.2.5) | Cannot be run. |
| SCAS: TEID uniqueness | "The F-TEID set in each different N4 session establishment response is unique", after "the maximum number of concurrent N4 session establishment requests". (TS 33.513 4.2.2.6) | The UPF allocates F-TEIDs for the CH flag (`status-1`, `status-2`). `TestAReleasedTEIDIsNotReusedBeforeItsDelay` checks reuse. No test runs the maximum session count. |
| GTP-U filtering (conditional) | "it shall be possible to check whether the sender of this message is authorized to send a message pertaining to this protocol." Otherwise the product documentation must state that the capability is not supported and that a separate entity, e.g. a GTP firewall, provides it. (TS 33.117 4.2.6.2.4) | No outer-source authorization check in `upfd`/`bessd`; [pq-deployment.md](pq-deployment.md) names the external GTP firewall boundary. |
| Management: data in transfer | "Usage of cryptographically protected network protocols is required." The tester checks TLS against the 3GPP profile and verifies "all protocol versions … that are mandated by the security profile are supported". (TS 33.117 4.2.3.2.4) | bessd gRPC: mutual TLS (D-214). upfd `-metrics` and bessd `--http_addr`: plaintext HTTP when enabled. |
| TLS profile | "TLS 1.2 as specified in RFC 5246 [50] shall be supported. TLS 1.3 as specified in RFC 8446 [66] shall be supported." (TS 33.210 6.2.1; still present in V20.0.0) | bessd refuses TLS 1.2 when built with gRPC 1.61 or later. |
| Management: mutual authentication | "The network product management shall support mutual authentication mechanisms" (TS 33.117 4.2.3.4.4.1) | Met on bessd gRPC (D-214). |
| Management: RBAC | "The network product shall support Role Based Access Control (RBAC)." (TS 33.117 4.2.3.4.6.2) | Not met. Any client with a certificate from the client CA has the full bessd API. |
| Security event logging | "Security events shall be logged", including "Incorrect login attempts" with the source address (TS 33.117 4.2.3.6.1) | gRPC logs failed TLS handshakes at INFO level. No documented list of security events. |
| Insecure services | HTTP "shall be initially configured to be disabled". NOTE 1 allows HTTP to stay only if it redirects to HTTPS. (TS 33.117 4.3.2.1) | Both HTTP endpoints are off by default. When on, they serve plain HTTP. |
| Restricted reachability | Services reachable "only … on interfaces where their usage is required", limited "to legitimate communication peers", enforced "on the network product itself" (TS 33.117 4.3.2.2) | `-n4` defaults to all interfaces. No SMF allow-list. |
| TLS certificates | "TLS client certificates shall be directly signed by the TLS client CA in the operator domain that the TLS client belongs to." "Mandatory critical key usage: At least digitalSignature shall be set". "Mandatory non-critical Distribution points: CRL distribution point." (TS 33.310 6.1.3a) | bessd and upfd accept any certificate the configured CA signed. No revocation check. |

## What NDS/IP asks for (TS 33.210)

- **ESP only, always with integrity and anti-replay.** "the IPsec security protocol
  shall always be ESP … integrity protection/message authentication together with
  anti-replay protection shall always be used." Confidentiality is optional (5.1).
- **Tunnel mode.** Required (5.3.2, and TS 33.501 9.1.2).
- **Algorithms.** ESP follows RFC 8221. "AES-GMAC with AES-128 shall be supported".
  NULL authentication is not allowed unless an AEAD cipher is used (5.3.3, 5.3.4).
- **IKEv2.** Shall support AES-GCM-128, `PRF_HMAC_SHA2_256`, `AUTH_HMAC_SHA256_128`
  and Diffie-Hellman group 19. Should support AES-GCM-256, `PRF_HMAC_SHA2_384` and
  group 20. Reauthentication, and rekeying "shall not lead to a noticeable
  degradation of service" (5.4.2).
- **Za and Zb.** Za is SEG to SEG, between security domains: mandatory, and
  encryption is recommended. Zb is NE to SEG, or NE to NE within one domain:
  optional, and encryption is optional (5.6.2). N3, N4 and N9 inside one operator
  are Zb.
- **Room beyond the profile.** "Within their own network, operators are free to
  use IPsec features not described in this section" (5.3.0).

## Options

### N4: the cheapest gap to close

upfd reads PFCP from a kernel UDP socket. Linux IPsec (XFRM, with an IKEv2
daemon such as strongSwan) can therefore protect N4 without any upfd code. This
needs tunnel mode, the 5.4.2 algorithms, and certificates per TS 33.310. The
deployment guide is [pq-deployment.md](pq-deployment.md). An automated lane of
two network namespaces, with an SA between them, a PFCP session through it, and
a capture showing only ESP on the wire, is still `[INFERENCE: feasible, not run]`.

A small code change would add an SMF allow-list, which TS 33.117 4.3.2.2 asks to
be enforced on the product itself: `-n4-peers`, refusing an association from
anyone else. With IPsec, an SPD "discard" entry does the same job at the network
layer.

### N3 and N9: the datapath is the problem

GTP-U enters and leaves through DPDK ports, which bypass the kernel's XFRM. There
are three ways to protect it:

1. **A security gateway (SEG).** This is explicitly allowed for N3 (9.3) and for
   N4/N9 (9.9). It needs no UPF code. The SEG must carry N3 line rate, and it adds
   a hop.
2. **Send N3/N9 through the kernel.** This gives up the DPDK datapath's
   throughput. Not recommended.
3. **Inline ESP in BESS.** The bundled DPDK 26.11 builds `librte_ipsec`,
   `librte_security` and `librte_cryptodev`, but no crypto drivers (no `ipsec_mb`,
   `openssl` or QAT PMD). This option needs:
   - an ESP encap/decap module;
   - a per-packet SPD and SAD lookup that follows the scale rules (engineering
     guide §8);
   - a crypto backend (CPU AES-NI, QAT, or NIC inline offload);
   - an IKEv2 control plane, for example strongSwan, that installs SAs into BESS
     rather than into the kernel.

   It is a project in its own right. The per-packet crypto cost has to be
   measured, not assumed.

**Recommendation:** use option 1 (the N3/N9 SEG boundary and optional N4 XFRM
recipe in [pq-deployment.md](pq-deployment.md)) as the supported way to meet
TS 33.501 9.3 and 9.9. Treat option 3 as a separate design, needed only if
operators require the UPF itself to terminate IPsec.

### GTP-U sender authorization

TS 33.117 4.2.6.2.4 accepts either the capability or documentation that a GTP
firewall provides it. The external-firewall boundary is documented in
[pq-deployment.md](pq-deployment.md); `upfd` and `bessd` do not check a G-PDU's
outer source address. Enforcing it in the datapath would check the peer F-TEID
of the session's PDR, adding per-packet cost to decap and needing the scale
checklist.

## Post-quantum

- **Release 16 is classical.** The IKEv2 profile mandates Diffie-Hellman group 19
  (TS 33.210 5.4.2). TS 33.210 V20.0.0 mentions no post-quantum key exchange
  (checked by text search).
- **3GPP is studying PQC, not yet profiling it.** The 3GPP PQC article
  (<https://www.3gpp.org/technologies/pqc-sa3>, June 2026) says the study is
  TR 33.703 (Rel-20), and that TS 33.501, TS 33.210 and TS 33.310 will be updated
  after it. Rel-20 adds 256-bit radio algorithm sets (TS 35.240 to 35.248).
- **IKEv2 can carry ML-KEM today**, outside the Rel-16 profile. RFC 9370 allows up
  to seven additional key exchanges. strongSwan 6.0 supports them and ML-KEM, with
  proposals such as `x25519-ke1_mlkem768`
  (<https://strongswan.org/blog/2024/12/03/strongswan-6.0.0-released.html>).
  Inside one operator, TS 33.210 5.3.0 allows it. Between operators (Za), it needs
  the roaming agreement.
- **ESP is symmetric.** AES-GCM-256 (a "should" in 5.4.2) keeps margin against
  Grover's algorithm. Certificates and IKE authentication stay classical until
  ML-DSA is profiled.
- **Net effect.** An N4 IPsec lane can show a hybrid post-quantum IKE SA (group 19
  plus ML-KEM-768) inside the operator domain. N3 and N9 behind a SEG get it only
  if the SEG supports RFC 9370.

## What this means for BESS D-214

- **TLS 1.2: decided, the TLS 1.3 minimum stays.** TS 33.210 6.2.1 makes TLS 1.2
  mandatory only where a 3GPP specification points to its TLS profile. The control
  API between upfd (or any SDK client) and bessd is internal to the UPF, not a 3GPP
  reference point, and the UPF's reference points do not use TLS. On N3, IPsec is
  what 3GPP specifies, but using cryptography there is the operator's decision
  (TS 33.501 9.3 NOTE). On N4 and N9, NDS/IP is required unless security is provided
  by other means, e.g. physical security (9.9). TS 33.117 4.2.3.2.4 tests the
  product's management interface. The product documentation records bessd's
  control API as an internal interface, not the management interface
  ([pq-deployment.md](pq-deployment.md)). A deployment that exposes it as the
  management interface makes its own decision.
- **The hybrid is preferred, not required.** With the default groups, a peer without
  ML-KEM negotiates a classical TLS 1.3 group (`internal/bess/tls.go` sets only the
  minimum version). Requiring the hybrid would be a separate group policy, and it
  could not be combined with a TLS 1.2 minimum.
- **Still open:** RBAC (TS 33.117 4.2.3.4.6.2), a documented list of logged
  security events (4.2.3.6.1), and revocation checking (TS 33.310 6.1.3a requires a
  CRL distribution point in certificates).

## Open work, in order

The interface boundary (bessd's control API is internal, not the management
interface), the N3/N9 SEG and GTP-firewall boundary, and the default-off HTTP
endpoints are documented above and in [pq-deployment.md](pq-deployment.md). The
complete list of management services and their default state (TS 33.117
4.3.2.1) is still open.

1. **N4 over IPsec lane:** the deployment guide exists in
   [pq-deployment.md](pq-deployment.md); add the automated two-namespace lane
   (strongSwan 6, tunnel mode, the 5.4.2 algorithms, optional ML-KEM-768).
2. **Management service inventory:** list every management service and its
   default state (TS 33.117 4.3.2.1); only the HTTP endpoints are documented
   today.
3. **`-n4-peers` allow-list:** not implemented; refuse associations from other
   addresses (TS 33.117 4.3.2.2).
4. **TEID uniqueness at maximum session count:** no test yet (TS 33.513
   4.2.2.6).
5. **Inline ESP in BESS:** only if operators need on-box N3/N9 IPsec; requires a
   scale review and measured crypto cost.
