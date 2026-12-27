# PQ-ready deployment

Hybrid key exchange is a deployment property, not a property of the UPF
binary or a 3GPP conformance claim. **Post-quantum key exchange does not make
certificate authentication post-quantum.** The two links below use different
protocols. See [the 3GPP security gap analysis](security-3gpp.md) for scope.

| Link | Deployment | Acceptance evidence |
|---|---|---|
| Internal `upfd` ↔ `bessd` | Unix/loopback when co-located; for hybrid TLS, mTLS 1.3 and a PQ-capable BESS backend | Verify the negotiated group and reject a missing client cert/TLS 1.2 |
| N4 (PFCP) | Linux XFRM with strongSwan 6 IKEv2 on both ends or equivalent security gateways | Check IKE SA/CHILD_SA, PFCP establishment, and underlay capture |
| N3/N9 (GTP-U) | An external security gateway for encryption and a GTP firewall for sender authorization; DPDK ports bypass Linux XFRM | Check the gateway's negotiated algorithms and wire traffic separately |

The internal `upfd` ↔ `bessd` control link is not the product's 3GPP management
interface; a deployment that exposes it as that interface makes its own
decision (see [the 3GPP security gap analysis](security-3gpp.md)).

## Internal control link: hybrid mutual TLS

The [BESS security notes](https://github.com/krsna1729/bess/blob/9aca28f7a204ca877d907f47ceef7c53b205a742/docs/control-sdk.md#transport-security-d-214)
record a daemon handshake with OpenSSL 3.6 and the Go client. The UPF's
`TestTLSCredentialsNegotiateMutualTLS13WithHybridKeyExchange` checks the
controller against a Go test server. Neither is evidence for a particular
release image. **The Ubuntu 24.04 release uses gRPC 1.51 and its distribution
TLS stack; it is not the hybrid-TLS deployment.** For an OpenSSL-backed
hybrid deployment, build the BESS daemon and UPF plugin together with
gRPC **1.81+** linked to OpenSSL **3.5+**. gRPC 1.61 added the TLS 1.3
minimum-version control, not hybrid key exchange. Upgrading only the
`openssl` CLI does not change the daemon's TLS library or group policy.
Use the BESS pin and its staged headers. Leave Go's hybrid group enabled.

Issue a server cert with `IP:127.0.0.1` SAN and `serverAuth`, and a dedicated
controller client cert with `clientAuth`. Put the PEM keys with their owning
processes, the server CA with `upfd` and the client CA with `bessd`. Give the
same client credentials to the operator `bessctl` for this lab (in production
issue a separate identity; BESS grants all authenticated clients full access).
Keep the loopback endpoints and colocated marker socket mount, and leave
plaintext metrics/HTTP off. `TLS` below is an absolute PEM directory on the
host; `PLUG`, `GRAPH`, `N4_IP` and `N3_IP` are the plugin directory, rendered
manifest and local deployment addresses from your launch setup:

```sh
bessd -f --modules="$PLUG" --grpc_url=127.0.0.1:10514 \
  --grpc_tls_cert="$TLS/server.pem" --grpc_tls_key="$TLS/server.key" \
  --grpc_tls_client_ca="$TLS/client-ca.pem"
```

In another shell, use OpenSSL 3.5+ to check the listener before applying the
graph and starting `upfd`:

```sh
openssl s_client -connect 127.0.0.1:10514 -alpn h2 -tls1_3 -groups X25519MLKEM768 \
  -verify_ip 127.0.0.1 -verify_return_error -CAfile "$TLS/server-ca.pem" \
  -cert "$TLS/client.pem" -key "$TLS/client.key" </dev/null
# Expect successful verification and negotiated group X25519MLKEM768.
export BESS_TLS_CA="$TLS/server-ca.pem" BESS_TLS_CERT="$TLS/client.pem" BESS_TLS_KEY="$TLS/client.key"
bessctl -s 127.0.0.1:10514 apply "$GRAPH"
bessctl -s 127.0.0.1:10514 resume
upfd -bess 127.0.0.1:10514 -bess-tls-ca "$BESS_TLS_CA" \
  -bess-tls-cert "$BESS_TLS_CERT" -bess-tls-key "$BESS_TLS_KEY" \
  -n4 "$N4_IP:8805" -fteid-address "endpoint=1,reference=n3,transport-domain=1,source=access,ipv4=$N3_IP"
```

Test that `env -u BESS_TLS_CERT -u BESS_TLS_KEY bessctl -s 127.0.0.1:10514 status`
fails (no client certificate) and that an otherwise
valid `openssl s_client -tls1_2` handshake is rejected. The group probe proves
listener capability; if a rollout **requires** hybrid negotiation, verify
normal `upfd` handshakes too (e.g. the ServerHello group in a short `lo`
capture). Go/BESS defaults allow classical TLS 1.3 fallback; these flags do
not enforce a hybrid-only policy. Do not expose `--allow_insecure_remote_control`.

## N4: a hybrid-only IKEv2 proposal with ESP tunnel mode

**[INFERENCE] Deployment recipe, not a recorded live N4 result.** Use two Linux
hosts with control of their IP and firewall configuration, running strongSwan
6.x with an ML-KEM backend (e.g. `ml`) and the usual certificate, ECP and
kernel-netlink plugins. Check `swanctl --list-algs` for ML-KEM-768 and ECP-256
on each host before deployment. Permit IKE UDP 500/4500 and ESP between the
outer addresses; ensure MTU and fragmentation work. The example uses no NAT.
For containers, use the host network namespace or install XFRM policy and the
firewall in the namespace that owns the PFCP endpoints.

| | UPF host | SMF host |
|---|---|---|
| IKE underlay (replace with routable addresses) | `192.0.2.10` | `192.0.2.20` |
| PFCP tunnel addresses (dedicated /32s) | `198.51.100.10` | `198.51.100.20` |
| IKE certificate DNS SAN | `upf-n4.example` | `smf-n4.example` |

Install the operator CA as `/etc/swanctl/x509ca/n4-ca.pem`, the local host's
certificate as `/etc/swanctl/x509/n4.pem`, its private key in
`/etc/swanctl/private/`, and ensure the `conf.d/*.conf` include is enabled in
`swanctl.conf`. On each host set the values below (the example is for the
UPF; swap local/remote positions and identities on the SMF). Add the local
PFCP address **only**, not its peer, to loopback. Install the policy and
firewall before starting either PFCP service:

```sh
LOCAL_OUTER=192.0.2.10 REMOTE_OUTER=192.0.2.20
LOCAL_N4=198.51.100.10 REMOTE_N4=198.51.100.20
LOCAL_ID=upf-n4.example REMOTE_ID=smf-n4.example
sudo ip addr add "$LOCAL_N4/32" dev lo
sudo tee /etc/swanctl/conf.d/upf-n4.conf >/dev/null <<EOF
connections {
  upf-n4 {
    version = 2
    local_addrs = $LOCAL_OUTER
    remote_addrs = $REMOTE_OUTER
    proposals = aes256gcm16-prfsha384-ecp256-ke1_mlkem768
    local {
      auth = pubkey
      id = $LOCAL_ID
      certs = n4.pem
    }
    remote {
      auth = pubkey
      id = $REMOTE_ID
      cacerts = n4-ca.pem
    }
    children {
      pfcp {
        mode = tunnel
        local_ts = $LOCAL_N4/32[udp]
        remote_ts = $REMOTE_N4/32[udp]
        esp_proposals = aes256gcm16-ecp256-ke1_mlkem768
        reqid = 44
        start_action = trap
      }
    }
  }
}
EOF
sudo swanctl --load-all
# Restrict PFCP to the authenticated peer and forbid plaintext fallback.
sudo iptables -I INPUT 1 -p udp -s "$REMOTE_N4" -d "$LOCAL_N4" --dport 8805 \
  -m policy --dir in --pol ipsec --mode tunnel --reqid 44 -j ACCEPT
sudo iptables -I INPUT 2 -p udp -d "$LOCAL_N4" --dport 8805 -j DROP
sudo iptables -I OUTPUT 1 -p udp -s "$LOCAL_N4" -d "$REMOTE_N4" --sport 8805 \
  -m policy --dir out --pol ipsec --mode tunnel --reqid 44 -j ACCEPT
sudo iptables -I OUTPUT 2 -p udp -s "$LOCAL_N4" --sport 8805 -j DROP
```

Make sure reqid 44 is free on both hosts before installing the policy. On one
side run `sudo swanctl --initiate --child pfcp` after both configs are loaded.
The [strongSwan proposal syntax](https://docs.strongswan.org/docs/6.0/config/proposals.html#_key_exchange_methods)
uses `ke1_mlkem768` as a required additional exchange (no `ke1_none` or
classical fallback). Start `upfd` with `-n4 198.51.100.10:8805 -node-id
198.51.100.10`; bind the SMF's PFCP socket to `198.51.100.20` and set its UPF
peer to `198.51.100.10`. Leave N3/N9 addressing unchanged. Integrate the scoped
rules into your site's firewall and reserve reqid 44 for this tunnel.

Acceptance: check `swanctl --list-sas` and IKE logs for ECP-256 plus ML-KEM-768
and the installed ESP tunnel. Force a child rekey (`swanctl --rekey --child
pfcp`) and check it again. With an actual PDU session, check PFCP success and
bidirectional counter growth with `ip -s xfrm state list nokeys`. Capture on
the underlay or an independent tap: it should see IKE/ESP, not cleartext UDP
8805. In the lab, make the peer unavailable and tear down the child; a PFCP
attempt should fail without cleartext on the wire. Keep the firewall in place
whenever PFCP is up. To undo a lab deployment, stop both PFCP services, remove
exactly the four rules above (use `-D`, without the positions), terminate the
IKE SA, remove the config and credentials installed for this test, reload
connections, then delete the local `/32` from loopback.

Linux XFRM protects kernel traffic; it does not protect packets entering a
DPDK-bound NIC. Put a security gateway in front of those N3/N9 interfaces
when protection is required, and admit only the authorized peers on the
inside link. A GTP firewall must supply sender authorization where needed;
local TEID admission is not sender authentication. Neither this setup nor
the signed package claims inline ESP, PQ certificate signatures or 3GPP
certification.
