// SPDX-License-Identifier: BSD-3-Clause

#ifndef UPF_DATAPATH_GTPU_CONTROL_H_
#define UPF_DATAPATH_GTPU_CONTROL_H_

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <span>
#include <utility>

#include "end_marker_log.h"
#include "gtpu_admission.h"
#include "gtpu_wire.h"
#include "packet.h"
#include "packet_parse.h"
#include "tunnel/tunnel.h"
#include "utils/checksum.h"
#include "utils/ether.h"
#include "utils/ip.h"

// The GTP-U control path (TS 29.281 7.2, 7.3): the per-packet half of what
// arrives on GtpuDecap gate 2 -- Echo messages, peer Error Indications, End
// Markers and valid G-PDUs whose scoped F-TEID is not admitted. One
// implementation for the GtpuResponder module and UpfAppliance: each owns its
// counters and log and calls AnswerGtpuControl per packet.
//
// An Echo Request and an unknown G-PDU are answered in place: the request with
// its Ethernet, IP and UDP addresses swapped, the type replaced, and the
// lengths recomputed. An Echo Response sets S and sends TEID 0 (5.1), the
// mandatory Recovery IE with a zero restart counter (7.2.2), and this node's
// Recovery Time Stamp. An Error Indication has S clear, TEID 0 (the
// peer knows no tunnel toward this node), and one TEID IE naming the TEID it
// used -- 5 bytes after the header. Both copy nothing but their tail, allocate
// nothing, and read no session state. The other tracked control messages
// are consumed as events, never answered.

namespace upf::datapath {

// The GTP-U message types this path knows (TS 29.281 table 6.1-1); a G-PDU is
// bess::tunnel::kGtpuGpdu.
inline constexpr uint8_t kGtpuEchoRequest = 1;
inline constexpr uint8_t kGtpuEchoResponse = 2;
inline constexpr uint8_t kGtpuErrorIndication = 26;
// kGtpuEndMarker (254) is gtpu_admission.h's: the decap relays it too.

// An Echo Response's information elements (7.2.2): the Recovery IE is
// mandatory there "due to backwards compatibility reasons" and its restart
// counter is set to zero (8.2); the Recovery Time Stamp is optional (8.7) and
// is sent, because a peer that reads it learns when this UPF's GTP-U entity
// started.
inline constexpr uint8_t kGtpuRecoveryIe = 14;            // TV, one octet (8.2)
inline constexpr uint8_t kGtpuRecoveryTimeStampIe = 231;  // TLV, two-octet length (8.7)

// Bytes after the mandatory 8-octet header: the S-flag field (sequence number,
// N-PDU number, next extension header type -- 5.1 sets S for an echo) and the
// two IEs above.
inline constexpr size_t kGtpuEchoResponseTail = 4 + 2 + 11;

// An Error Indication's tail (7.3.1): no S-flag field (5.1 leaves S clear) and
// the TEID IE -- type 16, TV, a four-octet value -- naming the TEID the peer
// used for a tunnel this node does not have.
inline constexpr uint8_t kGtpuTeidIe = 16;
inline constexpr size_t kGtpuErrorIndicationTail = 1 + 4;

// Seconds from 1900-01-01 to 1970-01-01: the Recovery Time Stamp's value is
// "the time in seconds relative to 00:00:00 on 1 January 1900" (8.7), which is
// the first four octets of an RFC 5905 timestamp.
inline constexpr uint64_t kGtpuEpoch1900 = 2208988800ULL;

// What AnswerGtpuControl did with a packet.
enum class GtpuControlVerdict : uint8_t {
  // Answered: the frame now holds the reply; send it back where it came from.
  kEchoResponse,     // to an Echo Request (7.2.2)
  kErrorIndication,  // to a G-PDU on a TEID this node does not have (7.3.1)
  // Consumed, never answered: drop the packet.
  kPeerErrorIndication,  // logged in GtpuControlContext::errors when set
  kEndMarker,            // logged in GtpuControlContext::end_markers when set
  kPeerEchoResponse,     // logged in GtpuControlContext::echo_responses
  // Dropped.
  kNotLinear,        // a chained packet: the reply is written over one segment
  kMalformed,        // the tunnel codec or a GTP-U length/flag check refuses it
  kNotOurPort,       // not UDP to GtpuControlContext::port
  kUnsupportedType,  // a message type this path does not answer
  kZeroTeid,         // a G-PDU on TEID 0, which is the echo path (7.1)
  kUnsupportedL3,    // IPv4 with options, or an outer header the reply cannot carry
  kNoRoom,           // no tailroom for the reply
};

inline constexpr bool IsGtpuReply(GtpuControlVerdict verdict) noexcept {
  return verdict == GtpuControlVerdict::kEchoResponse ||
         verdict == GtpuControlVerdict::kErrorIndication;
}

// What the control path needs from its owner, fixed for a burst.
struct GtpuControlContext {
  uint16_t port = bess::tunnel::kGtpuPort;  // the UDP port messages arrive on
  uint32_t recovery_time_stamp = 0;  // seconds from 1900 to this entity's start (8.7)
  ErrorIndicationLog *errors = nullptr;   // peer Error Indications; nullptr: not logged
  EndMarkerLog *end_markers = nullptr;    // End Markers; nullptr: not logged
  size_t worker = 0;                      // the ring this worker writes in either log
  EchoResponseLog *echo_responses = nullptr;
  size_t echo_worker = 0;
};

struct GtpuControlResult {
  GtpuControlVerdict verdict;
  size_t reply_len = 0;  // the reply's frame length when IsGtpuReply(verdict)
};

// The frame form: `frame` is one contiguous Ethernet frame, and `tailroom`
// writable bytes follow it. A reply is written in place (into the tailroom
// when it is longer than the request) and its length returned; the caller
// sets the frame's length to it. `endpoint_of()` returns the logical endpoint
// the packet arrived on (0: unknown) for logged End Markers and Echo Responses.
template <typename EndpointOf>
GtpuControlResult AnswerGtpuControlFrame(std::span<uint8_t> frame, size_t tailroom,
                                         const GtpuControlContext &ctx,
                                         EndpointOf &&endpoint_of) noexcept {
  using Verdict = GtpuControlVerdict;
  namespace tunnel = bess::tunnel;
  uint8_t *const data = frame.data();
  const size_t len = frame.size();

  bess::packet::ParsedFrame outer;
  tunnel::GtpuInfo info{};
  const auto status =
      tunnel::DecapGtpu(std::span<const uint8_t>(data, len), outer, info, ctx.port, len);
  if (status != tunnel::DecapError::kOk && status != tunnel::DecapError::kNotTunnel)
      [[unlikely]] {
    return {Verdict::kMalformed};
  }
  if (outer.l4 != bess::packet::L4Kind::kUdp || outer.dst_port != ctx.port) [[unlikely]] {
    return {Verdict::kNotOurPort};
  }

  // The core tunnel codec has checked lengths, optional fields and extension
  // chains. A valid unknown G-PDU may carry a PDU Session Container too.
  const size_t gtp = size_t{outer.l4_offset} + tunnel::kUdpBytes;
  if (len < gtp + tunnel::kGtpuBaseBytes) [[unlikely]] {
    return {Verdict::kMalformed};
  }
  uint8_t *g = data + gtp;
  if (g[1] != tunnel::kGtpuGpdu && (g[0] & 0x05) != 0) [[unlikely]] {
    return {Verdict::kMalformed};
  }
  // The G-PDU is answered when its TEID is nonzero: TEID 0 is the echo path,
  // and no G-PDU carries it. Validate before inspecting Error Indication IEs.
  const size_t gtpu_length = GetWire16(g + 2);
  if (gtp + tunnel::kGtpuBaseBytes + gtpu_length > size_t{outer.l4_offset} + outer.l4_length ||
      GetWire16(data + outer.l4_offset + 4) != outer.l4_length ||
      ((g[0] & 0x02) != 0 && gtpu_length < 4)) {
    return {Verdict::kMalformed};
  }
  if (g[1] == kGtpuEchoResponse && ctx.echo_responses != nullptr) {
    constexpr size_t kMandatoryTail = 4 + 2;  // S fields and Recovery IE
    if ((g[0] & 0xf7) != 0x32 || outer.first_fragment || GetWire32(g + 4) != 0 ||
        gtpu_length < kMandatoryTail || gtp + tunnel::kGtpuBaseBytes + gtpu_length !=
            size_t{outer.l4_offset} + outer.l4_length ||
        gtp + tunnel::kGtpuBaseBytes + gtpu_length > len ||
        outer.src_port != ctx.port || g[12] != kGtpuRecoveryIe) {
      return {Verdict::kMalformed};
    }
    // The remaining IEs are optional TLVs. Never interpret the backward-
    // compatibility Recovery IE's Restart Counter (7.2.2).
    const size_t end = tunnel::kGtpuBaseBytes + gtpu_length;
    for (size_t at = tunnel::kGtpuBaseBytes + kMandatoryTail; at < end;) {
      if (g[at] < 128 || end - at < 3) return {Verdict::kMalformed};
      at += 3 + GetWire16(g + at + 1);
      if (at > end) return {Verdict::kMalformed};
    }
    const auto *udp = data + outer.l4_offset;
    const bool ipv4 = outer.l3 == bess::packet::L3Kind::kIpv4;
    if (!ipv4 || GetWire16(udp + 6) != 0) {
      // For a non-jumbo UDP datagram the IPv4 pseudo-header sum is the
      // same as for zero-extended 4-byte addresses in the IPv6 helper.
      std::array<uint8_t, 16> src{}, dst{};
      std::copy_n(outer.src.begin(), ipv4 ? 4 : 16, src.begin());
      std::copy_n(outer.dst.begin(), ipv4 ? 4 : 16, dst.begin());
      if (GetWire16(udp + 6) == 0 ||
          Ipv6UdpChecksum(src.data(), dst.data(), udp, outer.l4_length) != 0xffff) {
        return {Verdict::kMalformed};
      }
    }
    const uint32_t endpoint = endpoint_of();
    timespec received{};
    if (endpoint != 0 && clock_gettime(CLOCK_MONOTONIC, &received) == 0) {
      ctx.echo_responses->Record(ctx.echo_worker, {
          .local = outer.dst, .remote = outer.src,
          .received_ns = uint64_t(received.tv_sec) * 1000000000ULL + uint64_t(received.tv_nsec),
          .endpoint_id = endpoint, .sequence = GetWire16(g + 8),
          .family = static_cast<uint8_t>(ipv4 ? 4 : 6),
      });
    }
    return {Verdict::kPeerEchoResponse};
  }
  // The peer could not reach a TEID this UPF sent to; record, never reply.
  if (g[1] == kGtpuErrorIndication) {
    if (ctx.errors != nullptr) {
      // Offsets are from g, which is the GTP-U header: the tail follows the
      // mandatory 8 octets, plus the S-flag field when the peer set S.
      size_t at = tunnel::kGtpuBaseBytes;
      if ((g[0] & 0x02) != 0) {
        at += 4;
      }
      const size_t end = tunnel::kGtpuBaseBytes + gtpu_length;
      while (at + 5 <= end) {  // a TV IE is type(1) + value(4)
        if (g[at] == kGtpuTeidIe) {
          const uint32_t teid = GetWire32(g + at + 1);
          if (teid != 0) {
            ctx.errors->Record(ctx.worker, {teid});
          }
          break;
        }
        at += 5;
      }
    }
    return {Verdict::kPeerErrorIndication};
  }
  // The peer ends the stream on this UPF's own tunnel (7.3.2): the header's
  // TEID is the local one. Record it with the endpoint it came in on, never
  // reply.
  if (g[1] == kGtpuEndMarker) {
    if (ctx.end_markers != nullptr) {
      const uint32_t endpoint = endpoint_of();
      const uint32_t teid = GetWire32(g + 4);
      if (endpoint != 0 && teid != 0) {
        ctx.end_markers->Record(ctx.worker, {endpoint, teid});
      }
    }
    return {Verdict::kEndMarker};
  }
  const bool echo = g[1] == kGtpuEchoRequest;
  if (!echo && g[1] != tunnel::kGtpuGpdu) [[unlikely]] {
    return {Verdict::kUnsupportedType};
  }
  if (gtp + tunnel::kGtpuBaseBytes + gtpu_length > len) [[unlikely]] {
    return {Verdict::kMalformed};
  }
  uint32_t unknown_teid = 0;
  if (!echo) {
    unknown_teid = GetWire32(g + 4);
    if (unknown_teid == 0) [[unlikely]] {
      return {Verdict::kZeroTeid};
    }
  }
  const size_t tail_len = echo ? kGtpuEchoResponseTail : kGtpuErrorIndicationTail;

  // The request's sequence number, which the reply answers with (5.1: a
  // receiver interprets it when S is set). An Echo Request accepted without
  // the S-flag field has none, and the reply sends zero.
  uint16_t sequence = 0;
  if (echo && (g[0] & 0x02) != 0) {
    if (gtp + tunnel::kGtpuBaseBytes + 2 > len) [[unlikely]] {
      return {Verdict::kMalformed};  // S set, no room for the field
    }
    sequence = GetWire16(g + 8);
  }

  // Every check before the first write: a dropped packet is left as it came.
  // IPv4 options are unsupported by the no-options checksum helper.
  const size_t udp_length = tunnel::kUdpBytes + tunnel::kGtpuBaseBytes + tail_len;
  const bool ipv4 = outer.l3 == bess::packet::L3Kind::kIpv4;
  uint8_t *ip = data + outer.l3_offset;
  size_t ipv6_payload = 0;
  if (ipv4) {
    const auto *ip4 = reinterpret_cast<const bess::utils::Ipv4 *>(ip);
    if (ip4->version != 4 || ip4->header_length != 5) [[unlikely]] {
      return {Verdict::kUnsupportedL3};
    }
  } else if (outer.l3 == bess::packet::L3Kind::kIpv6) {
    if (outer.l4_offset < outer.l3_offset + 40 || (ip[0] >> 4) != 6) [[unlikely]] {
      return {Verdict::kUnsupportedL3};
    }
    ipv6_payload = size_t{outer.l4_offset} - (size_t{outer.l3_offset} + 40) + udp_length;
    if (ipv6_payload > 65535) [[unlikely]] {
      return {Verdict::kUnsupportedL3};
    }
  } else {
    return {Verdict::kUnsupportedL3};
  }
  // Whatever the request carried after its header -- a Recovery Time Stamp of
  // its own, a private extension -- is replaced by this node's answer, which
  // may be longer than the request.
  const size_t keep = gtp + tunnel::kGtpuBaseBytes;
  if (keep + tail_len > len + tailroom) [[unlikely]] {
    return {Verdict::kNoRoom};
  }

  // IPv4 or IPv6 endpoints and lengths.
  if (ipv4) {
    auto *ip4 = reinterpret_cast<bess::utils::Ipv4 *>(ip);
    std::swap(ip4->src, ip4->dst);
    ip4->length = bess::utils::be16_t(static_cast<uint16_t>(tunnel::kIpv4Bytes + udp_length));
    ip4->checksum = bess::utils::CalculateIpv4NoOptChecksum(*ip4);
  } else {
    for (size_t octet = 0; octet < 16; ++octet) {
      std::swap(ip[8 + octet], ip[24 + octet]);
    }
    PutWire16(ip + 4, static_cast<uint16_t>(ipv6_payload));
  }

  // Swap the UDP ports, cut its length, and zero its checksum. IPv4 permits
  // zero; IPv6's mandatory checksum is computed once the reply tail exists.
  uint8_t *udp = data + outer.l4_offset;
  const uint16_t src_port = GetWire16(udp);
  PutWire16(udp, GetWire16(udp + 2));
  PutWire16(udp + 2, src_port);
  PutWire16(udp + 4, static_cast<uint16_t>(udp_length));
  PutWire16(udp + 6, 0);

  // The GTP-U header. An Echo Response carries the S-flag field and TEID 0
  // (7.1); an Error Indication carries S clear and TEID 0 too -- the peer
  // knows no tunnel toward this node, so the TEID it used travels in the IE
  // below (7.3.1).
  g[0] = echo ? 0x32 : 0x30;  // version 1, PT 1; S 1 for the echo, E/PN 0
  g[1] = echo ? kGtpuEchoResponse : kGtpuErrorIndication;
  PutWire16(g + 2, static_cast<uint16_t>(tail_len));
  PutWire32(g + 4, 0);

  // The frame's own addresses: the reply leaves toward whoever asked.
  auto *eth = reinterpret_cast<bess::utils::Ethernet *>(data);
  std::swap(eth->src_addr, eth->dst_addr);

  uint8_t *tail = data + keep;
  if (!echo) {
    tail[0] = kGtpuTeidIe;
    PutWire32(tail + 1, unknown_teid);
  } else {
    PutWire16(tail, sequence);
    tail[2] = 0;  // N-PDU number
    tail[3] = 0;  // next extension header type
    tail[4] = kGtpuRecoveryIe;
    tail[5] = 0;  // the restart counter is set to zero (8.2)
    tail[6] = kGtpuRecoveryTimeStampIe;
    tail[7] = 0;
    tail[8] = 8;
    PutWire32(tail + 9, ctx.recovery_time_stamp);
    std::memset(tail + 13, 0, 4);  // the 32-bit fraction
  }
  if (!ipv4) {
    PutWire16(udp + 6, Ipv6UdpChecksum(ip + 8, ip + 24, udp, udp_length));
  }
  return {echo ? Verdict::kEchoResponse : Verdict::kErrorIndication, keep + tail_len};
}

// The packet form: AnswerGtpuControlFrame over a linear packet's one segment,
// with the packet's length set to a reply's. The room was checked before the
// first write, so the length change cannot fail.
template <typename EndpointOf>
GtpuControlVerdict AnswerGtpuControl(bess::PacketRef pkt, const GtpuControlContext &ctx,
                                     EndpointOf &&endpoint_of) noexcept {
  if (!pkt.is_linear()) [[unlikely]] {
    return GtpuControlVerdict::kNotLinear;
  }
  const size_t len = pkt.head_len();
  const GtpuControlResult result = AnswerGtpuControlFrame(
      std::span<uint8_t>(pkt.head_data<uint8_t *>(), len), pkt.tailroom(), ctx, endpoint_of);
  if (IsGtpuReply(result.verdict)) {
    if (result.reply_len < len) {
      pkt.trim(static_cast<uint16_t>(len - result.reply_len));
    } else if (result.reply_len > len) {
      pkt.append(static_cast<uint16_t>(result.reply_len - len));
    }
  }
  return result.verdict;
}

}  // namespace upf::datapath

#endif  // UPF_DATAPATH_GTPU_CONTROL_H_
