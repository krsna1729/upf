// SPDX-License-Identifier: BSD-3-Clause
#ifndef UPF_DATAPATH_UPF_APPLIANCE_FRAME_H_
#define UPF_DATAPATH_UPF_APPLIANCE_FRAME_H_
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include "gtpu_wire.h"
#include "packet_parse.h"
#include "upf_pdr_key.h"
#include "utils/endian.h"
namespace upf::appliance {
inline bool ParsePdrFrame(std::span<const uint8_t> frame, size_t total,
                          bess::packet::ParsedFrame &parsed) noexcept {
  const auto verdict = bess::packet::ParseFrame(frame, parsed, total);
  if (verdict == bess::packet::ParseStatus::kOk) return true;
  if (verdict != bess::packet::ParseStatus::kFragment) return false;
  // ParseFrame verifies EtherType against the IP version for complete
  // packets. Do the same for a fragment before accepting its L3 fields.
  return (upf::datapath::GetWire16(frame.data() + parsed.l3_offset - 2) == 0x0800) ==
         (parsed.l3 == bess::packet::L3Kind::kIpv4);
}

// The key of any frame ParsePdrFrame accepts. BuildPdrKey takes the common ones.
[[gnu::noinline]] inline bool BuildParsedPdrKey(std::span<const uint8_t> frame, size_t total,
                                                bool downlink, uint32_t domain, uint32_t context,
                                                uint8_t qfi, uint8_t *out, PdrL3 *l3) noexcept {
  bess::packet::ParsedFrame parsed;
  if (!ParsePdrFrame(frame, total, parsed)) return false;
  const bool ipv6 = parsed.l3 == bess::packet::L3Kind::kIpv6;
  if (l3 != nullptr) *l3 = {.offset = parsed.l3_offset, .ipv6 = ipv6};
  std::memcpy(out, parsed.src.data(), 16);
  std::memcpy(out + 16, parsed.dst.data(), 16);
  const bool ports = parsed.l4 == bess::packet::L4Kind::kTcp ||
                     parsed.l4 == bess::packet::L4Kind::kUdp;
  upf::datapath::PutWire16(out + 32, ports ? parsed.src_port : 0);
  upf::datapath::PutWire16(out + 34, ports ? parsed.dst_port : 0);
  out[kPdrFlowOffset] = ipv6 ? 6 : 4;
  out[kPdrFlowOffset + 1] = parsed.protocol;
  out[kPdrFlowOffset + 2] = ports ? 1 : 0;
  out[kPdrFlowOffset + 3] = qfi;
  upf::datapath::PutWire32(out + kPdrFlowOffset + 4, context);
  if (downlink) upf::datapath::PutWire32(out + kPdrUlBytes, domain);
  return true;
}

// Shared by the graph extractor and both appliance layouts. IPv4 occupies
// the first four bytes of each 16-byte address and has a distinct family.
// Only TCP/UDP may supply ports: a port matcher must never hit on fragment
// data, ICMP echo identifiers, or zero-filled metadata.
inline bool BuildPdrKey(std::span<const uint8_t> frame, size_t total, bool downlink,
                        uint32_t domain, uint32_t context, uint8_t qfi,
                        std::span<std::byte> key, PdrL3 *l3 = nullptr) noexcept {
  if (key.size() < (downlink ? kPdrDlBytes : kPdrUlBytes)) return false;
  auto *out = reinterpret_cast<uint8_t *>(key.data());
  // Untagged IPv4 without options: the parse's own checks, then the key from the
  // packet to its place in whole words. Through a record it would be stored in
  // pieces and loaded at once, which waits for the stores: a stall per packet.
  const auto fast = bess::packet::CheckFastIpv4(frame, total);
  if (!fast.taken) [[unlikely]]
    return BuildParsedPdrKey(frame, total, downlink, domain, context, qfi, out, l3);
  const bool whole = fast.status == bess::packet::ParseStatus::kOk;
  if (!whole && fast.status != bess::packet::ParseStatus::kFragment) return false;
  if (l3 != nullptr) *l3 = {.offset = 14, .ipv6 = false};
  const bool ports = whole && (fast.protocol == 6 || fast.protocol == 17);
  const auto word = [&](size_t at) {
    uint32_t v;
    std::memcpy(&v, frame.data() + at, sizeof(v));
    return v;
  };
  const auto put = [&](size_t at, auto v) { std::memcpy(out + at, &v, sizeof(v)); };
  put(0, uint64_t{word(bess::packet::kFastIpv4Src)});
  put(8, uint64_t{0});
  put(16, uint64_t{word(bess::packet::kFastIpv4Dst)});
  put(24, uint64_t{0});
  put(32, ports ? word(bess::packet::kFastIpv4L4) : uint32_t{0});
  put(kPdrFlowOffset, bess::utils::be64_t(uint64_t{4} << 56 | uint64_t{fast.protocol} << 48 |
                                          uint64_t{ports} << 40 | uint64_t{qfi} << 32 | context)
                          .raw_value());
  if (downlink) upf::datapath::PutWire32(out + kPdrUlBytes, domain);
  return true;
}
// Whether `frame` is IP that is certainly not GTP-U, for the Linux handoff.
// `gtpu_port` is 0 where no GTP-U arrives (N6). A later fragment shows no port,
// so elsewhere no fragment of UDP passes, and none of IPv6, whose protocol an
// extension header may hide. Nor does a frame with a tag left: ingress removed
// one, so this one names a VLAN no interface was matched with.
inline bool ParseNotGtpu(std::span<const uint8_t> frame, size_t total, uint16_t gtpu_port,
                         bess::packet::ParsedFrame &parsed) noexcept {
  if (!ParsePdrFrame(frame, total, parsed) || parsed.l3_offset != 14) return false;
  if (gtpu_port == 0) return true;
  const bool udp = parsed.protocol == 17;
  const bool fragment = parsed.first_fragment || parsed.l4 == bess::packet::L4Kind::kNone;
  if (fragment) return !udp && parsed.l3 == bess::packet::L3Kind::kIpv4;
  return !udp || parsed.dst_port != gtpu_port;
}
// Whether it is also for its interface's own stack: addressed to `ipv4`, `ipv6`
// (network byte order) or an IPv6 link-local address.
inline bool IsForOwnStack(std::span<const uint8_t> frame, size_t total, std::span<const uint8_t, 4> ipv4,
                          std::span<const uint8_t, 16> ipv6, uint16_t gtpu_port) noexcept {
  bess::packet::ParsedFrame parsed;
  if (!ParseNotGtpu(frame, total, gtpu_port, parsed)) return false;
  const uint8_t *dst = parsed.dst.data();
  return parsed.l3 == bess::packet::L3Kind::kIpv4
      ? std::memcmp(dst, ipv4.data(), 4) == 0
      : std::memcmp(dst, ipv6.data(), 16) == 0 || (dst[0] == 0xfe && (dst[1] & 0xc0) == 0x80);
}
// Whether an ARP frame tells its receivers the sender's MAC without asking them:
// a reply, or a gratuitous request (RFC 5227 2.3), which asks for its own sender.
inline bool IsArpAnnouncement(std::span<const uint8_t> frame) noexcept {
  if (frame.size() < 42 || upf::datapath::GetWire16(frame.data() + 12) != 0x0806) return false;
  const uint16_t opcode = upf::datapath::GetWire16(frame.data() + 20);
  return opcode == 2 || (opcode == 1 && std::memcmp(frame.data() + 28, frame.data() + 38, 4) == 0);
}
inline uint64_t UsageOctets(std::span<const uint8_t> frame, size_t total) noexcept {
  if (frame.size() < 14) return total;
  size_t l3 = 14;
  uint16_t type = upf::datapath::GetWire16(frame.data() + l3 - 2);
  for (unsigned tags = 0; (type == 0x8100 || type == 0x88a8) && tags < 2; ++tags) {
    l3 += 4;
    if (frame.size() < l3) return total;
    type = upf::datapath::GetWire16(frame.data() + l3 - 2);
  }
  if (type == 0x0800 && frame.size() >= l3 + 20) {
    const size_t length = upf::datapath::GetWire16(frame.data() + l3 + 2);
    if (length >= 20 && length <= total - l3) return length;
  } else if (type == 0x86dd && frame.size() >= l3 + 40 &&
             frame[l3] >> 4 == 6) {
    const size_t length = 40 + upf::datapath::GetWire16(frame.data() + l3 + 4);
    if (length <= total - l3) return length;
  }
  return total;
}
// The same for a frame the PDR parse accepted: it checked the lengths against
// the frame, so the IP header it found gives them.
inline uint32_t IpOctets(const uint8_t *frame, const PdrL3 &l3) noexcept {
  const uint8_t *ip = frame + l3.offset;
  return l3.ipv6 ? 40u + upf::datapath::GetWire16(ip + 4) : upf::datapath::GetWire16(ip + 2);
}
// What a byte meter charges: the octets usage counts, plus the operator's
// per-packet overhead (UpfApplianceMeterArg.byte_adjust); never less than zero.
inline uint32_t MeteredOctets(const uint8_t *frame, const PdrL3 &l3, int32_t adjust) noexcept {
  const int64_t octets = int64_t{IpOctets(frame, l3)} + adjust;
  return octets > 0 ? static_cast<uint32_t>(octets) : 0;
}
}  // namespace upf::appliance
#endif
