// SPDX-License-Identifier: BSD-3-Clause

#include "ipv6_frag.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <iterator>

#include <rte_cycles.h>
#include <rte_mbuf.h>

#include "packet_mutation.h"

namespace upf::datapath {
namespace {
constexpr uint16_t kEthernetBytes = 14;
constexpr uint16_t kIpv6Bytes = 40;
constexpr uint16_t kFragmentBytes = 8;
constexpr uint8_t kIpv6Fragment = 44;
constexpr uint16_t kIpv6EtherType = 0x86dd;

// The reassembly path is linked into the unit-test binary without BESS's
// packet_reshape archive, so the writable check and its copy live here. The
// predicate and copy match bess::packet::EnsureWritable: every segment's
// payload must be unshared; otherwise replace the chain with a direct copy and
// carry the BESS private metadata.
bool MakeWritable(bess::PacketHandle &packet) noexcept {
  bool writable = true;
  for (rte_mbuf *segment = packet; segment != nullptr; segment = segment->next) {
    if (segment->data_len != 0 &&
        bess::packet::PayloadWriteabilityOf(bess::PacketRef(segment)) !=
            bess::packet::PayloadWriteability::kWritable) {
      writable = false;
      break;
    }
  }
  if (writable) return true;
  rte_mbuf *copy = rte_pktmbuf_copy(packet, packet->pool, 0, packet->pkt_len);
  if (copy == nullptr) return false;
  std::memcpy(rte_mbuf_to_priv(copy), rte_mbuf_to_priv(packet),
              bess::kPacketPrivateSize);
  rte_pktmbuf_free(packet);
  packet = copy;
  return true;
}

uint16_t Get16(const uint8_t *p) noexcept {
  return static_cast<uint16_t>((uint16_t{p[0]} << 8) | p[1]);
}
void Put32(uint8_t *p, uint32_t value) noexcept {
  p[0] = static_cast<uint8_t>(value >> 24);
  p[1] = static_cast<uint8_t>(value >> 16);
  p[2] = static_cast<uint8_t>(value >> 8);
  p[3] = static_cast<uint8_t>(value);
}
}  // namespace

std::expected<uint16_t, std::string> ResolveOuterMtu(uint32_t configured) {
  if (configured == 0) return kDefaultOuterMtu;
  if (configured < kMinOuterMtu) {
    return std::unexpected("outer_mtu must be at least the IPv6 link MTU 1280");
  }
  if (configured > 65535) {
    return std::unexpected("outer_mtu must fit an IPv6 payload length (at most 65535)");
  }
  return static_cast<uint16_t>(configured);
}

uint32_t NextIpv6FragmentId() noexcept {
  static std::atomic<uint32_t> next{0x9e3779b9u};
  uint32_t id = next.fetch_add(1, std::memory_order_relaxed);
  if (id == 0) id = next.fetch_add(1, std::memory_order_relaxed);
  return id;
}

Ipv6Reassembler::~Ipv6Reassembler() { Reset(); }

bool Ipv6Reassembler::Create(bess::framework::MemoryScope &memory,
                             std::string_view resource) {
  if (table_ != nullptr) return true;
  lease_ = memory.Lease(resource, kTableBytes);
  const uint64_t tsc_hz = rte_get_tsc_hz();
  table_ = rte_ip_frag_table_create(
      kBuckets, kBucketEntries, kMaxFlows,
      std::max<uint64_t>(1, tsc_hz) * kTimeoutSeconds, memory.socket());
  if (table_ == nullptr) {
    lease_.reset();
    return false;
  }
  return true;
}

void Ipv6Reassembler::Reset() noexcept {
  if (table_ == nullptr) return;
  rte_ip_frag_free_death_row(&death_row_, 0);
  death_row_.cnt = 0;
  rte_ip_frag_table_destroy(table_);
  table_ = nullptr;
  lease_.reset();
}

void Ipv6Reassembler::BeginBatch(uint64_t now_tsc) noexcept {
  if (table_ != nullptr) {
    // DPDK's death row has a fixed 288-entry bound and no check on
    // IP_FRAG_MBUF2DR insert. Expiry stops before filling the row; drain it
    // before processing so a later fragment error cannot overflow it.
    if (death_row_.cnt != 0) rte_ip_frag_free_death_row(&death_row_, 4);
    rte_ip_frag_table_del_expired_entries(table_, &death_row_, now_tsc);
    if (death_row_.cnt != 0) rte_ip_frag_free_death_row(&death_row_, 4);
  }
}

void Ipv6Reassembler::EndBatch() noexcept {
  if (table_ != nullptr && death_row_.cnt != 0) {
    rte_ip_frag_free_death_row(&death_row_, 4);
  }
}

ReassemblyResult Ipv6Reassembler::Process(bess::PacketHandle &packet,
                                          uint64_t now_tsc,
                                          bess::PacketHandle *out) noexcept {
  if (table_ == nullptr || packet == nullptr) return ReassemblyResult::kNotFragment;
  bess::PacketRef view(packet);
  if (view.head_len() < kEthernetBytes + kIpv6Bytes ||
      view.total_len() < kEthernetBytes + kIpv6Bytes + kFragmentBytes) {
    return ReassemblyResult::kNotFragment;
  }
  const uint8_t *frame = view.head_data<const uint8_t *>();
  if (Get16(frame + 12) != kIpv6EtherType || (frame[14] >> 4) != 6 ||
      frame[14 + 6] != kIpv6Fragment) {
    return ReassemblyResult::kNotFragment;
  }
  // DPDK supports only a Fragment header immediately after the fixed IPv6
  // header. A Fragment header behind other extension headers is left to the
  // ordinary parser, which refuses it instead of reassembling it wrongly.
  const uint16_t payload_len = Get16(frame + 14 + 4);
  if (payload_len < kFragmentBytes ||
      size_t{kEthernetBytes} + kIpv6Bytes + payload_len > view.total_len()) {
    return ReassemblyResult::kNotFragment;
  }
  // DPDK rewrites the fragment mbuf and chains it into the reassembled packet;
  // a shared input must be copied first (D-153).
  if (!MakeWritable(packet)) {
    return ReassemblyResult::kDropped;
  }
  view = bess::PacketRef(packet);
  if (view.head_len() < kEthernetBytes + kIpv6Bytes + kFragmentBytes) {
    return ReassemblyResult::kDropped;
  }
  frame = view.head_data<const uint8_t *>();
  auto *ip = const_cast<uint8_t *>(frame + kEthernetBytes);
  auto *frag = const_cast<uint8_t *>(frame + kEthernetBytes + kIpv6Bytes);
  auto *mb = packet;
  mb->l2_len = kEthernetBytes;
  mb->l3_len = kIpv6Bytes + kFragmentBytes;
  struct rte_mbuf *result = rte_ipv6_frag_reassemble_packet(
      table_, &death_row_, mb, now_tsc, reinterpret_cast<struct rte_ipv6_hdr *>(ip),
      reinterpret_cast<struct rte_ipv6_fragment_ext *>(frag));
  // One DPDK call can queue duplicate, malformed or stale fragments on the
  // death row; drain it before the next packet can add another mbuf.
  if (death_row_.cnt != 0) rte_ip_frag_free_death_row(&death_row_, 4);
  if (result == nullptr) return ReassemblyResult::kOwned;
  if (rte_pktmbuf_linearize(result) != 0) {
    // The chain now includes the input, so freeing the result consumes the
    // caller's handle too; the caller removes the slot without freeing it.
    bess::PacketFree(result);
    return ReassemblyResult::kOwned;
  }
  *out = result;
  return ReassemblyResult::kReassembled;
}

bool FragmentIpv6(bess::PacketHandle input, struct rte_mempool *pool,
                  uint16_t mtu, uint32_t fragment_id, bess::PacketHandle *out,
                  size_t max_out, size_t *count) noexcept {
  if (count != nullptr) *count = 0;
  if (input == nullptr || pool == nullptr || out == nullptr || count == nullptr ||
      max_out == 0 || mtu < kMinOuterMtu) {
    return false;
  }
  if (fragment_id == 0) fragment_id = NextIpv6FragmentId();
  bess::PacketRef pkt(input);
  if (!pkt.is_linear() ||
      pkt.total_len() < kEthernetBytes + kIpv6Bytes ||
      pkt.head_len() < kEthernetBytes + kIpv6Bytes) {
    return false;
  }
  const uint8_t *frame = pkt.head_data<const uint8_t *>();
  if (Get16(frame + 12) != kIpv6EtherType || (frame[14] >> 4) != 6) return false;
  // DPDK inserts the Fragment header directly after the fixed IPv6 header.
  // Only the outer UDP header GtpuEncap writes is safe to fragment; an
  // existing extension chain (including a Fragment header) is refused rather
  // than corrupted into an invalid header order.
  const uint8_t next_header = frame[14 + 6];
  if (next_header == kIpv6Fragment) return false;
  const size_t ip_len = size_t{kIpv6Bytes} + Get16(frame + 14 + 4);
  if (ip_len < kIpv6Bytes ||
      pkt.total_len() != size_t{kEthernetBytes} + ip_len) {
    return false;
  }
  if (ip_len <= mtu) {
    out[0] = input;
    *count = 1;
    return true;
  }
  if (next_header != 17) return false;  // UDP, the outer header GtpuEncap writes
  const size_t limit = std::min(max_out, kMaxIpv6Fragments);

  uint8_t ethernet[kEthernetBytes];
  std::memcpy(ethernet, frame, sizeof(ethernet));
  std::array<char, bess::kPacketPrivateSize> private_data;
  std::memcpy(private_data.data(), pkt.metadata(), private_data.size());

  pkt.adj(kEthernetBytes);
  rte_mbuf *mbufs[kMaxIpv6Fragments]{};
  const int32_t made = rte_ipv6_fragment_packet(
      input, mbufs, static_cast<uint16_t>(limit), mtu, pool, pool);
  if (made <= 0 || static_cast<size_t>(made) > limit) {
    // rte_ipv6_fragment_packet frees any fragments it allocated on failure and
    // leaves the input alone. Undo the prefix adjustment.
    pkt.prepend(kEthernetBytes);
    return false;
  }
  bool ok = true;
  size_t attached = 0;
  for (int32_t j = 0; j < made; ++j) {
    rte_mbuf *m = mbufs[j];
    if (m == nullptr || rte_pktmbuf_prepend(m, kEthernetBytes) == nullptr ||
        m->data_len < kEthernetBytes + kIpv6Bytes + kFragmentBytes) {
      ok = false;
      break;
    }
    uint8_t *frag_frame = static_cast<uint8_t *>(rte_pktmbuf_mtod(m, void *));
    std::memcpy(frag_frame, ethernet, sizeof(ethernet));
    if (frag_frame[kEthernetBytes + 6] != kIpv6Fragment) {
      ok = false;
      break;
    }
    // DPDK 25.11 and 26.11 write id 0 in __fill_ipv6hdr_frag; the source must
    // put a nonzero, per-datagram id into every fragment (RFC 8200 4.5).
    Put32(frag_frame + kEthernetBytes + kIpv6Bytes + 4, fragment_id);
    std::memcpy(rte_mbuf_to_priv(m), private_data.data(), private_data.size());
    out[attached++] = m;
  }
  if (!ok) {
    for (size_t j = 0; j < attached; ++j) bess::PacketFree(out[j]);
    for (int32_t j = static_cast<int32_t>(attached); j < made; ++j) {
      if (mbufs[j] != nullptr) bess::PacketFree(mbufs[j]);
    }
    pkt.prepend(kEthernetBytes);
    return false;
  }
  // Outputs share the input's buffers through indirect mbufs; freeing the
  // input drops its reference only, as DPDK's ip_fragmentation example does.
  bess::PacketFree(input);
  *count = static_cast<size_t>(made);
  return true;
}

}  // namespace upf::datapath
