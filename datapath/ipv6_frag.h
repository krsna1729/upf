// SPDX-License-Identifier: BSD-3-Clause

#ifndef UPF_DATAPATH_IPV6_FRAG_H_
#define UPF_DATAPATH_IPV6_FRAG_H_

#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <string_view>

#include <rte_ip_frag.h>

#include "framework/memory_scope.h"
#include "packet.h"

struct rte_mempool;

namespace upf::datapath {

// Outer IPv6 fragmentation and reassembly use DPDK's rte_ip_frag. The same
// library serves the graph modules and UpfAppliance; the per-worker table and
// its DPDK mbufs stay in one place.
inline constexpr uint16_t kDefaultOuterMtu = 1500;
inline constexpr uint16_t kMinOuterMtu = 1280;  // RFC 8200 link MTU
// DPDK's reassembly table holds at most RTE_LIBRTE_IP_FRAG_MAX_FRAG (8)
// fragments of one datagram; source fragmentation uses the same bound so a
// peer running this stack can reassemble the result.
inline constexpr size_t kMaxIpv6Fragments = RTE_LIBRTE_IP_FRAG_MAX_FRAG;
static_assert(kMaxIpv6Fragments >= 2);

// The IPv6 path MTU is a deployment value: BESS's Router does not run PMTUD.
// `configured` 0 selects the Ethernet 1500-byte default; a value below the
// IPv6 minimum is refused rather than silently clamped.
std::expected<uint16_t, std::string> ResolveOuterMtu(uint32_t configured);

// A process-wide nonzero fragment id, unique across module instances and
// workers for the lifetime of the process. IPv6 reassembly keys by
// (source, destination, id), so two concurrent datagrams to one peer must not
// share it.
uint32_t NextIpv6FragmentId() noexcept;

enum class ReassemblyResult : uint8_t {
  kNotFragment,  // not an outer IPv6 fragment; the packet is unchanged
  kReassembled,  // *out is the complete packet; the caller replaces its slot
  kOwned,        // DPDK owns the input (pending or dropped); remove the slot
  kDropped,      // the caller still owns the input and must free it
};

// The inline pre-test for the common non-fragment packet. Avoids the
// out-of-line reassembly call on every IPv4 and unfragmented IPv6 frame; a
// true result still goes through Process's full validation.
inline bool IsOuterIpv6Fragment(bess::PacketRef packet) noexcept {
  if (packet.head_len() < 14 + 40 + 8 || packet.total_len() < 14 + 40 + 8)
    return false;
  const uint8_t *frame = packet.head_data<const uint8_t *>();
  return ((uint16_t{frame[12]} << 8) | frame[13]) == 0x86dd &&
         (frame[14] >> 4) == 6 && frame[14 + 6] == 44;
}

// One worker's DPDK IPv6 reassembly state. DPDK's table is not shared between
// workers: fragments of one datagram must reach the same table. The table is
// admitted through BESS's memory scope before rte_ip_frag_table_create.
class Ipv6Reassembler {
 public:
  // DPDK's rte_ip_frag_table_create allocates align32pow2(kBuckets) *
  // kBucketEntries * 2 entries. With kBuckets=64 that is 512 entries;
  // rte_ip_frag_tbl is 128 bytes and ip_frag_pkt is 256 bytes on cache-line
  // aligned builds (DPDK 25.11 and 26.11). kMaxFlows bounds concurrent
  // incomplete datagrams per worker; an overrun drops new fragments.
  static constexpr uint32_t kBuckets = 64;
  static constexpr uint32_t kBucketEntries = 4;
  static constexpr uint32_t kMaxFlows = 256;
  static constexpr uint64_t kTimeoutSeconds = 60;
  static constexpr size_t kTableBytes = 128 + kBuckets * kBucketEntries * 2 * 256;

  Ipv6Reassembler() = default;
  ~Ipv6Reassembler();
  Ipv6Reassembler(const Ipv6Reassembler &) = delete;
  Ipv6Reassembler &operator=(const Ipv6Reassembler &) = delete;

  bool Create(bess::framework::MemoryScope &memory, std::string_view resource);
  void Reset() noexcept;
  bool ready() const noexcept { return table_ != nullptr; }

  // Call once around each ProcessBatch: expiry frees abandoned fragments and
  // EndBatch flushes the DPDK death row (dropped and expired mbufs).
  void BeginBatch(uint64_t now_tsc) noexcept;
  void EndBatch() noexcept;

  // packet is an Ethernet+IPv6 fragment or another frame. On kReassembled the
  // caller must replace the packet's batch slot with *out; on kOwned it must
  // remove the slot without freeing it; on kDropped it must free the slot.
  ReassemblyResult Process(bess::PacketHandle &packet, uint64_t now_tsc,
                           bess::PacketHandle *out) noexcept;

 private:
  rte_ip_frag_tbl *table_ = nullptr;
  rte_ip_frag_death_row death_row_{};
  bess::framework::MemoryLease lease_;
};

// Fragments a linear Ethernet+IPv6 UDP frame whose IPv6 packet (40-byte header
// plus payload) exceeds `mtu` into fragments of at most `mtu` IPv6 bytes.
// The Ethernet header and every BESS private packet byte are copied to every
// fragment. On success the input handle is freed and out[0..*count) are owned
// by the caller (count >= 2). On failure the input is left valid and *count is
// 0. The caller must check the frame is IPv6 and larger than mtu first, or a
// count of 1 is returned with out[0] == input.
bool FragmentIpv6(bess::PacketHandle input, struct rte_mempool *pool,
                  uint16_t mtu, uint32_t fragment_id,
                  bess::PacketHandle *out, size_t max_out,
                  size_t *count) noexcept;

}  // namespace upf::datapath

#endif  // UPF_DATAPATH_IPV6_FRAG_H_
