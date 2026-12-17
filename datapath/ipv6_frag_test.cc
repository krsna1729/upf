// SPDX-License-Identifier: BSD-3-Clause

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include <rte_mbuf.h>
#include <rte_mempool.h>

#include "flow/shared_exact_index.h"
#include "framework/memory_scope.h"
#include "gtpu_wire.h"
#include "ipv6_frag.h"
#include "packet.h"
#include "rcu/rcu_domain.h"
#include "utils/dpdk_memory.h"

namespace {
using bess::PacketFree;
using bess::PacketHandle;
using bess::PacketRef;

void BringUpEal() {
  static bess::rcu::RcuDomain domain(4);
  static auto index = bess::flow::SharedExactIndex::Create(8, 64, domain,
                                                           bess::utils::MemoryNode());
  (void)index;
}

struct TestPool {
  explicit TestPool(const char *name, uint16_t data_room = 4096) {
    pool = rte_pktmbuf_pool_create(name, 128, 0, bess::kPacketPrivateSize,
                                   data_room, bess::utils::MemoryNode());
  }
  ~TestPool() {
    if (pool != nullptr) rte_mempool_free(pool);
  }
  TestPool(const TestPool &) = delete;
  TestPool &operator=(const TestPool &) = delete;
  rte_mempool *pool = nullptr;
};

std::vector<uint8_t> OuterFrame(size_t inner_length) {
  std::array<uint8_t, 16> local{}, peer{};
  local[0] = 0x20;
  local[1] = 0x01;
  local[2] = 0x0d;
  local[3] = 0xb8;
  local[15] = 1;
  peer = local;
  peer[15] = 2;
  const size_t headers = upf::datapath::GtpOuterHeaderBytes(6, true);
  std::vector<uint8_t> frame(headers + inner_length);
  for (size_t i = 0; i < inner_length; ++i)
    frame[headers + i] = static_cast<uint8_t>(i * 37 + 11);
  EXPECT_TRUE(upf::datapath::WriteGtpOuterHeaders(
      frame.data(), 6, local.data(), peer.data(), 0x01020304, 12345, 2152, true,
      9, upf::PduSessionType::kUplink, 0, 0x13, inner_length));
  return frame;
}

PacketHandle MakePacket(rte_mempool *pool, const std::vector<uint8_t> &frame,
                        uint8_t metadata_byte) {
  PacketHandle handle = rte_pktmbuf_alloc(pool);
  EXPECT_NE(handle, nullptr);
  if (handle == nullptr) return nullptr;
  void *data = rte_pktmbuf_append(handle, static_cast<uint16_t>(frame.size()));
  EXPECT_NE(data, nullptr);
  if (data != nullptr) std::memcpy(data, frame.data(), frame.size());
  std::memset(rte_mbuf_to_priv(handle), 0, bess::kPacketPrivateSize);
  static_cast<char *>(rte_mbuf_to_priv(handle))[0] =
      static_cast<char>(metadata_byte);
  return handle;
}

PacketHandle LinearCopy(rte_mempool *pool, PacketHandle source) {
  PacketHandle copy = rte_pktmbuf_copy(source, pool, 0, source->pkt_len);
  if (copy != nullptr)
    std::memcpy(rte_mbuf_to_priv(copy), rte_mbuf_to_priv(source),
                bess::kPacketPrivateSize);
  return copy;
}

TEST(Ipv6Frag, ResolvesOuterMtu) {
  ASSERT_EQ(upf::datapath::ResolveOuterMtu(0).value(), 1500);
  ASSERT_EQ(upf::datapath::ResolveOuterMtu(1280).value(), 1280);
  ASSERT_FALSE(upf::datapath::ResolveOuterMtu(1279).has_value());
  ASSERT_FALSE(upf::datapath::ResolveOuterMtu(65536).has_value());
}

TEST(Ipv6Frag, FragmentsAndReassemblesInOrder) {
  BringUpEal();
  TestPool test_pool("ipv6_frag_in_order");
  ASSERT_NE(test_pool.pool, nullptr);
  const std::vector<uint8_t> frame = OuterFrame(1800);
  PacketHandle input = MakePacket(test_pool.pool, frame, 0x5a);
  ASSERT_NE(input, nullptr);

  PacketHandle fragments[upf::datapath::kMaxIpv6Fragments]{};
  size_t count = 0;
  ASSERT_TRUE(upf::datapath::FragmentIpv6(input, test_pool.pool, 1500,
                                          0x12345678, fragments,
                                          std::size(fragments), &count));
  ASSERT_GE(count, 2u);
  ASSERT_LE(count, upf::datapath::kMaxIpv6Fragments);
  input = nullptr;  // FragmentIpv6 consumed the input on success

  std::vector<PacketHandle> linear;
  linear.reserve(count);
  size_t total_payload = 0;
  for (size_t i = 0; i < count; ++i) {
    PacketHandle copy = LinearCopy(test_pool.pool, fragments[i]);
    PacketFree(fragments[i]);
    ASSERT_NE(copy, nullptr);
    const PacketRef view(copy);
    ASSERT_TRUE(view.is_linear());
    const uint8_t *bytes = view.head_data<const uint8_t *>();
    ASSERT_GE(view.total_len(), 14u + 40u + 8u);
    EXPECT_EQ(bytes[12], 0x86);
    EXPECT_EQ(bytes[13], 0xdd);
    EXPECT_EQ(bytes[14 + 6], 44);  // Fragment header
    EXPECT_EQ(upf::datapath::GetWire32(bytes + 14 + 40 + 4), 0x12345678u);
    EXPECT_LE(upf::datapath::GetWire16(bytes + 14 + 4) + 40u, 1500u);
    EXPECT_EQ(view.metadata()[0], 0x5a);
    total_payload += upf::datapath::GetWire16(bytes + 14 + 4) - 8u;
    linear.push_back(copy);
  }
  // The sum of the fragment payloads is the IPv6 payload length of the
  // original frame (the reassembled packet drops the fragment headers).
  EXPECT_EQ(total_payload, upf::datapath::GetWire16(frame.data() + 14 + 4));

  const std::string owner = "ipv6_frag_test";
  bess::framework::MemoryScope memory(&owner);
  upf::datapath::Ipv6Reassembler reassembler;
  ASSERT_TRUE(reassembler.Create(memory, "ipv6_fragments"));
  uint64_t tsc = 1000;
  reassembler.BeginBatch(tsc);
  PacketHandle complete = nullptr;
  for (size_t i = 0; i < count; ++i) {
    PacketHandle handle = linear[i];
    PacketHandle out = nullptr;
    const auto result = reassembler.Process(handle, tsc, &out);
    if (i + 1 < count) {
      ASSERT_EQ(result, upf::datapath::ReassemblyResult::kOwned);
      linear[i] = nullptr;  // DPDK owns the pending fragment now
      continue;
    }
    ASSERT_EQ(result, upf::datapath::ReassemblyResult::kReassembled);
    complete = out;
  }
  reassembler.EndBatch();
  ASSERT_NE(complete, nullptr);
  const PacketRef result(complete);
  EXPECT_TRUE(result.is_linear());
  ASSERT_EQ(result.total_len(), frame.size());
  EXPECT_EQ(
      std::memcmp(result.head_data<const uint8_t *>(), frame.data(), frame.size()),
      0);
  EXPECT_EQ(result.metadata()[0], 0x5a);
  std::array<uint8_t, 16> local{}, peer{};
  local[0] = 0x20;
  local[1] = 0x01;
  local[2] = 0x0d;
  local[3] = 0xb8;
  local[15] = 1;
  peer = local;
  peer[15] = 2;
  const uint8_t *ip = result.head_data<const uint8_t *>() + 14;
  EXPECT_EQ(upf::datapath::Ipv6UdpChecksum(
                local.data(), peer.data(), ip + 40,
                upf::datapath::GetWire16(ip + 4)),
            0xffff);
  PacketFree(complete);
  reassembler.Reset();
}

TEST(Ipv6Frag, PassesThroughUnfragmentedAndRefusesAlreadyFragmented) {
  BringUpEal();
  TestPool test_pool("ipv6_frag_edges");
  ASSERT_NE(test_pool.pool, nullptr);
  std::vector<uint8_t> frame = OuterFrame(100);
  PacketHandle small = MakePacket(test_pool.pool, frame, 0x11);
  ASSERT_NE(small, nullptr);
  PacketHandle out[upf::datapath::kMaxIpv6Fragments]{};
  size_t count = 0;
  ASSERT_TRUE(upf::datapath::FragmentIpv6(small, test_pool.pool, 1500,
                                          0x1234, out,
                                          std::size(out), &count));
  ASSERT_EQ(count, 1u);
  EXPECT_EQ(out[0], small);
  PacketFree(small);

  frame[14 + 6] = 44;  // an IPv6 Fragment header is already present
  PacketHandle fragmented = MakePacket(test_pool.pool, frame, 0x22);
  ASSERT_NE(fragmented, nullptr);
  count = 0;
  EXPECT_FALSE(upf::datapath::FragmentIpv6(fragmented, test_pool.pool, 1280,
                                           0x1234, out,
                                           std::size(out), &count));
  EXPECT_EQ(count, 0u);
  PacketFree(fragmented);

  std::vector<uint8_t> with_options = OuterFrame(1600);
  with_options[14 + 6] = 0;  // Hop-by-Hop header before any Fragment header
  PacketHandle options = MakePacket(test_pool.pool, with_options, 0x33);
  ASSERT_NE(options, nullptr);
  count = 0;
  EXPECT_FALSE(upf::datapath::FragmentIpv6(options, test_pool.pool, 1280,
                                           0x1234, out, std::size(out), &count));
  EXPECT_EQ(count, 0u);
  PacketFree(options);
}

TEST(Ipv6Frag, RefusesDatagramThatNeedsMoreThanEightFragments) {
  BringUpEal();
  TestPool test_pool("ipv6_frag_too_many", 16384);
  ASSERT_NE(test_pool.pool, nullptr);
  const std::vector<uint8_t> frame = OuterFrame(11000);
  PacketHandle input = MakePacket(test_pool.pool, frame, 0x44);
  ASSERT_NE(input, nullptr);
  PacketHandle out[upf::datapath::kMaxIpv6Fragments]{};
  size_t count = 99;
  EXPECT_FALSE(upf::datapath::FragmentIpv6(input, test_pool.pool, 1280, 0x1234,
                                           out, std::size(out), &count));
  EXPECT_EQ(count, 0u);
  PacketFree(input);
}

TEST(Ipv6Frag, ReassemblesOutOfOrder) {
  BringUpEal();
  TestPool test_pool("ipv6_frag_out_of_order");
  ASSERT_NE(test_pool.pool, nullptr);
  const std::vector<uint8_t> frame = OuterFrame(1600);
  PacketHandle input = MakePacket(test_pool.pool, frame, 0x3c);
  ASSERT_NE(input, nullptr);
  PacketHandle fragments[upf::datapath::kMaxIpv6Fragments]{};
  size_t count = 0;
  ASSERT_TRUE(upf::datapath::FragmentIpv6(input, test_pool.pool, 1280,
                                          0xabcdef01, fragments,
                                          std::size(fragments), &count));
  ASSERT_GE(count, 2u);
  input = nullptr;

  std::vector<PacketHandle> linear;
  linear.reserve(count);
  for (size_t i = 0; i < count; ++i) {
    PacketHandle copy = LinearCopy(test_pool.pool, fragments[i]);
    PacketFree(fragments[i]);
    ASSERT_NE(copy, nullptr);
    linear.push_back(copy);
  }
  const std::string owner = "ipv6_frag_test_ooo";
  bess::framework::MemoryScope memory(&owner);
  upf::datapath::Ipv6Reassembler reassembler;
  ASSERT_TRUE(reassembler.Create(memory, "ipv6_fragments"));
  reassembler.BeginBatch(2000);
  PacketHandle complete = nullptr;
  // The first fragment arrives last; the table must still reassemble it.
  for (size_t i = count; i-- > 0;) {
    PacketHandle out = nullptr;
    const auto result = reassembler.Process(linear[i], 2000, &out);
    if (i == 0) {
      ASSERT_EQ(result, upf::datapath::ReassemblyResult::kReassembled);
      complete = out;
    } else {
      ASSERT_EQ(result, upf::datapath::ReassemblyResult::kOwned);
      linear[i] = nullptr;
    }
  }
  reassembler.EndBatch();
  ASSERT_NE(complete, nullptr);
  const PacketRef view(complete);
  ASSERT_EQ(view.total_len(), frame.size());
  EXPECT_EQ(
      std::memcmp(view.head_data<const uint8_t *>(), frame.data(), frame.size()),
      0);
  PacketFree(complete);
  reassembler.Reset();
}

}  // namespace
