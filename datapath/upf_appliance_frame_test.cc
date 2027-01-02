// SPDX-License-Identifier: BSD-3-Clause
#include <gtest/gtest.h>

#include <array>
#include <cstring>

#include "upf_appliance_frame.h"

namespace {
using namespace upf::appliance;

std::array<uint8_t, 64> Ipv4Frame() {
  std::array<uint8_t, 64> f{};
  f[12] = 0x08; f[14] = 0x45; f[17] = 50; f[23] = 6;
  f[26] = 10; f[29] = 2; f[30] = 8; f[33] = 8;
  f[34] = 0x30; f[35] = 0x39; f[36] = 0x01; f[37] = 0xbb;
  f[46] = 0x50;  // TCP data offset
  return f;
}

// 40-byte IPv6 header, 8-byte Hop-by-Hop header and a 9-byte UDP datagram.
// The rest of the Ethernet frame is padding, not subscriber IP octets.
std::array<uint8_t, 80> Ipv6Frame() {
  std::array<uint8_t, 80> f{};
  f[12] = 0x86; f[13] = 0xdd; f[14] = 0x60; f[19] = 17;
  f[22] = 0x20; f[23] = 0x01; f[37] = 0x0a;
  f[38] = 0x20; f[39] = 0x01; f[46] = 0x80; f[53] = 0x42;
  f[54] = 17;
  f[62] = 0x04; f[63] = 0xd2; f[65] = 53; f[67] = 9;
  return f;
}
}  // namespace

TEST(ApplianceFrame, Ipv4KeyKeepsPortsAfterOptions) {
  auto f = Ipv4Frame();
  std::memmove(&f[38], &f[34], 26);
  std::memset(&f[34], 0xa5, 4);
  f[14] = 0x46;
  std::array<std::byte, kPdrUlBytes> key;
  ASSERT_TRUE(BuildPdrKey(f, f.size(), false, 99, 0x01020304, 7, key));
  const auto *k = reinterpret_cast<const uint8_t *>(key.data());
  EXPECT_EQ(std::memcmp(k, &f[26], 4), 0);
  EXPECT_EQ(std::memcmp(k + 16, &f[30], 4), 0);
  for (size_t j = 4; j < 16; ++j) {
    EXPECT_EQ(k[j], 0);
    EXPECT_EQ(k[j + 16], 0);
  }
  EXPECT_EQ(std::memcmp(k + 32, &f[38], 4), 0);
  constexpr uint8_t flow[] = {4, 6, 1, 7, 1, 2, 3, 4};
  EXPECT_EQ(std::memcmp(k + 36, flow, sizeof(flow)), 0);
}

TEST(ApplianceFrame, Ipv6KeyWalksExtensionsAndKeepsLowAddressHalves) {
  auto f = Ipv6Frame();
  std::array<std::byte, kPdrDlBytes> key;
  ASSERT_TRUE(BuildPdrKey(f, f.size(), true, 0x0a0b0c0d, 0x01020304, 0xff, key));
  const auto *k = reinterpret_cast<const uint8_t *>(key.data());
  EXPECT_EQ(std::memcmp(k, &f[22], 16), 0);
  EXPECT_EQ(std::memcmp(k + 16, &f[38], 16), 0);
  EXPECT_EQ(std::memcmp(k + 32, &f[62], 4), 0);
  constexpr uint8_t flowAndDomain[] = {6, 17, 1, 0xff, 1, 2, 3, 4, 0x0a, 0x0b, 0x0c, 0x0d};
  EXPECT_EQ(std::memcmp(k + 36, flowAndDomain, sizeof(flowAndDomain)), 0);
  for (size_t len = 0; len < 70; ++len) {
    EXPECT_FALSE(BuildPdrKey(std::span(f).first(len), f.size(), true, 0, 0, 0, key)) << len;
  }
  // The header may be in the first segment and the payload in the next.
  EXPECT_TRUE(BuildPdrKey(std::span(f).first(70), f.size(), true, 0, 0, 0, key));
}

TEST(ApplianceFrame, NoninitialIpv6FragmentDoesNotSupplyPorts) {
  auto f = Ipv6Frame();
  f[20] = 44;
  f[57] = 8;  // non-initial Fragment offset, followed by port-shaped payload
  std::array<std::byte, kPdrUlBytes> key;
  ASSERT_TRUE(BuildPdrKey(f, f.size(), false, 0, 0, 0xff, key));
  const auto *k = reinterpret_cast<const uint8_t *>(key.data());
  EXPECT_EQ(std::memcmp(k, &f[22], 16), 0);
  EXPECT_EQ(k[37], 17);
  EXPECT_EQ(k[38], 0);
  EXPECT_EQ(std::memcmp(k + 32, "\0\0\0\0", 4), 0);
  f[12] = 0x08; f[13] = 0;  // malformed: IPv4 EtherType, IPv6 fragment
  EXPECT_FALSE(BuildPdrKey(f, f.size(), false, 0, 0, 0xff, key));
}

// The key as the full parse gives it, whatever the frame: the common frame's
// own path must accept the same frames and write the same bytes.
TEST(ApplianceFrame, TheKeyIsTheFullParsesKeyForEveryHeaderByte) {
  const auto reference = [](std::span<const uint8_t> f, size_t total, uint32_t domain,
                            uint32_t context, uint8_t qfi, std::array<uint8_t, kPdrDlBytes> &k,
                            PdrL3 &l3) {
    bess::packet::ParsedFrame p;
    if (!ParsePdrFrame(f, total, p)) return false;
    l3 = {.offset = p.l3_offset, .ipv6 = p.l3 == bess::packet::L3Kind::kIpv6};
    const bool ports = p.l4 == bess::packet::L4Kind::kTcp || p.l4 == bess::packet::L4Kind::kUdp;
    std::memcpy(k.data(), p.src.data(), 16);
    std::memcpy(k.data() + 16, p.dst.data(), 16);
    upf::datapath::PutWire16(k.data() + 32, ports ? p.src_port : 0);
    upf::datapath::PutWire16(k.data() + 34, ports ? p.dst_port : 0);
    k[36] = l3.ipv6 ? 6 : 4;
    k[37] = p.protocol;
    k[38] = ports;
    k[39] = qfi;
    upf::datapath::PutWire32(k.data() + 40, context);
    upf::datapath::PutWire32(k.data() + 44, domain);
    return true;
  };
  size_t accepted = 0, refused = 0;
  const auto compare = [&](std::span<const uint8_t> f, size_t total, bool dl) {
    std::array<uint8_t, kPdrDlBytes> want{};
    std::array<std::byte, kPdrDlBytes> key{};
    PdrL3 want_l3, l3;
    const bool ok = reference(f, total, 0x0a0b0c0d, 0x01020304, 9, want, want_l3);
    ASSERT_EQ(ok, BuildPdrKey(f, total, dl, 0x0a0b0c0d, 0x01020304, 9,
                              std::span(key).first(dl ? kPdrDlBytes : kPdrUlBytes), &l3));
    (ok ? accepted : refused)++;
    if (!ok) return;
    ASSERT_EQ(0, std::memcmp(key.data(), want.data(), dl ? kPdrDlBytes : kPdrUlBytes));
    ASSERT_EQ(want_l3.offset, l3.offset);
    ASSERT_EQ(want_l3.ipv6, l3.ipv6);
  };
  for (const uint8_t protocol : {6, 17, 1, 58, 50}) {
    auto base = Ipv4Frame();
    base[23] = protocol;
    if (protocol == 17) base[39] = 30;  // the UDP length
    for (const bool dl : {false, true}) {
      for (size_t at = 12; at < 54; ++at) {
        for (int value = 0; value < 256; ++value) {
          auto f = base;
          f[at] = static_cast<uint8_t>(value);
          SCOPED_TRACE(testing::Message() << "protocol " << +protocol << ", byte " << at << " = " << value);
          compare(f, f.size(), dl);
          compare(f, 1500, dl);
          if (HasFatalFailure()) return;
        }
      }
      for (size_t len = 0; len <= base.size(); ++len) {
        compare(std::span(base).first(len), len, dl);
        compare(std::span(base).first(len), base.size(), dl);
        if (HasFatalFailure()) return;
      }
    }
  }
  EXPECT_GT(accepted, 50000u);
  EXPECT_GT(refused, 10000u);
}

TEST(ApplianceFrame, UsageOctetsExcludeEthernetAndPaddingForBothFamilies) {
  auto v4 = Ipv4Frame();
  EXPECT_EQ(UsageOctets(v4, v4.size()), 50u);
  v4[17] = 200;  // beyond the frame
  EXPECT_EQ(UsageOctets(v4, v4.size()), v4.size());
  auto v6 = Ipv6Frame();
  EXPECT_EQ(UsageOctets(v6, v6.size()), 57u);
  std::array<uint8_t, 84> tagged{};
  std::memcpy(tagged.data(), v6.data(), 12);
  tagged[12] = 0x81;
  std::memcpy(tagged.data() + 16, v6.data() + 12, v6.size() - 12);
  EXPECT_EQ(UsageOctets(tagged, tagged.size()), 57u);
  v6[19] = 200;
  EXPECT_EQ(UsageOctets(v6, v6.size()), v6.size());
}

TEST(ApplianceFrame, AMeterChargesTheIpPacketPlusTheAdjustment) {
  const auto v4 = Ipv4Frame();  // 50 IP octets, then Ethernet padding
  const auto v6 = Ipv6Frame();
  constexpr PdrL3 kIpv4{.offset = 14, .ipv6 = false}, kIpv6{.offset = 14, .ipv6 = true};
  EXPECT_EQ(IpOctets(v4.data(), kIpv4), UsageOctets(v4, v4.size()));
  EXPECT_EQ(IpOctets(v6.data(), kIpv6), UsageOctets(v6, v6.size()));
  EXPECT_EQ(MeteredOctets(v4.data(), kIpv4, 0), 50u);
  EXPECT_EQ(MeteredOctets(v4.data(), kIpv4, 38), 88u);
  EXPECT_EQ(MeteredOctets(v4.data(), kIpv4, -20), 30u);
  EXPECT_EQ(MeteredOctets(v4.data(), kIpv4, -255), 0u);
  EXPECT_EQ(MeteredOctets(v6.data(), kIpv6, 14), 71u);
}

// The Linux handoff takes what is for the interface's own address and is not
// GTP-U, and nothing else: not the subscribers' packets, nor a fragment whose
// port is unknown.
TEST(ApplianceFrame, OwnStackTakesLocalTrafficAndNeverGtpu) {
  const std::array<uint8_t, 4> own4{8, 0, 0, 8};
  std::array<uint8_t, 16> own6{};
  own6[0] = 0x20; own6[1] = 0x01; own6[8] = 0x80; own6[15] = 0x42;
  const auto for_stack = [&](const auto &f, uint16_t port) {
    return IsForOwnStack(f, f.size(), own4, own6, port);
  };
  auto tcp = Ipv4Frame();
  EXPECT_TRUE(for_stack(tcp, 2152));
  EXPECT_TRUE(for_stack(tcp, 0));
  std::vector<uint8_t> tagged(tcp.begin(), tcp.end());  // a second tag, left by ingress
  tagged.insert(tagged.begin() + 12, {0x81, 0, 0, 100});
  EXPECT_FALSE(for_stack(tagged, 2152));
  EXPECT_FALSE(for_stack(tagged, 0));
  tcp[33] = 9;  // another address: a subscriber's, or nobody's
  EXPECT_FALSE(for_stack(tcp, 2152));
  EXPECT_FALSE(for_stack(tcp, 0));

  std::vector<uint8_t> arp(42);
  arp[12] = 8; arp[13] = 6; arp[21] = 1;
  arp[28] = arp[38] = 192; arp[31] = arp[41] = 2;
  EXPECT_TRUE(IsArpAnnouncement(arp));  // a gratuitous request
  arp[41] = 1;
  EXPECT_FALSE(IsArpAnnouncement(arp));  // a request for another address
  arp[21] = 2;
  EXPECT_TRUE(IsArpAnnouncement(arp));  // a reply
  EXPECT_FALSE(IsArpAnnouncement(std::span(arp).first(41)));
  EXPECT_FALSE(IsArpAnnouncement(tcp));

  auto udp = Ipv4Frame();
  udp[23] = 17; udp[36] = 0x0e; udp[37] = 0xc8;  // BFD, 3784
  udp[38] = 0; udp[39] = 30;
  EXPECT_TRUE(for_stack(udp, 2152));
  udp[36] = 0x08; udp[37] = 0x68;  // GTP-U, 2152
  EXPECT_FALSE(for_stack(udp, 2152));
  EXPECT_TRUE(for_stack(udp, 0));  // N6 serves no GTP-U
  udp[36] = 0x0e; udp[37] = 0xc8;
  udp[20] = 0x20;  // the first of several fragments
  EXPECT_FALSE(for_stack(udp, 2152));
  udp[20] = 0; udp[21] = 3;  // a later one
  EXPECT_FALSE(for_stack(udp, 2152));
  EXPECT_TRUE(for_stack(udp, 0));

  auto six = Ipv6Frame();
  EXPECT_TRUE(for_stack(six, 2152));
  six[53] = 0x43;
  EXPECT_FALSE(for_stack(six, 2152));
  six[38] = 0xfe; six[39] = 0x80;  // a link-local address is Linux's own
  EXPECT_TRUE(for_stack(six, 2152));
  six[39] = 0xc0;  // fec0::/10 is not
  EXPECT_FALSE(for_stack(six, 2152));

  // A later fragment of ICMP is handed over in IPv4, and of anything in IPv6 only
  // where no GTP-U arrives: here its Destination Options would hide UDP.
  auto ping = Ipv4Frame();
  ping[23] = 1; ping[21] = 3;
  EXPECT_TRUE(for_stack(ping, 2152));
  auto part = Ipv6Frame();
  part[54] = 44;  // Hop-by-Hop, then Fragment
  part[62] = 60; part[63] = 0; part[64] = 0; part[65] = 8;
  EXPECT_FALSE(for_stack(part, 2152));
  EXPECT_TRUE(for_stack(part, 0));
}
