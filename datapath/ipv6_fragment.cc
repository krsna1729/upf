// SPDX-License-Identifier: BSD-3-Clause

#include "ipv6_fragment.h"

#include <array>
#include <format>

#include "ipv6_frag.h"
#include "packet.h"
#include "packet_pool.h"

namespace {
constexpr uint16_t kEthernetBytes = 14;
constexpr uint16_t kIpv6Bytes = 40;
constexpr uint16_t kIpv6EtherType = 0x86dd;
uint16_t Get16(const uint8_t *p) noexcept {
  return static_cast<uint16_t>((uint16_t{p[0]} << 8) | p[1]);
}
}  // namespace

CommandResponse Ipv6Fragment::Init(const upf::pb::Ipv6FragmentArg &arg) {
  auto mtu = upf::datapath::ResolveOuterMtu(arg.outer_mtu());
  if (!mtu) return CommandFailure(EINVAL, "%s", mtu.error().c_str());
  outer_mtu_ = *mtu;
  return CommandSuccess();
}

void Ipv6Fragment::ProcessBatch(Context *ctx, bess::PacketBatch *batch) {
  const int cnt = batch->cnt();
  const gate_idx_t output = ctx->current_igate;
  gate_idx_t ogates[bess::PacketBatch::kMaxBurst];
  std::array<bess::PacketHandle,
             bess::PacketBatch::kMaxBurst * (upf::datapath::kMaxIpv6Fragments - 1)>
      extras;
  size_t extra_count = 0;
  for (int i = 0; i < cnt; ++i) {
    ogates[i] = output;
    bess::PacketRef pkt = batch->packet(i);
    if (pkt.total_len() < kEthernetBytes + kIpv6Bytes ||
        pkt.head_len() < kEthernetBytes + kIpv6Bytes) continue;
    const uint8_t *frame = pkt.head_data<const uint8_t *>();
    if (Get16(frame + 12) != kIpv6EtherType || (frame[14] >> 4) != 6) continue;
    const size_t ip_len = size_t{kIpv6Bytes} + Get16(frame + 14 + 4);
    if (ip_len <= outer_mtu_) continue;
    bess::PacketHandle frags[upf::datapath::kMaxIpv6Fragments];
    size_t count = 0;
    if (!upf::datapath::FragmentIpv6(pkt.handle(),
                                     current_worker.packet_pool()->pool(),
                                     outer_mtu_, upf::datapath::NextIpv6FragmentId(),
                                     frags, std::size(frags), &count) ||
        count == 0) {
      ogates[i] = DROP_GATE;
      continue;
    }
    batch->handles()[i] = frags[0];
    for (size_t f = 1; f < count; ++f) {
      if (extra_count < extras.size()) {
        extras[extra_count++] = frags[f];
      } else {
        bess::PacketFree(frags[f]);
      }
    }
  }
  EmitBatch(ctx, batch, ogates);
  for (size_t e = 0; e < extra_count; ++e) {
    EmitPacket(ctx, bess::PacketRef(extras[e]), output);
  }
}

std::string Ipv6Fragment::GetDesc() const {
  return std::format("fragments outer IPv6 packets over {} bytes", outer_mtu_);
}

ADD_MODULE(Ipv6Fragment, "ipv6_fragment",
           "fragments oversized outer IPv6 packets after routing; each input gate passes to the output gate of the same number")
