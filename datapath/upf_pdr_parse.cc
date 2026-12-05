// SPDX-License-Identifier: BSD-3-Clause

#include <array>
#include <cerrno>
#include <cstring>

#include "utils/logging.h"
#include "commands.h"
#include "framework/plugin.h"
#include "module.h"
#include "pb/module_msg.pb.h"
#include "upf_appliance_frame.h"
#include "utils/endian.h"

// Adapter only: the checked packet extraction is shared with UpfAppliance;
// BESS WildcardMatch owns the graph's rule table, precedence and results.
class UpfPdrParse final : public Module {
 public:
  static constexpr gate_idx_t kNumIGates = 1;
  static constexpr gate_idx_t kNumOGates = 1;
  static constexpr ModuleCapabilities kCapabilities{ModuleCapabilities::State::kNone,
                                                    ModuleCapabilities::FlowAffinity::kNone};

  UpfPdrParse() { max_allowed_workers_ = Worker::kMaxWorkers; }

  CommandResponse Init(const bess::pb::EmptyArg &) {
    using Access = bess::metadata::Attribute::AccessMode;
    context_ = AddMetadataAttr("fteid_context", 4, Access::kRead);
    qfi_ = AddMetadataAttr("qfi", 1, Access::kRead);
    if (context_ < 0 || qfi_ < 0)
      return CommandFailure(EINVAL, "registering tunnel metadata for PDR extraction");
    constexpr std::array names{"pdr_src_hi", "pdr_src_lo", "pdr_dst_hi", "pdr_dst_lo",
                               "pdr_sport", "pdr_dport", "pdr_flow"};
    const auto widths = upf::appliance::PdrFieldWidths(false);
    for (size_t i = 0; i < names.size(); ++i) {
      outputs_[i] = AddMetadataAttr(names[i], widths[i], Access::kWrite);
      if (outputs_[i] < 0) return CommandFailure(-outputs_[i], "registering %s", names[i]);
    }
    return CommandSuccess();
  }

  void ProcessBatch(Context *ctx, bess::PacketBatch *batch) override {
    const auto context = attr_offset(context_);
    const auto qfi = attr_offset(qfi_);
    std::array<bess::metadata::mt_offset_t, 7> offsets;
    for (size_t i = 0; i < offsets.size(); ++i) offsets[i] = attr_offset(outputs_[i]);
    gate_idx_t gates[bess::PacketBatch::kMaxBurst];
    for (int i = 0; i < batch->cnt(); ++i) {
      auto pkt = batch->packet(i);
      std::array<std::byte, upf::appliance::kPdrUlBytes> key;
      if (!upf::appliance::BuildPdrKey({pkt.head_data<const uint8_t *>(), pkt.head_len()},
              pkt.total_len(), false, 0, get_attr_with_offset<bess::utils::be32_t>(context, pkt).value(),
              get_attr_with_offset<uint8_t>(qfi, pkt), key)) {
        gates[i] = DROP_GATE;
        continue;
      }
      for (size_t j = 0; j < 4; ++j) Write<uint64_t>(offsets[j], pkt, key.data() + j * 8);
      Write<uint16_t>(offsets[4], pkt, key.data() + 32);
      Write<uint16_t>(offsets[5], pkt, key.data() + 34);
      Write<uint64_t>(offsets[6], pkt, key.data() + upf::appliance::kPdrFlowOffset);
      gates[i] = 0;
    }
    EmitBatch(ctx, batch, gates);
  }

 private:
  template <typename T>
  static void Write(bess::metadata::mt_offset_t offset, bess::PacketRef pkt, const std::byte *p) {
    T value;
    std::memcpy(&value, p, sizeof(value));
    set_attr_with_offset<T>(offset, pkt, value);
  }

  int context_, qfi_;
  std::array<int, 7> outputs_;
};

ADD_MODULE(UpfPdrParse, "upf_pdr_parse", "extracts IPv4/IPv6 subscriber PDR metadata; drops malformed or non-IP frames")
