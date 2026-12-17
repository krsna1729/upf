// SPDX-License-Identifier: BSD-3-Clause

#ifndef UPF_DATAPATH_IPV6_FRAGMENT_H_
#define UPF_DATAPATH_IPV6_FRAGMENT_H_

#include <cstdint>
#include <string>

#include "module.h"
#include "upf_datapath.pb.h"

// Fragments oversized outer IPv6 packets after routing. Placing it after the
// transport Router keeps every non-initial fragment off the Router's input
// (the Router drops non-initial fragments because a group hash has no ports).
// Each input gate passes to the output gate of the same number.
class Ipv6Fragment final : public Module {
 public:
  static const gate_idx_t kNumIGates = MAX_GATES;
  static const gate_idx_t kNumOGates = MAX_GATES;

  Ipv6Fragment() : Module() { max_allowed_workers_ = Worker::kMaxWorkers; }
  CommandResponse Init(const upf::pb::Ipv6FragmentArg &arg);
  void ProcessBatch(Context *ctx, bess::PacketBatch *batch) override;
  std::string GetDesc() const override;

 private:
  uint16_t outer_mtu_ = 1500;
};

#endif  // UPF_DATAPATH_IPV6_FRAGMENT_H_
