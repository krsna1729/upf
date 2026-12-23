// SPDX-License-Identifier: BSD-3-Clause
#ifndef UPF_DATAPATH_OWNER_DISPATCH_H_
#define UPF_DATAPATH_OWNER_DISPATCH_H_

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <string>
#include <vector>

#include "framework/singleton_resource.h"
#include "module.h"
#include "rcu/rcu_ptr.h"
#include "upf_datapath.pb.h"

// Sends each packet to the worker that owns its session's steering index.
//
// The PDR result writes the session's owner RETA index into the configured
// metadata attribute (4 bytes, network order). This module maps that index to
// a worker with its published worker_of table. A packet already on its owner
// leaves gate 0 with no queue; a packet on another worker leaves gate
// worker+1, which the graph wires to that worker's handoff Queue. The Queue's
// task runs on the owner worker and continues to the meter, so only the owner
// meters the session's exclusive meter.
//
// The worker_of table is the "<name>/settings" singleton. A write is refused
// while a worker runs; the operator pauses workers, drains the handoff Queues,
// then changes the table before resuming. A live move needs a grace-period
// hold and is not enabled here. Workers read one immutable copy per batch.
class UpfOwnerDispatch final : public Module {
 public:
  static const gate_idx_t kNumOGates = MAX_GATES;
  static const ResourceTables resource_tables;
  static constexpr ModuleCapabilities kCapabilities{ModuleCapabilities::State::kNone,
                                                    ModuleCapabilities::FlowAffinity::kNone};

  UpfOwnerDispatch() : Module(), worker_of_(init_context().rcu()) {
    max_allowed_workers_ = Worker::kMaxWorkers;
  }

  CommandResponse Init(const upf::pb::UpfOwnerDispatchArg &arg);
  void DeInit() override;

  void ProcessBatch(Context *ctx, bess::PacketBatch *batch) override;

  // The handoff gate for a target worker: gate 0 is local forwarding,
  // gate worker+1 is the Queue connected for that worker.
  static constexpr gate_idx_t HandoffGate(uint32_t worker) {
    return worker + 1;
  }

 private:
  struct Settings {
    std::vector<uint32_t> worker_of;
  };

  static std::expected<std::unique_ptr<const Settings>, std::string>
  Stage(const google::protobuf::RepeatedField<uint32_t> &worker_of);

  bess::rcu::RcuPtr<Settings> worker_of_;
  bess::framework::Singleton<upf::pb::UpfOwnerDispatchSettings,
                             std::unique_ptr<const Settings>>
      settings_;
  int owner_attr_ = -1;
};

#endif  // UPF_DATAPATH_OWNER_DISPATCH_H_
