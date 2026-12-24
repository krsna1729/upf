// SPDX-License-Identifier: BSD-3-Clause
#ifndef UPF_DATAPATH_OWNER_DISPATCH_H_
#define UPF_DATAPATH_OWNER_DISPATCH_H_

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <memory>
#include <string>
#include <vector>

#include "framework/singleton_resource.h"
#include "module.h"
#include "rcu/rcu_domain.h"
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
// The worker_of table is the "<name>/settings" singleton and applies live.
// A write that changes owners with a non-empty held list starts one grace
// period. Until it completes, the new owner holds packets for those indexes in
// its local hold Queue and every other worker sends them to the owner's
// handoff Queue; both Queues are held by the controller. After the grace period
// the controller drains handoffs first, then locals, and clears held.
//
// Input gate 0 is the local PDR result. Input gate 1 is the path from the
// handoff and local hold Queues back to the owner disjointly from local PDR
// traffic. A packet on gate 1 is never sent to a hold gate again, so a load
// cannot loop.
class UpfOwnerDispatch final : public Module {
 public:
  static const Commands cmds;
  static const gate_idx_t kNumIGates = 2;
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

  // Gate 0 continues on the current worker to the meter. Gate worker+1 names
  // that worker's handoff Queue; gate Worker::kMaxWorkers+worker+1 names that
  // worker's local hold Queue.
  static constexpr gate_idx_t HandoffGate(uint32_t worker) {
    return worker + 1;
  }
  static constexpr gate_idx_t LocalHoldGate(uint32_t worker) {
    return static_cast<gate_idx_t>(Worker::kMaxWorkers + worker + 1);
  }

  CommandResponse CommandStartGrace(
      const upf::pb::UpfOwnerDispatchCommandGraceArg &arg);
  CommandResponse CommandGetGrace(
      const upf::pb::UpfOwnerDispatchCommandGraceArg &arg);
  CommandResponse CommandDebugPause(
      const upf::pb::UpfOwnerDispatchCommandDebugPauseArg &arg);

 private:
  static constexpr bess::rcu::GracePeriod kGracePending =
      std::numeric_limits<bess::rcu::GracePeriod>::max();

  struct Settings {
    std::vector<uint32_t> worker_of;
    std::vector<uint8_t> held;
    mutable std::atomic<bess::rcu::GracePeriod> grace{kGracePending};
  };

  static std::expected<std::unique_ptr<const Settings>, std::string> Build(
      const google::protobuf::RepeatedField<uint32_t> &worker_of,
      const google::protobuf::RepeatedField<uint32_t> &held,
      bool initial = false);
  static bool HasHeld(const Settings &settings);
  std::expected<std::unique_ptr<const Settings>, std::string> Stage(
      const google::protobuf::RepeatedField<uint32_t> &worker_of,
      const google::protobuf::RepeatedField<uint32_t> &held);
  bool GraceComplete(const Settings &settings);
#ifndef NDEBUG
  void DebugInit(const Settings &settings);
  void DebugRecordMove(const Settings *old, const Settings &next);
  void DebugCheckWorker(const Settings &settings, uint32_t owner,
                        uint32_t worker);
#endif

  bess::rcu::RcuPtr<Settings> worker_of_;
  bess::framework::Singleton<upf::pb::UpfOwnerDispatchSettings,
                             std::unique_ptr<const Settings>>
      settings_;
  int owner_attr_ = -1;

  std::atomic<bool> pause_armed_{false};
  std::atomic<bool> pause_hit_{false};
  std::atomic<bool> pause_released_{false};
  std::atomic<uint32_t> pause_worker_{0};
  std::atomic<uint32_t> pause_owner_{0};
  std::atomic<bess::rcu::GracePeriod> quiesce_token_{0};
#ifndef NDEBUG
  std::unique_ptr<std::atomic<uint32_t>[]> debug_last_worker_;
#endif
 };

#endif  // UPF_DATAPATH_OWNER_DISPATCH_H_
