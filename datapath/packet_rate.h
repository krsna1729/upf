// SPDX-License-Identifier: BSD-3-Clause

#ifndef UPF_DATAPATH_PACKET_RATE_H_
#define UPF_DATAPATH_PACKET_RATE_H_

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <string>

#include "dataplane/slot_resource.h"
#include "dataplane/slot_table.h"
#include "dataplane/strong_id.h"
#include "framework/memory_scope.h"
#include "framework/resource_bindings.h"
#include "module.h"
#include "packet_rate_quota.h"
#include "upf_datapath.pb.h"
#include "utils/dpdk_memory.h"

struct PacketRateIdTag;
using PacketRateId = bess::dataplane::StrongId<PacketRateIdTag, uint32_t>;

// 8.2.63's longest time unit is a week.
inline constexpr uint32_t kMaxPacketRatePeriodSeconds = 604800;

// Enforces a QER's Packet Rate (TS 29.244 8.2.63): the primary maximum and
// the additional maximum, each over its own time unit, plus the CP's seeded
// Packet Rate Status (8.2.139) as 5.4.15.2 rule 4 orders.
//
// The module sits in a chain behind the PDR table. The classifier result's
// `packet_rate_id` names the quota for the packet's QER and direction; 0 (the
// common case) is one load and no lookup, so a deployment without packet-rate
// control pays almost nothing. `get_status` answers the remaining counts and
// their validity for the Query Packet Rate Status exchange (7.5.5.4) and the
// release report (5.4.15.2 rule 3).
// A worker looks up the profile while holding the quota lock, so a delayed
// packet cannot replace counters already charged under a newer profile.
//
// Memory: the quotas' immutable configs are a SlotTable, and the mutable
// window state is one fixed array, both admitted through
// init_context().memory() (D-198).
class PacketRateStore {
 public:
  struct Entry {
    upf::datapath::PacketRateConfig config;
  };

  bess::dataplane::Resource *Init(const bess::framework::ModuleInitContext &ctx,
                                 std::string name, uint32_t capacity, bool observe_erase);
  void Reset();
  bool Allows(uint32_t id, uint64_t now_ns, bool allow_missing);
  size_t capacity() const { return capacity_; }
  upf::pb::PacketRateCommandGetStatusResponse Read(
      const upf::pb::PacketRateCommandGetStatusArg &arg) const;
  std::string Describe() const;

 private:
  // The quota resource: a SlotResource that stamps a quota published into an
  // id holding none with a fresh instance, and carries an update's instance
  // over from the quota it replaces. The window state (states_) outlives an
  // erase, and the next quota at the id -- another QER, or the same id after
  // upfd restarts and numbers its epochs from 1 again -- must start from
  // nothing rather than inherit a spent window or a used seed.
  class QuotaResource final
      : public bess::dataplane::SlotResource<PacketRateId, Entry> {
   public:
    QuotaResource(std::string name, PacketRateStore &owner, bool observe_erase)
        : SlotResource(std::move(name), *owner.entries_), table_(*owner.entries_),
          owner_(owner), observe_erase_(observe_erase) {}
    std::expected<Reservation, std::string> Reserve(
        const bess::dataplane::Op &op) override;

   private:
    bess::dataplane::SlotTable<PacketRateId, Entry> &table_;
    const PacketRateStore &owner_;
    const bool observe_erase_;
    uint32_t next_instance_ = 0;
  };

  size_t capacity_ = 0;

  bess::framework::Sized<bess::dataplane::SlotTable<PacketRateId, Entry>>
      entries_;
  std::unique_ptr<QuotaResource> resource_;
  bess::framework::ResourceBinding binding_;  // after resource_ (D-044)

  // One quota's mutable windows, indexed by id - 1. Admitted as
  // "quota_states" (D-198); by value, so the packet path indexes it directly.
  bess::framework::MemoryLease states_lease_;
  bess::utils::DpdkArray<upf::datapath::PacketRateQuota> states_;

  upf::pb::PacketRateCommandGetStatusResponse ReadOne(PacketRateId id) const;
};

class PacketRate final : public Module {
 public:
  // Any worker: every packet charges the shared store under its quota's lock.
  PacketRate() : Module() { max_allowed_workers_ = Worker::kMaxWorkers; }
  static constexpr ModuleCapabilities kCapabilities{
      ModuleCapabilities::State::kShared, ModuleCapabilities::FlowAffinity::kNone};
  static const gate_idx_t kNumOGates = 1;
  static const ResourceTables resource_tables;
  static const Commands cmds;
  CommandResponse Init(const upf::pb::PacketRateArg &arg);
  void DeInit() override;
  void ProcessBatch(Context *ctx, bess::PacketBatch *batch) override;
  CommandResponse CommandGetStatus(const upf::pb::PacketRateCommandGetStatusArg &arg);
  std::string GetDesc() const override;

 private:
  PacketRateStore store_;
  bool registered_ = false;
  int rate_attr_ = -1;
};

// ParsePacketRateValue is the resource codec's validation and conversion of
// one quota: what the controller writes must be a profile the module can
// enforce. A maximum of zero with a period is a quota that passes nothing;
// a quota with no period at all names no rate and is refused, because a
// present Packet Rate flag always carries a time unit (8.2.63).
inline std::expected<PacketRateStore::Entry, std::string> ParsePacketRateValue(
    const upf::pb::PacketRateValue &value) {
  if (value.period_seconds() == 0 &&
      value.additional_period_seconds() == 0) {
    return std::unexpected("a quota with no packet rate");
  }
  if (value.allowed() > 0 && value.period_seconds() == 0) {
    return std::unexpected("a packet rate without a time unit");
  }
  if (value.additional() > 0 &&
      value.additional_period_seconds() == 0) {
    return std::unexpected("an additional rate without its time unit");
  }
  if (value.period_seconds() > kMaxPacketRatePeriodSeconds ||
      value.additional_period_seconds() > kMaxPacketRatePeriodSeconds) {
    return std::unexpected("a time unit longer than a week");
  }
  if (value.seed_remaining() + value.seed_remaining_additional() > 0 &&
      value.seed_validity_unix_ns() == 0) {
    return std::unexpected("a status seed without a validity time");
  }
  PacketRateStore::Entry entry;
  entry.config.allowed = value.allowed();
  entry.config.primary_period_ns =
      static_cast<uint64_t>(value.period_seconds()) * 1000000000ull;
  entry.config.additional = value.additional();
  entry.config.additional_period_ns =
      static_cast<uint64_t>(value.additional_period_seconds()) * 1000000000ull;
  entry.config.epoch = value.epoch();
  entry.config.seed_remaining = value.seed_remaining();
  entry.config.seed_remaining_additional =
      value.seed_remaining_additional();
  entry.config.seed_validity_unix_ns = value.seed_validity_unix_ns();
  entry.config.seed_epoch = value.seed_epoch();
  return entry;
}

#endif  // UPF_DATAPATH_PACKET_RATE_H_
