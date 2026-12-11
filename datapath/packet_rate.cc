// SPDX-License-Identifier: BSD-3-Clause

#include "packet_rate.h"

#include <sys/time.h>

#include <format>
#include <span>
#include <string>

// Before every other BESS header: glog must win over protobuf's absl logging
// in this translation unit (docs/plugin-api.md, "Logging").
#include "utils/logging.h"

#include "commands.h"
#include "dataplane/resource.h"
#include "dataplane/resource_registry.h"
#include "framework/plugin.h"
#include "framework/resource_codec.h"
#include "utils/endian.h"
#include "utils/time.h"

using bess::utils::be32_t;

namespace dataplane = bess::dataplane;

enum {
  ATTR_R_PACKET_RATE_ID,
};

// The id space the controller allocates packet-rate quotas from: the same
// bound as the meter tables, since a quota id is one QER direction's.
constexpr size_t kDefaultCapacity = 65536;

// The wire carries whole seconds; the module keeps nanoseconds.
constexpr uint64_t kNsPerSecond = 1000000000ull;

const ResourceTables PacketRate::resource_tables = {
    ResourceTable::Map<upf::pb::PacketRateKey, upf::pb::PacketRateValue>(
        "rates"),
};

const Commands PacketRate::cmds = {
    {"get_status", "upf.pb.PacketRateCommandGetStatusArg",
     MODULE_CMD_FUNC(&PacketRate::CommandGetStatus), Command::THREAD_SAFE,
     "upf.pb.PacketRateCommandGetStatusResponse"},
};

bess::dataplane::Resource *PacketRateStore::Init(const bess::framework::ModuleInitContext &ctx,
    std::string name, uint32_t capacity, bool observe_erase) {
  capacity_ = capacity;
  auto &memory = ctx.memory();
  entries_ = memory.Create<dataplane::SlotTable<PacketRateId, Entry>>("rates", capacity_);
  resource_ = std::make_unique<QuotaResource>(std::move(name), *this, observe_erase);

  binding_ = ctx.codecs().Bind(
      *resource_,
      std::make_shared<
          bess::framework::TypedCodec<upf::pb::PacketRateKey,
                                      upf::pb::PacketRateValue>>(
          [](const upf::pb::PacketRateKey &key)
              -> std::expected<dataplane::ResourceKey, std::string> {
            if (key.id() == 0) {
              return std::unexpected("packet-rate id 0 is invalid");
            }
            return dataplane::EncodeKey(
                PacketRateId(static_cast<uint32_t>(key.id())));
          },
          [](const upf::pb::PacketRateValue &value)
              -> std::expected<std::any, std::string> {
            auto entry = ParsePacketRateValue(value);
            if (!entry) {
              return std::unexpected(entry.error());
            }
            return std::any(*entry);
          },
          // Every live quota, as its key names it.
          [this](const auto &visit) {
            for (size_t i = 1; i <= entries_->capacity(); i++) {
              const PacketRateId id(
                  static_cast<PacketRateId::rep_type>(i));
              if (entries_->Current(id) == nullptr) {
                continue;
              }
              upf::pb::PacketRateKey key;
              key.set_id(static_cast<uint32_t>(id.value()));
              upf::pb::PacketRateValue value;
              const Entry *entry = entries_->Current(id);
              value.set_allowed(entry->config.allowed);
              value.set_period_seconds(static_cast<uint32_t>(
                  entry->config.primary_period_ns / kNsPerSecond));
              value.set_additional(entry->config.additional);
              value.set_additional_period_seconds(static_cast<uint32_t>(
                  entry->config.additional_period_ns / kNsPerSecond));
              value.set_epoch(entry->config.epoch);
              value.set_seed_remaining(entry->config.seed_remaining);
              value.set_seed_remaining_additional(
                  entry->config.seed_remaining_additional);
              value.set_seed_validity_unix_ns(
                  entry->config.seed_validity_unix_ns);
              value.set_seed_epoch(entry->config.seed_epoch);
              visit(key, value);
            }
          }));
  // One quota state per id, nothing per worker: the windows are the quota's
  // own, and workers share them under the quota's flag (packet_rate_quota.h).
  states_lease_ = memory.Lease(
      "quota_states",
      bess::utils::DpdkArray<upf::datapath::PacketRateQuota>::Bytes(
          capacity_, memory.socket()));
  states_ = bess::utils::DpdkArray<upf::datapath::PacketRateQuota>(
      capacity_, memory.socket());
  states_lease_.Track(states_);
  return resource_.get();
}

void PacketRateStore::Reset() {
  binding_.Reset();
  resource_.reset();
  states_ = {};
  states_lease_.reset();
  entries_.reset();
  capacity_ = 0;
}

CommandResponse PacketRate::Init(const upf::pb::PacketRateArg &arg) {
  auto *resource = store_.Init(init_context(), name() + "/rates",
      arg.capacity() == 0 ? kDefaultCapacity : arg.capacity(), false);
  if (auto registered = init_context().resources().Register(resource); !registered)
    return CommandFailure(EEXIST, "%s", registered.error().c_str());
  registered_ = true;

  using AccessMode = bess::metadata::Attribute::AccessMode;
  rate_attr_ =
      AddMetadataAttr("packet_rate_id", sizeof(be32_t), AccessMode::kRead);
  if (rate_attr_ < 0) {
    DeInit();
    return CommandFailure(-rate_attr_, "add_metadata_attr() failed");
  }

  return CommandSuccess();
}

void PacketRate::DeInit() {
  if (registered_) {
    // Quotas are referenced by the PDR rules' packet_rate_id, so they leave
    // with those references still declared (BESS D-021's teardown release, as
    // Meter does): an aborted apply destroys the modules it created in
    // reverse, this one before the rules naming it.
    const std::string rates = name() + "/rates";
    auto released = init_context().resources().ReleaseForTeardown(
        std::span<const std::string>(&rates, 1));
    CHECK(released) << released.error();
    registered_ = false;
  }
  store_.Reset();
}

auto PacketRateStore::QuotaResource::Reserve(const dataplane::Op &op)
    -> std::expected<Reservation, std::string> {
  if (op.kind != dataplane::OpKind::kUpsert) {
    auto reserved = SlotResource::Reserve(op);
    if (reserved && observe_erase_ && op.kind == dataplane::OpKind::kErase) {
      PacketRateId id;
      CHECK(dataplane::DecodeKey(op.key, &id));
      if (!owner_.ReadOne(id).SerializeToString(&reserved->staged->observed))
        return std::unexpected("packet-rate erase status cannot be serialized");
    }
    return reserved;
  }
  if (owner_.capacity() == 0) {
    return std::unexpected("packet rates are disabled (packet_rate_capacity 0)");
  }
  const Entry *value = std::any_cast<Entry>(&op.value);
  PacketRateId id;
  if (value == nullptr || !dataplane::DecodeKey(op.key, &id) ||
      !table_.ValidId(id)) {
    return SlotResource::Reserve(op);  // refused there, as it names
  }
  Entry stamped = *value;
  if (const Entry *previous = table_.Current(id); previous != nullptr) {
    stamped.config.instance = previous->config.instance;
  } else {
    if (++next_instance_ == 0) {
      ++next_instance_;  // 0 is the state of an id never published
    }
    stamped.config.instance = next_instance_;
  }
  dataplane::Op staged = op;  // control path: one quota per op
  staged.value = std::any(stamped);
  return SlotResource::Reserve(staged);
}

void PacketRate::ProcessBatch(Context *ctx, bess::PacketBatch *batch) {
  const auto rate_offset = attr_offset(rate_attr_);
  const uint64_t now_ns = ctx->current_ns;
  gate_idx_t ogates[bess::PacketBatch::kMaxBurst];
  const size_t cnt = batch->cnt();

  for (size_t i = 0; i < cnt; i++) {
    bess::PacketRef pkt = batch->packet(i);
    ogates[i] = 0;

    const be32_t raw = get_attr_with_offset<be32_t>(rate_offset, pkt);
    const uint32_t id = raw.value();
    // A packet whose QER carries no packet rate names no quota: the common
    // case, and the only work it costs.
    if (id && !store_.Allows(id, now_ns, /*allow_missing=*/true)) {
      ogates[i] = DROP_GATE;
    }
  }

  EmitBatch(ctx, batch, ogates);
}

bool PacketRateStore::Allows(uint32_t id, uint64_t now_ns, bool allow_missing) {
  if (id > capacity_) return allow_missing;
  const Entry *entry = nullptr;
  const auto verdict = states_[id - 1].Check(now_ns, [&] {
    entry = entries_->Lookup(PacketRateId(id));
    return entry == nullptr ? nullptr : &entry->config;
  });
  return (entry != nullptr || allow_missing) && verdict != upf::datapath::PacketRateQuota::Verdict::kDrop;
}

upf::pb::PacketRateCommandGetStatusResponse PacketRateStore::ReadOne(PacketRateId id) const {
  upf::pb::PacketRateCommandGetStatusArg arg;
  arg.add_ids(id.value());
  return Read(arg);
}

upf::pb::PacketRateCommandGetStatusResponse PacketRateStore::Read(
    const upf::pb::PacketRateCommandGetStatusArg &arg) const {
  upf::pb::PacketRateCommandGetStatusResponse response;
  // The reading's clock: the controller places the remaining validity on the
  // absolute clock a PFCP timestamp carries.
  struct timeval wall {};
  gettimeofday(&wall, nullptr);
  const uint64_t wall_unix_ns =
      static_cast<uint64_t>(wall.tv_sec) * 1000000000ull +
      static_cast<uint64_t>(wall.tv_usec) * 1000ull;
  const uint64_t now_ns = tsc_to_ns(rdtsc());
  response.set_read_wall_unix_ns(wall_unix_ns);
  response.set_read_monotonic_ns(now_ns);

  auto report = [&](uint32_t id) {
    upf::pb::PacketRateStatus *status = response.add_rates();
    status->set_id(id);
    if (id == 0 || id > capacity_) {
      return;
    }
    const PacketRateId rid(static_cast<PacketRateId::rep_type>(id));
    const Entry *entry = entries_->Lookup(rid);
    if (entry == nullptr) {
      return;
    }
    const auto reading =
        states_[id - 1].Status(entry->config, now_ns, wall_unix_ns);
    status->set_remaining(reading.remaining);
    status->set_remaining_additional(reading.remaining_additional);
    status->set_validity_unix_ns(reading.validity_unix_ns);
    status->set_used(reading.used);
    status->set_used_additional(reading.used_additional);
  };

  if (arg.ids_size() == 0) {
    for (size_t i = 1; i <= capacity_; i++) {
      const PacketRateId id(static_cast<PacketRateId::rep_type>(i));
      if (entries_->Current(id) != nullptr) {
        report(static_cast<uint32_t>(i));
      }
    }
    return response;
  }
  for (uint32_t id : arg.ids()) {
    report(id);
  }
  return response;
}

CommandResponse PacketRate::CommandGetStatus(const upf::pb::PacketRateCommandGetStatusArg &arg) {
  return CommandSuccess(store_.Read(arg));
}

std::string PacketRate::GetDesc() const { return store_.Describe(); }

std::string PacketRateStore::Describe() const {
  return std::format("{} quotas of {}", entries_ ? entries_->size() : 0,
                     capacity_);
}

ADD_MODULE(PacketRate, "packet_rate",
           "enforces a QER's packet rate and reports its remaining allowance")
