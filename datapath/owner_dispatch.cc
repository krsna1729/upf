// SPDX-License-Identifier: BSD-3-Clause
#include "owner_dispatch.h"

#include <format>
#include <string>
#include <utility>

// Before every other BESS header: glog must win over protobuf's absl logging
// in this translation unit (docs/plugin-api.md, "Logging").
#include "utils/logging.h"

#include "dataplane/resource.h"
#include "framework/plugin.h"
#include "gate.h"
#include "utils/endian.h"

using bess::utils::be32_t;

const ResourceTables UpfOwnerDispatch::resource_tables = {
    ResourceTable::Singleton<upf::pb::UpfOwnerDispatchSettings>("settings", true),
};

std::expected<std::unique_ptr<const UpfOwnerDispatch::Settings>, std::string>
UpfOwnerDispatch::Stage(
    const google::protobuf::RepeatedField<uint32_t> &worker_of) {
  if (worker_of.empty()) {
    return std::unexpected("worker_of must name at least one owner index");
  }
  if (worker_of.size() > static_cast<int>(1u << 16)) {
    return std::unexpected(std::format(
        "worker_of has {} entries; a RETA has at most 65536", worker_of.size()));
  }
  auto settings = std::make_unique<Settings>();
  settings->worker_of.reserve(worker_of.size());
  for (uint32_t worker : worker_of) {
    if (worker >= static_cast<uint32_t>(Worker::kMaxWorkers)) {
      return std::unexpected(std::format(
          "worker id {} is not below {}", worker, Worker::kMaxWorkers));
    }
    if (HandoffGate(worker) >= MAX_GATES) {
      return std::unexpected(std::format(
          "worker id {} has no output gate below {}", worker, MAX_GATES));
    }
    settings->worker_of.push_back(worker);
  }
  return std::unique_ptr<const Settings>(std::move(settings));
}

CommandResponse UpfOwnerDispatch::Init(const upf::pb::UpfOwnerDispatchArg &arg) {
  const std::string attr = arg.owner_attr().empty() ? "steer_owner" : arg.owner_attr();
  owner_attr_ = AddMetadataAttr(attr, sizeof(be32_t),
                                bess::metadata::Attribute::AccessMode::kRead);
  if (owner_attr_ < 0) {
    return CommandFailure(-owner_attr_, "add_metadata_attr() failed");
  }
  auto initial = Stage(arg.worker_of());
  if (!initial) {
    return CommandFailure(EINVAL, "%s", initial.error().c_str());
  }
  worker_of_.Initialize(std::move(*initial));

  auto registered = settings_.Register(
      init_context().resources(), init_context().codecs(), name() + "/settings",
      [](const upf::pb::UpfOwnerDispatchSettings &value)
          -> std::expected<std::unique_ptr<const Settings>, std::string> {
        return Stage(value.worker_of());
      },
      [this](std::unique_ptr<const Settings> &next,
             bess::dataplane::Retirer &retirer) {
        retirer.Retire(worker_of_.Exchange(std::move(next)));
      },
      bess::dataplane::Resource::Footprint{.retires = 1},
      [this] {
        upf::pb::UpfOwnerDispatchSettings value;
        const Settings *current = worker_of_.Read();
        if (current != nullptr) {
          for (uint32_t worker : current->worker_of) {
            value.add_worker_of(worker);
          }
        }
        return value;
      },
      [this] { return HasRunningWorker(); });
  if (!registered) {
    return CommandFailure(EEXIST, "%s", registered.error().c_str());
  }
  return CommandSuccess();
}

void UpfOwnerDispatch::DeInit() {
  settings_.Release();
  worker_of_.ResetQuiesced();
}

void UpfOwnerDispatch::ProcessBatch(Context *ctx, bess::PacketBatch *batch) {
  const auto owner_offset = attr_offset(owner_attr_);
  const size_t count = batch->cnt();
  gate_idx_t ogates[bess::PacketBatch::kMaxBurst];
  const Settings *settings = worker_of_.Read();
  if (!settings || !bess::metadata::IsValidOffset(owner_offset)) {
    for (size_t i = 0; i < count; i++) {
      ogates[i] = DROP_GATE;
    }
    EmitBatch(ctx, batch, ogates);
    return;
  }

  const uint32_t wid = ctx->wid.value();
  for (size_t i = 0; i < count; i++) {
    bess::PacketRef pkt = batch->packet(i);
    const uint32_t owner = get_attr_with_offset<be32_t>(owner_offset, pkt).value();
    gate_idx_t gate = DROP_GATE;
    if (owner < settings->worker_of.size()) {
      const uint32_t target = settings->worker_of[owner];
      if (target == wid) {
        gate = 0;
      } else if (HandoffGate(target) < MAX_GATES) {
        gate = HandoffGate(target);
      }
    }
    ogates[i] = gate;
  }
  EmitBatch(ctx, batch, ogates);
}

ADD_MODULE(UpfOwnerDispatch, "owner_dispatch",
           "sends a packet to its owner worker, locally or through that worker's Queue")
