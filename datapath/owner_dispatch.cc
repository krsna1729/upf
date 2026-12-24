// SPDX-License-Identifier: BSD-3-Clause
#include "owner_dispatch.h"

#include <algorithm>
#include <format>
#include <string>
#include <thread>
#include <utility>

// Before every other BESS header: glog must win over protobuf's absl logging
// in this translation unit (docs/plugin-api.md, "Logging").
#include "utils/logging.h"

#include "dataplane/resource.h"
#include "framework/plugin.h"
#include "gate.h"
#include "utils/endian.h"

using bess::utils::be32_t;

const Commands UpfOwnerDispatch::cmds = {
    {"start_grace", "upf.pb.UpfOwnerDispatchCommandGraceArg",
     MODULE_CMD_FUNC(&UpfOwnerDispatch::CommandStartGrace),
     Command::THREAD_SAFE,
     "upf.pb.UpfOwnerDispatchCommandGraceResponse"},
    {"get_grace", "upf.pb.UpfOwnerDispatchCommandGraceArg",
     MODULE_CMD_FUNC(&UpfOwnerDispatch::CommandGetGrace), Command::THREAD_SAFE,
     "upf.pb.UpfOwnerDispatchCommandGraceResponse"},
    {"debug_pause", "upf.pb.UpfOwnerDispatchCommandDebugPauseArg",
     MODULE_CMD_FUNC(&UpfOwnerDispatch::CommandDebugPause),
     Command::THREAD_SAFE,
     "upf.pb.UpfOwnerDispatchCommandDebugPauseResponse"},
};

const ResourceTables UpfOwnerDispatch::resource_tables = {
    ResourceTable::Singleton<upf::pb::UpfOwnerDispatchSettings>("settings"),
};

std::expected<std::unique_ptr<const UpfOwnerDispatch::Settings>, std::string>
UpfOwnerDispatch::Build(
    const google::protobuf::RepeatedField<uint32_t> &worker_of,
    const google::protobuf::RepeatedField<uint32_t> &held, bool initial) {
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
    if (HandoffGate(worker) >= MAX_GATES ||
        LocalHoldGate(worker) >= MAX_GATES) {
      return std::unexpected(std::format(
          "worker id {} has no output gate below {}", worker, MAX_GATES));
    }
    settings->worker_of.push_back(worker);
  }
  settings->held.assign(settings->worker_of.size(), 0);
  for (uint32_t index : held) {
    if (index >= settings->worker_of.size()) {
      return std::unexpected(std::format(
          "held index {} is not below {}", index, settings->worker_of.size()));
    }
    if (settings->held[index] != 0) {
      return std::unexpected(
          std::format("held index {} appears more than once", index));
    }
    settings->held[index] = 1;
  }
  if (initial) {
    settings->grace.store(0, std::memory_order_relaxed);
  }
  return std::unique_ptr<const Settings>(std::move(settings));
}

bool UpfOwnerDispatch::HasHeld(const Settings &settings) {
  return std::any_of(settings.held.begin(), settings.held.end(),
                     [](uint8_t held) { return held != 0; });
}

std::expected<std::unique_ptr<const UpfOwnerDispatch::Settings>, std::string>
UpfOwnerDispatch::Stage(
    const google::protobuf::RepeatedField<uint32_t> &worker_of,
    const google::protobuf::RepeatedField<uint32_t> &held) {
  if (const Settings *current = worker_of_.Read(); current != nullptr) {
    if (worker_of.size() != static_cast<int>(current->worker_of.size())) {
      return std::unexpected(std::format(
          "worker_of has {} entries; want the current {} entries",
          worker_of.size(), current->worker_of.size()));
    }
    if (HasHeld(*current) && !GraceComplete(*current)) {
      return std::unexpected(
          "the previous move's grace period is still running");
    }
  }
  return Build(worker_of, held);
}

bool UpfOwnerDispatch::GraceComplete(const Settings &settings) {
  const bess::rcu::GracePeriod token =
      settings.grace.load(std::memory_order_acquire);
  return token != kGracePending &&
         worker_of_.domain().IsCompleteLockFree(token);
}

#ifndef NDEBUG
void UpfOwnerDispatch::DebugInit(const Settings &settings) {
  debug_last_worker_ =
      std::make_unique<std::atomic<uint32_t>[]>(settings.worker_of.size());
  for (size_t i = 0; i < settings.worker_of.size(); ++i) {
    debug_last_worker_[i].store(settings.worker_of[i],
                                std::memory_order_relaxed);
  }
}

void UpfOwnerDispatch::DebugRecordMove(const Settings *old,
                                       const Settings &next) {
  if (old == nullptr || debug_last_worker_ == nullptr) {
    return;
  }
  for (size_t i = 0; i < next.held.size() && i < old->worker_of.size(); ++i) {
    if (next.held[i] != 0) {
      debug_last_worker_[i].store(old->worker_of[i],
                                  std::memory_order_release);
    }
  }
}

void UpfOwnerDispatch::DebugCheckWorker(const Settings &settings,
                                        uint32_t owner, uint32_t worker) {
  if (debug_last_worker_ == nullptr ||
      owner >= settings.worker_of.size()) {
    return;
  }
  const uint32_t last =
      debug_last_worker_[owner].load(std::memory_order_acquire);
  if (last == worker) {
    return;
  }
  if (!GraceComplete(settings)) {
    LOG(FATAL) << name() << ": owner " << owner << " reached worker "
               << worker << " after worker " << last
               << " before the move grace period completed";
  }
  debug_last_worker_[owner].store(worker, std::memory_order_release);
}
#endif

CommandResponse UpfOwnerDispatch::Init(const upf::pb::UpfOwnerDispatchArg &arg) {
  const std::string attr = arg.owner_attr().empty() ? "steer_owner" : arg.owner_attr();
  owner_attr_ = AddMetadataAttr(attr, sizeof(be32_t),
                                bess::metadata::Attribute::AccessMode::kRead);
  if (owner_attr_ < 0) {
    return CommandFailure(-owner_attr_, "add_metadata_attr() failed");
  }
  const google::protobuf::RepeatedField<uint32_t> no_held;
  auto initial = Build(arg.worker_of(), no_held, /*initial=*/true);
  if (!initial) {
    return CommandFailure(EINVAL, "%s", initial.error().c_str());
  }
  worker_of_.Initialize(std::move(*initial));
#ifndef NDEBUG
  DebugInit(*worker_of_.Read());
#endif

  auto registered = settings_.Register(
      init_context().resources(), init_context().codecs(), name() + "/settings",
      [this](const upf::pb::UpfOwnerDispatchSettings &value)
          -> std::expected<std::unique_ptr<const Settings>, std::string> {
        return Stage(value.worker_of(), value.held());
      },
      [this](std::unique_ptr<const Settings> &next,
             bess::dataplane::Retirer &retirer) {
        Settings *published = const_cast<Settings *>(next.get());
#ifndef NDEBUG
        DebugRecordMove(worker_of_.Read(), *published);
#endif
        auto old = worker_of_.Exchange(std::move(next));
        retirer.Retire(std::move(old));
        retirer.AfterGracePeriodStarts(
            [published](bess::rcu::GracePeriod token) {
              published->grace.store(token, std::memory_order_release);
            });
      },
      bess::dataplane::Resource::Footprint{.retires = 1, .callbacks = 1},
      [this] {
        upf::pb::UpfOwnerDispatchSettings value;
        const Settings *current = worker_of_.Read();
        if (current != nullptr) {
          for (uint32_t worker : current->worker_of) {
            value.add_worker_of(worker);
          }
          for (uint32_t index = 0; index < current->held.size(); ++index) {
            if (current->held[index] != 0) {
              value.add_held(index);
            }
          }
        }
        return value;
      },
      nullptr);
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
      const bool holding =
          owner < settings->held.size() && settings->held[owner] != 0;
#ifndef NDEBUG
      if (ctx->current_igate == 0 &&
          pause_armed_.load(std::memory_order_acquire) &&
          wid == pause_worker_.load(std::memory_order_relaxed) &&
          owner == pause_owner_.load(std::memory_order_relaxed) &&
          !pause_hit_.exchange(true, std::memory_order_acq_rel)) {
        while (!pause_released_.load(std::memory_order_acquire)) {
          std::this_thread::yield();
        }
        pause_armed_.store(false, std::memory_order_release);
      }
#endif
      if (target != wid) {
        gate = HandoffGate(target);
      } else if (ctx->current_igate == 0) {
        if (holding) {
          gate = LocalHoldGate(target);
        } else {
#ifndef NDEBUG
          DebugCheckWorker(*settings, owner, wid);
#endif
          gate = 0;
        }
      } else if (ctx->current_igate == 1) {
#ifndef NDEBUG
        DebugCheckWorker(*settings, owner, wid);
#endif
        gate = 0;
      }
    }
    ogates[i] = gate;
  }
  EmitBatch(ctx, batch, ogates);
}

CommandResponse UpfOwnerDispatch::CommandStartGrace(
    const upf::pb::UpfOwnerDispatchCommandGraceArg &) {
  quiesce_token_.store(worker_of_.domain().StartGracePeriodLockFree(),
                       std::memory_order_release);
  upf::pb::UpfOwnerDispatchCommandGraceResponse response;
  response.set_complete(false);
  return CommandSuccess(response);
}

CommandResponse UpfOwnerDispatch::CommandGetGrace(
    const upf::pb::UpfOwnerDispatchCommandGraceArg &) {
  upf::pb::UpfOwnerDispatchCommandGraceResponse response;
  const Settings *current = worker_of_.Read();
  bool complete = current == nullptr || GraceComplete(*current);
  if (complete) {
    const bess::rcu::GracePeriod token =
        quiesce_token_.load(std::memory_order_acquire);
    complete = token == 0 || worker_of_.domain().IsCompleteLockFree(token);
  }
  response.set_complete(complete);
  return CommandSuccess(response);
}

CommandResponse UpfOwnerDispatch::CommandDebugPause(
    const upf::pb::UpfOwnerDispatchCommandDebugPauseArg &arg) {
#ifdef NDEBUG
  return CommandFailure(ENOTSUP, "debug_pause needs a build with NDEBUG off");
#else
  upf::pb::UpfOwnerDispatchCommandDebugPauseResponse response;
  if (arg.op() == "arm") {
    if (arg.worker() >= Worker::kMaxWorkers) {
      return CommandFailure(EINVAL, "worker %u is out of range", arg.worker());
    }
    pause_worker_.store(arg.worker(), std::memory_order_relaxed);
    pause_owner_.store(arg.owner_index(), std::memory_order_relaxed);
    pause_hit_.store(false, std::memory_order_relaxed);
    pause_released_.store(false, std::memory_order_release);
    pause_armed_.store(true, std::memory_order_release);
  } else if (arg.op() == "release") {
    pause_released_.store(true, std::memory_order_release);
  } else if (arg.op() != "status") {
    return CommandFailure(EINVAL, "op must be arm, status or release");
  }
  response.set_hit(pause_hit_.load(std::memory_order_acquire));
  response.set_released(pause_released_.load(std::memory_order_acquire));
  return CommandSuccess(response);
#endif
}

ADD_MODULE(UpfOwnerDispatch, "owner_dispatch",
           "sends a packet to its owner worker, locally or through that worker's Queue")
