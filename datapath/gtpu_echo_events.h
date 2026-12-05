// SPDX-License-Identifier: BSD-3-Clause

#ifndef UPF_DATAPATH_GTPU_ECHO_EVENTS_H_
#define UPF_DATAPATH_GTPU_ECHO_EVENTS_H_

#include <cerrno>

#include "commands.h"
#include "end_marker_log.h"
#include "upf_datapath.pb.h"

namespace upf::datapath {

inline CommandResponse DrainEchoResponseEvents(EchoResponseLog *log) {
  if (log == nullptr) return CommandFailure(ENOTSUP, "Echo Response tracking is disabled");
  upf::pb::GtpuResponderCommandDrainEchoResponsesResponse response;
  for (const auto &event : log->Drain()) {
    auto *entry = response.add_responses();
    const size_t length = event.family == 4 ? 4 : 16;
    entry->set_endpoint_id(event.endpoint_id);
    entry->set_local_address(event.local.data(), length);
    entry->set_remote_address(event.remote.data(), length);
    entry->set_sequence(event.sequence);
    entry->set_received_ns(event.received_ns);
  }
  response.set_dropped(log->Dropped());
  return CommandSuccess(response);
}

}  // namespace upf::datapath

#endif  // UPF_DATAPATH_GTPU_ECHO_EVENTS_H_
