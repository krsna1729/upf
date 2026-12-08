// SPDX-License-Identifier: BSD-3-Clause

#ifndef UPF_DATAPATH_REPORT_WAKEUP_H_
#define UPF_DATAPATH_REPORT_WAKEUP_H_

#include <atomic>

#include "stats/event_hub.h"

namespace upf::datapath {

// Wakeups carry hints, not report state. The consumer reconciles the stamps
// and responder rings, so replayed wakeups need no separate dedupe ledger.
class ReportWakeup {
 public:
  void Init(bess::stats::EventHub &hub, const std::string &source, bool downlink) {
    hub_ = &hub;
    source_ = hub.NamedSource(source);
    type_ = downlink ? hub.RegisterType("upf.buffer_arrival", {"action_id"})
                     : hub.RegisterType("upf.gtpu_report_ready", {});
  }

  void Post(bess::dataplane::WorkerId worker, uint32_t action = 0) const noexcept {
    if (hub_) hub_->Post(worker, {.type = type_, .source = source_, .values = {action}});
  }

  // Publish at most one responder wakeup until the consumer begins a drain.
  // Recording precedes this exchange, so a burst that coalesces with an
  // earlier wakeup is visible to the drain that re-arms it.
  void PostControl(bess::dataplane::WorkerId worker) noexcept {
    if (!pending_.exchange(true, std::memory_order_acq_rel)) Post(worker);
  }

  void RearmControl() noexcept {
    pending_.exchange(false, std::memory_order_acq_rel);
  }

 private:
  bess::stats::EventHub *hub_ = nullptr;
  uint32_t type_ = 0;
  uint32_t source_ = 0;
  std::atomic<bool> pending_{false};
};

}  // namespace upf::datapath

#endif  // UPF_DATAPATH_REPORT_WAKEUP_H_
