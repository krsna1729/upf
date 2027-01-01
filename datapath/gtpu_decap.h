// SPDX-License-Identifier: BSD-3-Clause

#ifndef UPF_DATAPATH_GTPU_DECAP_H_
#define UPF_DATAPATH_GTPU_DECAP_H_

#include <array>
#include <cstddef>
#include "flow/shared_exact_index.h"
#include "fteid_resource.h"
#include <memory>

#include "dataplane/resource.h"
#include "framework/memory_scope.h"
#include "framework/resource_bindings.h"
#include "module.h"
#include "upf_datapath.pb.h"
#include "ipv6_frag.h"

// Strips outer Ethernet/IP/UDP/GTP-U headers after endpoint-scoped admission.
// The selected local endpoint and TEID are written to metadata; no payload is
// copied. An End Marker on an admitted F-TEID is relayed out gate 3 through
// the tunnels its entry names, one new frame each. What is not GTP-U leaves gate
// 4, for BESS's HostPunt (docs/linux-handoff.md); unconnected, it is dropped.
class GtpuDecap final : public Module {
 public:
  static const gate_idx_t kNumOGates = 5;

  static const ResourceTables resource_tables;


  GtpuDecap() : Module() { max_allowed_workers_ = Worker::kMaxWorkers; }

  CommandResponse Init(const upf::pb::GtpuDecapArg &arg);
  void DeInit() override;
  int OnEvent(bess::Event event) override;

  void ProcessBatch(Context *ctx, bess::PacketBatch *batch) override;

  std::string GetDesc() const override;

 private:
  uint16_t port_ = 0;
  int context_attr_ = -1;
  int qfi_attr_ = -1;
  int endpoint_attr_ = -1;
  int domain_attr_ = -1;  // transport_route_domain, written on the relays
  // Admitted as "records" (D-198): each DirectionRecord chunk and mirror node.
  bess::framework::Sized<upf::datapath::FteidResource> resource_;
  // Admitted as "fteids" (D-198).
  bess::framework::Sized<bess::flow::SharedExactIndex> fteid_table_;
  size_t max_fteids_ = 0;
  bess::framework::ResourceBinding binding_;
  // One table per worker that runs this module; fragments of one datagram
  // are assumed to reach the same worker (NIC RSS hashes IPv6 fragments by
  // their addresses and flow label).
  std::array<upf::datapath::Ipv6Reassembler, Worker::kMaxWorkers> reassembly_;
};

#endif  // UPF_DATAPATH_GTPU_DECAP_H_
