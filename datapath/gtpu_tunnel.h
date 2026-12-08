// SPDX-License-Identifier: BSD-3-Clause

#ifndef UPF_DATAPATH_GTPU_TUNNEL_H_
#define UPF_DATAPATH_GTPU_TUNNEL_H_

#include <algorithm>
#include <cstring>
#include <expected>
#include <string>

#include "pdu_session_qfi.h"
#include "route/route_domain.h"
#include "upf_datapath.pb.h"

namespace upf::datapath {

struct Tunnel {
  uint32_t teid = 0;
  uint8_t family = 0;
  uint8_t local[16]{}, peer[16]{};
  uint32_t transport_route_domain = 0;
  uint8_t qfi = 0;
  uint16_t marking = 0;
  bool has_qfi = false;
  PduSessionType pdu_type = PduSessionType::kDownlink;
};

inline std::expected<Tunnel, std::string> DecodeTunnel(const upf::pb::TunnelEntry &value) {
  if (value.teid() == 0) return std::unexpected("the 'teid' field is required");
  const size_t length = value.local_address().size();
  if ((length != 4 && length != 16) || value.peer_address().size() != length)
    return std::unexpected("local_address and peer_address must both be 4 or 16 bytes");
  if (value.qfi() > 63) return std::unexpected("invalid 'qfi' field");
  if (!value.qfi_present() && value.qfi() != 0)
    return std::unexpected("qfi must be zero when qfi_present is false");
  if (value.marking() > 0xffff) return std::unexpected("invalid 'marking' field");
  if (value.transport_route_domain() >= bess::route::kMaxRouteDomains)
    return std::unexpected("invalid 'transport_route_domain' field");
  Tunnel tunnel{};
  tunnel.teid = value.teid();
  tunnel.family = length == 4 ? 4 : 6;
  const size_t offset = length == 4 ? 12 : 0;
  std::memcpy(tunnel.local + offset, value.local_address().data(), length);
  std::memcpy(tunnel.peer + offset, value.peer_address().data(), length);
  const auto zero = [](const uint8_t *a) { return std::all_of(a, a + 16, [](uint8_t b) { return b == 0; }); };
  if (zero(tunnel.local) || zero(tunnel.peer))
    return std::unexpected("tunnel addresses must not be unspecified");
  tunnel.transport_route_domain = value.transport_route_domain();
  tunnel.qfi = static_cast<uint8_t>(value.qfi());
  tunnel.has_qfi = value.qfi_present();
  tunnel.pdu_type = value.pdu_session_uplink() ? PduSessionType::kUplink : PduSessionType::kDownlink;
  tunnel.marking = static_cast<uint16_t>(value.marking());
  return tunnel;
}

inline upf::pb::TunnelEntry EncodeTunnel(const Tunnel &tunnel) {
  upf::pb::TunnelEntry value;
  value.set_teid(tunnel.teid);
  const size_t offset = tunnel.family == 4 ? 12 : 0, length = tunnel.family == 4 ? 4 : 16;
  value.set_local_address(reinterpret_cast<const char *>(tunnel.local + offset), length);
  value.set_peer_address(reinterpret_cast<const char *>(tunnel.peer + offset), length);
  value.set_qfi(tunnel.qfi);
  value.set_qfi_present(tunnel.has_qfi);
  value.set_pdu_session_uplink(tunnel.pdu_type == PduSessionType::kUplink);
  value.set_marking(tunnel.marking);
  value.set_transport_route_domain(tunnel.transport_route_domain);
  return value;
}

}  // namespace upf::datapath

#endif  // UPF_DATAPATH_GTPU_TUNNEL_H_
