// SPDX-License-Identifier: BSD-3-Clause
#ifndef UPF_DATAPATH_APPLIANCE_ROUTING_H_
#define UPF_DATAPATH_APPLIANCE_ROUTING_H_

#include <cstdint>

#include "route/forward.h"

namespace upf::appliance {

// Which router configuration shape InitSlow must refuse before creating a
// Router. Pure so the unit test covers the same checks the module runs.
enum class RouterConfigProblem : uint8_t {
  kNone,
  kTransportByDestination,
  kInnerRoutesWithoutDestination,
  kDestinationWithoutFamily,
};

inline RouterConfigProblem RouterConfigProblemFor(bool transport,
                                                  bool route_by_destination,
                                                  uint32_t max_ipv4_routes,
                                                  uint32_t max_ipv6_routes,
                                                  uint32_t max_groups,
                                                  uint32_t max_domains) {
  if (transport && route_by_destination) {
    return RouterConfigProblem::kTransportByDestination;
  }
  const bool destination = transport || route_by_destination;
  if (!destination &&
      (max_ipv4_routes || max_ipv6_routes || max_groups || max_domains != 1)) {
    return RouterConfigProblem::kInnerRoutesWithoutDestination;
  }
  if (!transport && route_by_destination && !max_ipv4_routes &&
      !max_ipv6_routes) {
    return RouterConfigProblem::kDestinationWithoutFamily;
  }
  return RouterConfigProblem::kNone;
}

// One outcome per dropped frame from the destination-mode inner Router.
enum class RouteFailure : uint8_t {
  kNone,
  kUnresolved,
  kLocalHop,
  kTtlExpired,
  kBadEgress,
  kNoNextHop,
  kRouterMalformed,
};

inline RouteFailure RouteFailureFor(bess::route::ForwardVerdict verdict) {
  switch (verdict) {
    case bess::route::ForwardVerdict::kForward:
      return RouteFailure::kNone;
    case bess::route::ForwardVerdict::kUnresolved:
      return RouteFailure::kUnresolved;
    case bess::route::ForwardVerdict::kLocalDelivery:
      return RouteFailure::kLocalHop;
    case bess::route::ForwardVerdict::kTtlExpired:
      return RouteFailure::kTtlExpired;
    case bess::route::ForwardVerdict::kNoEgress:
      return RouteFailure::kBadEgress;
    case bess::route::ForwardVerdict::kNoRoute:
    case bess::route::ForwardVerdict::kFamilyDisabled:
    case bess::route::ForwardVerdict::kLinkScope:
      return RouteFailure::kNoNextHop;
    case bess::route::ForwardVerdict::kNotIp:
    case bess::route::ForwardVerdict::kMalformed:
    case bess::route::ForwardVerdict::kNonInitialFragment:
      return RouteFailure::kRouterMalformed;
  }
  return RouteFailure::kRouterMalformed;
}

}  // namespace upf::appliance

#endif  // UPF_DATAPATH_APPLIANCE_ROUTING_H_
