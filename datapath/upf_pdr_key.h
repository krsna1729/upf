// SPDX-License-Identifier: BSD-3-Clause
#ifndef UPF_DATAPATH_UPF_PDR_KEY_H_
#define UPF_DATAPATH_UPF_PDR_KEY_H_

#include <cstddef>
#include <cstdint>
#include <span>

namespace upf::appliance {
struct PdrL3 {
  uint16_t offset = 0;
  bool ipv6 = false;
};

// Two 16-byte addresses, two 2-byte ports, and the 8-byte flow discriminator.
// A downlink key also carries the 4-byte route domain.
inline constexpr size_t kPdrFlowOffset = 36;
inline constexpr size_t kPdrUlBytes = 44;
inline constexpr size_t kPdrDlBytes = 48;
inline constexpr size_t kPdrFieldWidths[] = {8, 8, 8, 8, 2, 2, 8, 4};
inline std::span<const size_t> PdrFieldWidths(bool dl) noexcept {
  return std::span(kPdrFieldWidths, dl ? 8u : 7u);
}
}  // namespace upf::appliance
#endif
