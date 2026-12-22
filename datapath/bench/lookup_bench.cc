// SPDX-License-Identifier: BSD-3-Clause
//
// F-TEID admission lookup-only benchmark. It drives the same
// bess::flow::SharedExactIndex and 25-byte F-TEID key that
// FteidResource::LookupBatch uses in the packet path, without packets, meters
// or routing. Run under perf stat (or perf record) to attribute cache and TLB
// misses to the lookup itself instead of a whole packet path:
//
//   taskset -c 11 build/run/lookup_bench --keys 1000000 --batch 1 --lookups 4000000
//   perf stat -e cycles,instructions,LLC-load-misses,dTLB-load-misses --
//     taskset -c 11 build/run/lookup_bench --keys 1000000 --batch 32 --lookups 4000000
//
// --batch 1 exposes the dependency chain of one lookup; --batch 32 is the
// batch size UpfAppliance uses for a packet burst.

#include <algorithm>
#include <array>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>

#include "flow/shared_exact_index.h"
#include "rcu/rcu_domain.h"
#include "utils/dpdk_memory.h"

namespace {
constexpr size_t kKeyBytes = 25;  // sizeof(upf::datapath::FteidId)
constexpr size_t kStream = size_t{1} << 20;
using Key = std::array<std::byte, kKeyBytes>;

uint64_t SplitMix64(uint64_t &state) {
  state += 0x9e3779b97f4a7c15ULL;
  uint64_t z = state;
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  return z ^ (z >> 31);
}

volatile std::sig_atomic_t g_start = 0;
void OnStart(int) { g_start = 1; }

Key MakeKey(uint64_t id) {
  Key key{};
  uint64_t state = id ^ 0x5a17c0de12345678ULL;
  for (size_t i = 0; i < kKeyBytes; i += 8) {
    uint64_t word = SplitMix64(state);
    const size_t n = std::min<size_t>(8, kKeyBytes - i);
    std::memcpy(key.data() + i, &word, n);
  }
  return key;
}

[[noreturn]] void Usage() {
  std::fprintf(stderr,
               "usage: lookup_bench [--keys N] [--batch B] [--lookups L] "
               "[--seed S] [--wait]\n");
  std::exit(2);
}
}  // namespace

int main(int argc, char **argv) {
  size_t keys = 1000000, lookups = 4000000, batch = 32;
  uint64_t seed = 0x1234abcd9876ULL;
  bool wait = false;
  for (int i = 1; i < argc; i++) {
    auto take = [&](const char *name) -> const char * {
      if (std::strcmp(argv[i], name) != 0 || i + 1 >= argc) return nullptr;
      return argv[++i];
    };
    if (const char *v = take("--keys")) keys = std::strtoull(v, nullptr, 10);
    else if (const char *v = take("--batch")) batch = std::strtoull(v, nullptr, 10);
    else if (const char *v = take("--lookups")) lookups = std::strtoull(v, nullptr, 10);
    else if (const char *v = take("--seed")) seed = std::strtoull(v, nullptr, 10);
    else if (std::strcmp(argv[i], "--wait") == 0) wait = true;
    else Usage();
  }
  if (keys == 0 || lookups == 0 || batch == 0 || batch > 64 || lookups % batch != 0) {
    Usage();
  }

  // The first SharedExactIndex initializes EAL without hugepages on this
  // process, as the unit tests do.
  bess::rcu::RcuDomain domain(8);
  auto index = bess::flow::SharedExactIndex::Create(
      kKeyBytes, keys, domain, bess::utils::MemoryNode());
  if (!index) {
    std::fprintf(stderr, "lookup_bench: SharedExactIndex::Create failed for %zu keys\n", keys);
    return 1;
  }
  for (size_t i = 0; i < keys; i++) {
    const Key key = MakeKey(static_cast<uint64_t>(i));
    if (index->InsertIfAbsent(reinterpret_cast<const std::byte *>(&key), i) !=
        bess::flow::SharedExactIndex::InsertStatus::kInserted) {
      std::fprintf(stderr, "lookup_bench: insert %zu failed\n", i);
      return 1;
    }
  }

  std::vector<Key> stream(kStream);
  uint64_t rng = seed;
  for (auto &key : stream) {
    key = MakeKey(SplitMix64(rng) % keys);
  }

  std::array<uint64_t, 64> values{};
  uint64_t hits_total = 0, checksum = 0;
  size_t pos = 0;
  if (wait) {
    std::signal(SIGUSR1, OnStart);
    std::printf("ready pid=%zu\n", static_cast<size_t>(getpid()));
    std::fflush(stdout);
    while (!g_start) pause();
  }
  const auto t0 = std::chrono::steady_clock::now();
  for (size_t done = 0; done < lookups; done += batch) {
    if (pos + batch > stream.size()) pos = 0;
    const uint64_t hits = index->LookupBatch(
        reinterpret_cast<const std::byte *>(stream.data() + pos), sizeof(Key),
        values.data(), batch);
    hits_total += static_cast<uint64_t>(__builtin_popcountll(hits));
    for (uint64_t m = hits; m != 0; m &= m - 1) {
      checksum += values[static_cast<size_t>(__builtin_ctzll(m))];
    }
    pos += batch;
  }
  const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                      std::chrono::steady_clock::now() - t0)
                      .count();
  if (hits_total != lookups) {
    std::fprintf(stderr, "lookup_bench: %llu/%zu lookups hit\n",
                 static_cast<unsigned long long>(hits_total), lookups);
    return 1;
  }
  std::printf("lookup: keys=%zu stream=%zu batch=%zu lookups=%zu hits=%llu "
              "ns_per_lookup=%.2f checksum=%llu\n",
              keys, kStream, batch, lookups,
              static_cast<unsigned long long>(hits_total),
              static_cast<double>(ns) / static_cast<double>(lookups),
              static_cast<unsigned long long>(checksum));
  return 0;
}
