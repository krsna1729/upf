// SPDX-License-Identifier: BSD-3-Clause
//
// F-TEID admission lookup-only benchmark. It drives the same
// bess::flow::SharedExactIndex::LookupBatch that UpfAppliance calls
// (upf_appliance_path.cc) with 25-byte upf::datapath::FteidId keys, without
// packets, meters or routing. Build with -Dbench=true:
//
//   meson setup build/run/lookup-build datapath -Dbench=true -Dbuildtype=release
//   ninja -C build/run/lookup-build lookup_bench
//
// Run one lookup per call, a full 32-packet burst (kMaxBurst), or --chain
// (each key is generated from the previous lookup's returned value), then
// attach perf:
//
//   mkfifo ctl ack
//   build/run/lookup-build/lookup_bench --keys 1000000 --batch 32 --lookups 4000000 --wait --perf-ctl ctl --perf-ack ack &
//   # Read its ready pid=<pid> line, then:
//   sudo -n perf stat -p <pid> --delay=-1 --control=fifo:ctl,ack -e ... -o stat &
//   kill -USR1 <pid>
//
// With --perf-ctl PATH --perf-ack PATH the benchmark writes "enable", waits
// for the perf stat "ack", runs the lookup loop, then writes "disable" and
// waits for its ack. This makes the counted interval exactly the lookup
// loop. Without perf control the wait still excludes setup, insertion and
// stream generation; the counters include the lookup loop and process
// teardown. SharedExactIndex's lazy test EAL uses normal pages by default.

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <numeric>
#include <signal.h>
#include <unistd.h>
#include <vector>

#include "fteid_resource.h"
#include "flow/shared_exact_index.h"
#include "rcu/rcu_domain.h"
#include "utils/dpdk_memory.h"

namespace {
using Key = upf::datapath::FteidId;
constexpr size_t kKeyBytes = sizeof(Key);
static_assert(kKeyBytes == 25);
constexpr size_t kStream = size_t{1} << 20;

uint64_t SplitMix64(uint64_t &state) {
  state += 0x9e3779b97f4a7c15ULL;
  uint64_t z = state;
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  return z ^ (z >> 31);
}

Key MakeKey(uint64_t id) {
  Key key{};
  uint64_t state = id ^ 0x5a17c0de12345678ULL;
  for (size_t i = 0; i < kKeyBytes; i += 8) {
    const uint64_t word = SplitMix64(state);
    const size_t n = std::min<size_t>(8, kKeyBytes - i);
    std::memcpy(key.data() + i, &word, n);
  }
  return key;
}

bool ParseU64(const char *s, uint64_t &out) {
  if (s == nullptr || *s == '\0' || *s == '-') return false;
  errno = 0;
  char *end = nullptr;
  const unsigned long long value = std::strtoull(s, &end, 10);
  if (errno != 0 || end == s || *end != '\0') return false;
  out = value;
  return true;
}

bool PerfCommand(int out, int in, const char *command) {
  const size_t len = std::strlen(command);
  const bool wrote = write(out, command, len) == static_cast<ssize_t>(len) &&
                     write(out, "\n", 1) == 1;
  if (!wrote) {
    std::fprintf(stderr, "lookup_bench: writing %s to perf control failed\n", command);
    return false;
  }
  char line[32];
  size_t n = 0;
  while (n + 1 < sizeof(line)) {
    char c = 0;
    const ssize_t r = read(in, &c, 1);
    if (r <= 0) break;
    if (c == '\0') continue;
    line[n++] = c;
    if (c == '\n') break;
  }
  line[n] = '\0';
  if (n < 3 || std::strncmp(line, "ack", 3) != 0) {
    std::fprintf(stderr, "lookup_bench: perf %s ack failed: %s\n", command, line);
    return false;
  }
  return true;
}

[[noreturn]] void Usage() {
  std::fprintf(stderr,
               "usage: lookup_bench [--keys N] [--batch B] [--lookups L] "
               "[--seed S] [--wait] [--perf-ctl PATH --perf-ack PATH] "
               "[--chain (requires --batch 1)]\n");
  std::exit(2);
}
}  // namespace

int main(int argc, char **argv) {
  size_t keys = 1000000, lookups = 4000000, batch = 32;
  uint64_t seed = 0x1234abcd9876ULL;
  bool wait = false;
  bool chain = false;
  const char *perf_ctl = nullptr;
  const char *perf_ack = nullptr;
  for (int i = 1; i < argc; i++) {
    auto take = [&](const char *name) -> const char * {
      if (std::strcmp(argv[i], name) != 0 || i + 1 >= argc) return nullptr;
      return argv[++i];
    };
    if (const char *v = take("--keys")) {
      uint64_t parsed;
      if (!ParseU64(v, parsed) || parsed == 0) Usage();
      keys = static_cast<size_t>(parsed);
    } else if (const char *v = take("--batch")) {
      uint64_t parsed;
      if (!ParseU64(v, parsed)) Usage();
      batch = static_cast<size_t>(parsed);
    } else if (const char *v = take("--lookups")) {
      uint64_t parsed;
      if (!ParseU64(v, parsed) || parsed == 0) Usage();
      lookups = static_cast<size_t>(parsed);
    } else if (const char *v = take("--seed")) {
      if (!ParseU64(v, seed)) Usage();
    } else if (const char *v = take("--perf-ctl")) {
      perf_ctl = v;
    } else if (const char *v = take("--perf-ack")) {
      perf_ack = v;
    } else if (std::strcmp(argv[i], "--wait") == 0) {
      wait = true;
    } else if (std::strcmp(argv[i], "--chain") == 0) {
      chain = true;
    } else {
      Usage();
    }
  }
  if (keys == 0 || lookups == 0 || batch == 0 || batch > 64 || lookups % batch != 0 ||
      (chain && batch != 1) || (perf_ctl == nullptr) != (perf_ack == nullptr) ||
      (perf_ctl && !wait)) {
    Usage();
  }

  sigset_t wait_set;
  if (wait) {
    sigemptyset(&wait_set);
    sigaddset(&wait_set, SIGUSR1);
    // Block before EAL and its threads start, so the signal is never lost
    // between the check and the wait.
    if (sigprocmask(SIG_BLOCK, &wait_set, nullptr) != 0) {
      std::perror("sigprocmask");
      return 1;
    }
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
  uint64_t rng = seed;
  std::vector<uint64_t> next;
  if (chain) {
    next.resize(keys);
    std::iota(next.begin(), next.end(), uint64_t{0});
    for (size_t i = keys; i > 1; --i) {
      const size_t j = SplitMix64(rng) % (i - 1);
      std::swap(next[i - 1], next[j]);
    }
    size_t cycle = 1;
    uint64_t cur = next[0];
    while (cur != 0) {
      cur = next[cur];
      ++cycle;
    }
    if (cycle != keys) {
      std::fprintf(stderr, "lookup_bench: chain cycle is %zu, expected %zu\n",
                   cycle, keys);
      return 1;
    }
  }
  for (size_t i = 0; i < keys; i++) {
    const Key key = MakeKey(static_cast<uint64_t>(i));
    const uint64_t value = chain ? next[i] : i;
    if (index->InsertIfAbsent(reinterpret_cast<const std::byte *>(key.data()), value) !=
        bess::flow::SharedExactIndex::InsertStatus::kInserted) {
      std::fprintf(stderr, "lookup_bench: insert %zu failed\n", i);
      return 1;
    }
  }

  std::vector<Key> stream;
  std::vector<uint64_t> stream_ids;
  if (!chain) {
    stream.resize(kStream);
    stream_ids.resize(kStream);
    for (size_t i = 0; i < kStream; i++) {
      const uint64_t id = SplitMix64(rng) % keys;
      stream[i] = MakeKey(id);
      stream_ids[i] = id;
    }
  }

  uint64_t expected = 0;
  if (chain) {
    uint64_t current = 0;
    for (size_t done = 0; done < lookups; ++done) {
      current = next[current];
      expected += current;
    }
  } else {
    size_t expected_pos = 0;
    for (size_t done = 0; done < lookups; done += batch) {
      if (expected_pos + batch > stream_ids.size()) expected_pos = 0;
      for (size_t j = 0; j < batch; j++) expected += stream_ids[expected_pos + j];
      expected_pos += batch;
    }
  }

  std::array<uint64_t, 64> values{};
  uint64_t hits_total = 0, checksum = 0;
  size_t pos = 0;
  if (wait) {
    std::printf("ready pid=%zu\n", static_cast<size_t>(getpid()));
    std::fflush(stdout);
    int sig = 0;
    do {
      if (sigwait(&wait_set, &sig) != 0) {
        std::fprintf(stderr, "lookup_bench: sigwait failed\n");
        return 1;
      }
    } while (sig != SIGUSR1);
  }
  int perf_out = -1, perf_in = -1;
  if (perf_ctl) {
    // Keep one control/ack pair open across both commands.
    perf_out = open(perf_ctl, O_WRONLY);
    if (perf_out < 0) {
      std::perror("open perf control");
      return 1;
    }
    perf_in = open(perf_ack, O_RDONLY);
    if (perf_in < 0) {
      std::perror("open perf ack");
      close(perf_out);
      return 1;
    }
    if (!PerfCommand(perf_out, perf_in, "enable")) {
      close(perf_out);
      close(perf_in);
      return 1;
    }
  }
  const auto t0 = std::chrono::steady_clock::now();
  if (chain) {
    uint64_t current = 0;
    for (size_t done = 0; done < lookups; ++done) {
      const Key key = MakeKey(current);
      const uint64_t hits = index->LookupBatch(
          reinterpret_cast<const std::byte *>(key.data()), sizeof(Key),
          values.data(), 1);
      hits_total += hits & 1;
      if (hits & 1) {
        current = values[0];
        checksum += current;
      }
    }
  } else {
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
  }
  const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                      std::chrono::steady_clock::now() - t0)
                      .count();
  if (perf_ctl) {
    const bool disabled = PerfCommand(perf_out, perf_in, "disable");
    close(perf_out);
    close(perf_in);
    if (!disabled) return 1;
  }

  if (hits_total != lookups || checksum != expected) {
    std::fprintf(stderr,
                 "lookup_bench: %llu/%zu hits, checksum %llu expected %llu\n",
                 static_cast<unsigned long long>(hits_total), lookups,
                 static_cast<unsigned long long>(checksum),
                 static_cast<unsigned long long>(expected));
    return 1;
  }
  std::printf("lookup: keys=%zu mode=%s stream=%zu batch=%zu lookups=%zu hits=%llu "
              "ns_per_lookup=%.2f checksum=%llu\n",
              keys, chain ? "chain" : "stream", chain ? 0 : kStream, batch, lookups,
              static_cast<unsigned long long>(hits_total),
              static_cast<double>(ns) / static_cast<double>(lookups),
              static_cast<unsigned long long>(checksum));
  return 0;
}
