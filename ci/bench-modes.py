#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""The UPF datapath mode benchmark.

Runs the session-major and masked appliance layouts on identical seeded
streams (ci/bench-ab.sh / datapath/bench/upf_ab.cc), checks that both arms
produce the same bytes and per-rule counters, then compares instruction and
memory behaviour across population, stride, mask and backing dimensions.

The recorded matrix is phases 1, 2, 4 and 5. Phase 3 (100k-session stride
sweep) is optional because it is load-sensitive and slow; pass
--phases 1,2,3,4,5 to include it.

The client and the daemon must be built with -Dbench=true. This script records
host state, one log per cell, results.json and results.md in --out. It does
not change the governor or turbo state unless --set-governor is given; the
performance/no_turbo values are recorded so a run with different settings is
not mistaken for an isolated one.
"""

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent

# Cell definitions mirror the recorded run (see docs/performance.md). Each
# tuple is (name, phase, sessions, max_actions, max_qers, mask_mix, backing,
# rounds, hugepage_mb).
CELLS = [
    ("p1-n1k-2x2", 1, 1000, 2, 2, 0, "normal", 4, 0),
    ("p1-n10k-2x2", 1, 10000, 2, 2, 0, "normal", 4, 0),
    ("p1-n100k-2x2", 1, 100000, 2, 2, 0, "normal", 2, 0),
    ("p2-n10k-4x4", 2, 10000, 4, 4, 0, "normal", 4, 0),
    ("p2-n10k-8x4", 2, 10000, 8, 4, 0, "normal", 4, 0),
    ("p2-n10k-16x4", 2, 10000, 16, 4, 0, "normal", 4, 0),
    ("p2-n10k-16x16", 2, 10000, 16, 16, 0, "normal", 4, 0),
    ("p3-n100k-8x4", 3, 100000, 8, 4, 0, "normal", 2, 0),
    ("p3-n100k-16x16", 3, 100000, 16, 16, 0, "normal", 2, 0),
    ("p4-n10k-mix16-2x2", 4, 10000, 2, 2, 16, "normal", 4, 0),
    ("p5-n10k-16x16-huge", 5, 10000, 16, 16, 0, "hugepages", 4, 512),
]

DEFAULT_PHASES = "1,2,4,5"


def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def parse_args(argv):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", type=Path, required=True, help="directory for logs, metadata and results")
    p.add_argument("--plugin", type=Path, default=ROOT / "datapath/build",
                   help="plugin build directory with -Dbench=true (default: datapath/build)")
    p.add_argument("--bench-ab", type=Path, default=ROOT / "ci/bench-ab.sh",
                   help="A/B driver (default: ci/bench-ab.sh)")
    p.add_argument("--phases", default=DEFAULT_PHASES,
                   help="comma-separated phases, or 'all' (default: %(default)s)")
    p.add_argument("--cells", default="",
                   help="comma-separated cell names to run instead of --phases")
    p.add_argument("--rounds", type=int, default=0,
                   help="override all cells' ABBA round count (0: each cell's recorded count)")
    p.add_argument("--duration", type=float, default=1.0)
    p.add_argument("--warmup", type=float, default=0.5)
    p.add_argument("--verify", type=int, default=200000)
    p.add_argument("--worker-cpu", type=int, default=11)
    p.add_argument("--control-cpu", type=int, default=9)
    p.add_argument("--set-governor", action="store_true",
                   help="set CPU scaling_governor to performance for the run and restore on exit")
    p.add_argument("--keep-going", action="store_true",
                   help="continue after a failed cell (the first failure still exits nonzero)")
    return p.parse_args(argv)


def read_text(path, default=""):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return default


def git_head(repo):
    try:
        return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True,
                                       stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def host_meta(worker_cpu, control_cpu):
    meta = {
        "date": dt.datetime.now(dt.timezone.utc).isoformat(),
        "kernel": read_text("/proc/sys/kernel/osrelease"),
        "loadavg": read_text("/proc/loadavg"),
        "no_turbo": read_text("/sys/devices/system/cpu/intel_pstate/no_turbo"),
        "perf": "",
    }
    try:
        meta["perf"] = subprocess.check_output(["perf", "--version"], text=True).strip()
    except (OSError, subprocess.CalledProcessError):
        pass
    for name, cpu in (("worker", worker_cpu), ("control", control_cpu)):
        base = Path(f"/sys/devices/system/cpu/cpu{cpu}/cpufreq")
        meta[name + "_cpu"] = cpu
        meta[name + "_governor"] = read_text(base / "scaling_governor")
        meta[name + "_cur_freq"] = read_text(base / "scaling_cur_freq")
    return meta


def set_governors(wanted):
    old = {}
    failed = []
    changed = 0
    for policy in Path("/sys/devices/system/cpu").glob("cpufreq/policy*"):
        path = policy / "scaling_governor"
        if not path.exists():
            continue
        before = read_text(path)
        if before:
            old[str(path)] = before
        try:
            path.write_text(wanted)
            changed += 1
        except OSError as e:
            failed.append(f"{path}: {e.strerror}")
    if failed:
        print("bench-modes: --set-governor could not set: " + "; ".join(failed[:4]) +
              (" ..." if len(failed) > 4 else ""), file=sys.stderr)
    return old, changed, failed


def restore_governors(old):
    for path, value in old.items():
        try:
            Path(path).write_text(value)
        except OSError:
            pass


def read_file_bytes(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_log(name, log, cell, meta):
    text = log.read_text(errors="replace")
    args = {k: v for k, v in cell.items()}
    A, Q = args["max_actions"], args["max_qers"]
    out = {
        "name": name,
        "sessions": args["sessions"],
        "max_actions": A,
        "max_qers": Q,
        "mask_mix": args["mask_mix"],
        "backing": args["backing"],
        "rounds": args["rounds"],
        "duration": args["duration"],
        "stride": 256 * A + 128 * Q,
        "log": str(log),
        "meta": str(log.with_suffix(log.suffix + ".meta")),
    }
    mem = {"masked": [], "session": []}
    for m in re.finditer(
            r"^memory appliance\((masked|session)\) after load: pid \d+ VmHWM: (\d+) kB "
            r"VmRSS: (\d+) kB HugetlbPages: (\d+) kB", text, re.M):
        mem[m.group(1)].append((int(m.group(2)), int(m.group(3)), int(m.group(4))))
    for arm in ("masked", "session"):
        if mem[arm]:
            out[f"{arm}_hwm_kb"] = int(statistics.median(x[0] for x in mem[arm]))
            out[f"{arm}_rss_kb"] = int(statistics.median(x[1] for x in mem[arm]))
            out[f"{arm}_hugetlb_kb"] = int(statistics.median(x[2] for x in mem[arm]))
    dirs = {}
    for d in ("ul", "dl"):
        sm = re.search(
            r"^SUMMARY\s+" + d + r"\s+N=\d+\s+burst=\d+\s+miss=\d+:\s+baseline\s+([0-9.]+)\s+ns\s+\[[^]]*\]"
            r"\s+appliance\s+([0-9.]+)\s+ns\s+\[[^]]*\]\s+appliance/baseline\s+([0-9.]+)\s+\[[^]]*\]"
            r"\s+appliance faster in\s+(\d+)/(\d+)", text, re.M)
        if not sm:
            continue
        dd = {
            "masked_ns": float(sm.group(1)),
            "session_ns": float(sm.group(2)),
            "ratio": float(sm.group(3)),
            "faster": f"{sm.group(4)}/{sm.group(5)}",
            "masked_mpps": 1000.0 / float(sm.group(1)),
            "session_mpps": 1000.0 / float(sm.group(2)),
        }
        for cm in re.finditer(
                r"^SUMMARY\s+" + d + r"\s+counter\s+(\S+)\s+per pkt:\s+baseline\s+([0-9.]+)"
                r"\s+appliance\s+([0-9.]+)", text, re.M):
            dd[cm.group(1)] = [float(cm.group(2)), float(cm.group(3))]
        if "cycles" in dd and "instructions" in dd:
            dd["masked_ipc"] = dd["instructions"][0] / dd["cycles"][0]
            dd["session_ipc"] = dd["instructions"][1] / dd["cycles"][1]
        dirs[d] = dd
    out["dirs"] = dirs
    return out


def main(argv=None):
    args = parse_args(argv)
    out = args.out.resolve()
    cells_dir = out / "cells"
    tmp = out / "tmp"
    cells_dir.mkdir(parents=True, exist_ok=True)
    tmp.mkdir(parents=True, exist_ok=True)
    plugin = args.plugin.resolve()
    if not (plugin / "upf_ab").is_file():
        print(f"bench-modes: no {plugin / 'upf_ab'}; configure the plugin with -Dbench=true", file=sys.stderr)
        return 2
    if not args.bench_ab.is_file():
        print(f"bench-modes: no {args.bench_ab}", file=sys.stderr)
        return 2

    if args.cells:
        wanted = set(x.strip() for x in args.cells.split(",") if x.strip())
        selected = [c for c in CELLS if c[0] in wanted]
        missing = wanted - {c[0] for c in selected}
        if missing:
            print(f"bench-modes: unknown cell(s): {', '.join(sorted(missing))}", file=sys.stderr)
            return 2
    else:
        phases = {p.strip() for p in args.phases.split(",") if p.strip()}
        if "all" in phases:
            selected = CELLS
        else:
            selected = [c for c in CELLS if str(c[1]) in phases]
        if not selected:
            print(f"bench-modes: no cells selected by --phases {args.phases}", file=sys.stderr)
            return 2

    host = host_meta(args.worker_cpu, args.control_cpu)
    meta = {
        "started": dt.datetime.now(dt.timezone.utc).isoformat(),
        "upf_head": git_head(ROOT),
        "plugin": str(plugin),
        "plugin_so_sha256": read_file_bytes(plugin / "libupf_datapath.so") if (plugin / "libupf_datapath.so").is_file() else "",
        "upf_ab_sha256": read_file_bytes(plugin / "upf_ab"),
        "host": host,
        "args": {
            "phases": args.phases,
            "cells": [c[0] for c in selected],
            "duration": args.duration,
            "warmup": args.warmup,
            "verify": args.verify,
            "worker_cpu": args.worker_cpu,
            "control_cpu": args.control_cpu,
            "set_governor": args.set_governor,
        },
    }
    save(out / "meta.json", meta)

    old_governors = {}
    if args.set_governor:
        old_governors, changed, failures = set_governors("performance")
        meta["host"]["governor_set"] = (
            "performance" if changed and not failures else
            f"partial ({changed} policies)" if changed else "failed")
        save(out / "meta.json", meta)
    results = {}
    failed = []
    t0 = time.monotonic()
    try:
        for name, phase, sessions, max_actions, max_qers, mask_mix, backing, rounds, hugepage_mb in selected:
            rounds = args.rounds or rounds
            cell = {
                "sessions": sessions,
                "max_actions": max_actions,
                "max_qers": max_qers,
                "mask_mix": mask_mix,
                "backing": backing,
                "rounds": rounds,
                "duration": args.duration,
            }
            log = cells_dir / f"{name}.log"
            cmd = [
                sys.executable if args.bench_ab.suffix == ".py" else "bash",
                str(args.bench_ab), str(log),
                "--baseline-plugin", str(plugin),
                "--baseline-layout", "masked",
                "--layout", "session",
                "--worker-cpu", str(args.worker_cpu),
                "--control-cpu", str(args.control_cpu),
                "--burst", "32",
                "--verify", str(args.verify),
                "--warmup", str(args.warmup),
                "--dirs", "ul,dl",
                "--sessions", str(sessions),
                "--rounds", str(rounds),
                "--duration", str(args.duration),
                "--counters",
                "--mem-backing", backing,
                "--max-actions", str(max_actions),
                "--max-qers", str(max_qers),
            ]
            if mask_mix:
                cmd += ["--mask-mix", str(mask_mix)]
            if hugepage_mb:
                cmd += ["--mem-hugepage-mb", str(hugepage_mb)]
            env = os.environ.copy()
            env["PLUG"] = str(plugin)
            env["TMPDIR"] = str(tmp)
            env.setdefault("GLOG_log_dir", str(tmp))
            cell_meta = {
                "name": name,
                "phase": phase,
                "cmd": cmd,
                "started": dt.datetime.now(dt.timezone.utc).isoformat(),
                "host": host_meta(args.worker_cpu, args.control_cpu),
            }
            save(log.with_suffix(log.suffix + ".meta"), cell_meta)
            print(f"=== {name}: {sessions} sessions, {max_actions}/{max_qers}, "
                  f"mask_mix={mask_mix}, backing={backing}, {rounds} rounds x {args.duration}s",
                  flush=True)
            rc = 0
            try:
                rc = subprocess.run(cmd, env=env, text=True).returncode
            except OSError as e:
                print(f"bench-modes: {name}: {e}", file=sys.stderr)
                rc = 1
            cell_meta["returncode"] = rc
            cell_meta["ended"] = dt.datetime.now(dt.timezone.utc).isoformat()
            save(log.with_suffix(log.suffix + ".meta"), cell_meta)
            if rc != 0:
                failed.append((name, rc))
                print(f"bench-modes: {name}: rc={rc}; log {log}", file=sys.stderr)
                if not args.keep_going:
                    break
                continue
            r = parse_log(name, log, cell, cell_meta)
            results[name] = r
            for d in ("ul", "dl"):
                if d in r["dirs"]:
                    x = r["dirs"][d]
                    print(f"  {d}: masked {x['masked_ns']:.2f} ns ({x['masked_mpps']:.3f} Mpps)  "
                          f"session {x['session_ns']:.2f} ns ({x['session_mpps']:.3f} Mpps)  "
                          f"ratio {x['ratio']:.3f}")
    finally:
        if old_governors:
            restore_governors(old_governors)
    meta["ended"] = dt.datetime.now(dt.timezone.utc).isoformat()
    meta["elapsed_s"] = round(time.monotonic() - t0, 1)
    meta["failed"] = failed
    save(out / "meta.json", meta)
    save(out / "results.json", results)

    lines = ["# Mode benchmark results", "",
             f"UPF `{meta['upf_head'][:12]}` plugin `{plugin}`; host {host.get('kernel')}, "
             f"no_turbo={host.get('no_turbo')}, governors "
             f"worker={host.get('worker_governor')} control={host.get('control_governor')}.", ""]
    if results:
        lines += [
            "| Cell | Sessions | Stride B | Mask mix | Backing | UL masked ns / session ns | DL masked ns / session ns | Ratio UL / DL |",
            "|---|---:|---:|---:|---|---:|---:|---:|",
        ]
        for name, r in results.items():
            ul, dl = r["dirs"].get("ul", {}), r["dirs"].get("dl", {})
            ratio = "/".join(f"{r['dirs'][d]['ratio']:.3f}" for d in ("ul", "dl") if d in r["dirs"])
            lines.append(
                f"| {name} | {r['sessions']} | {r['stride']} | {r['mask_mix']} | {r['backing']} | "
                f"{ul.get('masked_ns', 0):.2f} / {ul.get('session_ns', 0):.2f} | "
                f"{dl.get('masked_ns', 0):.2f} / {dl.get('session_ns', 0):.2f} | {ratio} |")
    if failed:
        lines += ["", "Failed cells: " + ", ".join(f"{n} (rc={rc})" for n, rc in failed)]
    (out / "results.md").write_text("\n".join(lines) + "\n")
    print(f"bench-modes: wrote {out / 'results.json'} and {out / 'results.md'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
