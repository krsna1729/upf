#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
#
# Refreshes build/bess, this repository's own copy of the BESS build, from a
# BESS checkout, and makes the copy independent of it:
#
#   ci/vendor-bess.sh [--allow-plain] [<bess checkout>]
#                                              # default: $BESS_SRC or ~/Projects/bess
#
# The layout it produces is the one ci/bess-env.sh reads (README, "The BESS
# build this repo carries"). Both the fast tree and the stage must come from
# an optimized Meson build (buildtype release, debugoptimized or minsize; the
# fast tree's optimization must be 2, 3 or s). A plain build is refused
# by default because the bench lanes default to build/bess/stage and an
# unoptimized stage silently changes their throughput. --allow-plain is only
# for correctness-only CI, which builds BESS plain on purpose.
#
# What it copies, from the checkout's own outputs:
#
#   build/stage-fast/usr/local -> build/bess/stage    installed bess-dev stage
#   deps/dpdk-*/install        -> build/bess/dpdk/install
#   deps/dpdk-*/usertools      -> build/bess/dpdk/usertools
#   build/fast                 -> build/bess/fast     perf tree (bench lanes)
#   sdk/go                     -> build/bess/sdk/go
#
# And what it rewrites, because these places carry the checkout's absolute
# path and would silently keep the copy reading the original:
#
#   - the DPDK paths in every .pc file under stage/ and dpdk/install (bess-dev.pc
#     and DPDK's own; meson puts them in lib/pkgconfig or lib/<triplet>/pkgconfig
#     depending on the host) and in rte_build_config.h (the plugin build and its
#     flags read them);
#   - the PMD driver directory compiled into librte_eal (RTE_EAL_PMD_PATH): bessd
#     has no flag for it, so without this every NIC driver loads from the
#     checkout. The string is patched in place, NUL-padded, which is why the new
#     path must not be longer than the old one (checked);
#   - the DPDK libdir in the installed binaries' RUNPATH: meson's build_rpath is
#     the checkout's deps/dpdk-*/install/lib, and an install does not always
#     strip it. Patched the same way;
#   - nothing in fast/: its RUNPATH names the checkout, but the lanes put
#     build/bess/dpdk first on LD_LIBRARY_PATH, which the loader searches before
#     RUNPATH. Rebuilding fast/ in place is not supported -- rebuild in the
#     checkout and refresh.
#
# It ends by checking that nothing under stage/ or dpdk/ refers to the checkout:
# text files name no checkout path, the PMD path is gone, and no RUNPATH does.
# DPDK's libraries are often built with -g, and their debug info (and BTF) keeps
# source-file paths from the build tree; those are not references, and the check
# does not treat them as such.

set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
ALLOW_PLAIN=0
if [ "${1:-}" = "--allow-plain" ]; then
  ALLOW_PLAIN=1
  shift
fi
SRC=${1:-${BESS_SRC:-$HOME/Projects/bess}}
STAGE_SRC=${STAGE_SRC:-$SRC/build/stage-fast/usr/local}
FAST_SRC=${FAST_SRC:-$SRC/build/fast}
DPDK_SRC=${DPDK_SRC:-$SRC/deps/$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["directory"])' "$SRC/deps/dpdk.json")}
DPDK_SRC=${DPDK_SRC%/}
# A checkout may link deps/dpdk-* to a DPDK built elsewhere. Its binaries carry
# the path DPDK was built at, the checkout's .pc files the path they were
# configured with: both spellings are rewritten and both are checked for.
DPDK_REAL=$(realpath "$DPDK_SRC")
DEST=$ROOT/build/bess

for p in "$STAGE_SRC/bin/bessd" "$DPDK_SRC/install/lib" "$FAST_SRC/core/bessd" "$SRC/sdk/go/go.mod"; do
  [ -e "$p" ] || { echo "vendor-bess: missing $p (is $SRC a built BESS checkout?)" >&2; exit 1; }
done

if [ "$ALLOW_PLAIN" = 0 ]; then
  FAST_OPTIONS=$FAST_SRC/meson-info/intro-buildoptions.json
  STAGE_INFO=$STAGE_SRC/share/bess/build-info.json
  [ -f "$FAST_OPTIONS" ] || {
    echo "vendor-bess: missing $FAST_OPTIONS (cannot verify the perf tree is optimized)" >&2
    exit 1
  }
  [ -f "$STAGE_INFO" ] || {
    echo "vendor-bess: missing $STAGE_INFO (cannot verify the stage is optimized)" >&2
    exit 1
  }
  python3 - "$FAST_OPTIONS" "$STAGE_INFO" <<'PY'
import json, sys

def fail(message):
    print(f"vendor-bess: {message}", file=sys.stderr)
    raise SystemExit(1)

fast_path, stage_path = sys.argv[1:3]
try:
    with open(fast_path) as f:
        fast = json.load(f)
except (OSError, ValueError) as error:
    fail(f"cannot read {fast_path}: {error}")
fast_buildtype = next(
    (str(option.get("value", "")).lower() for option in fast
     if option.get("name") == "buildtype"),
    None,
)
fast_optimization = next(
    (str(option.get("value", "")).lower() for option in fast
     if option.get("name") == "optimization"),
    None,
)
if (fast_buildtype not in ("release", "debugoptimized", "minsize")
        or fast_optimization not in ("2", "3", "s")):
    fail(
        f"refusing unoptimized fast tree {fast_path}: "
        f"buildtype={fast_buildtype!r} optimization={fast_optimization!r}; "
        "build with --buildtype=release, debugoptimized or minsize"
    )
try:
    with open(stage_path) as f:
        stage = json.load(f)
except (OSError, ValueError) as error:
    fail(f"cannot read {stage_path}: {error}")
options = stage.get("options") or {}
stage_buildtype = str(options.get("buildtype", "")).lower()
stage_optimization = str(
    options.get("optimization")
    or {"release": "3", "minsize": "s", "debugoptimized": "2"}.get(stage_buildtype, "")
).lower()
if stage_optimization not in ("2", "3", "s"):
    fail(
        f"refusing unoptimized stage {stage_path}: "
        f"buildtype={stage_buildtype!r} optimization={stage_optimization or 'unknown'!r}; "
        "install from an optimized Meson build (--buildtype=release, debugoptimized or minsize)"
    )
print(
    "vendor-bess: build check: "
    f"fast buildtype={fast_buildtype} optimization={fast_optimization}, "
    f"stage buildtype={stage_buildtype} optimization={stage_optimization}"
)
PY
else
  echo "vendor-bess: --allow-plain: skipping the optimized-build check (correctness lanes only)" >&2
fi

echo "vendor-bess: $SRC -> $DEST"
rm -rf "$DEST/stage" "$DEST/dpdk" "$DEST/fast" "$DEST/sdk"
mkdir -p "$DEST/dpdk" "$DEST/sdk"
cp -a "$STAGE_SRC" "$DEST/stage"
cp -a "$DPDK_SRC/install" "$DEST/dpdk/install"
cp -a "$DPDK_SRC/usertools" "$DEST/dpdk/usertools"
cp -a "$FAST_SRC" "$DEST/fast"
cp -a "$SRC/sdk/go" "$DEST/sdk/go"

OLD=$DPDK_REAL
NEW=$DEST/dpdk
# Where meson installs pkg-config files depends on the host's libdir: a plain
# lib/pkgconfig here, lib/<triplet>/pkgconfig on Debian/Ubuntu. Rewrite every
# one the install produced rather than assuming the first layout -- a missed
# bess-dev.pc keeps naming the checkout, and the final check below catches it.
while IFS= read -r -d '' f; do
  sed -i -e "s|$DPDK_SRC|$NEW|g" -e "s|$OLD|$NEW|g" "$f"
done < <(find "$DEST/stage" "$DEST/dpdk/install" -type f \
           \( -name '*.pc' -o -name rte_build_config.h \) -print0)

# The stage's own .pc files declare the install prefix (/usr/local). Write the
# vendored stage in explicitly: --define-prefix recovers it from the file's
# location, but when meson installs to lib/<triplet>/pkgconfig it strips one
# directory too many and yields <stage>/lib, whose include/ does not exist.
while IFS= read -r -d '' f; do
  sed -i "s|^prefix=.*|prefix=$DEST/stage|" "$f"
done < <(find "$DEST/stage" -type f -name '*.pc' -print0)

PMD_OLD=$(ls -d "$OLD"/install/lib/dpdk/pmds-* | head -1)
PMD_NEW=$NEW/install/lib/dpdk/$(basename "$PMD_OLD")
python3 - "$PMD_OLD" "$PMD_NEW" "$DEST"/dpdk/install/lib/librte_eal.* <<'PY'
import sys
old, new = sys.argv[1].encode(), sys.argv[2].encode()
assert len(new) <= len(old), f"new PMD path is {len(new) - len(old)} bytes too long: {new.decode()}"
for path in sys.argv[3:]:
    with open(path, "rb") as f:
        data = f.read()
    needle = old + b"\0"
    n = data.count(needle)
    if n == 0:
        continue
    data = data.replace(needle, new + b"\0" * (len(old) - len(new) + 1))
    with open(path, "wb") as f:
        f.write(data)
    print(f"vendor-bess: {path}: PMD path patched at {n} place(s)")
PY

# The installed binaries can keep the build tree's RUNPATH: meson's build_rpath
# is the checkout's DPDK libdir ($OLD/install/lib), and an install does not
# always strip it. It is the same absolute path, and the same in-place,
# NUL-padded rewrite applies; the vendored tree then names build/bess/dpdk,
# which is where the libs are. The PMD plugins live one directory down
# (lib/dpdk/pmds-*), so walk the install rather than glob one level.
mapfile -d '' -t vendor_binaries < <(find "$DEST/stage/bin" "$DEST/dpdk/install/lib" -type f -print0)
python3 - "$OLD/install/lib" "$NEW/install/lib" "${vendor_binaries[@]}" <<'PY'
import os, sys
old, new = sys.argv[1].encode(), sys.argv[2].encode()
assert len(new) <= len(old), f"new DPDK path is {len(new) - len(old)} bytes too long: {new.decode()}"
for path in sys.argv[3:]:
    if not os.path.isfile(path):
        continue
    with open(path, "rb") as f:
        data = f.read()
    needle = old + b"\0"
    n = data.count(needle)
    if n == 0:
        continue
    data = data.replace(needle, new + b"\0" * (len(old) - len(new) + 1))
    with open(path, "wb") as f:
        f.write(data)
    print(f"vendor-bess: {path}: DPDK path patched at {n} place(s)")
PY

for checkout in "$SRC" "$OLD"; do
  if grep -rIlF "$checkout" "$DEST/stage" "$DEST/dpdk" 2>/dev/null | grep .; then
    echo "vendor-bess: the files above still name $checkout" >&2
    exit 1
  fi
done
if grep -rlaF "$PMD_OLD" "$DEST/dpdk" 2>/dev/null | grep .; then
  echo "vendor-bess: the files above still name the checkout's PMD directory ($PMD_OLD)" >&2
  exit 1
fi
# What the loader reads is RUNPATH; what embeds the checkout in DPDK's libraries
# is debug info. A debug build keeps source-file paths from the checkout in
# .debug_* and .BTF, which nothing resolves through and which cannot be rewritten
# in place without shifting those tables -- so check the dynamic section rather
# than every byte of the file.
bad=0
while IFS= read -r -d '' f; do
  if readelf -d "$f" 2>/dev/null | grep -E '\((RPATH|RUNPATH)\)' | grep -qF "$SRC"; then
    echo "vendor-bess: $f: RUNPATH still names $SRC" >&2
    bad=1
  fi
done < <(find "$DEST/stage" "$DEST/dpdk" -type f -print0)
if [ "$bad" != 0 ]; then
  exit 1
fi
echo "vendor-bess: ok (nothing under stage/ or dpdk/ refers to the checkout)"
