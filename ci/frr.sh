#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
#
# FRR for a lane, from its published image, without a container or root:
#
#   ci/frr.sh fetch                       unpack the pinned image; print where
#   ci/frr.sh new <dir> <netns pid>       an instance with its own /etc/frr and
#                                         sockets, in that process's network
#   ci/frr.sh start <dir> <daemon>...     start these and load <dir>/etc/frr.conf
#   ci/frr.sh crash <dir> <daemon>...     SIGKILL; <daemon>.log moves to .crashed.log
#   ci/frr.sh vtysh <dir> <argument>...
#   ci/frr.sh end <dir>
#
# All but fetch run in the lane's user and mount namespace (unshare -Urm).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
VERSION=10.7.1
IMAGE=quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2
TREE=$ROOT/build/frr/$VERSION
cmd=$1 dir=${2:-}
[ "$cmd" = fetch ] || shift 2
within() { nsenter -t "$(cat "$dir/holder")" -m -n chroot "$TREE" "$@"; }

case $cmd in
fetch)
  mkdir -p "$ROOT/build/frr"
  exec 9>"$ROOT/build/frr/lock"
  flock 9 # another lane may be fetching
  if [ ! -d "$TREE" ]; then
    engine=$(command -v docker || command -v podman) || { echo "frr.sh: docker or podman fetches the image" >&2; exit 1; }
    new=$(mktemp -d "$ROOT/build/frr/new-XXXXXX") id=""
    trap '[ -z "$id" ] || "$engine" rm "$id" >/dev/null; [ ! -d "$new" ] || { chmod -R u+w "$new"; rm -rf "$new"; }' EXIT
    "$engine" pull -q "$IMAGE" >&2
    id=$("$engine" create "$IMAGE")
    "$engine" export "$id" | tar -x -C "$new" --exclude='dev/*' --no-same-owner
    chmod -R u+w "$new"
    mkdir -p "$new/var/run/frr" "$new/var/lib/frr" "$new/var/tmp/frr" "$new/etc/frr"
    # The lane maps one user, root: it is the daemons' and vtysh's.
    sed -i 's/^frrvty:.*/frrvty:x:0:root/' "$new/etc/group"
    mv -T "$new" "$TREE"
  fi
  echo "$TREE"
  ;;
new)
  mkdir -p "$dir/etc" "$dir/run" "$dir/lib" "$dir/tmp"
  : >"$dir/etc/vtysh.conf"
  # shellcheck disable=SC2016
  nsenter -t "$1" -n unshare -m bash -ec '
    mount --rbind /dev "$1/dev"
    mount --rbind /proc "$1/proc"
    mount --bind "$2/etc" "$1/etc/frr"
    mount --bind "$2/run" "$1/var/run/frr"
    mount --bind "$2/lib" "$1/var/lib/frr"
    mount --bind "$2/tmp" "$1/var/tmp/frr"
    echo $$ >"$2/holder"
    exec sleep infinity' _ "$TREE" "$dir" </dev/null >"$dir/holder.log" 2>&1 &
  for _ in $(seq 100); do [ -s "$dir/holder" ] && exit; sleep 0.02; done
  echo "frr.sh: no instance: $(cat "$dir/holder.log")" >&2
  exit 1
  ;;
start)
  for d in "$@"; do
    opts=(-u root -g root -A 127.0.0.1 --limit-fds 1024 --log stdout)
    case $d in
    # Seconds a restarted zebra keeps the routes it finds. The value must be
    # attached: "-K 10" means the default, 500.
    zebra) opts+=(-K10) ;;
    bgpd) [ "$1" = mgmtd ] || opts+=(-n) ;; # an instance without mgmtd announces only
    esac
    within "/usr/lib/frr/$d" "${opts[@]}" </dev/null >>"$dir/$d.log" 2>&1 &
    for _ in $(seq 250); do [ -S "$dir/run/$d.vty" ] && continue 2; sleep 0.02; done
    echo "frr.sh: $d did not start: $(tail -3 "$dir/$d.log")" >&2
    exit 1
  done
  within vtysh -b >"$dir/load.log" 2>&1 || { cat "$dir/load.log" >&2; exit 1; }
  ;;
crash)
  for d in "$@"; do
    kill -KILL "$(tr -d '\0' <"$dir/run/$d.pid")"
    rm -f "$dir/run/$d.pid" "$dir/run/$d.vty"
    cat "$dir/$d.log" >>"$dir/$d.crashed.log" # the next start's log begins empty
    rm "$dir/$d.log"
  done
  ;;
vtysh) within vtysh "$@" ;;
end)
  for p in "$dir"/run/*.pid "$dir/holder"; do
    [ ! -s "$p" ] || kill -KILL "$(tr -d '\0' <"$p")" 2>/dev/null || true
  done
  ;;
*) echo "frr.sh: $cmd?" >&2; exit 2 ;;
esac
