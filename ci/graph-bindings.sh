#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Bind the shipped and rendered graphs without applying them or opening ports,
# then check that a refused apply leaves the daemon and its graph as they were.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/ci/bess-env.sh"
export TMPDIR=${TMPDIR:-$ROOT/build/run}
mkdir -p "$TMPDIR"
WORK=$(mktemp -d "$TMPDIR/upf-bindings-XXXXXX")
WORK=$(cd "$WORK" && pwd)
export GLOG_log_dir=$WORK
PLUG=${PLUG:-$ROOT/datapath/build}
GO=${GO:-$(MISE_GO_VERSION=${MISE_GO_VERSION:-1.27.2} mise which go 2>/dev/null || echo go)}
BESSCTL=$STAGE/bin/bessctl
cd "$ROOT"

cleanup() {
  local rc=$?
  bessd_stop
  if ((rc == 0)); then
    rm -rf -- "$WORK"
  else
    echo "graph-bindings: kept inputs and logs in $WORK" >&2
  fi
}
trap cleanup EXIT
mkdir "$WORK/yaml" "$WORK/json"

# These module exercisers are not session dataplanes. Every other shipped
# graph must bind and have an entry in the Go test's expectation table.
for graph in deploy/*.yaml; do
  name=${graph##*/}
  case "$name" in
    atsss-steer.yaml|meter-compose.yaml|smoke-gtpu.yaml) continue ;;
    veth-transport.yaml)
      sed 's|__END_MARKER_PATH__|/tmp/upf-end-marker.sock.1|' "$graph" >"$WORK/yaml/$name" ;;
    *) cp "$graph" "$WORK/yaml/$name" ;;
  esac
done

for target in graph appliance; do
  src=deploy/upf.yaml
  if [[ $target == appliance ]]; then src=deploy/appliance.yaml; fi
  python3 ci/interop/graph.py "$src" "$WORK/yaml/interop-$target.yaml" \
    n3 n6 192.0.2.1 02:00:00:00:00:01 192.0.2.2 02:00:00:00:00:02 \
    198.51.100.2 198.51.100.1 /tmp/upf-end-marker.sock
done
cp deploy/session-path.yaml "$WORK/yaml/path-echo.yaml"
python3 ci/path-echo-graph.py "$WORK/yaml/path-echo.yaml" /tmp/upf-echo-peer.sock
cp deploy/session-path.yaml "$WORK/yaml/relay-tap.yaml"
python3 ci/relay-tap-graph.py "$WORK/yaml/relay-tap.yaml" /tmp/upf-end-marker.sock.relay
for target in graph appliance session-major; do
  src=deploy/session-path.yaml
  if [[ $target != graph ]]; then src=deploy/session-path-$target.yaml; fi
  out=$WORK/yaml/subscriber-ipv6-$target.yaml
  cp "$src" "$out"
  python3 ci/subscriber-ipv6.py "$out" "$target" deploy/upf.yaml
done

"$GO" build -o "$WORK/vethlayout" ./ci/vethlayout
for layout in one-mac one-vlan one-hybrid two-n3n9-n6 two-n3n6-n9 two-n6n9-n3 three-vif three-direct four-fanin; do
  count=$("$WORK/vethlayout" -layout "$layout" -port-count)
  ifaces=$(seq -s, 1 "$count" | sed 's/[0-9][0-9]*/bind&/g')
  "$WORK/vethlayout" -layout "$layout" -ifaces "$ifaces" >"$WORK/json/vethlayout-$layout.json"
done

bessd_start "$WORK/bessd.log" "$WORK/bessd.pid"
bessd_wait 10 1

validate() {
  local graph=$1 log=$WORK/validate-${1##*/}.log
  echo "graph-bindings: validating ${graph##*/}"
  "$BESSCTL" -s "$SERVER" validate "$graph" >"$log" 2>&1 || {
    tail -n 20 "$log" >&2
    return 1
  }
}
for graph in "$WORK/yaml/"*.yaml; do validate "$graph"; done

# Keep only the Pipeline input, not transaction resources. yaml-cpp treats
# plain on/off/yes/no as strings for string fields; don't let PyYAML's YAML
# 1.1 bool resolver change them before the protobuf schema sees them.
python3 - "$WORK" <<'PY'
import json
from pathlib import Path
import re
import sys

import yaml


class Loader(yaml.SafeLoader):
    pass


bool_tag = 'tag:yaml.org,2002:bool'
Loader.yaml_implicit_resolvers = {
    key: [(tag, regex) for tag, regex in resolvers if tag != bool_tag]
    for key, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
Loader.add_implicit_resolver(bool_tag, re.compile(r'^(true|false)$', re.I), 'tTfF')
work = Path(sys.argv[1])
for path in sorted((work / 'yaml').glob('*.yaml')):
    graph = yaml.load(path.read_text(), Loader=Loader)
    pipeline = {k: graph[k] for k in ('ports', 'modules', 'connections', 'workers', 'traffic_classes', 'tasks') if k in graph}
    (work / 'json' / path.with_suffix('.json').name).write_text(json.dumps(pipeline))
PY
for graph in "$WORK/json/"*.json; do validate "$graph"; done

UPF_BESS_TARGET=$SERVER UPF_GRAPH_BINDINGS_DIR=$WORK/json \
  "$GO" test "${GO_TEST_EXEC[@]}" ./internal/session -run '^TestGraphBindings$' -count=1 -v

# A refused apply leaves the daemon and the graph it would have replaced. The
# apply below creates pdr_new, pr_new and set_broken in that order (the plan
# is checked), and set_broken's Init refuses it (a SetMetadata without
# attrs). The abort destroys them in reverse: pr_new while pdr_new's rules
# still name its quotas, where a strict unregister once took the daemon down.
mkdir "$WORK/refused"
rate_modules() { # rate_modules <suffix>: a rule table naming a PacketRate's quotas
  cat <<EOF
  - name: pdr_$1
    mclass: WildcardMatch
    arg:
      fields: [{offset: 26, num_bytes: 4}]
      result_fields:
        - {attr_name: packet_rate_id, value_offset: 0, num_bytes: 4, reference: pr_$1/rates, reference_key: BE32}
  - name: pr_$1
    mclass: PacketRate
    arg: {capacity: 64}
EOF
}
{
  echo "modules:"
  rate_modules old
  cat <<'EOF'
connections:
  - {upstream: pdr_old, downstream: pr_old}
resources:
  pr_old/rates:
    - {key: {id: 1}, value: {allowed: 10, period_seconds: 60, epoch: 1}}
  pdr_old/rules:
    - key: {values: [{value_bin: "CgAAAQ=="}], masks: [{value_bin: "/////w=="}]}
      value: {priority: 1, gate: 0, result: "AAAAAQ=="}
EOF
} >"$WORK/refused/old.yaml"
{
  echo "modules:"
  rate_modules old
  rate_modules new
  cat <<'EOF'
  - name: set_broken
    mclass: SetMetadata
connections:
  - {upstream: pdr_old, downstream: pr_old}
  - {upstream: pdr_new, downstream: pr_new}
  - {upstream: pr_new, downstream: set_broken}
EOF
} >"$WORK/refused/broken.yaml"
refused() { echo "graph-bindings: refused apply: $*" >&2; exit 1; }
"$BESSCTL" -s "$SERVER" apply "$WORK/refused/old.yaml" >/dev/null
"$BESSCTL" -s "$SERVER" get -o yaml >"$WORK/refused/before.yaml" 2>/dev/null
created=$("$BESSCTL" -s "$SERVER" plan "$WORK/refused/broken.yaml" |
  awk '$2 == "create_module" { printf "%s ", $4 }')
[ "$created" = "pdr_new pr_new set_broken " ] ||
  refused "the plan creates '$created', not pr_new between its rules and set_broken"
if "$BESSCTL" -s "$SERVER" apply "$WORK/refused/broken.yaml" >"$WORK/refused/apply.log" 2>&1; then
  refused "a SetMetadata without attrs was applied"
fi
grep -q "'attrs' must be specified" "$WORK/refused/apply.log" ||
  refused "not refused by set_broken's Init: $(cat "$WORK/refused/apply.log")"
"$BESSCTL" -s "$SERVER" status >/dev/null 2>&1 || refused "the daemon did not survive the abort"
"$BESSCTL" -s "$SERVER" get -o yaml 2>/dev/null | diff "$WORK/refused/before.yaml" - ||
  refused "the active graph changed"
echo "graph-bindings: ok: a refused apply left the daemon and its graph"
# An appliance whose meters are exclusive on several workers cannot have a
# REINJECT_DL class: a re-injected packet is metered with the target
# session's downlink meter on the source session's worker. Init refuses it.
{
  echo "modules:"
  rate_modules old
  cat <<'EOF'
  - name: upf_exclusive
    mclass: UpfAppliance
    arg:
      counters: {worker_planes: 2}
      meter: {worker_exclusive: true}
      interfaces:
        - {ingress_gate: 0, output_gate: 0, id: 1, n6: true, mac_addr: "02:00:00:00:06:01"}
      next_hop_classes:
        - {egress_gate: 0, action: REINJECT_DL}
connections:
  - {upstream: pdr_old, downstream: pr_old}
EOF
} >"$WORK/refused/reinject.yaml"
if "$BESSCTL" -s "$SERVER" apply "$WORK/refused/reinject.yaml" >"$WORK/refused/reinject.log" 2>&1; then
  refused "an appliance with exclusive meters on two workers and a REINJECT_DL class was applied"
fi
grep -q "a REINJECT_DL next-hop class needs locked meters" "$WORK/refused/reinject.log" ||
  refused "not refused for its REINJECT_DL class: $(cat "$WORK/refused/reinject.log")"
"$BESSCTL" -s "$SERVER" get -o yaml 2>/dev/null | diff "$WORK/refused/before.yaml" - ||
  refused "the active graph changed"
echo "graph-bindings: ok: exclusive meters on two workers refuse a REINJECT_DL class"

# Owner dispatch is a real packet path, not only a schema check: Sources set
# steer_owner 0 on worker 0, steer_owner 1 on worker 1, and steer_owner 0 on
# worker 1. UpfOwnerDispatch sends local packets on gate 0, wrong-worker
# packets through the owner's handoff Queue, and held packets through the
# local hold Queue. TestLiveOwnerDispatch moves owner 0 live under one grace
# period, using the Queue hold resources and the debug pause hook.
cat >"$WORK/owner-dispatch.yaml" <<'EOF'
workers:
  - {wid: 0}
  - {wid: 1}
modules:
  - {name: src0, mclass: Source, arg: {pkt_size: 64, burst: 32}}
  - {name: src1, mclass: Source, arg: {pkt_size: 64, burst: 32}}
  - name: set0
    mclass: SetMetadata
    arg: {attrs: [{name: steer_owner, size: 4, value_int: 0}]}
  - name: set1
    mclass: SetMetadata
    arg: {attrs: [{name: steer_owner, size: 4, value_int: 1}]}
  - {name: srcm, mclass: Source, arg: {pkt_size: 64, burst: 32}}
  - name: setm
    mclass: SetMetadata
    arg: {attrs: [{name: steer_owner, size: 4, value_int: 0}]}
  - name: own
    mclass: UpfOwnerDispatch
    arg: {owner_attr: steer_owner, worker_of: [0, 1]}
  - {name: q0, mclass: Queue, arg: {size: 1024}}
  - {name: q1, mclass: Queue, arg: {size: 1024}}
  - {name: h0, mclass: Queue, arg: {size: 1024}}
  - {name: h1, mclass: Queue, arg: {size: 1024}}
  - {name: sink, mclass: Sink}
connections:
  - {upstream: src0, downstream: set0}
  - {upstream: set0, downstream: own}
  - {upstream: src1, downstream: set1}
  - {upstream: set1, downstream: own}
  - {upstream: srcm, downstream: setm}
  - {upstream: setm, downstream: own}
  - {upstream: own, downstream: sink}
  - {upstream: own, downstream: q0, ogate: 1}
  - {upstream: own, downstream: q1, ogate: 2}
  - {upstream: own, downstream: h0, ogate: 65}
  - {upstream: own, downstream: h1, ogate: 66}
  - {upstream: q0, downstream: own, igate: 1}
  - {upstream: q1, downstream: own, igate: 1}
  - {upstream: h0, downstream: own, igate: 1}
  - {upstream: h1, downstream: own, igate: 1}
traffic_classes:
  - {name: rl_src0, policy: rate_limit, resource: packet, wid: 0, limit: {packet: "5000"}}
  - {name: rl_src1, policy: rate_limit, resource: packet, wid: 1, limit: {packet: "5000"}}
  - {name: rl_srcm, policy: rate_limit, resource: packet, wid: 1, limit: {packet: "5000"}}
tasks:
  - {module: src0, task: 0, parent: rl_src0}
  - {module: src1, task: 0, parent: rl_src1}
  - {module: srcm, task: 0, parent: rl_srcm}
  - {module: q0, wid: 0}
  - {module: q1, wid: 1}
  - {module: h0, wid: 0}
  - {module: h1, wid: 1}
EOF
bessd_apply "$WORK/owner-dispatch.yaml" || refused "the owner dispatch graph did not apply"
UPF_BESS_TARGET=$SERVER "$GO" test "${GO_TEST_EXEC[@]}" ./internal/session -run '^TestLiveOwnerDispatch$' -count=1 -v
echo "graph-bindings: ok: owner dispatch local bypass, Queue handoff, and live owner move with hold"
check_clean_shutdown "$BESSD_PID"
BESSD_PID=

# The same graph on a second daemon proves the negative: a flip with a held
# index but without the Queue holds must abort in the debug assertion, not
# meter on both workers. Pause worker 0, flip owner 0 to worker 1, and require
# the daemon to die with the assertion's message.
neg_port=$(free_port)
neg_server=127.0.0.1:$neg_port
neg_log=$WORK/bessd-no-hold.log
neg_pidfile=$WORK/bessd-no-hold.pid
bessd_launcher || exit 1
"${BESSD_LAUNCH[@]}" "$STAGE/bin/bessd" --mem_backing=normal -skip_root_check -p "$neg_port" \
  -i "$neg_pidfile" -modules="$PLUG" -f "${BESSD_POOL[@]}" >"$neg_log" 2>&1 &
BESSD_PID=$!
for _ in $(seq 1 30); do
  "$BESSCTL" -s "$neg_server" status >/dev/null 2>&1 && break
  sleep 1
done
"$BESSCTL" -s "$neg_server" status >/dev/null || refused "the no-hold daemon did not start"
"$BESSCTL" -s "$neg_server" apply "$WORK/owner-dispatch.yaml" >/dev/null
"$BESSCTL" -s "$neg_server" resume >/dev/null
UPF_BESS_TARGET=$neg_server "$GO" test "${GO_TEST_EXEC[@]}" ./internal/session -run '^TestLiveOwnerDispatchNoHold$' -count=1 -v
neg_rc=0
wait "$BESSD_PID" || neg_rc=$?
BESSD_PID=
if [ "$neg_rc" = 0 ]; then
  refused "the no-hold move daemon exited cleanly"
fi
grep -q "before the move grace period completed" "$neg_log" || {
  tail -n 30 "$neg_log" >&2
  refused "the no-hold move did not hit the debug assertion"
}
echo "graph-bindings: ok: a move without the Queue holds aborts before the new owner meters"
