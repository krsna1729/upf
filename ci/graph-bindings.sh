#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Bind the shipped and rendered graphs without applying them or opening ports.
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
cp deploy/session-path.yaml "$WORK/yaml/pdu-type.yaml"
python3 ci/pdu-type-graph.py "$WORK/yaml/pdu-type.yaml" /tmp/upf-end-marker.sock.relay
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
    pipeline = {k: graph[k] for k in ('ports', 'modules', 'connections') if k in graph}
    (work / 'json' / path.with_suffix('.json').name).write_text(json.dumps(pipeline))
PY
for graph in "$WORK/json/"*.json; do validate "$graph"; done

UPF_BESS_TARGET=$SERVER UPF_GRAPH_BINDINGS_DIR=$WORK/json \
  "$GO" test "${GO_TEST_EXEC[@]}" ./internal/session -run '^TestGraphBindings$' -count=1 -v
check_clean_shutdown "$BESSD_PID"
BESSD_PID=
