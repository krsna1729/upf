#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Build and smoke the committed tree. Signing is a separate workflow job.
set -euo pipefail
cd "$(dirname "$0")/.."
version=${1:-}
[[ $# == 1 && "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$ ]] || {
  echo "usage: bash ci/release.sh vMAJOR.MINOR.PATCH[-PRERELEASE]" >&2
  exit 2
}
[ "$(uname -m)" = x86_64 ] || { echo 'release: use a native x86-64-v3 host' >&2; exit 1; }
command -v skopeo >/dev/null || { echo 'release: install skopeo to import and smoke the OCI archive' >&2; exit 1; }
revision=$(git rev-parse HEAD)
base="upf-$version-linux-amd64"
image="upf-release:$version"
out="$PWD/build/release/$version"
mkdir -p "${out%/*}"
mkdir "$out"
scratch=${TMPDIR:-$PWD/build/run}
mkdir -p "$scratch"
work=$(mktemp -d "$scratch/release-context.XXXXXXXX")
cleanup() {
  local rc=$?
  [ -z "${smoke:-}" ] || docker image rm "$smoke" >/dev/null || :
  rm -rf -- "$work"
  [ "$rc" = 0 ] || echo "release: failed; remove $out before retrying" >&2
}
trap cleanup EXIT
git archive "$revision" | tar -x -C "$work"
pin=$(cat "$work/.github/bess.sha")
args=(--platform linux/amd64 --build-arg "VERSION=$version" --build-arg "REVISION=$revision")
docker buildx build "${args[@]}" --target assets --output "type=local,dest=$out" "$work"
docker buildx build "${args[@]}" --target runtime --tag "$image" \
  --output "type=oci,dest=$out/$base.oci.tar" "$work"

# Test the exported OCI bytes, not another build or a registry tag. Use a new
# per-run ephemeral tag so smoke never overwrites a local release image.
smoke="upf-release-smoke:${revision:0:12}-$$"
skopeo copy "oci-archive:$out/$base.oci.tar" "docker-daemon:$smoke"
layers=$(docker image inspect --format '{{len .RootFS.Layers}}' "$smoke")
[ "$layers" = 1 ] || {
  echo "release: expected one OCI filesystem layer, got $layers" >&2
  exit 1
}
expected="upfd $version (commit $revision, BESS $pin)"
got=$(docker run --rm --network none -e UPFD_CONFIG=/missing "$smoke" -version)
[ "$got" = "$expected" ] || { echo "release: -version printed '$got', want '$expected'" >&2; exit 1; }
got=$(tar -xzOf "$out/$base.tar.gz" ./bess.sha)
[ "$got" = "$pin" ] || { echo "release: bundle bess.sha is '$got', want '$pin'" >&2; exit 1; }
docker run --rm --network none -e UPFD_CONFIG=/missing "$smoke" -sbom | cmp "$out/$base.sbom.json"
tar -xzOf "$out/$base.tar.gz" ./bin/upf.sbom.json | cmp "$out/$base.sbom.json"
tar -xOf "$out/$base.ubuntu-source.tar" ./oci-packages.tsv > "$work/source-packages.tsv"
docker run --rm --network none --entrypoint dpkg-query "$smoke" -W \
    '-f=${db:Status-Status}\t${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\n' \
    | awk -F '\t' '$1 == "installed" {sub(/^[^\t]*\t/, ""); print}' | cmp "$work/source-packages.tsv"
docker run --rm --network none --entrypoint /bin/bash "$smoke" -euc '
  bessd -f --mem_backing=normal --buffers=32768 --skip_root_check \
    --modules=/usr/local/lib/upf/bess/modules -i /run/bessd.pid > /run/bessd.log 2>&1 &
  bess=$!
  trap '\''cat /run/bessd.log /run/upfd.log 2>/dev/null || :; kill "$bess" "${upf:-}" 2>/dev/null || :; wait || :'\'' EXIT
  for _ in {1..50}; do
    bessctl -s 127.0.0.1:10514 status >/dev/null 2>&1 && break
    kill -0 "$bess"
    sleep .1
  done
  # Exercise the shipped graph topology without allocating benchmark-sized
  # tables during the five-second bessctl ApplyPipeline RPC.
  sed -e "s/\(capacity\|max_tunnels\): 65536/\1: 1024/g" \
    -e "/^    mclass: GtpuDecap$/a\    arg: {max_fteids: 1024}" \
    -e "s/{policy_attr:/{capacity: 1024, policy_attr:/" \
    /usr/local/share/upf/session-live.yaml > /run/release-smoke.yaml
  bessctl -s 127.0.0.1:10514 apply /run/release-smoke.yaml
  upfd -bess 127.0.0.1:10514 -n4 127.0.0.1:8805 -gtpu-path-monitor=off \
    -fteid-address endpoint=1,reference=n3,transport-domain=1,source=access,ipv4=192.0.2.1 > /run/upfd.log 2>&1 &
  upf=$!
  for _ in {1..50}; do
    grep -q "n4 listening" /run/upfd.log && break
    kill -0 "$upf"
    sleep .1
  done
  grep "n4 listening" /run/upfd.log
  kill "$upf"; wait "$upf"
  kill "$bess"; wait "$bess"
  trap - EXIT
'
(cd "$out" && sha256sum "$base.tar.gz" "$base.oci.tar" "$base.sbom.json" "$base.ubuntu-source.tar" > SHA256SUMS)
printf 'Release candidates (unsigned): %s\n' "$out"
