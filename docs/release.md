# UPF releases

Signed release files are published on
[GitHub Releases](https://github.com/krsna1729/upf/releases). The published UPF
bundle supports **Haswell-class or newer Linux amd64** hosts, including
compatible AMD CPUs. The host or VM must expose **x86-64-v3** features to
BESS. Native installation uses Ubuntu 24.04 runtime libraries. The release
includes `upfd`, the BESS daemon built from the exact `.github/bess.sha`, the
matching UPF plugin, and sample graphs. It does not provision an SMF, graph, or
ports.

## Prepare (maintainer)

On `krsna1729/upf`'s `main`, dispatch **Prepare signed UPF release** with a
version such as `v1.0.1`. It builds and imports the OCI archive,
checks the embedded version and starts the packaged `bessd` and `upfd` against
a portless graph. That is a startup and linkage check, not a real-SMF run.
A pull request that changes the release inputs runs the same build and check,
unsigned and without uploading anything.
The isolated signing job uses GitHub OIDC and Cosign, with no stored private
key. Download `signed-upf-<version>` from the successful workflow run. The
workflow creates neither a Git tag nor a GitHub Release and pushes nothing to
a registry. To publish, create the tag `<version>` (for example `v1.0.1`) at
the tested commit, create a GitHub Release from it, and attach every file from
the signed artifact (the v1.0.0 release used this flow). The signatures cover
the OCI archive **as a file**, not a registry manifest reference.

To reproduce the unsigned build on a supported Linux amd64 host with
Docker, the Buildx `docker-container` driver, Skopeo, Git and network access
for Docker Hub, Ubuntu packages, the Go module proxy and the pinned BESS/DPDK
sources:

```sh
# Select a builder that supports the OCI exporter, if needed.
docker buildx create --driver docker-container --use
bash ci/release.sh v1.0.1
```

Output is `build/release/v1.0.1/`. The build reads the committed `HEAD` (not
uncommitted files) and refuses an existing output directory. A different base
image or distribution package update may produce different bytes; use the
signed workflow files rather than treating a local rebuild as a signature check.

Publish all signed files together. The SBOM (`*.sbom.json`) identifies the
shipped binaries, their Go and BESS dependencies, and the OCI's installed
Ubuntu packages. The OCI source archive (`*.ubuntu-source.tar`) contains the
matching Ubuntu source packages, an installed-package manifest, and
checksums. The workflow refuses a candidate if matching source is unavailable.
The OCI image contains only the final filesystem, not the Ubuntu package
versions replaced during the build.
The UPF commit in `upfd -version` and the bundle's `bess.sha` identify the
project sources; BESS build metadata records DPDK and its applied patches.

## Verify and install (operator)

Get the signed files from [GitHub Releases](https://github.com/krsna1729/upf/releases)
(or the matching successful
[release workflow run](https://github.com/krsna1729/upf/actions/workflows/release.yml)
artifact). In the downloaded files' directory, verify the artifacts with
[Cosign](https://docs.sigstore.dev/cosign/system_config/installation/):

```sh
VERSION=v1.0.0
BASE="upf-$VERSION-linux-amd64"
SIGNER=https://github.com/krsna1729/upf/.github/workflows/release.yml@refs/heads/main
ISSUER=https://token.actions.githubusercontent.com
(
  set -e
  for f in SHA256SUMS "$BASE.tar.gz" "$BASE.oci.tar" "$BASE.sbom.json" "$BASE.ubuntu-source.tar"; do
    cosign verify-blob --certificate-identity "$SIGNER" --certificate-oidc-issuer "$ISSUER" \
      --bundle "$f.sigstore.json" "$f"
  done
  sha256sum -c SHA256SUMS
)
```

Continue only if all five files verified and every checksum is `OK`.

### Native install

Use an Ubuntu 24.04 host with no conflicting BESS installation. Keep the
bundle directory together. APT installs BESS's shared runtime libraries
from Ubuntu. Go, a C++ compiler, and Python are not needed to run the daemons.

```sh
BUNDLE="$PWD/$BASE"
mkdir "$BUNDLE"
tar -xzf "$BASE.tar.gz" -C "$BUNDLE"
sudo apt-get update
sudo apt-get install "$BUNDLE"/deps/bess_*.deb libstdc++6
"$BUNDLE/bin/upfd" -version
"$BUNDLE/bin/upfd" -sbom
```

The plugin and its descriptor are at `$BUNDLE/lib/bess/modules`. Run `bessd`
with `--modules` pointing at that module directory; the plugin takes DPDK from
the statically linked `bessd`. `bess-build-info.json` records the daemon's exact build.
The source checkout at the reported UPF commit has the
[free5GC and Open5GS quickstart](quickstart.md).

### OCI install

Use a Linux amd64 host with Docker and Skopeo. Import the verified archive
without a registry:

```sh
IMAGE="upf-release:$VERSION"
skopeo copy "oci-archive:$BASE.oci.tar" "docker-daemon:$IMAGE"
docker run --rm "$IMAGE" -version
docker run --rm "$IMAGE" -sbom
```

Use `--entrypoint /usr/local/bin/bessd` for the dataplane container and pass
`-f --modules=/usr/local/lib/upf/bess/modules` and the options for your PMD
ports. Use `--entrypoint /usr/local/bin/bessctl` to apply your rendered graph
and resume workers before starting the default `upfd` entrypoint. Example:

```sh
# On a dedicated host with the graph's two PMD ports and hugepages provisioned.
# /srv/upf contains graph.yaml (adapted to those ports and local addresses).
# Its cp_marker* Unix paths are under /run/upf, mounted identically in both processes.
docker run -d --name bess-upf --privileged --network host \
  -v /dev/hugepages:/dev/hugepages -v /srv/upf:/run/upf \
  --entrypoint /usr/local/bin/bessd "$IMAGE" -f --modules=/usr/local/lib/upf/bess/modules
docker exec bess-upf bessctl -s 127.0.0.1:10514 apply /run/upf/graph.yaml
docker exec bess-upf bessctl -s 127.0.0.1:10514 resume
docker run --rm --network host --user "$(id -u):$(id -g)" -v /srv/upf:/run/upf "$IMAGE" \
  -n4 192.0.2.10:8805 -bess 127.0.0.1:10514 \
  -fteid-address 'endpoint=1,reference=n3,transport-domain=1,source=access,ipv4=192.0.2.1'
```

Replace the example addresses and ensure the controller user can connect to
the marker sockets. Give the dataplane only the device, memory, network and
process access it needs; `--privileged` above is for a dedicated lab, not a
production policy. The default control socket exposure and image TLS library
limits are covered in the [PQ-ready deployment recipe](pq-deployment.md).
