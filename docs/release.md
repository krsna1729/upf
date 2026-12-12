# UPF release candidates

The first package targets **Linux amd64, x86-64-v3**, with Ubuntu 24.04
runtime libraries. It is one `upfd`, one BESS daemon and one UPF plugin. The
BESS daemon is built from the exact `.github/bess.sha`, with its standalone
release profile and staged development headers. The OCI archive has the daemon,
plugin and sample graphs alongside `upfd`; it does not start or provision an SMF,
a graph or ports on its own.

## Prepare (maintainer)

On `krsna1729/upf`'s `main`, dispatch **Prepare signed UPF release** with a
candidate version such as `v0.1.0`. It builds and imports the OCI archive,
checks the embedded version and starts the packaged `bessd` and `upfd` against
a portless graph. That is a startup and linkage check, not a real-SMF run.
A pull request that changes the release inputs runs the same build and check,
unsigned and without uploading anything.
The isolated signing job uses GitHub OIDC and Cosign, with no stored private
key. Download `signed-upf-<version>` from the successful workflow run. The
workflow creates neither a Git tag nor a GitHub Release and pushes nothing to
a registry. The signatures cover the OCI archive **as a file**, not a registry
manifest reference.

To reproduce the unsigned build on a native x86-64-v3 Linux machine with
Docker, the Buildx `docker-container` driver, Skopeo, Git and network access
for Docker Hub, Ubuntu packages, the Go module proxy and the pinned BESS/DPDK
sources:

```sh
# Select a builder that supports the OCI exporter, if needed.
docker buildx create --driver docker-container --use
bash ci/release.sh v0.1.0
```

Output is `build/release/v0.1.0/`. The build reads the committed `HEAD` (not
uncommitted files) and refuses an existing output directory. A different base
image or distribution package update may produce different bytes; use the
signed workflow files rather than treating a local rebuild as a signature check.

The release includes a machine-readable `*.sbom.json` inventory and
`*.libnuma-source.tar.gz`, the corresponding Ubuntu source for the version
of `libnuma1` in the OCI image. Publish both alongside the signed archives.
The SBOM contains the BESS SPDX document, the Go module inventory and the OCI
package inventory. Native installs use runtime libraries from the host.

## Verify and install (operator)

In the downloaded files' directory, using [Cosign](https://docs.sigstore.dev/cosign/system_config/installation/):

```sh
VERSION=v0.1.0
BASE="upf-$VERSION-linux-amd64"
SIGNER=https://github.com/krsna1729/upf/.github/workflows/release.yml@refs/heads/main
ISSUER=https://token.actions.githubusercontent.com
for f in SHA256SUMS "$BASE.tar.gz" "$BASE.oci.tar" "$BASE.sbom.json" "$BASE.libnuma-source.tar.gz"; do
  cosign verify-blob --certificate-identity "$SIGNER" --certificate-oidc-issuer "$ISSUER" \
    --bundle "$f.sigstore.json" "$f" && echo "verified $f"
done
sha256sum -c SHA256SUMS
```

Continue only if all five files verified and every checksum is `OK`.

For native installation, use an Ubuntu 24.04 lab host with no conflicting BESS
installation. Keep the bundle directory together and install its pinned BESS
package and the C++ runtime:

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

For container use, import the verified OCI archive without a registry:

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
docker exec bess-upf bessctl apply /run/upf/graph.yaml
docker exec bess-upf bessctl resume
docker run --rm --network host --user "$(id -u):$(id -g)" -v /srv/upf:/run/upf "$IMAGE" \
  -n4 192.0.2.10:8805 -bess 127.0.0.1:10514 \
  -fteid-address 'endpoint=1,reference=n3,transport-domain=1,source=access,ipv4=192.0.2.1'
```

Replace the example addresses and ensure the controller user can connect to
the marker sockets. Give the dataplane only the device, memory, network and
process access it needs; `--privileged` above is for a dedicated lab, not a
production policy. The default control socket exposure and image TLS library
limits are covered in the [PQ-ready deployment recipe](pq-deployment.md).
