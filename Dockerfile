# syntax=docker/dockerfile:1
# SPDX-License-Identifier: BSD-3-Clause

ARG VERSION=dev
ARG REVISION=unknown

FROM golang:1.27.2 AS controller
WORKDIR /src/upf
COPY go.mod go.sum ./
ENV CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=local
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY .github/bess.sha /bess.sha
ARG VERSION
ARG REVISION
RUN go build -mod=readonly -trimpath -buildvcs=false \
      -ldflags "-X main.version=$VERSION -X main.revision=$REVISION -X main.bessRevision=$(cat /bess.sha)" \
      -o /payload/bin/upfd ./cmd/upfd \
 && go env GOVERSION > /go-version \
 && go version -m /payload/bin/upfd \
      | awk 'function emit() { if (module != "") print module, version } \
             $1 == "dep" { emit(); module=$2; version=$3 } \
             $1 == "=>"  { module=$2; version=$3 } \
             END { emit() }' > /go-packages \
 && install -D /usr/local/go/LICENSE /payload/licenses/Go \
 && install -D /usr/local/go/PATENTS /payload/licenses/Go.PATENTS \
 && go list -mod=readonly -deps \
      -f '{{with .Module}}{{if not .Main}}{{with .Replace}}{{.Path}} {{.Dir}}{{else}}{{.Path}} {{.Dir}}{{end}}{{end}}{{end}}' \
      ./cmd/upfd > /modules \
 && sort -u /modules | while read -r module dir; do \
      [ -n "$dir" ] || continue; \
      dst="/payload/licenses/modules/$module"; mkdir -p "$dst"; \
      find "$dir" -maxdepth 1 -type f \( -iname 'license*' -o -iname 'copying*' -o -iname 'notice*' -o -iname 'patents*' \) \
        -exec cp -t "$dst" {} +; \
    done

FROM ubuntu:24.04 AS bess
WORKDIR /src/bess
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git
COPY .github/bess.sha /bess.sha
RUN git init -q && git remote add origin https://github.com/krsna1729/bess.git \
 && git fetch -q --depth 1 origin "$(cat /bess.sha)" && git checkout -q FETCH_HEAD \
 && test "$(git rev-parse HEAD)" = "$(cat /bess.sha)" \
 && bash env/install-deps.sh runtime && bash env/install-deps.sh build
RUN set -eu; \
    for step in release-bootstrap release-configure release-build release-verify; do \
      python3 tools/ci_profile.py "$step" --cc gcc-14 --cxx g++-14 --name standalone; \
    done; \
    python3 tools/package_release.py deb --build build/standalone --version "$(cat /bess.sha)" --out /bess-debs; \
    dpkg -i /bess-debs/bess_*.deb /bess-debs/bess-dev_*.deb; \
    # Confirm the packaged daemon imports the distro's shared LGPL library.
    readelf -d /usr/local/bin/bessd | grep -E 'NEEDED.*\[libnuma\.so\.1\]'; \
    python3 -c 'import json; assert json.load(open("/usr/local/share/bess/build-info.json"))["commit"] == open("/bess.sha").read().strip()'

FROM ubuntu:24.04 AS runtime-base
RUN --mount=type=bind,from=bess,source=/bess-debs,target=/bess-debs \
    apt-get -o APT::Update::Error-Mode=any update \
 && apt-get dist-upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends libstdc++6 /bess-debs/bess_*.deb \
 && ! command -v python3 \
 && ! command -v python \
 && rm -rf /var/lib/apt/lists/* \
 && dpkg-query -W -f='${db:Status-Status}\t${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\n' \
    | awk -F '\t' '$1 == "installed" {sub(/^[^\t]*\t/, ""); print}' > /oci-packages.tsv

FROM runtime-base AS ubuntu-source
ARG VERSION
RUN --mount=type=bind,source=ci/release-ubuntu-source.sh,target=/release-ubuntu-source.sh \
    TMPDIR=/work bash /release-ubuntu-source.sh /oci-packages.tsv /ubuntu-source \
 && mkdir /dist \
 && tar -C /ubuntu-source -cf "/dist/upf-${VERSION}-linux-amd64.ubuntu-source.tar" .

FROM bess AS payload
WORKDIR /src/upf
COPY datapath ./datapath
COPY ci/test-memory.tsv ci/run_capped.py ./ci/
# The plugin uses the daemon's DPDK and protobuf exports and the same shared
# glog as the daemon. Loading a second DPDK or protobuf runtime can abort.
RUN set -eu; \
    pc=$(dpkg -L bess-dev | grep '/bess-dev\.pc$'); \
    CC=gcc-14 CXX=g++-14 PKG_CONFIG_PATH="${pc%/*}" \
      meson setup /plugin datapath --prefix=/ --libdir=lib; \
    meson compile -C /plugin upf_datapath; \
    meson install --no-rebuild -C /plugin --destdir /payload; \
    test -s /payload/lib/bess/modules/upf_datapath.desc; \
    plugin=/payload/lib/bess/modules/libupf_datapath.so; \
    readelf -d "$plugin" | sed -n 's/.*(NEEDED).*\[\([^]]*\)\].*/\1/p' > /plugin.needed; \
    if grep -E '^(librte_|libprotobuf|libabsl_|libgrpc|libutf8_)' /plugin.needed; then \
      echo 'the plugin links a library bessd contains' >&2; exit 1; fi; \
    glog=$(ldd /usr/local/bin/bessd | awk '$1 ~ /^libglog[.]so[.]/ && $2 == "=>" && $3 ~ /^\// {print $3}'); \
    test -f "$glog"; \
    glog_soname=$(readelf -d "$glog" | sed -n 's/.*(SONAME).*\[\([^]]*\)\].*/\1/p'); \
    test -n "$glog_soname"; \
    if grep -E '^libglog[.]so([.]|$)' /plugin.needed | grep -Fvx "$glog_soname"; then \
      echo 'the plugin and bessd use different copies of glog' >&2; exit 1; fi; \
    nm -D --undefined-only "$plugin" | awk '$1 == "U" {print $2}' | sed 's/@.*//' \
      | grep -E '^(rte_|per_lcore_|_ZN6google|_ZNK6google|_ZN4absl|_ZNK4absl)' | sort -u > /plugin.imports; \
    nm -D --defined-only /usr/local/bin/bessd "$glog" | awk 'NF == 3 {print $3}' \
      | sed 's/@.*//' | sort -u > /bessd.symbols; \
    missing=$(comm -23 /plugin.imports /bessd.symbols); \
    if [ -n "$missing" ]; then echo "neither bessd nor its glog exports: $missing" >&2; exit 1; fi; \
    dpdk_pc=$(python3 /src/bess/tools/bootstrap_dpdk.py --variant standalone --print-pkg-config-path); \
    dpdk_lib=${dpdk_pc%/pkgconfig}; \
    mkdir -p /payload/deps /payload/licenses; \
    cp /bess-debs/bess_*.deb /payload/deps/; \
    cp /src/bess/COPYING /payload/licenses/BESS; \
    cp -a "${dpdk_lib%/*/*}/license" /payload/licenses/DPDK; \
    cp /usr/local/share/bess/build-info.json /payload/bess-build-info.json; \
    # Include Debian notices for libraries that may contribute static code.
    # Shared runtime packages carry their own notices.
    python3 -c 'import json; [print(d["name"]) for d in json.load(open("/usr/local/share/bess/build-info.json"))["dependencies"] if d["name"] != "libdpdk"]' \
      | while read -r dep; do pkg-config --static --libs-only-l "$dep" 2>/dev/null || :; done \
      | tr ' ' '\n' | sed -n 's/^-l//p' | sort -u \
      | while read -r lib; do \
          f=$(gcc-14 -print-file-name="lib$lib.a"); [ -e "$f" ] || f=$(gcc-14 -print-file-name="lib$lib.so"); \
          [ -e "$f" ] && dpkg -S "$(readlink -f "$f")" 2>/dev/null || :; \
        done \
      | cut -d: -f1 | sort -u > /debian-packages; \
    test -s /debian-packages; \
    while read -r pkg; do \
      if [ -f "/usr/share/doc/$pkg/copyright" ]; then install -D -m 0644 "/usr/share/doc/$pkg/copyright" "/payload/licenses/debian/$pkg"; fi; \
    done < /debian-packages; \
    test -n "$(ls /payload/licenses/debian)"
COPY --from=controller /payload /payload
COPY --from=bess /src/bess/COPYING /payload/licenses/modules/github.com/krsna1729/bess/sdk/go/COPYING
COPY --from=controller /go-version /go-packages /
COPY --from=runtime-base /oci-packages.tsv /
COPY ci/release-sbom.py /release-sbom.py
COPY LICENSE /payload/LICENSE
COPY .github/bess.sha /payload/bess.sha
COPY deploy/upf.yaml deploy/upf-steer.yaml deploy/appliance.yaml deploy/session-major.yaml deploy/session-live.yaml /payload/deploy/
ARG VERSION
ARG REVISION
RUN python3 /release-sbom.py --version "$VERSION" --revision "$REVISION" \
      --go-version "$(cat /go-version)" --go-packages /go-packages --licenses /payload/licenses \
      --bess-spdx /usr/local/share/doc/bess/bess.spdx.json --runtime-packages /oci-packages.tsv \
      --output /payload/bin/upf.sbom.json \
 && mkdir /dist \
 && cp /payload/bin/upf.sbom.json "/dist/upf-${VERSION}-linux-amd64.sbom.json" \
 && tar -C /payload -czf "/dist/upf-${VERSION}-linux-amd64.tar.gz" .

FROM scratch AS assets
COPY --from=payload /dist/ /
COPY --from=ubuntu-source /dist/ /

FROM runtime-base AS runtime-files
COPY --from=payload /payload/bin/upfd /payload/bin/upf.sbom.json /usr/local/bin/
COPY --from=payload /payload/lib/ /usr/local/lib/upf/
COPY --from=payload /payload/deploy/ /usr/local/share/upf/
COPY --from=payload /payload/LICENSE /usr/local/share/upf/LICENSE
COPY --from=payload /payload/licenses/ /usr/local/share/upf/licenses/

# Export only the final filesystem. An inherited Ubuntu layer would ship
# superseded package bytes not covered by the installed-package source archive.
FROM scratch AS runtime
COPY --from=runtime-files / /
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ARG VERSION
ARG REVISION
LABEL org.opencontainers.image.title="UPF on BESS" \
      org.opencontainers.image.source="https://github.com/krsna1729/upf" \
      org.opencontainers.image.licenses="BSD-3-Clause" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
ENTRYPOINT ["/usr/local/bin/upfd"]
