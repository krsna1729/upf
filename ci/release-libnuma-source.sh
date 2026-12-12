#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
set -euo pipefail
export LC_ALL=C

fail() { printf 'release-libnuma-source: %s\n' "$*" >&2; exit 1; }

[[ $# == 1 && -n $1 ]] || fail "usage: $0 OUTPUT_DIRECTORY"
output=$1
[[ ! -e $output && ! -L $output ]] || fail "output already exists: $output"

binary=$(dpkg-query -W -f='${db:Status-Status} ${Package} ${Architecture} ${Version} ${source:Package} ${source:Version}\n' libnuma1)
read -r status package arch version source source_version <<< "$binary"
[[ $binary != *$'\n'* && $status == installed && $package == libnuma1 &&
   -n $arch && -n $version && -n $source && -n $source_version ]] ||
    fail 'could not identify the installed libnuma1 and its exact source version'

scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
chmod 0755 "$scratch"
mkdir "$scratch/lists" "$scratch/download"
# Allow APT to keep its download sandbox when this runs as Docker root.
chown _apt "$scratch/download"

# Keep the Ubuntu suites, components, URIs and signing keys from the binary
# archive entries, but fetch only source indexes without touching runtime APT lists.
awk '
    BEGIN { RS = ""; ORS = "\n\n" }
    /(^|\n)Types:[[:blank:]]+deb([[:blank:]]|\n|$)/ {
        sub(/(^|\n)Types:[^\n]*/, "\nTypes: deb-src")
        sub(/^\n/, "")
        print
    }
' /etc/apt/sources.list.d/ubuntu.sources > "$scratch/ubuntu.sources"
[[ -s $scratch/ubuntu.sources ]] || fail 'no Ubuntu archive entries found'
apt=(apt-get -o "Dir::Etc::sourcelist=$scratch/ubuntu.sources"
     -o Dir::Etc::sourceparts=- -o "Dir::State::lists=$scratch/lists")
"${apt[@]}" -o APT::Update::Error-Mode=any update
(
    cd "$scratch/download"
    "${apt[@]}" source --only-source --download-only "$source=$source_version"

    shopt -s nullglob
    descriptors=(*.dsc)
    [[ ${#descriptors[@]} == 1 ]] || fail 'expected exactly one source descriptor'
    chown root:root -- . *
    dsc=${descriptors[0]}
    if ! grep -Fxq "Source: $source" "$dsc" || ! grep -Fxq "Version: $source_version" "$dsc"; then
        fail 'downloaded source descriptor does not match the installed package'
    fi

    # Verify each component against the descriptor before creating the output.
    awk '
        /^Checksums-Sha256:[[:blank:]]*$/ { checksums = 1; next }
        checksums && !/^[[:blank:]]/ { checksums = 0 }
        checksums {
            if (NF != 3 || $3 !~ /^[[:alnum:]][[:alnum:].+_~-]*$/) exit 1
            print $1 "  " $3
        }
    ' "$dsc" > "$scratch/components.sha256"
    sha256sum --check --strict "$scratch/components.sha256"

    printf 'Binary-Package: %s\nBinary-Architecture: %s\nBinary-Version: %s\nSource-Package: %s\nSource-Version: %s\n' \
        "$package" "$arch" "$version" "$source" "$source_version" > package.txt
    sha256sum -- * > "$scratch/SHA256SUMS"
    mv -- "$scratch/SHA256SUMS" .
)
mkdir -p -- "$(dirname -- "$output")"
mv -T --no-clobber -- "$scratch/download" "$output"
[[ ! -d $scratch/download ]] || fail "output already exists: $output"
