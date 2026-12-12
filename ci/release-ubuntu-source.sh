#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
set -euo pipefail
export LC_ALL=C

fail() { printf 'release-ubuntu-source: %s\n' "$*" >&2; exit 1; }

[[ $# == 2 && -n $1 && -n $2 ]] || fail "usage: $0 INSTALLED_TSV OUTPUT_DIRECTORY"
installed=$1
output=$2
[[ ! -e $output && ! -L $output ]] || fail "output already exists: $output"

tmpdir=${TMPDIR:-build/run}
mkdir -p -- "$tmpdir"
scratch=$(cd -- "$tmpdir" && mktemp -d -- "$PWD/ubuntu-source.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
chmod 0755 "$scratch"
mkdir "$scratch/lists" "$scratch/download" "$scratch/output"
cp -- "$installed" "$scratch/output/oci-packages.tsv"

# BESS is installed from a local package; the separately pinned Git commit is
# its source. Keep its binary row in the inventory but not in the APT requests.
awk -F '\t' '
    NF != 4 ||
    $1 !~ /^[a-z0-9][a-z0-9+.-]*(:[a-z0-9-]+)?$/ ||
    $3 !~ /^[a-z0-9][a-z0-9+.-]*$/ ||
    $2 !~ /^[[:alnum:]][[:alnum:].+:~-]*$/ ||
    $4 !~ /^[[:alnum:]][[:alnum:].+:~-]*$/ {
        print "release-ubuntu-source: invalid installed TSV row " NR > "/dev/stderr"
        exit 1
    }
    $1 != "bess" { print $3 "\t" $4 }
' "$scratch/output/oci-packages.tsv" | sort -u > "$scratch/sources.tsv"
[[ -s $scratch/sources.tsv ]] || fail 'no Ubuntu packages in installed TSV'

requests=()
while IFS=$'\t' read -r source version; do
    requests+=("$source=$version")
done < "$scratch/sources.tsv"

# Allow APT to keep its download sandbox when this runs as Docker root.
if (( EUID == 0 )); then
    chown _apt "$scratch/download"
fi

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
    "${apt[@]}" source --only-source --download-only "${requests[@]}" ||
        fail 'exact source download failed; check the installed versions against the Ubuntu archive or use its matching snapshot'
    if (( EUID == 0 )); then
        chown root:root -- . *
    fi
)
(
    cd "$scratch/output"
    sha256sum oci-packages.tsv > SHA256SUMS
    while IFS=$'\t' read -r source version; do
        # Debian archive filenames omit the epoch; descriptor versions do not.
        dsc="${source}_${version#*:}.dsc"
        descriptor="$scratch/download/$dsc"
        if ! grep -Fxq "Source: $source" "$descriptor" ||
           ! grep -Fxq "Version: $version" "$descriptor"; then
            fail "missing matching source descriptor for $source=$version"
        fi

        # Keep only the original descriptor and every file it declares. Stage
        # hard links to avoid copying downloads (all are on the same filesystem).
        awk '
            /^Checksums-Sha256:[[:blank:]]*$/ { checksums = 1; next }
            checksums && !/^[[:blank:]]/ { checksums = 0 }
            checksums {
                if (NF != 3 || length($1) != 64 || $1 !~ /^[[:xdigit:]]+$/ ||
                    $2 !~ /^[0-9]+$/ || $3 !~ /^[[:alnum:]][[:alnum:].+_~-]*$/ ||
                    seen[$3]++) exit 1
                print $1 "\t" $3
                count++
            }
            END { if (!count) exit 1 }
        ' "$descriptor" > "$scratch/components.tsv" ||
            fail "invalid source checksums for $source=$version"

        destination="sources/$source/$version"
        mkdir -p -- "$destination"
        ln -- "$descriptor" "$destination/"
        sha256sum -- "$destination/$dsc" >> SHA256SUMS
        while IFS=$'\t' read -r digest file; do
            ln -- "$scratch/download/$file" "$destination/"
            printf '%s  %s/%s\n' "$digest" "$destination" "$file" >> SHA256SUMS
        done < "$scratch/components.tsv"
    done < "$scratch/sources.tsv"
    sha256sum --check --strict --quiet SHA256SUMS
)
mkdir -p -- "$(dirname -- "$output")"
mv -T --no-clobber -- "$scratch/output" "$output"
[[ ! -d $scratch/output ]] || fail "output already exists: $output"
