#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Write the UPF release inventory from staged notices and build metadata."""

import argparse
import hashlib
import json
import re
from pathlib import Path


def go_modules(path, licenses):
    modules = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        fields = line.split()
        if not fields:  # go list emits blank lines for stdlib and the main module.
            continue
        if len(fields) != 2:
            raise ValueError(f"{path}:{number}: expected module path and version")
        module, version = fields
        if (
            not all(re.fullmatch(r"[A-Za-z0-9_~.-]+", part) and part not in {".", ".."}
                    for part in module.split("/"))
            or not re.fullmatch(r"v\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?", version)
        ):
            raise ValueError(f"{path}:{number}: invalid Go module path or version")
        if modules.setdefault(module, version) != version:
            raise ValueError(f"{path}:{number}: multiple versions of Go module {module}")
    if not modules:
        raise ValueError(f"{path}: no Go modules")

    entries = []
    for module, version in sorted(modules.items()):
        directory = licenses / "modules" / module
        if not directory.is_dir():
            raise ValueError(f"{directory}: missing packaged Go license notices")
        notices = sorted(
            f"licenses/modules/{module}/{file.name}" for file in directory.iterdir()
            if file.name.lower().startswith(("license", "copying", "notice", "patents"))
            and file.is_file() and file.stat().st_size
        )
        if not any(Path(notice).name.lower().startswith(("license", "copying", "notice"))
                   for notice in notices):
            raise ValueError(f"{directory}: missing packaged Go license notices")
        entries.append({"module": module, "version": version, "license": "NOASSERTION",
                        "license_notices": notices})
    return entries


def runtime_packages(path):
    packages = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        fields = line.split("\t")
        if len(fields) != 4:
            raise ValueError(f"{path}:{number}: expected four tab-separated dpkg-query fields")
        name, version, source, source_version = fields
        if (
            not re.fullmatch(r"[a-z0-9][a-z0-9+.-]+(?::[a-z0-9-]+)?", name)
            or not re.fullmatch(r"[a-z0-9][a-z0-9+.-]+", source)
            or not all(re.fullmatch(r"[0-9][A-Za-z0-9.+:~\-]*", value)
                       for value in (version, source_version))
        ):
            raise ValueError(f"{path}:{number}: invalid dpkg-query field")
        if name in packages:
            raise ValueError(f"{path}:{number}: duplicate binary package {name}")
        packages[name] = {
            "binary_package": name,
            "binary_version": version,
            "source_package": source,
            "source_version": source_version,
            "license": "NOASSERTION",
        }
        if name.split(":", 1)[0] == "libnuma1":
            packages[name]["license"] = "LGPL-2.1-only"
            packages[name]["license_notice"] = "/usr/share/doc/libnuma1/copyright"
    if not packages:
        raise ValueError(f"{path}: no OCI runtime packages")
    return [packages[name] for name in sorted(packages)]


def read_spdx(path):
    def object_pairs(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError(f"{path}: duplicate key in SPDX document")
        return result

    def invalid_constant(value):
        raise ValueError(f"{path}: invalid JSON constant {value}")

    with path.open(encoding="utf-8") as stream:
        document = json.load(stream, object_pairs_hook=object_pairs, parse_constant=invalid_constant)
    if (
        not isinstance(document, dict)
        or document.get("SPDXID") != "SPDXRef-DOCUMENT"
        or not isinstance(document.get("spdxVersion"), str)
        or not document["spdxVersion"].startswith("SPDX-")
        or not isinstance(document.get("packages"), list)
        or not document["packages"]
    ):
        raise ValueError(f"{path}: expected a BESS SPDX document with packages")
    return document


def artifact(root, path):
    with (root / path).open("rb") as stream:
        return {"path": path, "sha256": hashlib.file_digest(stream, "sha256").hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True, help="full UPF commit SHA")
    parser.add_argument("--version", required=True)
    parser.add_argument("--go-packages", type=Path, required=True, help="linked Go module/version rows")
    parser.add_argument("--go-version", required=True, help="Go toolchain version string")
    parser.add_argument("--licenses", type=Path, required=True, help="staged payload/licenses directory")
    parser.add_argument("--bess-spdx", type=Path, required=True)
    parser.add_argument("--runtime-packages", type=Path, required=True, help="OCI installed dpkg-query rows")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-fA-F]{40}", args.revision):
        parser.error("--revision must be a full 40-hex UPF commit SHA")
    if not re.fullmatch(r"\S+", args.version):
        parser.error("--version must be nonempty and contain no whitespace")
    if not args.go_version.strip() or not args.go_version.isprintable():
        parser.error("--go-version must be a nonempty toolchain string on one line")

    try:
        go_license = args.licenses / "Go"
        if not go_license.is_file() or not go_license.stat().st_size:
            raise ValueError(f"{go_license}: missing packaged Go toolchain license")
        go_notices = ["licenses/Go"]
        if (args.licenses / "Go.PATENTS").is_file():
            go_notices.append("licenses/Go.PATENTS")
        upf = {"revision": args.revision, "license": "BSD-3-Clause", "license_notices": ["LICENSE"]}
        root = args.licenses.parent
        debs = sorted((root / "deps").glob("bess_*.deb"))
        if len(debs) != 1:
            raise ValueError("expected one bundled BESS runtime package")
        inventory = {
            "schema_version": 1,
            "version": args.version,
            "upfd": {
                **upf,
                **artifact(root, "bin/upfd"),
                "linkage": "static Go executable; communicates with bessd via gRPC",
                "go_toolchain": {"version": args.go_version, "license_notices": go_notices},
                "go_modules": go_modules(args.go_packages, args.licenses),
            },
            "plugin": {
                **upf,
                **artifact(root, "lib/bess/modules/libupf_datapath.so"),
                "linkage": "shared plugin loaded by bessd; resolves BESS dependency symbols from bessd",
            },
            "bess": read_spdx(args.bess_spdx),
            "bess_package": artifact(root, debs[0].relative_to(root).as_posix()),
            "oci_runtime_packages": runtime_packages(args.runtime_packages),
        }
        args.output.write_text(json.dumps(inventory, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except (OSError, ValueError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")


if __name__ == "__main__":
    main()
