#!/usr/bin/env python3
"""Check that vendor/ is the dependency tree Cargo.lock names, and nothing else.

`make vendor` writes vendor/ with `cargo vendor --locked --versioned-dirs`:
one directory per registry package, named `<name>-<version>`, each holding a
`.cargo-checksum.json` with two members. `package` is the SHA-256 of the
`.crate` archive the directory was unpacked from, the same value Cargo.lock
records as `checksum`. `files` is the SHA-256 of every file of the directory.

This script reads both, without cargo and without the network, and fails on:

1. a directory of vendor/ that Cargo.lock does not name, or a registry
   package of Cargo.lock that has no directory;
2. a directory whose `package` checksum is not the `checksum` of Cargo.lock;
3. a file whose SHA-256 is not the one `files` records, a file `files` does
   not list, or a listed file that is missing.

It then prints one digest of the whole tree (every path with the hash of its
content, in sorted order), so that two trees can be compared by one line.

What it does not prove. Nothing here downloads an archive again, so the link
between the FILES of a directory and the `package` checksum is the one the
tree itself declares: someone who rewrites a file and its entry in `files`
leaves `package` intact, and passes. Only vendoring again from the registry,
on a machine that reaches it, and comparing the two digests tells. The
`vendor` CI job compares two trees it fetched itself: that shows vendoring
gives the same tree twice, and nothing about a tree that came from somewhere
else. No digest is published with a release.

Usage:  scripts/vendor_verify.py [--lock Cargo.lock] [--vendor vendor]
Exit:   0 the tree matches, 1 it does not, 2 it cannot be read.
"""
import argparse
import hashlib
import json
import pathlib
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
CHECKSUMS = ".cargo-checksum.json"
REGISTRY = "registry+"


def sha256_of(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as content:
        for block in iter(lambda: content.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def locked_packages(lock: pathlib.Path) -> dict[str, str]:
    """`<name>-<version>` to checksum, for every registry package of the lock."""
    with lock.open("rb") as content:
        packages = tomllib.load(content).get("package", [])
    locked = {}
    for package in packages:
        if not package.get("source", "").startswith(REGISTRY):
            # The crates of this repository: built from their own sources.
            continue
        name = f"{package['name']}-{package['version']}"
        if "checksum" not in package:
            raise ValueError(f"{name} is a registry package without a checksum")
        if name in locked:
            raise ValueError(f"{name} is locked twice")
        locked[name] = package["checksum"]
    return locked


def files_under(directory: pathlib.Path) -> set[str]:
    """Every file of `directory`, as a POSIX path relative to it."""
    return {
        path.relative_to(directory).as_posix()
        for path in directory.rglob("*")
        if path.is_file() or path.is_symlink()
    }


def check_package(directory: pathlib.Path, checksum: str) -> tuple[list[str], dict[str, str]]:
    """The faults of one vendored package, and the hash of each of its files."""
    name = directory.name
    try:
        declared = json.loads((directory / CHECKSUMS).read_text(encoding="utf-8"))
        package, listed = declared["package"], declared["files"]
    except (OSError, ValueError, KeyError, TypeError) as error:
        return [f"{name}: {CHECKSUMS} cannot be read ({error!r})"], {}
    if not isinstance(listed, dict):
        return [f"{name}: `files` of {CHECKSUMS} is not a table"], {}

    faults = []
    if package != checksum:
        faults.append(f"{name}: package checksum {package} is not the {checksum} of the lock")

    present = files_under(directory) - {CHECKSUMS}
    for unlisted in sorted(present - listed.keys()):
        faults.append(f"{name}: {unlisted} is not listed in {CHECKSUMS}")
    for missing in sorted(listed.keys() - present):
        faults.append(f"{name}: {missing} is listed in {CHECKSUMS} and absent")

    hashes = {}
    for path in sorted(present & listed.keys()):
        file = directory / path
        if file.is_symlink():
            faults.append(f"{name}: {path} is a symbolic link")
            continue
        hashes[path] = sha256_of(file)
        if hashes[path] != listed[path]:
            faults.append(f"{name}: {path} does not have the checksum {CHECKSUMS} records")
    return faults, hashes


def verify(lock: pathlib.Path, vendor: pathlib.Path) -> tuple[list[str], str, int]:
    """The faults of the tree, its digest, and how many packages it holds."""
    locked = locked_packages(lock)
    if not vendor.is_dir():
        raise FileNotFoundError(f"{vendor} is not a directory: run `make vendor` first")

    entries = sorted(vendor.iterdir())
    faults = [f"{entry.name}: not a directory" for entry in entries if not entry.is_dir()]
    vendored = {entry.name: entry for entry in entries if entry.is_dir()}
    for unlocked in sorted(vendored.keys() - locked.keys()):
        faults.append(f"{unlocked}: vendored, and not a registry package of the lock")
    for absent in sorted(locked.keys() - vendored.keys()):
        faults.append(f"{absent}: a registry package of the lock, and not vendored")

    tree = hashlib.sha256()
    for name in sorted(vendored.keys() & locked.keys()):
        package_faults, hashes = check_package(vendored[name], locked[name])
        faults.extend(package_faults)
        tree.update(f"{name} {locked[name]}\n".encode())
        for path, digest in sorted(hashes.items()):
            tree.update(f"{name}/{path} {digest}\n".encode())
    return faults, tree.hexdigest(), len(vendored)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--lock", type=pathlib.Path, default=ROOT / "Cargo.lock")
    parser.add_argument("--vendor", type=pathlib.Path, default=ROOT / "vendor")
    arguments = parser.parse_args()

    try:
        faults, digest, packages = verify(arguments.lock, arguments.vendor)
    except (OSError, ValueError, KeyError, tomllib.TOMLDecodeError) as error:
        print(f"vendor-verify: {error}", file=sys.stderr)
        return 2

    for fault in faults:
        print(f"vendor-verify: {fault}", file=sys.stderr)
    if faults:
        print(f"vendor-verify: {len(faults)} fault(s) in {arguments.vendor}", file=sys.stderr)
        return 1
    print(f"vendor-verify: {packages} package(s), each the one Cargo.lock names")
    print(f"vendor-verify: tree sha256 {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
