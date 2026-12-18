#!/usr/bin/env python3
"""Install pinned public OpenAC assets of one profile in the Bonds-compatible native layout."""
import argparse
import gzip
import hashlib
import json
import os
import shutil
from pathlib import Path
import urllib.request

ROOT = Path(__file__).resolve().parent
# Profile: (assets.json group, asset id prefix). v2 is zkID 6.0.0, v1 is the Bonds-compatible zkID 5.0.0.
PROFILES = {"v2": ("openac-age-v2", "age-v2."), "v1": ("openac-age-v1", "")}


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def matches(path, size, sha256):
    return path.exists() and path.stat().st_size == size and digest(path) == sha256


def layout(destination, name):
    if name == "jwt_2k.r1cs":
        return destination / "build/jwt/jwt_js/jwt.r1cs"
    if name == "show.r1cs":
        return destination / "build/show/show_js/show.r1cs"
    if name.endswith(".graph"):
        return destination / "graphs" / name
    return destination / "keys" / name


def expand(compressed, expanded, asset):
    if compressed.stat().st_size != asset["gzipBytes"] or digest(compressed) != asset["gzipSha256"]:
        raise RuntimeError("Compressed asset checksum mismatch")
    with gzip.open(compressed, "rb") as source, expanded.open("wb") as output:
        remaining = asset["installedBytes"]
        while block := source.read(min(1024 * 1024, remaining + 1)):
            remaining -= len(block)
            if remaining < 0:
                raise RuntimeError("Expanded asset exceeds its pinned size")
            output.write(block)
    if not matches(expanded, asset["installedBytes"], asset["installedSha256"]):
        raise RuntimeError("Installed asset checksum mismatch")


def install(destination, profile):
    destination = destination.resolve()
    group, prefix = PROFILES[profile]
    manifest = json.loads((ROOT.parent / "assets.json").read_text())
    for asset in manifest:
        if asset.get("group") != group:
            continue
        name = asset["id"][len(prefix):]
        target = layout(destination, name)
        if matches(target, asset["installedBytes"], asset["installedSha256"]):
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        compressed = target.with_suffix(target.suffix + ".gz.part")
        expanded = target.with_suffix(target.suffix + ".part")
        # Local outputs of build-graphs.sh and build-assets.sh are used before any download.
        built = ROOT / "build/graphs" / name
        packaged = ROOT / "build/release" / (name + ".gz")
        try:
            if profile == "v2" and matches(built, asset["installedBytes"], asset["installedSha256"]):
                try:
                    os.link(built, expanded)
                except OSError:
                    shutil.copyfile(built, expanded)
                origin = "local build"
            elif profile == "v2" and matches(packaged, asset["gzipBytes"], asset["gzipSha256"]):
                expand(packaged, expanded, asset)
                origin = "local package"
            else:
                urllib.request.urlretrieve(asset["urls"][0], compressed)
                expand(compressed, expanded, asset)
                origin = "public download"
            expanded.replace(target)
            print(f"Verified {origin}: {asset['id']}")
        finally:
            compressed.unlink(missing_ok=True)
            expanded.unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("destination", type=Path, help="A directory named circom, matching the Bonds layout")
    parser.add_argument("--profile", choices=sorted(PROFILES), default="v2")
    args = parser.parse_args()
    if args.destination.name != "circom":
        raise SystemExit("The documents directory must be named circom")
    install(args.destination, args.profile)
