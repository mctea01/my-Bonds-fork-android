#!/usr/bin/env python3
"""Verify the openac-age-v2 files against VERSIONS.json and write reproducible gzip archives.

With --graphs only the two witness graphs are packaged (build-graphs.sh); without it all eight
files are (build-assets.sh): both R1CS, the four Spartan2 keys and both graphs. The archives and
build/release/assets.fragment.json are what the ZK assets workflow publishes to openac-age-v2 and
what native/assets.json pins. No Release is created here.
"""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ZKID = ROOT / ".cache/zkid/wallet-unit-poc"
RELEASE = "https://github.com/mctea01/my-Bonds-fork-android/releases/download/openac-age-v2/"
PREFIX = "age-v2."
GROUP = "openac-age-v2"
VERSION = "zkID 6.0.0"
LICENSE = "MIT (zkID circuits); GPL-3.0-or-later (circomlib 2.0.5 templates compiled into the circuit)"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def archive(data):
    # GzipFile fixes OS=255; gzip.compress(mtime=0) can use a host-specific
    # OS byte on Python 3.11/3.12. Exclude both filenames and timestamps.
    with io.BytesIO() as output:
        with gzip.GzipFile(filename="", mode="wb", fileobj=output, compresslevel=9, mtime=0) as compressed:
            compressed.write(data)
        return output.getvalue()


def files(versions, graphs_only):
    """(name, path, pinned length, pinned hash, roles) of every file to package."""
    out = [(name + ".graph", ROOT / "build/graphs" / (name + ".graph"), pin["bytes"], pin["sha256"], ["prover"])
           for name, pin in versions["graphs"].items()]
    if graphs_only:
        return out
    for name in ("jwt_2k", "show"):
        path = ZKID / "circom/build" / name / (name + ".r1cs")
        out.append((name + ".r1cs", path, path.stat().st_size if path.exists() else -1,
                    versions[name + "_r1cs_sha256"], ["prover"]))
    for name, pin in versions["keys"].items():
        path = ZKID / "ecdsa-spartan2/keys" / ("2k_" + name)
        roles = ["prover", "verifier"] if "verifying" in name else ["prover"]
        out.append((name, path, pin["bytes"], pin["sha256"], roles))
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--graphs", action="store_true", help="Package the witness graphs only")
    args = parser.parse_args()
    versions = json.loads((ROOT / "VERSIONS.json").read_text())
    output = ROOT / "build/release"
    output.mkdir(parents=True, exist_ok=True)
    packaged = []
    for name, path, size, pin, roles in files(versions, args.graphs):
        data = path.read_bytes()
        if len(data) != size or sha256(data) != pin:
            raise SystemExit(f"{name} does not match the pinned openac-age-v2 build")
        compressed = archive(data)
        (output / (name + ".gz")).write_bytes(compressed)
        packaged.append({"id": PREFIX + name, "backend": "OPENAC_SPARTAN2", "role": roles,
            "urls": [RELEASE + name + ".gz"], "gzipSha256": sha256(compressed), "gzipBytes": len(compressed),
            "installedSha256": pin, "installedBytes": len(data), "license": LICENSE,
            "group": GROUP, "version": VERSION})
    (output / "assets.fragment.json").write_text(json.dumps(packaged, indent=2, ensure_ascii=False) + "\n")
    print(f"Verified {len(packaged)} openac-age-v2 files and wrote deterministic gzip archives; no Release was created")


if __name__ == "__main__":
    main()
