#!/usr/bin/env python3
"""Reproduce only synthetic reference hashes; never print witness/input data."""
import hashlib
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent.parent


def main():
    subprocess.run(["python3", "-I", str(ROOT / "prepare.py")], check=True)
    circom = ROOT / ".cache/zkid/wallet-unit-poc/circom"
    output = ROOT / "build/wasm-vectors"
    output.mkdir(parents=True, exist_ok=True)
    for name, folder, expected in [
        ("jwt_2k", "jwt", "a7b052edcdb64e44ff4c140abcd429a3699cfc511f51aa5cec6e0cdb7ce3b1b2"),
        ("show", "show", "c899982a27c86acbddfc786e406624cda64fe33cedfe8dbb28c044692aea5431"),
    ]:
        generated = circom / f"build/{name}/{name}_js"
        target = output / (name + ".wtns")
        subprocess.run(["node", str(generated / "generate_witness.js"),
            str(generated / (name + ".wasm")), str(circom / f"inputs/{folder}/2k/default.json"),
            str(target)], check=True)
        with target.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if digest != expected:
            raise SystemExit("Synthetic reference witness differs from the pinned vector")
    print("Circom wasm synthetic reference vectors reproduced")


if __name__ == "__main__":
    main()
