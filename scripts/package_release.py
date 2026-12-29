#!/usr/bin/env python3
"""Stage, checksum and smoke-test one native release on its target OS (Python 3.11+)."""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DOCUMENTS = ("README.md", "AGENT-WORK.md", "TESTING.md", "RELEASE-NOTES.md", "THIRD-PARTY-NOTICES.md",
             "LICENSE", "scripts/callmap_sqlite.py", "HOSTED-QUEUE.md", "VERIFICATION.md",
             "deploy/hub/README.md", "deploy/hub/callscope-hub.service", "deploy/hub/nginx-location.conf")
SPEC_FILES = ("x86.ldefs", "x86-64.sla", "x86-64.pspec", "x86-64-win.cspec",
              "THIRD_PARTY_GHIDRA_LICENSE.txt", "THIRD_PARTY_GHIDRA_NOTICE.txt")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--hub", type=Path, required=True)
    parser.add_argument("--verifier", type=Path, help="Required on Windows, not packaged on Linux")
    parser.add_argument("--sleigh", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    parser.add_argument("--tag", help="Require the Git tag to match the workspace version")
    args = parser.parse_args()
    version = tomllib.loads((ROOT / "Cargo.toml").read_text("utf-8"))["workspace"]["package"]["version"]
    tag = "v" + version
    if args.tag is not None and args.tag != tag:
        parser.error(f"release tag {args.tag!r} does not match {tag}")
    if sys.platform not in ("win32", "linux"):
        parser.error("release builds require a Windows or Linux host")
    windows = os.name == "nt"
    suffix = ".exe" if windows else ""
    triple = "x86_64-pc-windows-msvc" if windows else "x86_64-unknown-linux-gnu"
    folder = f"callscope-{tag}-{triple}"
    filename = folder + (".zip" if windows else ".tar.gz")
    inputs = {f: ROOT / f for f in DOCUMENTS}
    inputs.update({f"sleigh/{f}": args.sleigh / f for f in SPEC_FILES})
    inputs["callscope" + suffix] = args.cli
    inputs["callscope-decomp" + suffix] = args.worker
    inputs["callscope-hub" + suffix] = args.hub
    if windows != (args.verifier is not None):
        parser.error("--verifier is required on Windows and unavailable on Linux")
    if windows:
        inputs["callscope-verifier.exe"] = args.verifier
    for path in (*inputs.values(), args.fixture):
        if not path.is_file() or path.is_symlink() or path.stat().st_size == 0:
            parser.error(f"missing, empty or linked input {path}")
    args.out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.out) as stage:
        archive = Path(stage) / filename
        sums = Path(stage) / "SHA256SUMS.txt"
        if windows:
            with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as package:
                for name, path in sorted(inputs.items()):
                    package.write(path, f"{folder}/{name}")
        else:
            with tarfile.open(archive, "x:gz", dereference=True) as package:
                for name, path in sorted(inputs.items()):
                    package.add(path, f"{folder}/{name}", recursive=False)
        with archive.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        sums.write_text(f"{digest}  {filename}\n", encoding="ascii", newline="\n")
        subprocess.run([sys.executable, "-I", "-B", str(ROOT / "scripts/test_release_archive.py"),
                        "--version", version, "--archive", archive, "--checksum", sums,
                        "--fixture", args.fixture], check=True)
        # Only expose a native archive after a successful isolated extraction and test.
        os.replace(archive, args.out / filename)
        os.replace(sums, args.out / sums.name)


if __name__ == "__main__":
    main()
