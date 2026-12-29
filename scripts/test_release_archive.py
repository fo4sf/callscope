#!/usr/bin/env python3
"""Verify and run a trusted CallScope release archive against a synthetic PE.

Run on the archive's native platform. Only the bundled programs are run.
The PE is input data. No installation, build tree, external worker or server.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import zipfile


COMMON_FILES = {
    "LICENSE", "README.md", "AGENT-WORK.md", "TESTING.md", "RELEASE-NOTES.md",
    "THIRD-PARTY-NOTICES.md", "scripts/callmap_sqlite.py", "HOSTED-QUEUE.md", "VERIFICATION.md",
    "deploy/hub/README.md", "deploy/hub/callscope-hub.service", "deploy/hub/nginx-location.conf",
    "sleigh/x86.ldefs", "sleigh/x86-64.sla", "sleigh/x86-64.pspec",
    "sleigh/x86-64-win.cspec", "sleigh/THIRD_PARTY_GHIDRA_LICENSE.txt",
    "sleigh/THIRD_PARTY_GHIDRA_NOTICE.txt",
}
MAX_UNPACKED = 512 * 1024 * 1024


def programs(windows: bool):
    """The verifier needs Windows and MSVC. The Hub runs on both."""
    if windows:
        return {"callscope.exe", "callscope-decomp.exe", "callscope-hub.exe", "callscope-verifier.exe"}
    return {"callscope", "callscope-decomp", "callscope-hub"}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def verify_checksum(archive: Path, manifest: Path | None):
    with archive.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    if manifest:
        expected = {}
        for row in manifest.read_text(encoding="utf-8-sig").splitlines():
            match = re.fullmatch(r"([0-9a-fA-F]{64}) [ *]([A-Za-z0-9._-]+)", row)
            require(match, "invalid SHA256SUMS line")
            value, name = match.groups()
            require(name not in expected, f"duplicate checksum for {name}")
            expected[name] = value.lower()
        require(expected.get(archive.name) == digest, "archive SHA-256 missing or incorrect")
    return digest


def unpack(archive: Path, scratch: Path, version: str, windows: bool):
    """Accept only exact package members. Never use the archive's extraction paths."""
    require(re.fullmatch(r"\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?", version), "invalid version")
    platform = "pc-windows-msvc" if windows else "unknown-linux-gnu"
    root = f"callscope-v{version}-x86_64-{platform}"
    require(archive.name == root + (".zip" if windows else ".tar.gz"), "wrong archive name")
    executables = programs(windows)
    paths = {f"{root}/{f}": scratch / root / f for f in COMMON_FILES | executables}
    dirs = {root, f"{root}/sleigh", f"{root}/scripts", f"{root}/deploy", f"{root}/deploy/hub"}
    seen = set()
    total = 0

    def member(name, size, directory, executable, reader):
        nonlocal total
        if directory:
            name = name.removesuffix("/")
        require(name not in seen, f"duplicate member: {name!r}")
        seen.add(name)
        if directory:
            require(name in dirs and size == 0, f"unexpected directory: {name!r}")
            return
        require(name in paths, f"unexpected file: {name!r}")
        dest = paths[name]
        total += size
        require(0 < size and total <= MAX_UNPACKED, f"invalid member size: {name!r}")
        is_program = dest.name in executables
        if not windows and is_program:
            require(executable, f"missing execute permission: {name!r}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        with reader() as src, dest.open("xb") as out:
            shutil.copyfileobj(src, out)
            require(out.tell() == size, f"size mismatch: {name!r}")
        if not windows and is_program:
            dest.chmod(0o700)

    if windows:
        with zipfile.ZipFile(archive) as package:
            for entry in package.infolist():
                kind = stat.S_IFMT(entry.external_attr >> 16)
                expected = stat.S_IFDIR if entry.is_dir() else stat.S_IFREG
                require(kind in (0, expected) and not entry.external_attr & 0x400,
                        "unexpected ZIP file type")
                require(entry.orig_filename == entry.filename, "ambiguous ZIP filename")
                member(entry.filename, entry.file_size, entry.is_dir(), False,
                       lambda: package.open(entry))
    else:
        with tarfile.open(archive, "r:gz") as package:
            for entry in package:
                require(entry.type in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE)
                        and entry.sparse is None, "unexpected tar file type")
                member(entry.name, entry.size, entry.isdir(), entry.mode & stat.S_IXUSR,
                       lambda: package.extractfile(entry))

    missing = set(paths) - seen
    require(not missing, f"missing archive members: {sorted(missing)}")
    return scratch / root


def clean_env(work: Path):
    # In particular, never inherit CALLSCOPE_*, loader paths or build tool paths.
    env = {k: str(work) for k in ("TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE")}
    if os.name == "nt":
        env["SystemRoot"] = env["WINDIR"] = os.environ["SystemRoot"]
        env["PATH"] = str(Path(env["SystemRoot"]) / "System32")
    else:
        env.update(PATH="/usr/bin:/bin", LANG="C.UTF-8")
    return env


def smoke(package: Path, work: Path, fixture: Path, version: str):
    work.mkdir()
    env = clean_env(work)
    pe = work / "test fixture.dll"
    shutil.copyfile(fixture, pe)
    suffix = ".exe" if os.name == "nt" else ""
    cli = package / ("callscope" + suffix)
    worker = package / ("callscope-decomp" + suffix)

    def run(*args, program=cli):
        result = subprocess.run([program, *args], cwd=work, env=env, timeout=60,
                                stdin=subprocess.DEVNULL, capture_output=True,
                                encoding="utf-8", errors="replace")
        require(result.returncode == 0,
                f"{program.name} {args[0]} exited {result.returncode}: {result.stderr[:500]}")
        return result.stdout.strip()

    require(run("--version") == f"callscope {version}", "CLI version mismatch")
    require(run("--version", program=worker).split()[:2] == ["callscope-decomp", version],
            "worker version mismatch")
    log = work / "progress log.jsonl"
    result = json.loads(run("dump", pe, "entry_alpha", "--mode", "both",
                            "--progress-log", log, "--json"))
    require(result["mode"] == "both" and result["count"] == len(result["functions"]) == 1,
            "wrong function count or mode")
    summary = result["summary"]
    require(summary["succeeded"] == 1 and summary["workers_used"] >= 1,
            "no successful native worker job")
    row = result["functions"][0]
    asm, c = row["asm"], row["decomp"]
    rva = asm["primary_rva"]
    require(asm["name"] == "entry_alpha" and asm["emitted_insns"] > 0
            and not asm["truncated"], "missing or truncated assembly")
    require(c["status"] == "ok" and c["primary_rva"] == rva
            and c["c_code"].strip() and c["c_ranges"], "missing or mismatched native C")

    counts = json.loads(run("progress", "summary", log, "--json"))
    require(counts["total_events"] == counts["tracked_functions"] == 1
            and counts["with_disassembly"] == counts["with_c_output"] == 1
            and counts["match_checked"] == counts["byte_exact"] == 0,
            "assembly and C output must not count as a checked match")
    db = work / "test map.sqlite3"
    batch, name = "archive-check", "AlphaVerified"
    run("map", "set-name", pe, hex(rva), name, "--confidence", "confirmed",
        "--batch", batch, "--map", db)

    def symbols(tier):
        exported = json.loads(run("map", "export-symbols", pe, "--min-confidence", tier,
                                  "--map", db))
        return {int(k, 16): v for k, v in exported.items()}

    require(symbols("confirmed") == {rva: name}, "confirmed map did not survive reopen")
    html = work / "offline snapshot.html"
    run("view", "--snapshot-html", html, "--pe", pe, "--map", db, "--progress", log)
    snapshot = re.search(r'<script id="callscope-snapshot" type="application/json">(.*?)</script>',
                         html.read_text(encoding="utf-8"), re.S)
    require(snapshot, "missing offline dashboard data")
    overview = json.loads(snapshot.group(1))["overview"]
    require(overview["with_disassembly"] == overview["with_c_output"] == 1
            and overview["status_counts"]["byte_exact"] == 0,
            "snapshot does not reflect the progress log")
    require(overview["map_loaded"] and overview["map_counts"]["confirmed"] == 1
            and not overview["source_errors"], "snapshot missing the mapped function")
    run("map", "rollback", "--batch", batch, "--map", db)
    require(symbols("ai_guess") == {}, "rollback left an active name")

    queue = work / "test team.sqlite3"
    key = "demo.entry_alpha"

    def request(action, *args):
        reply = json.loads(run("work", action, "--queue", queue, "--task", key, *args, "--json"))
        require(reply["ok"] is True and reply["schema"] == "callscope.work.v1",
                f"invalid work reply for {action}")
        return reply

    added = request("add", "--agent", "lead", "--note", "Review dashboard snapshot")["task"]
    require(added["task"] == key and added["status"] == "ready", "queue task missing")
    job = request("claim", "--agent", "analyst")["task"]
    require(job["status"] == "claimed" and job["owner"] == "analyst" and job["token"] > 0,
            "queue claim failed")
    token = str(job["token"])
    submitted = request("submit", "--agent", "analyst", "--token", token,
                        "--evidence", html.name)["task"]
    require(submitted["status"] == "submitted" and submitted["evidence"] == html.name,
            "queue submission lost evidence")
    accepted = request("accept", "--agent", "reviewer", "--token", token)["task"]
    require(accepted["status"] == "accepted" and accepted["reviewer"] == "reviewer",
            "queue review missing")
    for goal, state, progress in (("accepted", "reached", 1), ("exact_bytes", "exhausted", 0)):
        step = json.loads(run("work", "next", "--queue", queue, "--agent", "analyst",
                              "--goal", goal, "--target", "1", "--json"))
        require(step["state"] == state and step["progress"] == progress and step["task"] is None,
                "manual work must only count toward the acceptance goal")
    events = request("history")["events"]
    require([(e["action"], e["agent"]) for e in events] == [
        ("add", "lead"), ("claim", "analyst"), ("submit", "analyst"), ("accept", "reviewer")
    ] and all(e["task"] == key and e["token"] == job["token"] for e in events[1:]),
            "unexpected work history after reopen")
    # The JSON envelope is versioned separately from the on-disk queue.
    with queue.open("rb") as stream:
        header = stream.read(72)
    require(header[68:72] == b"CSW1" and int.from_bytes(header[60:64], "big") == 3,
            "unexpected SQLite work queue format")
    hub = package / ("callscope-hub" + suffix)
    board = work / "test board.sqlite3"
    require(json.loads(run("init", "--db", board, "--project", "archive-check", program=hub))
            == {"project": "archive-check"}, "Hub could not create a board")
    member = json.loads(run("invite", "--db", board, "--id", "lead", "--role", "admin", program=hub))
    require(member["id"] == "lead" and re.fullmatch(r"csh_[0-9a-f]{64}", member["key"]),
            "Hub invitation failed")
    if os.name == "nt":
        require(run("--help", program=package / "callscope-verifier.exe").startswith("callscope-verifier pin"),
                "verifier did not start")
    return {"instructions": asm["emitted_insns"], "c_ranges": len(c["c_ranges"]),
            "progress_events": counts["total_events"], "match_checked": counts["match_checked"],
            "byte_exact": counts["byte_exact"], "queue_version": 3,
            "map_reopen": True, "dashboard_snapshot": True, "rollback": True, "work_review": True, "hub_board": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--fixture", required=True, type=Path, help="Synthetic PE exporting entry_alpha")
    parser.add_argument("--version", required=True, help="Expected version without the tag prefix")
    parser.add_argument("--checksum", type=Path, help="Optional SHA256SUMS.txt manifest")
    args = parser.parse_args()
    digest = verify_checksum(args.archive, args.checksum)
    with tempfile.TemporaryDirectory(prefix="CallScope release ") as tmp:
        scratch = Path(tmp)
        package = unpack(args.archive, scratch, args.version, os.name == "nt")
        checks = smoke(package, scratch / "isolated run", args.fixture, args.version)
    print(json.dumps({"archive": args.archive.name, "sha256": digest,
                      "checksum_verified": args.checksum is not None, **checks}, sort_keys=True))


if __name__ == "__main__":
    main()
