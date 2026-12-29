"""Local protocol adapter. x64check exposes COFF comparison only as a Python API."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    # Rust sends UTF-8. A Windows pipe can use a different text encoding.
    req = json.load(sys.stdin.buffer)
    checker = Path(req["checker"])
    sys.path.insert(0, str(checker.parent))
    import x64check as x
    if not checker.samefile(x.__file__) or digest(checker.read_bytes()) != req["checker_sha256"]:
        raise ValueError("wrong checker")
    pe = x.Pe(req["pe"])
    if digest(pe.data) != req["sha256"]:
        raise ValueError("image changed")
    va = pe.base + req["rva"]
    size = req["size"]
    if digest(pe.read(va, size)) != req["span_sha256"]:
        raise ValueError("different PE mapping")
    src = Path(req["source"]).read_bytes()
    if digest(src) != req["source_sha256"]:
        raise ValueError("source changed")
    with tempfile.TemporaryDirectory(prefix="callscope-check-") as root:
        folder = Path(root)
        (folder / "candidate.cpp").write_bytes(src)
        cmd = [req["compiler"], "/nologo", "/c", "/Gy", *req["flags"], "/Focandidate.obj", "candidate.cpp"]
        proc = subprocess.run(cmd, cwd=folder, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=90, check=False)
        if proc.returncode:
            return {"status": "unverified", "reason": "compile_failed", "exit": proc.returncode}
        obj = folder / "candidate.obj"
        coff = x.Coff(str(obj))
        result = {"object_sha256": digest(obj.read_bytes())}
        target, _ = x.find_target(coff, va, size)
        if target is None:
            return dict(result, status="unverified", reason="no_unique_function")
        sec = coff.sections[target["section"]]
        start = target["value"]
        if not sec["flags"] & 0x20000000 or not 0 <= start < len(sec["data"]):
            return dict(result, status="unverified", reason="bad_code_section")
        relocations = sum(start <= r[0] < start + size for r in sec["relocs"])
        errors = x.compare(coff, pe, target, va, size)
        result.update(status="mismatch" if errors else "exact", diagnostics=len(errors),
                      relocations=relocations, checker="x64check.compare")
        if errors:
            result["reason"] = ("code_bytes" if "bytes differ" in errors[0] else
                                "length" if "compiled function" in errors[0] else "relocation_or_resolution")
        return result


if __name__ == "__main__":
    try:
        print(json.dumps(main(), allow_nan=False))
    except subprocess.TimeoutExpired:
        print(json.dumps({"status": "unverified", "reason": "compiler_timeout"}))
    except Exception as error:
        print(json.dumps({"status": "unverified", "reason": "checker_error", "kind": type(error).__name__}))
