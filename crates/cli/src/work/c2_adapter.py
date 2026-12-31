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


def compiled_fingerprint(coff, sec, start, size, req):
    """Hash the extracted function span, normalized relocations, and unwind sections."""
    h = hashlib.sha256()
    h.update(b"callscope.compiled.v1\0")
    h.update(req["sha256"].encode("ascii"))
    h.update(f":{req['rva']}:{size}\0".encode("ascii"))
    h.update(sec["data"][start:start + size])
    syms = coff.symbols if hasattr(coff, "symbols") else []
    relocs = []
    for r in sec["relocs"]:
        off = r[0]
        if start <= off < start + size:
            r_type = r[2] if len(r) > 2 else 0
            r_sym = r[1] if len(r) > 1 else ""
            if isinstance(r_sym, int) and 0 <= r_sym < len(syms):
                r_sym = syms[r_sym].get("name", str(r_sym)) if isinstance(syms[r_sym], dict) else str(r_sym)
            addend = sec["data"][off:off + 4] if off + 4 <= len(sec["data"]) else b""
            relocs.append((off - start, int(r_type), str(r_sym), addend))
    relocs.sort()
    for rel_off, r_type, sym_name, addend in relocs:
        h.update(f"{rel_off}:{r_type}:{sym_name}:".encode("utf-8"))
        h.update(addend)
        h.update(b"\0")
    for s in sorted(coff.sections, key=lambda x: x.get("name", "")):
        sname = s.get("name", "")
        if sname.startswith((".xdata", ".pdata")):
            h.update(sname.encode("utf-8"))
            h.update(b"\0")
            h.update(s.get("data", b""))
            h.update(b"\0")
    return h.hexdigest()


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
                      relocations=relocations, checker="x64check.compare",
                      compiled_sha256=compiled_fingerprint(coff, sec, start, size, req))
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
