#!/usr/bin/env python3
"""Clean-room interoperability bridge connecting `callscope`, `NoahBPeterson/c2scope`,
and `chaosen3/open-decomp-library` (`odl`).

100% Python 3.12 standard library (zero external dependencies).

Subcommands:
  from-c2build <c2builds.json> --out <symbols.json> [--pdb-only] [--include-globals] [--provenance-out <prov.json>] [--json]
      Convert `c2scope/tools/c2builds/*.json` public PDB `S_PUB32` entries into a pure
      `callscope --symbols` overlay JSON map, writing build provenance metadata separately.

  from-odl-pdb <pdb_symbols.json> --out <symbols.json> [--include-globals] [--image-base <addr>] [--provenance-out <prov.json>] [--json]
      Convert `odl/pdb_reader.py` exported symbol JSON into a pure `callscope --symbols`
      overlay JSON map, writing PDB provenance metadata separately.

  suggest-tools <bundle.json> --func <rva_or_name> [--toolchain x64/msvc-19.29] [--json]
      Emit a strictly zero-leak diagnostic summary, tailored `c2scope` CLI commands
      (using symbolic placeholders, never raw RVAs/bytes/assembly), and a zero-leak
      `odl` `find_fix` query payload. Fail-closed audited against D-PIP-34 and ODL
      clean-room rules before output.
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib
import re
import sys
from typing import Any

CALLMAP_SCHEMA_V1 = "callmap.v1"
SYMBOL_PROVENANCE_SCHEMA_V1 = "callscope.symbol_provenance.v1"
SUGGEST_TOOLS_SCHEMA_V1 = "callscope.bridge_suggest.v1"


class CleanRoomLeakError(ValueError):
    """Raised when generated zero-leak output trips a clean-room or secret guard."""


# ---------------------------------------------------------------------------
# Fail-closed clean-room leak auditor (mirrors crates/export/src/safe_summary.rs
# + chaosen3/open-decomp-library odl/guard.py).
# ---------------------------------------------------------------------------

_LEAK_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "LEAK_HARD:module_offset",
        re.compile(r"(?i)\.(?:exe|dll|sys|ocx|drv|so|dylib)\s*\+\s*(?:0x[0-9a-f]+|[0-9a-f]{4,})"),
    ),
    (
        "LEAK_HARD:hex_literal",
        re.compile(r"(?i)(?:(?:^|[^0-9a-z])0x[0-9a-f]+|[a-z]0x[0-9a-f]{3,})(?:$|[^0-9a-z])"),
    ),
    (
        "LEAK_HARD:win64_va",
        re.compile(
            r"(?:^|[^0-9])0*(?:(?:14|18)[0-9a-fA-F]{7}|7[fF]{2}[0-9a-fA-F]{9})(?:$|[^0-9a-fA-F]|[A-F][a-z])"
        ),
    ),
    (
        "LEAK_HARD:addr_label",
        re.compile(r"(?i)\b(?:rva|va|image_?base)\s*[:=#]?\s*(?:0x)?[0-9a-f]{3,}\b"),
    ),
    (
        "LEAK_HARD:ghidra_type",
        re.compile(r"(?i)(?:^|[^0-9a-z])undefined(?:1|2|4|8|16)(?:$|[^0-9a-z])"),
    ),
    (
        "LEAK_HARD:glued_hook_offset",
        re.compile(
            r"(?i)(?:^|[^0-9a-z])[a-z0-9]*(?:hook|detour|trampoline|callsite|thunk|stub|vtable|vtbl|func|addr|offset)[0-9]{5,}(?:$|[^0-9a-z])"
        ),
    ),
    (
        "LEAK_HARD:asm_insn",
        re.compile(
            r"(?i)\b(?:mov(?:zx|sx|sxd|aps|ups|dqa|dqu|ss|sd)?|lea|push|pop|sub|add|xor|and|or|"
            r"shl|shr|sar|imul|cmp|test|jmp|je|jne|jg|jge|jl|jle|ja|jae|jb|jbe|jz|jnz|call|xchg|"
            r"cmov[a-z]{1,2})\s+(?:(?:qword|dword|word|byte|xmmword)\s+ptr\s*\[|"
            r"\[(?:rip|rsp|rbp|rax|rbx|rcx|rdx|rsi|rdi|r[89]|r1[0-5])\b|"
            r"(?:rax|rbx|rcx|rdx|rsi|rdi|rsp|rbp|eax|ebx|ecx|edx|esi|edi|esp|ebp|"
            r"r[89]d?|r1[0-5]d?|xmm(?:1[0-5]|[0-9]))\b)"
        ),
    ),
    (
        "LEAK_HARD:asm_mem_operand",
        re.compile(
            r"(?i)(?:\b(?:qword|dword|word|byte|xmmword)\s+ptr\s*\[|"
            r"\[(?:rip|rsp|rbp|rax|rbx|rcx|rdx|rsi|rdi|r[89]|r1[0-5])\s*[+\-])"
        ),
    ),
    (
        "LEAK_WORD:re_tool",
        re.compile(
            r"(?i)(?:^|[^A-Za-z0-9])(?:decompil[a-z]*|disassembl[a-z]*|ghidra|ida(?:64|pro|free)?|"
            r"hex-?rays|hexrays|x64dbg|ollydbg|radare2|binary\s*ninja|binja)(?:$|[^A-Za-z0-9])"
        ),
    ),
    (
        "LEAK_SECRET:token",
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
            r"sk-[A-Za-z0-9_-]{20,}|(?:f4b|odl)_[A-Za-z0-9]{8}_[A-Za-z0-9_-]{20,}|"
            r"AKIA[0-9A-Z]{16})\b|-----BEGIN [A-Z ]*PRIVATE KEY-----"
        ),
    ),
    (
        "LEAK_HARD:byte_string",
        re.compile(r"(?:\\x[0-9A-Fa-f]{2}){4,}"),
    ),
    (
        "LEAK_HARD:listing_row",
        re.compile(r"^\s*(?:0x)?[0-9A-Fa-f]{6,16}h?:?\s+(?:[0-9A-Fa-f]{2}\s+){1,15}[a-z][a-z0-9.]{1,10}\b", re.M),
    ),
    (
        "LEAK_HARD:user_path",
        re.compile(r"(?:[A-Za-z]:\\Users\\|/home/[A-Za-z0-9_.-]+/)"),
    ),
)

_IDENT_WITH_UNDERSCORE_RE = re.compile(r"[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+")
_DISASM_AUTO_PREFIXES = frozenset(
    {
        "vftable",
        "qword",
        "dword",
        "stru",
        "vtbl",
        "word",
        "byte",
        "sub",
        "loc",
        "off",
        "unk",
        "fun",
        "dat",
        "lab",
        "ptr",
        "ext",
    }
)
_HOOK_EXACT_PREFIXES = frozenset(
    {
        "hook",
        "patch",
        "detour",
        "trampoline",
        "fn",
        "func",
        "callsite",
        "thunk",
        "stub",
        "vtable",
        "vtbl",
        "sym",
        "addr",
        "offset",
        "rva",
        "va",
    }
)
_HOOK_COMPOUND_SUFFIXES = (
    "hook",
    "detour",
    "trampoline",
    "callsite",
    "thunk",
    "stub",
    "vtable",
    "vtbl",
    "func",
    "addr",
    "offset",
)
_HOOK_CAMEL_SUFFIXES = ("Patch", "Fn", "Sym", "Rva", "Va")


def _check_underscored_hex_ident(ident: str, hits: list[str]) -> None:
    parts = ident.split("_")
    for idx in range(1, len(parts)):
        prev = parts[idx - 1]
        seg = parts[idx]
        if not prev or len(seg) < 3 or not all(c in "0123456789abcdefABCDEF" for c in seg):
            continue
        has_digit = any(c.isdigit() for c in seg)
        if not has_digit:
            continue
        has_hex_alpha = any(c in "abcdefABCDEF" for c in seg)
        is_mixed_hex = has_digit and has_hex_alpha
        prev_low = prev.lower()

        if prev_low in _DISASM_AUTO_PREFIXES:
            hits.append(f"[LEAK_HARD:auto_symbol] matched {f'{prev}_{seg}'!r}")
            continue

        is_hook_label = (
            prev_low in _HOOK_EXACT_PREFIXES
            or any(prev_low.endswith(s) for s in _HOOK_COMPOUND_SUFFIXES)
            or any(prev.endswith(s) for s in _HOOK_CAMEL_SUFFIXES)
        )
        if is_hook_label and (len(seg) >= 5 or (len(seg) >= 4 and is_mixed_hex)):
            hits.append(f"[LEAK_HARD:auto_symbol] matched {f'{prev}_{seg}'!r}")
            continue

        if len(seg) >= 6 and is_mixed_hex:
            hits.append(f"[LEAK_HARD:embedded_hex_addr] matched {f'{prev}_{seg}'!r}")

_BYTE_PATTERN_RE = re.compile(
    r"(?:^|[^0-9A-Za-z_])((?:[0-9A-Fa-f]{2}|\?\??)(?:\s+(?:[0-9A-Fa-f]{2}|\?\??)){3,})(?:$|[^0-9A-Za-z_])"
)


def _looks_like_byte_signature(seq: str) -> bool:
    tokens = seq.split()
    if len(tokens) < 4:
        return False
    hex_count = 0
    has_wildcard = False
    has_digit = False
    all_upper_hex = True
    repeated_pad = 0
    for tok in tokens:
        if tok in ("?", "??"):
            has_wildcard = True
        elif len(tok) == 2 and all(c in "0123456789abcdefABCDEF" for c in tok):
            hex_count += 1
            if any(c.isdigit() for c in tok):
                has_digit = True
            if any("a" <= c <= "f" for c in tok):
                all_upper_hex = False
            if tok.lower() in {"cc", "ff", "ee", "dd", "aa", "bb"}:
                repeated_pad += 1
        else:
            return False
    if hex_count == 0:
        return False
    if has_wildcard:
        return has_digit or hex_count >= 2 or all_upper_hex
    return has_digit or all_upper_hex or repeated_pad >= 3


def check_clean_room_leaks(text: str) -> list[str]:
    """Audit `text` against zero-address clean-room (D-PIP-34) and ODL leak rules. Empty list == verified clean."""
    hits: list[str] = []
    for code, pat in _LEAK_RULES:
        for m in pat.finditer(text):
            hits.append(f"[{code}] matched {m.group(0)!r}")
    for m in _IDENT_WITH_UNDERSCORE_RE.finditer(text):
        _check_underscored_hex_ident(m.group(0), hits)
    for m in _BYTE_PATTERN_RE.finditer(text):
        seq = m.group(1)
        if _looks_like_byte_signature(seq):
            hits.append(f"[LEAK_HARD:byte_signature] matched {seq!r}")
    return hits


def _audit_obj_leaves(obj: Any, path: str = "$") -> list[str]:
    """Recursively check every unescaped Python string leaf (and dict key) for clean-room leaks."""
    hits: list[str] = []
    if isinstance(obj, str):
        for h in check_clean_room_leaks(obj):
            hits.append(f"{path}: {h}")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            hits.extend(_audit_obj_leaves(str(k), f"{path}.<key:{k!r}>"))
            hits.extend(_audit_obj_leaves(v, f"{path}.{k}"))
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            hits.extend(_audit_obj_leaves(item, f"{path}[{idx}]"))
    return hits


def sanitize_symbolic_name(raw: str | None, fallback: str = "[unnamed]") -> str:
    """Return a clean symbolic identifier, redacting any name that triggers a clean-room leak rule."""
    if not raw or not str(raw).strip():
        return fallback
    trimmed = str(raw).strip()
    if not check_clean_room_leaks(trimmed):
        return trimmed
    return "[redacted]"


# ---------------------------------------------------------------------------
# Address parsing & symbol overlay normalization
# ---------------------------------------------------------------------------

def _parse_addr(val: Any, *, hex_default: bool = False) -> int:
    if isinstance(val, bool):
        raise ValueError(f"invalid address value: {val!r}")
    if isinstance(val, int):
        if val < 0:
            raise ValueError(f"negative address: {val}")
        return val
    s = str(val).strip()
    if not s:
        raise ValueError("empty address string")
    if s.lower().startswith("0x"):
        return int(s[2:], 16)
    if hex_default:
        return int(s, 16)
    if all(c in "0123456789abcdefABCDEF" for c in s) and any(c in "abcdefABCDEF" for c in s):
        return int(s, 16)
    return int(s, 10)


def _normalize_rva(raw_addr: int, image_base: int) -> int:
    if image_base > 0 and raw_addr >= image_base:
        rva = raw_addr - image_base
    else:
        rva = raw_addr
    if rva < 0 or rva > 0xFFFFFFFF:
        raise ValueError(f"address 0x{raw_addr:x} exceeds 32-bit RVA range (image_base=0x{image_base:x})")
    return rva


def _default_provenance_path(out_path: pathlib.Path) -> pathlib.Path:
    stem = out_path.stem
    return out_path.with_name(f"{stem}.provenance.json")


def _write_json(path: pathlib.Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# 1. from-c2build: c2scope/tools/c2builds/*.json -> callscope --symbols overlay
# ---------------------------------------------------------------------------

def convert_c2build(
    c2build_path: pathlib.Path,
    out_path: pathlib.Path,
    *,
    pdb_only: bool = False,
    include_globals: bool = False,
    provenance_out: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Convert `c2scope/tools/c2builds/*.json` into a clean `callscope --symbols` overlay JSON.

    Build provenance metadata is written to a separate sidecar JSON file so `<symbols.json>`
    remains a pure RVA->name map compatible with `pe64::SymbolTable::load_json_str`.
    """
    data = json.loads(c2build_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("c2builds JSON root must be an object")
    funcs = data.get("functions")
    if not isinstance(funcs, dict):
        raise ValueError("c2builds JSON missing 'functions' object")

    image_base_raw = data.get("image_base", 0)
    image_base = _parse_addr(image_base_raw, hex_default=True) if image_base_raw else 0

    rva_to_name: dict[int, str] = {}
    decorated_aliases: dict[str, str] = {}
    source_tag_counts: collections.Counter[str] = collections.Counter()
    skipped_count = 0
    total_input = 0

    for sym_name, entry in funcs.items():
        total_input += 1
        raw_addr: int | None = None
        source_tag = "unknown"
        decorated: str | None = None

        if isinstance(entry, list) and entry:
            raw_addr = _parse_addr(entry[0], hex_default=True)
            if len(entry) >= 3 and entry[2] is not None:
                source_tag = str(entry[2])
            if len(entry) >= 4 and isinstance(entry[3], str) and entry[3]:
                decorated = entry[3]
        elif isinstance(entry, dict):
            for k in ("rva", "va", "addr", "address", "offset"):
                if k in entry and entry[k] is not None:
                    raw_addr = _parse_addr(entry[k], hex_default=True)
                    break
            if entry.get("source") is not None:
                source_tag = str(entry["source"])
            if isinstance(entry.get("decorated"), str) and entry["decorated"]:
                decorated = entry["decorated"]
        elif isinstance(entry, (str, int)):
            raw_addr = _parse_addr(entry, hex_default=True)

        source_tag_counts[source_tag] += 1
        if raw_addr is None:
            skipped_count += 1
            continue
        if pdb_only and source_tag.lower() != "pdb":
            skipped_count += 1
            continue

        rva = _normalize_rva(raw_addr, image_base)
        rva_to_name[rva] = str(sym_name)
        if decorated and decorated != sym_name:
            decorated_aliases[f"0x{rva:x}"] = decorated

    globals_exported = 0
    if include_globals and isinstance(data.get("globals"), dict):
        for g_name, g_val in data["globals"].items():
            if g_val is None:
                continue
            try:
                g_addr = _parse_addr(g_val, hex_default=True)
                g_rva = _normalize_rva(g_addr, image_base)
            except ValueError:
                continue
            if g_rva not in rva_to_name:
                rva_to_name[g_rva] = str(g_name)
                globals_exported += 1

    # Pure sorted RVA-hex -> symbol name map for `callscope --symbols`
    overlay: dict[str, str] = {f"0x{rva:x}": rva_to_name[rva] for rva in sorted(rva_to_name)}
    _write_json(out_path, overlay)

    prov_path = provenance_out if provenance_out is not None else _default_provenance_path(out_path)
    provenance: dict[str, Any] = {
        "schema": SYMBOL_PROVENANCE_SCHEMA_V1,
        "source_kind": "c2scope_c2build",
        "source_file": c2build_path.name,
        "symbols_file": out_path.name,
        "version": data.get("version"),
        "arch": data.get("arch"),
        "c2_sha256": data.get("c2_sha256"),
        "image_base": image_base,
        "image_base_hex": f"0x{image_base:x}",
        "gen17": bool(data.get("gen17", False)),
        "partial": bool(data.get("partial", False)),
        "pdb_only": pdb_only,
        "include_globals": include_globals,
        "total_input_functions": total_input,
        "exported_count": len(overlay),
        "globals_exported": globals_exported,
        "skipped_count": skipped_count,
        "source_tag_counts": dict(sorted(source_tag_counts.items())),
        "decorated_aliases": dict(sorted(decorated_aliases.items())),
    }
    if data.get("note"):
        provenance["note"] = str(data["note"])
    _write_json(prov_path, provenance)

    return {
        "symbols_out": str(out_path),
        "provenance_out": str(prov_path),
        "version": provenance["version"],
        "arch": provenance["arch"],
        "pdb_only": pdb_only,
        "exported_count": len(overlay),
        "skipped_count": skipped_count,
        "source_tag_counts": provenance["source_tag_counts"],
    }


# ---------------------------------------------------------------------------
# 2. from-odl-pdb: odl/pdb_reader.py JSON -> callscope --symbols overlay
# ---------------------------------------------------------------------------

def convert_odl_pdb(
    pdb_json_path: pathlib.Path,
    out_path: pathlib.Path,
    *,
    include_globals: bool = False,
    image_base_override: int | None = None,
    provenance_out: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Convert `odl/pdb_reader.py` exported JSON into a clean `callscope --symbols` overlay JSON."""
    data = json.loads(pdb_json_path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        functions_raw = data
        globals_raw: list[Any] = []
        meta_obj: dict[str, Any] = {}
    elif isinstance(data, dict):
        functions_raw = data.get("functions") or []
        globals_raw = data.get("globals") or []
        meta_obj = data
    else:
        raise ValueError("odl pdb_reader JSON must be an object or array of function entries")

    if image_base_override is not None:
        image_base = image_base_override
    elif meta_obj.get("image_base") is not None:
        image_base = _parse_addr(meta_obj["image_base"], hex_default=False)
    else:
        image_base = 0

    rva_to_name: dict[int, str] = {}
    decorated_hints: dict[str, str] = {}
    unit_counts: collections.Counter[str] = collections.Counter()
    skipped_count = 0

    for item in functions_raw:
        if not isinstance(item, dict):
            skipped_count += 1
            continue
        raw_name = item.get("raw_name") or item.get("name") or item.get("symbol")
        if not raw_name or not str(raw_name).strip():
            skipped_count += 1
            continue
        addr_val = None
        if item.get("rva") is not None:
            addr_val = _parse_addr(item["rva"], hex_default=False)
            rva = _normalize_rva(addr_val, 0)
        elif item.get("va") is not None:
            addr_val = _parse_addr(item["va"], hex_default=False)
            rva = _normalize_rva(addr_val, image_base)
        elif item.get("address") is not None:
            addr_val = _parse_addr(item["address"], hex_default=False)
            rva = _normalize_rva(addr_val, image_base)
        else:
            skipped_count += 1
            continue

        rva_to_name[rva] = str(raw_name).strip()
        if item.get("decorated_hint"):
            decorated_hints[f"0x{rva:x}"] = str(item["decorated_hint"])
        if item.get("unit"):
            unit_counts[str(item["unit"])] += 1

    globals_exported = 0
    if include_globals:
        for item in globals_raw:
            if not isinstance(item, dict):
                continue
            raw_name = item.get("raw_name") or item.get("name") or item.get("symbol")
            if not raw_name or not str(raw_name).strip():
                continue
            if item.get("rva") is not None:
                rva = _normalize_rva(_parse_addr(item["rva"], hex_default=False), 0)
            elif item.get("va") is not None:
                rva = _normalize_rva(_parse_addr(item["va"], hex_default=False), image_base)
            else:
                continue
            if rva not in rva_to_name:
                rva_to_name[rva] = str(raw_name).strip()
                globals_exported += 1

    overlay: dict[str, str] = {f"0x{rva:x}": rva_to_name[rva] for rva in sorted(rva_to_name)}
    _write_json(out_path, overlay)

    prov_path = provenance_out if provenance_out is not None else _default_provenance_path(out_path)
    raw_pdb_path = str(meta_obj.get("path", "") or "")
    pdb_basename = pathlib.PureWindowsPath(raw_pdb_path).name if "\\" in raw_pdb_path else pathlib.Path(raw_pdb_path).name if raw_pdb_path else None
    provenance: dict[str, Any] = {
        "schema": SYMBOL_PROVENANCE_SCHEMA_V1,
        "source_kind": "odl_pdb_reader",
        "source_file": pdb_json_path.name,
        "pdb_basename": pdb_basename,
        "symbols_file": out_path.name,
        "machine": meta_obj.get("machine"),
        "arch": meta_obj.get("arch"),
        "default_toolchain": meta_obj.get("default_toolchain"),
        "has_ipi": meta_obj.get("has_ipi"),
        "image_base": image_base,
        "image_base_hex": f"0x{image_base:x}",
        "include_globals": include_globals,
        "input_function_count": len(functions_raw),
        "input_global_count": len(globals_raw),
        "unit_count": len(meta_obj.get("units") or []) or len(unit_counts),
        "exported_count": len(overlay),
        "globals_exported": globals_exported,
        "skipped_count": skipped_count,
        "decorated_hints": dict(sorted(decorated_hints.items())),
    }
    _write_json(prov_path, provenance)

    return {
        "symbols_out": str(out_path),
        "provenance_out": str(prov_path),
        "arch": provenance["arch"],
        "default_toolchain": provenance["default_toolchain"],
        "exported_count": len(overlay),
        "globals_exported": globals_exported,
        "skipped_count": skipped_count,
    }


# ---------------------------------------------------------------------------
# 3. suggest-tools: Zero-leak diagnostic summary + c2scope commands + ODL query
# ---------------------------------------------------------------------------

def _parse_toolchain(toolchain: str) -> dict[str, str]:
    """Parse an exact toolchain slug (never silently mapping neighboring minor versions)."""
    tc = toolchain.strip()
    low = tc.lower()

    if low.startswith("x86/") or "x86" in low:
        arch = "x86"
        isa = "x86-msvc"
    else:
        arch = "x64"
        isa = "x64-msvc"

    # Exact minor-version matching (never collapse 19.10..19.15 -> 19.16 or 19.28 -> 19.29)
    c2_build = ""
    if re.search(r"(?:^|[^0-9])19\.29(?:$|[^0-9])", low) or "msvc-2019" in low:
        c2_build = "19.29"
    elif re.search(r"(?:^|[^0-9])19\.16(?:$|[^0-9])", low) or "msvc-2017" in low:
        c2_build = "19.16"
    elif re.search(r"(?:^|[^0-9])17\.00(?:$|[^0-9])", low) or "msvc-2012" in low:
        c2_build = "17.00-x86" if arch == "x86" else "17.00"
    elif re.search(r"(?:^|[^0-9])15\.00(?:$|[^0-9])", low):
        c2_build = "15.00"
    elif re.search(r"(?:^|[^0-9])13\.10(?:$|[^0-9])", low):
        c2_build = "13.10"
    else:
        c2_build = "unknown"

    return {
        "toolchain": sanitize_symbolic_name(tc, fallback="unknown"),
        "arch": arch,
        "isa": isa,
        "c2_build": c2_build,
    }


def _resolve_bundle_function(bundle: dict[str, Any], func_spec: str) -> dict[str, Any]:
    raw = func_spec.strip()
    if not raw:
        raise ValueError("--func cannot be empty")
    functions: list[dict[str, Any]] = bundle.get("functions") or []
    image_base = int(bundle.get("image_base", 0))
    symbols_raw: dict[str, Any] = bundle.get("symbols") or {}

    by_rva: dict[int, dict[str, Any]] = {int(f["primary_rva"]): f for f in functions}

    def _try_rva(val: int) -> dict[str, Any] | None:
        rva = val - image_base if (image_base > 0 and val >= image_base) else val
        return by_rva.get(rva)

    low = raw.lower()
    if low.startswith("0x"):
        found = _try_rva(int(low[2:], 16))
        if found is not None:
            return found
        raise ValueError(f"function not found for address {func_spec!r}")
    if low.startswith("sub_") and len(low) > 4 and all(c in "0123456789abcdef" for c in low[4:]):
        found = _try_rva(int(low[4:], 16))
        if found is not None:
            return found
        raise ValueError(f"function not found for label {func_spec!r}")

    # Exact symbol/name match (case-sensitive then case-insensitive)
    for fn in functions:
        if fn.get("name") == raw:
            return fn
    for k, sym in symbols_raw.items():
        if sym == raw:
            rva = int(k, 16) if str(k).lower().startswith("0x") else int(k, 10)
            if rva in by_rva:
                return by_rva[rva]

    for fn in functions:
        if (fn.get("name") or "").lower() == low:
            return fn
    for k, sym in symbols_raw.items():
        if str(sym).lower() == low:
            rva = int(k, 16) if str(k).lower().startswith("0x") else int(k, 10)
            if rva in by_rva:
                return by_rva[rva]

    # Bare numeric (decimal or hex)
    if all(c in "0123456789abcdefABCDEF" for c in raw):
        if any(c in "abcdefABCDEF" for c in raw):
            found = _try_rva(int(raw, 16))
            if found is not None:
                return found
        else:
            found = _try_rva(int(raw, 10)) or _try_rva(int(raw, 16))
            if found is not None:
                return found

    # Unambiguous substring match on function names
    sub_matches = [fn for fn in functions if low in (fn.get("name") or "").lower()]
    if len(sub_matches) == 1:
        return sub_matches[0]
    if len(sub_matches) > 1:
        names = ", ".join(str(m.get("name")) for m in sub_matches[:5])
        raise ValueError(f"ambiguous function spec {func_spec!r}; matches: {names}")

    raise ValueError(f"function not found in bundle: {func_spec!r}")


def _extract_reloc_status(bundle: dict[str, Any], target_rva: int) -> tuple[str | None, bool]:
    """Return symbolic relocation status and whether target_rva was inlined or absorbed an inlined callee."""
    reloc = bundle.get("reloc")
    if not isinstance(reloc, dict):
        return None, False
    status_label: str | None = None
    has_inlined_callee = False
    for m in reloc.get("matches") or []:
        st = m.get("status")
        old_rva = int(m.get("old_rva", -1))
        if old_rva == target_rva:
            if isinstance(st, str):
                status_label = sanitize_symbolic_name(st, fallback="[redacted]")
            elif isinstance(st, dict) and st:
                status_label = sanitize_symbolic_name(next(iter(st.keys())), fallback="[redacted]")
        if isinstance(st, dict) and "InlinedIntoCallers" in st:
            inlined_obj = st["InlinedIntoCallers"]
            if isinstance(inlined_obj, dict):
                callers = [int(c) for c in (inlined_obj.get("callers_in_new") or [])]
                if old_rva == target_rva or target_rva in callers:
                    has_inlined_callee = True
    return status_label, has_inlined_callee


def suggest_tools(
    bundle_path: pathlib.Path,
    func_spec: str,
    *,
    toolchain: str = "x64/msvc-19.29",
) -> dict[str, Any]:
    """Build a strictly zero-leak diagnostic summary, c2scope commands, and ODL query payload."""
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    if not isinstance(bundle, dict) or bundle.get("schema") != CALLMAP_SCHEMA_V1:
        raise ValueError(f"expected {CALLMAP_SCHEMA_V1!r} JSON bundle")

    fn = _resolve_bundle_function(bundle, func_spec)
    target_rva = int(fn["primary_rva"])
    tc_info = _parse_toolchain(toolchain)

    # Symbolic label — NEVER expose raw RVA or auto-generated `sub_<hex>`!
    raw_name = fn.get("name")
    if not raw_name:
        symbols_raw = bundle.get("symbols") or {}
        raw_name = symbols_raw.get(str(target_rva)) or symbols_raw.get(f"0x{target_rva:x}")
    symbolic_name = sanitize_symbolic_name(raw_name, fallback="[unnamed_function]")
    binary_label = sanitize_symbolic_name(bundle.get("binary_name"), fallback="[binary]")

    # Outgoing / incoming edge counts (strictly aggregate counts, zero RVAs)
    call_edges = bundle.get("call_edges") or []
    outgoing_edges = [e for e in call_edges if int(e.get("caller_rva", -1)) == target_rva]
    direct_call_count = sum(1 for e in outgoing_edges if e.get("kind") == "DirectCall")
    tail_call_count = sum(1 for e in outgoing_edges if e.get("kind") in ("TailCall", "ImportTail"))
    import_call_count = sum(1 for e in outgoing_edges if e.get("kind") in ("ImportCall", "ImportTail"))

    indirect_calls = [ic for ic in (bundle.get("indirect_calls") or []) if int(ic.get("caller_rva", -1)) == target_rva]
    vtable_call_count = sum(1 for ic in indirect_calls if ic.get("kind") == "VtableSlot")
    vcall_resolutions = [vc for vc in (bundle.get("vcall_resolutions") or []) if int(vc.get("caller_rva", -1)) == target_rva]

    # Vtable slot membership & ctor/dtor membership (symbolic class + 0-based slot index only!)
    vtable_slots: list[dict[str, Any]] = []
    for vt in bundle.get("vtables") or []:
        cls_clean = sanitize_symbolic_name(vt.get("class_name"), fallback="[class]")
        sub_clean = (
            sanitize_symbolic_name(vt.get("base_subobject"), fallback="[base]")
            if vt.get("base_subobject")
            else None
        )
        is_primary = bool(vt.get("is_primary", int(vt.get("subobject_offset", 0)) == 0))
        for sl in vt.get("slots") or []:
            if int(sl.get("resolved_target_rva", -1)) == target_rva or int(sl.get("func_rva", -1)) == target_rva:
                vtable_slots.append({
                    "class_name": cls_clean,
                    "is_primary": is_primary,
                    "base_subobject": sub_clean,
                    "slot_index": int(sl.get("index", 0)),
                    "is_pure_stub": bool(sl.get("is_pure_stub", False)),
                    "via_adjustor_thunk": sl.get("adjustor_delta") is not None,
                })

    ctor_of_classes: list[str] = []
    dtor_of_classes: list[str] = []
    for cls in bundle.get("classes") or []:
        cls_clean = sanitize_symbolic_name(cls.get("demangled_name"), fallback="[class]")
        if target_rva in [int(x) for x in (cls.get("ctors") or [])]:
            ctor_of_classes.append(cls_clean)
        if target_rva in [int(x) for x in (cls.get("dtors") or [])]:
            dtor_of_classes.append(cls_clean)

    # Optional hook audit profile (strictly symbolic verdicts & booleans — ZERO signatures/bytes/RVAs!)
    hook_profile: dict[str, Any] | None = None
    for ha in bundle.get("hook_audits") or []:
        if int(ha.get("target_rva", -1)) == target_rva or ha.get("func_primary_rva") == target_rva:
            d5 = ha.get("detour_5b")
            d14 = ha.get("detour_14b")
            sig = ha.get("signature")
            rec_strat_raw = ha.get("recommended_strategy")
            rec_strat = (
                sanitize_symbolic_name(str(rec_strat_raw), fallback="[redacted]")
                if rec_strat_raw is not None
                else None
            )
            hook_profile = {
                "overall_verdict": sanitize_symbolic_name(
                    str(ha.get("overall_verdict", "NotApplicable")), fallback="[redacted]"
                ),
                "recommended_strategy": rec_strat,
                "has_rip_relocs": bool(
                    (d5 and (d5.get("reloc_patches") or [])) or (d14 and (d14.get("reloc_patches") or []))
                ),
                "has_branch_hazards": bool(
                    (d5 and (d5.get("branch_hazards") or [])) or (d14 and (d14.get("branch_hazards") or []))
                ),
                "splits_prolog": bool(
                    (d5 and (d5.get("unwind") or {}).get("splits_prolog"))
                    or (d14 and (d14.get("unwind") or {}).get("splits_prolog"))
                ),
                "has_non_standard_abi": bool(
                    (d5 and (d5.get("liveness") or {}).get("has_non_standard_abi"))
                    or (d14 and (d14.get("liveness") or {}).get("has_non_standard_abi"))
                ),
                "signature_is_unique": bool(sig.get("is_unique")) if isinstance(sig, dict) else None,
            }
            break

    reloc_status, bundle_has_inlined = _extract_reloc_status(bundle, target_rva)

    chunks = fn.get("chunks") or []
    size_bytes = int(fn.get("size_bytes", 0))
    insn_count = int(fn.get("insn_count", 0))
    has_cold_chunks = bool(fn.get("has_cold_chunks", False))
    is_leaf_inferred = bool(fn.get("is_leaf_inferred", False))
    is_thunk = bool(fn.get("is_thunk", False))
    in_icf_cluster = fn.get("icf_group_id") is not None
    prolog_size = int(fn.get("prolog_size", 0))
    stack_alloc_bytes = int(fn.get("stack_alloc_bytes", 0))
    has_ehandler = bool(fn.get("has_ehandler", False))
    eh_kind = sanitize_symbolic_name(str(fn.get("eh_kind", "None")), fallback="[redacted]")
    callers_count = int(fn.get("callers_count", 0))
    callees_count = int(fn.get("callees_count", 0))
    has_non_standard_abi = bool(hook_profile and hook_profile.get("has_non_standard_abi"))

    profile: dict[str, Any] = {
        "binary_name": binary_label,
        "symbolic_name": symbolic_name,
        "size_bytes": size_bytes,
        "insn_count": insn_count,
        "chunk_count": len(chunks),
        "has_cold_chunks": has_cold_chunks,
        "is_leaf_inferred": is_leaf_inferred,
        "is_thunk": is_thunk,
        "in_icf_cluster": in_icf_cluster,
        "prolog_size": prolog_size,
        "stack_alloc_bytes": stack_alloc_bytes,
        "has_ehandler": has_ehandler,
        "eh_kind": eh_kind,
        "callers_count": callers_count,
        "callees_count": callees_count,
        "direct_call_count": direct_call_count,
        "tail_call_count": tail_call_count,
        "import_call_count": import_call_count,
        "indirect_call_count": len(indirect_calls),
        "vtable_call_count": vtable_call_count,
        "resolved_vcall_count": len(vcall_resolutions),
        "vtable_slots": vtable_slots,
        "ctor_of_classes": ctor_of_classes,
        "dtor_of_classes": dtor_of_classes,
        "hook_audit": hook_profile,
        "reloc_status": reloc_status,
    }

    # Build strictly zero-leak `c2scope` CLI suggestions using symbolic placeholders only.
    c2_build = tc_info["c2_build"] if tc_info["c2_build"] != "unknown" else "<C2_BUILD>"
    func_sym_arg = symbolic_name if symbolic_name not in ("[unnamed_function]", "[redacted]") else "<FUNC_SYM>"
    if not re.fullmatch(r"[A-Za-z0-9_@:?$<>]+", func_sym_arg):
        func_sym_arg = "<FUNC_SYM>"

    c2scope_suggestions: list[dict[str, Any]] = []

    # 1. neartriage.py — primary mismatch triage workflow
    c2scope_suggestions.append({
        "tool": "neartriage.py",
        "priority": 1,
        "availability": "upstream_verified",
        "reason": "Classify structural, call, frame, slot, or register mismatches between target listing and compiled draft.",
        "command": f"uv run tools/neartriage.py <ORIG_LISTING> <DRAFT_OBJ> --func {func_sym_arg} --c2 {c2_build}",
    })

    # 2. xdata.py — chained .pdata / cold chunks / ICF twins / unwind frame verification
    if has_cold_chunks or in_icf_cluster or has_ehandler or not is_leaf_inferred:
        xdata_reasons = []
        if has_cold_chunks:
            xdata_reasons.append(f"function is split across {len(chunks)} chained unwind chunks (LTCG layout)")
        if in_icf_cluster:
            xdata_reasons.append("function participates in an identical-code-folding (ICF) cluster")
        if has_ehandler:
            xdata_reasons.append(f"unwind metadata carries exception handler ({eh_kind})")
        if not xdata_reasons:
            xdata_reasons.append("inspect unwind metadata fragments and ICF twin rate on the target image")
        joined_reason = "; ".join(xdata_reasons)
        c2scope_suggestions.append({
            "tool": "xdata.py",
            "priority": 2 if (has_cold_chunks or in_icf_cluster) else 5,
            "availability": "upstream_verified",
            "reason": joined_reason[0].upper() + joined_reason[1:] + ".",
            "command": "uv run tools/xdata.py --image <IMAGE_PATH> --va <FUNC_VA> --icf",
        })

    # 3. ehinfo64.py — Win64 C++ EH tables (FH3 / FH4)
    if has_ehandler or eh_kind != "None":
        c2scope_suggestions.append({
            "tool": "ehinfo64.py",
            "priority": 2,
            "availability": "upstream_verified",
            "reason": f"Decode Win64 C++ exception tables ({eh_kind}) to recover RAII unwind states and try/catch funclets.",
            "command": "uv run tools/ehinfo64.py <FUNC_VA>",
        })

    # 4. calleesum.py — same-TU pointer-parameter summary effects on caller alias/regalloc
    if callees_count > 0 or direct_call_count > 0 or callers_count > 0:
        if callees_count > 0:
            cmd = "uv run tools/calleesum.py <IMAGE_PATH> --caller <FUNC_VA>"
            reason = f"Function invokes {callees_count} callee(s); check same-TU pointer read/write/escape summaries affecting alias analysis."
        else:
            cmd = "uv run tools/calleesum.py <IMAGE_PATH> <FUNC_VA>"
            reason = f"Function has {callers_count} caller(s); derive pointer-parameter summary stub needed by callers."
        c2scope_suggestions.append({
            "tool": "calleesum.py",
            "priority": 3,
            "availability": "upstream_verified",
            "reason": reason,
            "command": cmd,
        })

    # 5. inlinefind.py — detect inlined small helpers inside caller body
    if size_bytes >= 32 or callees_count > 0 or has_cold_chunks or bundle_has_inlined:
        c2scope_suggestions.append({
            "tool": "inlinefind.py",
            "priority": 3 if (size_bytes >= 64 or bundle_has_inlined) else 4,
            "availability": "upstream_verified",
            "reason": "Detect small helper functions inlined into the body before tuning local control flow or registers.",
            "command": (
                f"uv run tools/inlinefind.py --image <IMAGE_PATH> --functions <FUNCTIONS_LIST> "
                f"--va <FUNC_VA> --draft <DRAFT_OBJ> --func {func_sym_arg}"
            ),
        })

    # 6. ncolsim.py — NColor register allocator analysis (build-aware for 19.16/19.29 vs 17.00)
    if tc_info["arch"] == "x64" and (
        has_non_standard_abi or stack_alloc_bytes > 0 or insn_count >= 8 or callees_count > 0
    ):
        if c2_build in ("19.16", "19.29"):
            c2scope_suggestions.append({
                "tool": "ncolsim.py",
                "priority": 3 if has_non_standard_abi else 4,
                "availability": "upstream_verified",
                "reason": (
                    f"Run IL-boundary NColor simulation for MSVC {c2_build} x64 "
                    "(uses public NColor/CodegenUpdate pass boundaries without internal symbols)."
                ),
                "command": f"uv run tools/ncolsim.py ilbench <DRAFT_SRC> --c2 {c2_build} --func {func_sym_arg} -- /O2",
            })
            c2scope_suggestions.append({
                "tool": "ncolsim.py il-need",
                "priority": 5,
                "availability": "local_ncolil_extension",
                "reason": (
                    f"Targeted IL-boundary register-edit solver for MSVC {c2_build} x64 "
                    "(requires local ncolil il-need extension; upstream uses ilbench)."
                ),
                "command": (
                    f"uv run tools/ncolsim.py il-need <IL_EXPORT_JSON> --c2 {c2_build} "
                    f"--func {func_sym_arg} <VAR> <TARGET_REG>"
                ),
            })
        else:
            c2scope_suggestions.append({
                "tool": "ncolsim.py",
                "priority": 4,
                "availability": "upstream_verified",
                "reason": f"Explain NColor register selection and source edits for MSVC {c2_build} x64.",
                "command": f"uv run tools/ncolsim.py why <EXPORT_JSON> --func {func_sym_arg} <VAR> <TARGET_REG>",
            })

    c2scope_suggestions.sort(key=lambda s: (int(s["priority"]), str(s["tool"])))

    # Build strictly zero-leak ODL `find_fix` query payload using verified ISA pack vocabulary IDs
    # (from chaosen3/open-decomp-library profiles/isa/base.json & profiles/isa/x64-msvc.json).
    symptoms: list[str] = []
    patterns: list[str] = []
    terms: list[str] = []

    def _add_unique(lst: list[str], item: str) -> None:
        if item and item not in lst:
            lst.append(item)

    if has_ehandler or eh_kind != "None":
        _add_unique(symptoms, "eh-frame")
        _add_unique(terms, eh_kind)
    if stack_alloc_bytes > 0 or prolog_size > 0:
        _add_unique(symptoms, "frame-size")
        if tc_info["isa"] == "x64-msvc":
            _add_unique(symptoms, "home-slot")
        _add_unique(patterns, "save-order")
    if has_non_standard_abi or callees_count > 0:
        _add_unique(symptoms, "register-swap")
    if tail_call_count > 0 or is_thunk:
        _add_unique(symptoms, "tail-call")
        _add_unique(patterns, "return-shape")
    if size_bytes >= 64 or has_cold_chunks or bundle_has_inlined:
        _add_unique(symptoms, "inlining")
    if has_cold_chunks:
        _add_unique(symptoms, "branch-layout")
        _add_unique(terms, "cold-chunk")
    if ctor_of_classes or dtor_of_classes or vtable_slots:
        _add_unique(patterns, "vtable-store")
    if direct_call_count > 0 or vtable_call_count > 0 or len(indirect_calls) > 0:
        _add_unique(patterns, "call-target")
    if in_icf_cluster:
        _add_unique(terms, "icf")
    if not symptoms:
        _add_unique(symptoms, "register-swap")

    odl_query_payload: dict[str, Any] = {
        "tool": "find_fix",
        "toolchain": tc_info["toolchain"],
        "isa": tc_info["isa"],
        "symptoms": symptoms,
        "patterns": patterns,
        "terms": terms,
        "limit": 5,
    }

    result: dict[str, Any] = {
        "schema": SUGGEST_TOOLS_SCHEMA_V1,
        "toolchain": tc_info,
        "diagnostic_summary": profile,
        "c2scope_commands": c2scope_suggestions,
        "odl_query": odl_query_payload,
        "zero_leak_verified": True,
    }

    # Fail-closed zero-leak audit on unescaped leaves, serialized JSON, and human-rendered text!
    leaf_leaks = _audit_obj_leaves(result)
    if leaf_leaks:
        raise CleanRoomLeakError(f"refused to emit suggest-tools payload due to clean-room leak(s): {leaf_leaks[:5]}")

    serialized = json.dumps(result, indent=2)
    leaks = check_clean_room_leaks(serialized)
    if leaks:
        raise CleanRoomLeakError(f"refused to emit suggest-tools payload due to clean-room leak(s): {leaks[:5]}")

    rendered_text = format_suggest_tools_text(result)
    text_leaks = check_clean_room_leaks(rendered_text)
    if text_leaks:
        raise CleanRoomLeakError(f"refused to emit suggest-tools text due to clean-room leak(s): {text_leaks[:5]}")

    return result


def format_suggest_tools_text(result: dict[str, Any]) -> str:
    """Render strictly zero-leak human-readable summary for `suggest-tools`."""
    p = result["diagnostic_summary"]
    tc = result["toolchain"]
    lines: list[str] = [
        f"Zero-Leak Diagnostic Summary: {p['symbolic_name']} (binary: {p['binary_name']})",
        f"  Toolchain: {tc['toolchain']} (isa={tc['isa']}, c2_build={tc['c2_build']})",
        (
            f"  Shape: size={p['size_bytes']}B, insns={p['insn_count']}, chunks={p['chunk_count']}, "
            f"prolog={p['prolog_size']}B, stack_alloc={p['stack_alloc_bytes']}B, eh={p['eh_kind']}"
        ),
        (
            f"  Flags: leaf_inferred={p['is_leaf_inferred']}, thunk={p['is_thunk']}, "
            f"cold_chunks={p['has_cold_chunks']}, icf_cluster={p['in_icf_cluster']}"
        ),
        (
            f"  Graph: callers={p['callers_count']}, callees={p['callees_count']} "
            f"(direct={p['direct_call_count']}, tail={p['tail_call_count']}, import={p['import_call_count']}), "
            f"indirect={p['indirect_call_count']} (vcalls={p['vtable_call_count']})"
        ),
    ]
    if p["vtable_slots"]:
        slots_desc = ", ".join(
            f"{s['class_name']}[{'primary' if s['is_primary'] else (s['base_subobject'] or 'secondary')}]:slot_{s['slot_index']}"
            for s in p["vtable_slots"]
        )
        lines.append(f"  Vtable Slots: {slots_desc}")
    if p["ctor_of_classes"]:
        lines.append("  Constructor Of: " + ", ".join(p["ctor_of_classes"]))
    if p["hook_audit"]:
        ha = p["hook_audit"]
        lines.append(
            f"  Hook Audit: verdict={ha['overall_verdict']}, strategy={ha['recommended_strategy'] or 'None'}, "
            f"non_standard_abi={ha['has_non_standard_abi']}, splits_prolog={ha['splits_prolog']}"
        )

    lines.append("\nSuggested c2scope Commands (symbolic placeholders, zero-leak):")
    for item in result["c2scope_commands"]:
        avail = item["availability"]
        lines.append(f"  - [{item['tool']}] ({avail}) {item['reason']}")
        lines.append(f"    {item['command']}")

    odl = result["odl_query"]
    lines.append("\nZero-Leak ODL Query Payload (find_fix):")
    lines.append(json.dumps(odl, indent=2))
    lines.append("\nClean-Room Audit: PASS (zero raw addresses, bytes, or instruction listings)")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def _cmd_from_c2build(args: argparse.Namespace) -> int:
    summary = convert_c2build(
        pathlib.Path(args.c2builds_json),
        pathlib.Path(args.out),
        pdb_only=args.pdb_only,
        include_globals=args.include_globals,
        provenance_out=pathlib.Path(args.provenance_out) if args.provenance_out else None,
    )
    if args.json:
        print(json.dumps(summary, indent=2))
        return 0
    print(
        f"Converted c2build {summary['version'] or '(unknown)'} ({summary['arch'] or '?'}) -> "
        f"{summary['symbols_out']} ({summary['exported_count']} symbols, {summary['skipped_count']} skipped)"
    )
    print(f"Provenance metadata written separately -> {summary['provenance_out']}")
    return 0


def _cmd_from_odl_pdb(args: argparse.Namespace) -> int:
    base_override = _parse_addr(args.image_base, hex_default=False) if args.image_base else None
    summary = convert_odl_pdb(
        pathlib.Path(args.pdb_symbols_json),
        pathlib.Path(args.out),
        include_globals=args.include_globals,
        image_base_override=base_override,
        provenance_out=pathlib.Path(args.provenance_out) if args.provenance_out else None,
    )
    if args.json:
        print(json.dumps(summary, indent=2))
        return 0
    print(
        f"Converted ODL PDB export ({summary['arch'] or '?'}, {summary['default_toolchain'] or '?'}) -> "
        f"{summary['symbols_out']} ({summary['exported_count']} symbols, {summary['skipped_count']} skipped)"
    )
    print(f"Provenance metadata written separately -> {summary['provenance_out']}")
    return 0


def _cmd_suggest_tools(args: argparse.Namespace) -> int:
    result = suggest_tools(
        pathlib.Path(args.bundle),
        args.func,
        toolchain=args.toolchain,
    )
    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    print(format_suggest_tools_text(result))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="c2scope_odl_bridge.py",
        description="Clean-room interoperability bridge connecting callscope, c2scope, and open-decomp-library (odl).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_c2 = sub.add_parser(
        "from-c2build",
        help="Convert c2scope/tools/c2builds/*.json entries into a callscope --symbols overlay JSON.",
    )
    p_c2.add_argument("c2builds_json", help="Path to c2scope tools/c2builds/<build>.json file.")
    p_c2.add_argument("--out", required=True, help="Output callscope --symbols JSON path.")
    p_c2.add_argument(
        "--pdb-only",
        action="store_true",
        help="Include only Microsoft public PDB S_PUB32 entries (source tag == 'pdb').",
    )
    p_c2.add_argument("--include-globals", action="store_true", help="Also include non-colliding global symbols.")
    p_c2.add_argument("--provenance-out", help="Optional explicit sidecar path for build provenance JSON.")
    p_c2.add_argument("--json", action="store_true", help="Emit summary as JSON.")
    p_c2.set_defaults(_handler=_cmd_from_c2build)

    p_pdb = sub.add_parser(
        "from-odl-pdb",
        help="Convert odl/pdb_reader.py exported symbol JSON into a callscope --symbols overlay JSON.",
    )
    p_pdb.add_argument("pdb_symbols_json", help="Path to JSON exported from odl/pdb_reader.py.")
    p_pdb.add_argument("--out", required=True, help="Output callscope --symbols JSON path.")
    p_pdb.add_argument("--include-globals", action="store_true", help="Also include non-colliding global symbols.")
    p_pdb.add_argument("--image-base", help="Optional image base override (hex 0x... or decimal) for VA->RVA.")
    p_pdb.add_argument("--provenance-out", help="Optional explicit sidecar path for PDB provenance JSON.")
    p_pdb.add_argument("--json", action="store_true", help="Emit summary as JSON.")
    p_pdb.set_defaults(_handler=_cmd_from_odl_pdb)

    p_sug = sub.add_parser(
        "suggest-tools",
        help="Emit a strictly zero-leak diagnostic summary, c2scope commands, and ODL query payload.",
    )
    p_sug.add_argument("bundle", help="Path to callmap.v1 JSON bundle.")
    p_sug.add_argument("--func", required=True, help="Target function RVA, VA, or symbol name.")
    p_sug.add_argument(
        "--toolchain",
        default="x64/msvc-19.29",
        help="Target compiler toolchain slug (default: x64/msvc-19.29).",
    )
    p_sug.add_argument("--json", action="store_true", help="Emit structured JSON output.")
    p_sug.set_defaults(_handler=_cmd_suggest_tools)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args._handler(args))
    except (FileNotFoundError, ValueError, CleanRoomLeakError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
