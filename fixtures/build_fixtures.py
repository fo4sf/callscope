#!/usr/bin/env python3
"""Clean-room, deterministic Win64 PE32+ fixture builder & self-verifier.

Zero copyrighted data, zero internet, pure Python 3.12 stdlib + pre-installed
clang++ / clang / ld / objdump.

Builds and verifies under fixtures/build/:
  - synthetic_host.dll            (companion import target DLL)
  - fixture_v1.dll                (Win64 PE32+ DLL at ImageBase 0x140000000)
  - fixture_v2.dll                (evolved Win64 PE32+ DLL for reloc testing)
  - fixture_v1.versionlib.bin     (Address Library v5 / HEADER_V5 valid)
  - fixture_v1_v2fmt.versionlib.bin (Address Library v2 / HEADER_V2 delta valid)
  - fixture_v1_bad.versionlib.bin (Address Library v5 intentionally bad)
  - fixture_v1.dmp                (Windows MDMP minidump with 3-frame .xdata stack + stale ptr)
  - fixture_v1.trace.jsonl        (trace.edge.v1 indirect & virtual call trace)
  - fixture_manifest.json         (ground-truth manifest for Rust integration tests)
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

IMAGE_BASE = 0x140000000
HOST_IMAGE_BASE = 0x180000000
STACK_BASE_VA = 0x0000007F00100000
STACK_SIZE = 0x400

FIXTURES_DIR = Path(__file__).resolve().parent
SRC_DIR = FIXTURES_DIR / "src"
BUILD_DIR = FIXTURES_DIR / "build"

# Win64 Unwind Ops (Microsoft x64 Exception Handling spec)
UWOP_PUSH_NONVOL = 0
UWOP_ALLOC_LARGE = 1
UWOP_ALLOC_SMALL = 2
UWOP_SET_FPREG = 3
UWOP_SAVE_NONVOL = 4
UWOP_SAVE_NONVOL_FAR = 5
UWOP_EPILOG = 6
UWOP_SPARE_CODE = 7
UWOP_SAVE_XMM128 = 8
UWOP_SAVE_XMM128_FAR = 9
UWOP_PUSH_MACHFRAME = 10

UNW_FLAG_EHANDLER = 0x01
UNW_FLAG_UHANDLER = 0x02
UNW_FLAG_CHAININFO = 0x04

# Minidump constants (Microsoft minidumpapiset.h)
MINIDUMP_SIGNATURE = 0x504D444D  # "MDMP"
MINIDUMP_VERSION = 0x0000A793
STREAM_THREAD_LIST = 3
STREAM_MODULE_LIST = 4
STREAM_MEMORY64_LIST = 9
CONTEXT_AMD64_SIZE = 1232  # 0x4D0
CONTEXT_AMD64_FULL = 0x0010001F


def run_cmd(args: list[str], cwd: Path | None = None) -> str:
    res = subprocess.run(
        args,
        cwd=str(cwd) if cwd else None,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed (exit {res.returncode}): {' '.join(args)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    if res.stderr.strip():
        # Ensure clean zero-warning compilation/linking.
        raise RuntimeError(f"Unexpected stderr from {' '.join(args)}:\n{res.stderr}")
    return res.stdout


# ---------------------------------------------------------------------------
# Minimal Pure-Stdlib PE32+ Parser & Unwind/RTTI Inspector
# ---------------------------------------------------------------------------


@dataclass
class Section:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_ptr: int
    characteristics: int


@dataclass
class RuntimeFunction:
    begin_rva: int
    end_rva: int
    unwind_info_rva: int


@dataclass
class UnwindCode:
    code_offset: int
    op: int
    info: int
    extra: int = 0


@dataclass
class UnwindInfo:
    rva: int
    version: int
    flags: int
    prolog_size: int
    frame_reg: int
    frame_offset: int
    codes: list[UnwindCode]
    chain: RuntimeFunction | None


class Pe32Plus:
    def __init__(self, data: bytes) -> None:
        self.data = data
        if data[:2] != b"MZ":
            raise ValueError("Missing MZ signature")
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe_off : pe_off + 4] != b"PE\0\0":
            raise ValueError("Missing PE\\0\\0 signature")
        (
            self.machine,
            num_sections,
            self.timestamp,
            _sym_ptr,
            _num_syms,
            opt_size,
            self.characteristics,
        ) = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
        if self.machine != 0x8664:
            raise ValueError(f"Expected AMD64 machine 0x8664, got {self.machine:#x}")

        opt_off = pe_off + 24
        magic = struct.unpack_from("<H", data, opt_off)[0]
        if magic != 0x20B:
            raise ValueError(f"Expected PE32+ magic 0x20B, got {magic:#x}")

        self.entry_point_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
        self.image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
        self.section_alignment = struct.unpack_from("<I", data, opt_off + 32)[0]
        self.file_alignment = struct.unpack_from("<I", data, opt_off + 36)[0]
        self.size_of_image = struct.unpack_from("<I", data, opt_off + 56)[0]
        num_rva_and_sizes = struct.unpack_from("<I", data, opt_off + 108)[0]

        self.data_dirs: list[tuple[int, int]] = []
        dd_off = opt_off + 112
        for i in range(num_rva_and_sizes):
            rva, sz = struct.unpack_from("<II", data, dd_off + i * 8)
            self.data_dirs.append((rva, sz))

        self.sections: list[Section] = []
        sec_off = opt_off + opt_size
        for i in range(num_sections):
            raw_name, vsz, va, rsz, rptr, _rp, _lp, _nr, _nl, chars = struct.unpack_from(
                "<8sIIIIIIHHI", data, sec_off + i * 40
            )
            name = raw_name.split(b"\0", 1)[0].decode("ascii", errors="replace")
            self.sections.append(Section(name, vsz, va, rsz, rptr, chars))

    def rva_to_offset(self, rva: int) -> int | None:
        for s in self.sections:
            span = max(s.virtual_size, s.raw_size)
            if s.virtual_address <= rva < s.virtual_address + span:
                rel = rva - s.virtual_address
                if rel < s.raw_size:
                    return s.raw_ptr + rel
                return None
        return None

    def read_bytes(self, rva: int, size: int) -> bytes:
        off = self.rva_to_offset(rva)
        if off is None or off + size > len(self.data):
            raise ValueError(f"RVA {rva:#x} (len {size}) out of mapped section bounds")
        return self.data[off : off + size]

    def read_u16(self, rva: int) -> int:
        return struct.unpack("<H", self.read_bytes(rva, 2))[0]

    def read_u32(self, rva: int) -> int:
        return struct.unpack("<I", self.read_bytes(rva, 4))[0]

    def read_u64(self, rva: int) -> int:
        return struct.unpack("<Q", self.read_bytes(rva, 8))[0]

    def read_cstr(self, rva: int, max_len: int = 256) -> str:
        off = self.rva_to_offset(rva)
        if off is None:
            raise ValueError(f"Unmapped string RVA {rva:#x}")
        end = self.data.find(b"\0", off, min(len(self.data), off + max_len))
        if end < 0:
            raise ValueError(f"Unterminated string at RVA {rva:#x}")
        return self.data[off:end].decode("ascii", errors="replace")

    def section_by_name(self, name: str) -> Section | None:
        for s in self.sections:
            if s.name == name:
                return s
        return None

    def parse_exports(self) -> dict[str, int]:
        dir_rva, dir_sz = self.data_dirs[0]
        if dir_rva == 0 or dir_sz == 0:
            return {}
        (
            _flags,
            _ts,
            _maj,
            _min,
            _name_rva,
            _ord_base,
            _num_funcs,
            num_names,
            addr_funcs_rva,
            addr_names_rva,
            addr_ords_rva,
        ) = struct.unpack("<IIHHIIIIIII", self.read_bytes(dir_rva, 40))
        out: dict[str, int] = {}
        for i in range(num_names):
            name_rva = self.read_u32(addr_names_rva + i * 4)
            ordinal = self.read_u16(addr_ords_rva + i * 2)
            func_rva = self.read_u32(addr_funcs_rva + ordinal * 4)
            out[self.read_cstr(name_rva)] = func_rva
        return out

    def parse_imports(self) -> list[dict[str, Any]]:
        dir_rva, dir_sz = self.data_dirs[1]
        if dir_rva == 0 or dir_sz == 0:
            return []
        imports: list[dict[str, Any]] = []
        cursor = dir_rva
        while True:
            oft, _ts, _fwd, name_rva, ft = struct.unpack("<5I", self.read_bytes(cursor, 20))
            if oft == 0 and name_rva == 0 and ft == 0:
                break
            dll_name = self.read_cstr(name_rva)
            lookup_rva = oft if oft != 0 else ft
            idx = 0
            while True:
                thunk = self.read_u64(lookup_rva + idx * 8)
                if thunk == 0:
                    break
                iat_rva = ft + idx * 8
                if thunk & (1 << 63):
                    imports.append(
                        {"dll": dll_name, "name": None, "ordinal": thunk & 0xFFFF, "iat_rva": iat_rva}
                    )
                else:
                    hint_name_rva = thunk & 0x7FFFFFFF
                    fn_name = self.read_cstr(hint_name_rva + 2)
                    imports.append(
                        {"dll": dll_name, "name": fn_name, "ordinal": None, "iat_rva": iat_rva}
                    )
                idx += 1
            cursor += 20
        return imports

    def parse_dir64_relocs(self) -> list[int]:
        dir_rva, dir_sz = self.data_dirs[5]
        if dir_rva == 0 or dir_sz == 0:
            return []
        relocs: list[int] = []
        cur = dir_rva
        end = dir_rva + dir_sz
        while cur + 8 <= end:
            page_rva, block_sz = struct.unpack("<II", self.read_bytes(cur, 8))
            if block_sz < 8:
                break
            count = (block_sz - 8) // 2
            raw_entries = self.read_bytes(cur + 8, count * 2)
            for i in range(count):
                entry = struct.unpack_from("<H", raw_entries, i * 2)[0]
                rtype = entry >> 12
                roff = entry & 0xFFF
                if rtype == 10:  # IMAGE_REL_BASED_DIR64
                    relocs.append(page_rva + roff)
            cur += block_sz
        relocs.sort()
        return relocs

    def parse_pdata(self) -> list[RuntimeFunction]:
        dir_rva, dir_sz = self.data_dirs[3]
        if dir_rva == 0 or dir_sz == 0:
            return []
        count = dir_sz // 12
        raw = self.read_bytes(dir_rva, count * 12)
        out: list[RuntimeFunction] = []
        for i in range(count):
            b, e, u = struct.unpack_from("<III", raw, i * 12)
            if b == 0 and e == 0 and u == 0:
                continue
            out.append(RuntimeFunction(b, e, u))
        return out

    def parse_unwind_info(self, unwind_rva: int) -> UnwindInfo:
        ver_flags, prolog_size, code_count, frame_reg_off = struct.unpack(
            "<BBBB", self.read_bytes(unwind_rva, 4)
        )
        version = ver_flags & 0x7
        flags = (ver_flags >> 3) & 0x1F
        frame_reg = frame_reg_off & 0xF
        frame_offset = (frame_reg_off >> 4) & 0xF

        raw_codes = self.read_bytes(unwind_rva + 4, code_count * 2)
        codes: list[UnwindCode] = []
        i = 0
        while i < code_count:
            code_off = raw_codes[i * 2]
            op_info = raw_codes[i * 2 + 1]
            op = op_info & 0xF
            info = (op_info >> 4) & 0xF
            extra = 0
            slots = 1
            if op == UWOP_ALLOC_LARGE:
                if info == 0:
                    extra = struct.unpack_from("<H", raw_codes, (i + 1) * 2)[0] * 8
                    slots = 2
                else:
                    extra = struct.unpack_from("<I", raw_codes, (i + 1) * 2)[0]
                    slots = 3
            elif op == UWOP_ALLOC_SMALL:
                extra = (info + 1) * 8
            elif op in (UWOP_SAVE_NONVOL, UWOP_SAVE_XMM128):
                mult = 8 if op == UWOP_SAVE_NONVOL else 16
                extra = struct.unpack_from("<H", raw_codes, (i + 1) * 2)[0] * mult
                slots = 2
            elif op in (UWOP_SAVE_NONVOL_FAR, UWOP_SAVE_XMM128_FAR):
                extra = struct.unpack_from("<I", raw_codes, (i + 1) * 2)[0]
                slots = 3
            codes.append(UnwindCode(code_off, op, info, extra))
            i += slots

        aligned_count = (code_count + 1) & ~1
        tail_rva = unwind_rva + 4 + aligned_count * 2
        chain: RuntimeFunction | None = None
        if flags & UNW_FLAG_CHAININFO:
            cb, ce, cu = struct.unpack("<III", self.read_bytes(tail_rva, 12))
            chain = RuntimeFunction(cb, ce, cu)

        return UnwindInfo(
            rva=unwind_rva,
            version=version,
            flags=flags,
            prolog_size=prolog_size,
            frame_reg=frame_reg,
            frame_offset=frame_offset,
            codes=codes,
            chain=chain,
        )

    def scan_rtti_cols(self) -> list[dict[str, Any]]:
        """Scan .rdata for valid x64 MSVC RTTICompleteObjectLocator (signature == 1)."""
        rdata = self.section_by_name(".rdata")
        if rdata is None:
            return []
        cols: list[dict[str, Any]] = []
        raw = self.data[rdata.raw_ptr : rdata.raw_ptr + rdata.raw_size]
        for rel in range(0, len(raw) - 24 + 1, 4):
            sig, offset, cd_offset, ptd, pcd, pself = struct.unpack_from("<6I", raw, rel)
            col_rva = rdata.virtual_address + rel
            if sig != 1 or pself != col_rva:
                continue
            if not (0 < ptd < self.size_of_image and 0 < pcd < self.size_of_image):
                continue
            td_off = self.rva_to_offset(ptd)
            cd_off = self.rva_to_offset(pcd)
            if td_off is None or cd_off is None:
                continue
            try:
                td_name = self.read_cstr(ptd + 16, 128)
            except ValueError:
                continue
            if not td_name.startswith(".?A"):
                continue
            cd_sig, cd_attr, num_bases, pbca = struct.unpack_from("<4I", self.data, cd_off)
            if cd_sig != 0 or num_bases == 0 or num_bases > 64:
                continue
            bases: list[dict[str, Any]] = []
            for bi in range(num_bases):
                bcd_rva = self.read_u32(pbca + bi * 4)
                b_ptd, b_num_contained, mdisp, pdisp, vdisp, b_attr, _b_pcd = struct.unpack(
                    "<IIiiiII", self.read_bytes(bcd_rva, 28)
                )
                bases.append(
                    {
                        "mangled_name": self.read_cstr(b_ptd + 16, 128),
                        "num_contained_bases": b_num_contained,
                        "mdisp": mdisp,
                        "pdisp": pdisp,
                        "vdisp": vdisp,
                        "attributes": b_attr,
                    }
                )
            cols.append(
                {
                    "col_rva": col_rva,
                    "signature": sig,
                    "subobject_offset": offset,
                    "cd_offset": cd_offset,
                    "type_descriptor_rva": ptd,
                    "mangled_name": td_name,
                    "hierarchy_rva": pcd,
                    "hierarchy_attributes": cd_attr,
                    "bases": bases,
                }
            )
        return cols

    def find_vtable_for_col(self, col_rva: int, text_sec: Section) -> tuple[int, list[int]]:
        """Locate vtable where vtable[-1] == ImageBase + col_rva and read function slots."""
        rdata = self.section_by_name(".rdata")
        assert rdata is not None
        target_va = self.image_base + col_rva
        needle = struct.pack("<Q", target_va)
        raw = self.data[rdata.raw_ptr : rdata.raw_ptr + rdata.raw_size]
        pos = 0
        while True:
            idx = raw.find(needle, pos)
            if idx < 0:
                raise RuntimeError(f"Could not find vtable meta-ptr for COL {col_rva:#x}")
            if idx % 8 == 0:
                vtable_rva = rdata.virtual_address + idx + 8
                slots: list[int] = []
                slot_idx = 0
                while True:
                    slot_off = idx + 8 + slot_idx * 8
                    if slot_off + 8 > len(raw):
                        break
                    fn_va = struct.unpack_from("<Q", raw, slot_off)[0]
                    fn_rva = fn_va - self.image_base
                    if text_sec.virtual_address <= fn_rva < text_sec.virtual_address + text_sec.virtual_size:
                        slots.append(fn_rva)
                        slot_idx += 1
                    else:
                        break
                if slots:
                    return vtable_rva, slots
            pos = idx + 1

    def find_ascii_string(self, s: str) -> int:
        needle = s.encode("ascii") + b"\0"
        rdata = self.section_by_name(".rdata")
        assert rdata is not None
        raw = self.data[rdata.raw_ptr : rdata.raw_ptr + rdata.raw_size]
        idx = raw.find(needle)
        if idx < 0:
            raise RuntimeError(f"ASCII string {s!r} not found in .rdata")
        return rdata.virtual_address + idx

    def find_utf16_string(self, s: str) -> int:
        needle = s.encode("utf-16-le") + b"\0\0"
        rdata = self.section_by_name(".rdata")
        assert rdata is not None
        raw = self.data[rdata.raw_ptr : rdata.raw_ptr + rdata.raw_size]
        idx = raw.find(needle)
        if idx < 0:
            raise RuntimeError(f"UTF-16LE string {s!r} not found in .rdata")
        return rdata.virtual_address + idx


# ---------------------------------------------------------------------------
# Symbol Extraction & Disassembly Helpers
# ---------------------------------------------------------------------------


def parse_nm_symbols(dll_path: Path, image_base: int) -> dict[str, int]:
    """Read ground-truth symbols from unstripped DLL via `nm` -> {name: rva}."""
    out = run_cmd(["nm", "-n", str(dll_path)])
    syms: dict[str, int] = {}
    for line in out.splitlines():
        parts = line.strip().split()
        if len(parts) < 3:
            continue
        addr_hex, _stype, name = parts[0], parts[1], parts[2]
        if len(addr_hex) < 8:
            continue
        try:
            va = int(addr_hex, 16)
        except ValueError:
            continue
        if va >= image_base:
            syms[name] = va - image_base
    return syms


def disassemble_range(dll_path: Path, start_va: int, stop_va: int) -> list[tuple[int, bytes, str]]:
    """Disassemble [start_va, stop_va) using objdump -d -M intel -> [(va, bytes, disasm)]."""
    out = run_cmd(
        [
            "objdump",
            "-d",
            "-M",
            "intel",
            f"--start-address={start_va:#x}",
            f"--stop-address={stop_va:#x}",
            str(dll_path),
        ]
    )
    insns: list[tuple[int, bytes, str]] = []
    line_re = re.compile(r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s)+)\s*(.*)$")
    for line in out.splitlines():
        m = line_re.match(line)
        if not m:
            continue
        va = int(m.group(1), 16)
        raw_bytes = bytes.fromhex(m.group(2))
        text = m.group(3).strip()
        if text:
            insns.append((va, raw_bytes, text))
    return insns


def find_direct_call_return_rva(
    dll_path: Path, pe: Pe32Plus, caller_rva: int, caller_end_rva: int, callee_rva: int
) -> tuple[int, int]:
    """Find (callsite_rva, return_rva) for a direct `call rel32` to callee_rva."""
    insns = disassemble_range(dll_path, pe.image_base + caller_rva, pe.image_base + caller_end_rva)
    target_hex = f"{pe.image_base + callee_rva:x}"
    for va, raw, text in insns:
        if text.startswith("call") and target_hex in text.lower():
            callsite_rva = va - pe.image_base
            return_rva = callsite_rva + len(raw)
            return callsite_rva, return_rva
    raise RuntimeError(
        f"Direct call to {callee_rva:#x} not found in [{caller_rva:#x}, {caller_end_rva:#x})"
    )


def find_tail_jmp_rva(
    dll_path: Path, pe: Pe32Plus, caller_rva: int, caller_end_rva: int, target_rva: int
) -> int:
    insns = disassemble_range(dll_path, pe.image_base + caller_rva, pe.image_base + caller_end_rva)
    target_hex = f"{pe.image_base + target_rva:x}"
    for va, _raw, text in insns:
        if text.startswith("jmp") and target_hex in text.lower():
            return va - pe.image_base
    raise RuntimeError(
        f"Tail jmp to {target_rva:#x} not found in [{caller_rva:#x}, {caller_end_rva:#x})"
    )


def find_indirect_call_sites(
    dll_path: Path, pe: Pe32Plus, func_rva: int, func_end_rva: int
) -> list[tuple[int, str]]:
    insns = disassemble_range(dll_path, pe.image_base + func_rva, pe.image_base + func_end_rva)
    sites: list[tuple[int, str]] = []
    for va, raw, text in insns:
        # Exclude direct call rel32 (opcode 0xE8) and RIP-rel IAT call (ff 15)
        if text.startswith("call") and raw[0] != 0xE8 and "rip" not in text.lower():
            sites.append((va - pe.image_base, text))
    return sites


# ---------------------------------------------------------------------------
# Compile & Link Pipeline
# ---------------------------------------------------------------------------


def build_dll_pair(tmp_dir: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Build synthetic_host.dll + import library synthetic_host.lib
    host_obj = tmp_dir / "synthetic_host.obj"
    host_lib = tmp_dir / "synthetic_host.lib"
    host_dll = BUILD_DIR / "synthetic_host.dll"
    run_cmd(
        [
            "clang++",
            "--target=x86_64-pc-windows-msvc",
            "-O2",
            "-fno-exceptions",
            "-c",
            str(SRC_DIR / "synthetic_host.cpp"),
            "-o",
            str(host_obj),
        ]
    )
    run_cmd(
        [
            "ld",
            "-m",
            "i386pep",
            "--dll",
            f"--image-base={HOST_IMAGE_BASE:#x}",
            "--no-insert-timestamp",
            "--enable-reloc-section",
            "--dynamicbase",
            "--high-entropy-va",
            "--nxcompat",
            "-s",
            "-e",
            "DllMain",
            str(host_obj),
            str(SRC_DIR / "synthetic_host.def"),
            "-o",
            str(host_dll),
            f"--out-implib={host_lib}",
        ]
    )

    def build_one(tag: str) -> dict[str, Any]:
        cpp_src = SRC_DIR / f"fixture_{tag}.cpp"
        asm_src = SRC_DIR / f"fixture_{tag}_asm.s"
        def_src = SRC_DIR / f"fixture_{tag}.def"
        cpp_obj = tmp_dir / f"fixture_{tag}.obj"
        asm_obj = tmp_dir / f"fixture_{tag}_asm.obj"
        unstripped_dll = tmp_dir / f"fixture_{tag}.unstripped.dll"
        final_dll = BUILD_DIR / f"fixture_{tag}.dll"

        run_cmd(
            [
                "clang++",
                "--target=x86_64-pc-windows-msvc",
                "-O2",
                "-fno-exceptions",
                "-c",
                str(cpp_src),
                "-o",
                str(cpp_obj),
            ]
        )
        run_cmd(
            [
                "clang",
                "--target=x86_64-pc-windows-msvc",
                "-x",
                "assembler",
                "-c",
                str(asm_src),
                "-o",
                str(asm_obj),
            ]
        )

        common_ld_args = [
            "ld",
            "-m",
            "i386pep",
            "--dll",
            f"--image-base={IMAGE_BASE:#x}",
            "--no-insert-timestamp",
            "--enable-reloc-section",
            "--dynamicbase",
            "--high-entropy-va",
            "--nxcompat",
            "-e",
            "DllMain",
            str(cpp_obj),
            str(asm_obj),
            str(def_src),
            str(host_lib),
        ]
        # Link unstripped copy in tmp_dir to extract exact internal symbol RVAs via `nm`.
        run_cmd(common_ld_args + ["-o", str(unstripped_dll)])
        syms = parse_nm_symbols(unstripped_dll, IMAGE_BASE)

        # Link final stripped PE32+ DLL (zero COFF debug symbols, identical layout!).
        run_cmd(common_ld_args + ["-s", "-o", str(final_dll)])

        # Verify unstripped & stripped have identical section layouts and exports.
        pe_un = Pe32Plus(unstripped_dll.read_bytes())
        pe = Pe32Plus(final_dll.read_bytes())
        assert pe.parse_exports() == pe_un.parse_exports(), f"{tag}: strip altered exports!"
        assert pe.parse_pdata() == pe_un.parse_pdata(), f"{tag}: strip altered .pdata!"
        return inspect_and_verify_dll(tag, final_dll, pe, syms)

    info_v1 = build_one("v1")
    info_v2 = build_one("v2")
    return info_v1, info_v2


def inspect_and_verify_dll(
    tag: str, dll_path: Path, pe: Pe32Plus, syms: dict[str, int]
) -> dict[str, Any]:
    assert pe.image_base == IMAGE_BASE
    assert pe.timestamp == 0, f"{tag}: timestamp must be deterministic 0"
    text_sec = pe.section_by_name(".text")
    assert text_sec is not None, f"{tag}: missing .text"

    exports = pe.parse_exports()
    imports = pe.parse_imports()
    dir64_relocs = pe.parse_dir64_relocs()
    pdata = pe.parse_pdata()

    assert len(exports) >= 20, f"{tag}: unexpected export count {len(exports)}"
    assert len(imports) >= 2, f"{tag}: expected synthetic_host.dll imports"
    assert len(dir64_relocs) >= 20, f"{tag}: expected DIR64 relocations"
    assert len(pdata) >= 15, f"{tag}: expected .pdata entries"

    # Assert .pdata strictly sorted by BeginAddress.
    for i in range(len(pdata)):
        rf = pdata[i]
        assert rf.begin_rva < rf.end_rva, f"{tag}: invalid pdata range {rf}"
        if i > 0:
            assert pdata[i - 1].end_rva <= rf.begin_rva, (
                f"{tag}: unsorted/overlapping .pdata at index {i}: "
                f"{pdata[i-1]} vs {rf}"
            )

    pdata_by_begin = {rf.begin_rva: rf for rf in pdata}

    # Verify chained cold chunk (UNW_FLAG_CHAININFO).
    chained_primary_rva = exports["hook_chained_cold"]
    chained_cold_rva = syms["hook_chained_cold_coldpart"]
    primary_rf = pdata_by_begin[chained_primary_rva]
    cold_rf = pdata_by_begin[chained_cold_rva]
    assert chained_cold_rva > primary_rf.end_rva + 16, f"{tag}: cold chunk must be non-contiguous"
    cold_ui = pe.parse_unwind_info(cold_rf.unwind_info_rva)
    assert (cold_ui.flags & UNW_FLAG_CHAININFO) != 0, f"{tag}: cold chunk missing UNW_FLAG_CHAININFO"
    assert cold_ui.chain == primary_rf, f"{tag}: cold chunk chain target mismatch"

    # Verify inferred leaf helper is ABSENT from .pdata and directly called.
    inferred_leaf_rva = syms["inferred_leaf_helper"]
    call_inferred_rva = exports["call_inferred_leaf"]
    assert inferred_leaf_rva not in pdata_by_begin, f"{tag}: inferred_leaf_helper must not be in .pdata"
    for rf in pdata:
        assert not (rf.begin_rva <= inferred_leaf_rva < rf.end_rva)
    find_direct_call_return_rva(
        dll_path, pe, call_inferred_rva, pdata_by_begin[call_inferred_rva].end_rva, inferred_leaf_rva
    )

    # Verify MSVC x64 RTTI CompleteObjectLocators & vtables.
    cols = pe.scan_rtti_cols()
    classes: dict[str, dict[str, Any]] = {}
    for col in cols:
        mangled = col["mangled_name"]
        # Demangle simple `.?AVClassName@@` -> `ClassName`
        m = re.match(r"^\.\?AV([^@]+)@@$", mangled)
        if not m:
            continue
        cls_name = m.group(1)
        vtable_rva, slots = pe.find_vtable_for_col(col["col_rva"], text_sec)
        entry = classes.setdefault(
            cls_name,
            {
                "mangled_name": mangled,
                "type_descriptor_rva": col["type_descriptor_rva"],
                "hierarchy_rva": col["hierarchy_rva"],
                "hierarchy_attributes": col["hierarchy_attributes"],
                "bases": col["bases"],
                "vtables": [],
                "adjustor_thunks": [],
            },
        )
        entry["vtables"].append(
            {
                "vtable_rva": vtable_rva,
                "col_rva": col["col_rva"],
                "subobject_offset": col["subobject_offset"],
                "slots": slots,
            }
        )

    for cname in ("BaseA", "BaseB", "Derived", "LeafDerived"):
        assert cname in classes, f"{tag}: missing RTTI class {cname}"
        classes[cname]["vtables"].sort(key=lambda v: v["subobject_offset"])

    # Verify BaseA has two _purecall slots.
    purecall_rva = syms["_purecall"]
    basea_slots = classes["BaseA"]["vtables"][0]["slots"]
    pure_slot_indices = [i for i, r in enumerate(basea_slots) if r == purecall_rva]
    expected_pure_slots = [4, 5] if tag == "v1" else [5, 6]
    assert pure_slot_indices == expected_pure_slots, (
        f"{tag}: BaseA _purecall slots {pure_slot_indices} != {expected_pure_slots}"
    )

    # Verify Derived & LeafDerived have primary (off=0) + secondary (off=16) vtables
    # and genuine secondary-base `this`-adjusting thunks (`add rcx, -16; jmp target`).
    for cname in ("Derived", "LeafDerived"):
        vts = classes[cname]["vtables"]
        assert len(vts) == 2, f"{tag}: {cname} expected 2 vtables, got {len(vts)}"
        assert vts[0]["subobject_offset"] == 0
        assert vts[1]["subobject_offset"] == 16
        thunk_rva = vts[1]["slots"][0]
        thunk_bytes = pe.read_bytes(thunk_rva, 9)
        # 48 83 c1 f0 e9 <rel32>  (add rcx, -16; jmp rel32)
        assert thunk_bytes[:5] == b"\x48\x83\xc1\xf0\xe9", (
            f"{tag}: {cname} secondary slot 0 at {thunk_rva:#x} is not `add rcx, -16; jmp rel32`: "
            f"{thunk_bytes.hex()}"
        )
        rel32 = struct.unpack_from("<i", thunk_bytes, 5)[0]
        target_rva = thunk_rva + 9 + rel32
        primary_render_slot = 3 if tag == "v1" else 4
        assert target_rva == vts[0]["slots"][primary_render_slot], (
            f"{tag}: {cname} adjustor thunk target {target_rva:#x} != primary render slot "
            f"{vts[0]['slots'][primary_render_slot]:#x}"
        )
        classes[cname]["adjustor_thunks"].append(
            {
                "thunk_rva": thunk_rva,
                "target_rva": target_rva,
                "displacement": -16,
                "method": "render",
                "opcode_hex": thunk_bytes.hex(),
            }
        )

    # Verify LeafDerived inherits Derived::tick (slot 0) and overrides compute (slot 2/3) & render (slot 3/4).
    d_prim = classes["Derived"]["vtables"][0]["slots"]
    l_prim = classes["LeafDerived"]["vtables"][0]["slots"]
    compute_slot = 2 if tag == "v1" else 3
    render_slot = 3 if tag == "v1" else 4
    assert l_prim[0] == d_prim[0], f"{tag}: LeafDerived should inherit Derived::tick"
    assert l_prim[compute_slot] != d_prim[compute_slot], f"{tag}: LeafDerived must override compute"
    assert l_prim[render_slot] != d_prim[render_slot], f"{tag}: LeafDerived must override render"

    # Verify strings in .rdata.
    strings: dict[str, dict[str, Any]] = {
        "CALLSCOPE_ANCHOR_ALPHA": {"rva": pe.find_ascii_string("CALLSCOPE_ANCHOR_ALPHA"), "wide": False},
        "CALLSCOPE_HOOK_TARGET": {"rva": pe.find_ascii_string("CALLSCOPE_HOOK_TARGET"), "wide": False},
        "CALLSCOPE_COLD_CHUNK": {"rva": pe.find_ascii_string("CALLSCOPE_COLD_CHUNK"), "wide": False},
        "CALLSCOPE_WIDE_BETA": {"rva": pe.find_utf16_string("CALLSCOPE_WIDE_BETA"), "wide": True},
    }
    if tag == "v2":
        strings["CALLSCOPE_V2_PADDING_BANNER"] = {
            "rva": pe.find_ascii_string("CALLSCOPE_V2_PADDING_BANNER"),
            "wide": False,
        }

    # Verify tail call: tail_caller -> tail_target via jmp rel32.
    tail_caller_rva = exports["tail_caller"]
    tail_target_rva = exports["tail_target"]
    # tail_caller may be a leaf (no .pdata) so bound by next symbol/export or +0x40.
    tail_end = pdata_by_begin[tail_caller_rva].end_rva if tail_caller_rva in pdata_by_begin else tail_caller_rva + 0x20
    tail_jmp_rva = find_tail_jmp_rva(dll_path, pe, tail_caller_rva, tail_end, tail_target_rva)

    # Verify callback table & indirect `call reg` in invoke_callback.
    g_cb_rva = exports["g_callback_table"]
    cb_add_rva = exports["callback_add"]
    cb_mul_rva = exports["callback_mul"]
    assert pe.read_u64(g_cb_rva) == IMAGE_BASE + cb_add_rva
    assert pe.read_u64(g_cb_rva + 8) == IMAGE_BASE + cb_mul_rva
    assert g_cb_rva in dir64_relocs and (g_cb_rva + 8) in dir64_relocs

    invoke_rva = exports["invoke_callback"]
    invoke_rf = pdata_by_begin[invoke_rva]
    invoke_indirect = find_indirect_call_sites(dll_path, pe, invoke_rf.begin_rva, invoke_rf.end_rva)
    assert len(invoke_indirect) == 1, f"{tag}: expected 1 indirect call in invoke_callback, got {invoke_indirect}"
    invoke_callsite_rva = invoke_indirect[0][0]

    # Verify virtual call sites inside dispatch_all.
    dispatch_rva = exports["dispatch_all"]
    dispatch_rf = pdata_by_begin[dispatch_rva]
    dispatch_vcalls = find_indirect_call_sites(dll_path, pe, dispatch_rf.begin_rva, dispatch_rf.end_rva)
    assert len(dispatch_vcalls) >= 5, f"{tag}: expected >=5 virtual calls in dispatch_all, got {dispatch_vcalls}"

    # Verify hook-safety asm patterns byte-accurately.
    clean_rva = exports["hook_clean_frame"]
    clean_rf = pdata_by_begin[clean_rva]
    clean_ui = pe.parse_unwind_info(clean_rf.unwind_info_rva)
    if tag == "v1":
        assert clean_ui.prolog_size == 7
        clean_insns_14 = [
            ins for ins in disassemble_range(dll_path, IMAGE_BASE + clean_rva, IMAGE_BASE + clean_rva + 14)
        ]
        assert all("rip" not in t.lower() for _, _, t in clean_insns_14), "v1 hook_clean_frame must have no RIP ops in first 14B"
    else:
        assert clean_ui.prolog_size == 9
        clean_insns_16 = disassemble_range(dll_path, IMAGE_BASE + clean_rva, IMAGE_BASE + clean_rva + 16)
        assert any("rip" in t.lower() for _, _, t in clean_insns_16), "v2 hook_clean_frame must have RIP op in first 14B"

    rip_rva = exports["hook_rip_in_prologue"]
    rip_rf = pdata_by_begin[rip_rva]
    assert pe.read_bytes(rip_rva, 3) == b"\x48\x8d\x05", f"{tag}: hook_rip_in_prologue must start with `lea rax, [rip+disp32]`"

    short_rva = exports["hook_short_leaf"]
    short_rf = pdata_by_begin[short_rva]
    assert short_rf.end_rva - short_rf.begin_rva == 3
    assert pe.read_bytes(short_rva, 3) == b"\x31\xc0\xc3", f"{tag}: hook_short_leaf must be `xor eax, eax; ret`"

    branch_rva = exports["hook_branch_into_prologue"]
    branch_rf = pdata_by_begin[branch_rva]
    branch_insns = disassemble_range(dll_path, IMAGE_BASE + branch_rva, IMAGE_BASE + branch_rf.end_rva)
    target_plus2 = f"{IMAGE_BASE + branch_rva + 2:x}"
    assert any(
        text.startswith("jg") and target_plus2 in text.lower() for _, _, text in branch_insns
    ), f"{tag}: hook_branch_into_prologue must branch back to +2"

    # Verify ICF twins are byte-identical.
    twin_a_rf = pdata_by_begin[exports["icf_twin_a"]]
    twin_b_rf = pdata_by_begin[exports["icf_twin_b"]]
    bytes_a = pe.read_bytes(twin_a_rf.begin_rva, twin_a_rf.end_rva - twin_a_rf.begin_rva)
    bytes_b = pe.read_bytes(twin_b_rf.begin_rva, twin_b_rf.end_rva - twin_b_rf.begin_rva)
    assert bytes_a == bytes_b and len(bytes_a) >= 10, f"{tag}: ICF twins must be byte-identical"

    # Verify direct call chain.
    entry_rva = exports["entry_alpha"]
    leaf_rva = exports["leaf_gamma"]
    entry_rf = pdata_by_begin[entry_rva]
    leaf_rf = pdata_by_begin[leaf_rva]
    chain_calls: dict[str, Any] = {}
    if tag == "v1":
        mid_rva = exports["mid_beta"]
        mid_rf = pdata_by_begin[mid_rva]
        e_call, e_ret = find_direct_call_return_rva(dll_path, pe, entry_rf.begin_rva, entry_rf.end_rva, mid_rva)
        m_call, m_ret = find_direct_call_return_rva(dll_path, pe, mid_rf.begin_rva, mid_rf.end_rva, leaf_rva)
        chain_calls = {
            "entry_to_mid_callsite_rva": e_call,
            "entry_after_mid_ret_rva": e_ret,
            "mid_to_leaf_callsite_rva": m_call,
            "mid_after_leaf_ret_rva": m_ret,
        }
    else:
        assert "mid_beta" not in exports and "mid_beta" not in syms
        e_call, e_ret = find_direct_call_return_rva(dll_path, pe, entry_rf.begin_rva, entry_rf.end_rva, leaf_rva)
        chain_calls = {
            "entry_to_leaf_callsite_rva": e_call,
            "entry_after_leaf_ret_rva": e_ret,
        }

    # Verify make_derived & make_leaf emit RIP-rel lea targeting primary & secondary vtables.
    for fn_name, cname in (("make_derived", "Derived"), ("make_leaf", "LeafDerived")):
        f_rva = exports[fn_name]
        f_rf = pdata_by_begin[f_rva]
        insns = disassemble_range(dll_path, IMAGE_BASE + f_rf.begin_rva, IMAGE_BASE + f_rf.end_rva)
        leas = [t for _, _, t in insns if t.startswith("lea") and "rip" in t.lower()]
        for vt in classes[cname]["vtables"]:
            vt_hex = f"{IMAGE_BASE + vt['vtable_rva']:x}"
            assert any(vt_hex in t.lower() for t in leas), (
                f"{tag}: {fn_name} missing `lea [rip+...]` for {cname} vtable {vt_hex}"
            )

    # Collect curated internal symbols for the manifest.
    internal_symbols = {
        "BaseA::BaseA": syms["??0BaseA@@QEAA@XZ"],
        "BaseB::BaseB": syms["??0BaseB@@QEAA@XZ"],
        "BaseA::tick": syms["?tick@BaseA@@UEAAHH@Z"],
        "BaseA::tag": syms["?tag@BaseA@@UEAAPEBDXZ"],
        "BaseA::compute": syms["?compute@BaseA@@UEAAHHH@Z"],
        "BaseA::render": syms["?render@BaseA@@UEAAHH@Z"],
        "BaseB::render": syms["?render@BaseB@@UEAAHH@Z"],
        "BaseB::aux": syms["?aux@BaseB@@UEAAHH@Z"],
        "Derived::tick": syms["?tick@Derived@@UEAAHH@Z"],
        "Derived::tag": syms["?tag@Derived@@UEAAPEBDXZ"],
        "Derived::compute": syms["?compute@Derived@@UEAAHHH@Z"],
        "Derived::render": syms["?render@Derived@@UEAAHH@Z"],
        "Derived::render_thunk_BaseB": syms["?render@Derived@@WBA@EAAHH@Z"],
        "Derived::pure_step": syms["?pure_step@Derived@@UEAAHH@Z"],
        "Derived::pure_aux": syms["?pure_aux@Derived@@UEAAHH@Z"],
        "Derived::aux": syms["?aux@Derived@@UEAAHH@Z"],
        "LeafDerived::compute": syms["?compute@LeafDerived@@UEAAHHH@Z"],
        "LeafDerived::render": syms["?render@LeafDerived@@UEAAHH@Z"],
        "LeafDerived::render_thunk_BaseB": syms["?render@LeafDerived@@WBA@EAAHH@Z"],
        "_purecall": purecall_rva,
        "hook_chained_cold_coldpart": chained_cold_rva,
        "inferred_leaf_helper": inferred_leaf_rva,
    }
    if tag == "v2":
        internal_symbols["BaseA::telemetry"] = syms["?telemetry@BaseA@@UEAAHH@Z"]
        internal_symbols["Derived::telemetry"] = syms["?telemetry@Derived@@UEAAHH@Z"]

    return {
        "dll_path": f"fixtures/build/fixture_{tag}.dll",
        "sha256": hashlib.sha256(dll_path.read_bytes()).hexdigest(),
        "size_of_image": pe.size_of_image,
        "entry_point_rva": pe.entry_point_rva,
        "dir64_reloc_count": len(dir64_relocs),
        "pdata_count": len(pdata),
        "exports": dict(sorted(exports.items())),
        "imports": imports,
        "internal_symbols": dict(sorted(internal_symbols.items())),
        "classes": classes,
        "strings": strings,
        "chain_calls": chain_calls,
        "tail_call": {
            "caller": "tail_caller",
            "target": "tail_target",
            "caller_rva": tail_caller_rva,
            "jmp_rva": tail_jmp_rva,
            "target_rva": tail_target_rva,
        },
        "callbacks": {
            "table_rva": g_cb_rva,
            "register_rva": exports["register_callback"],
            "invoke_rva": invoke_rva,
            "invoke_callsite_rva": invoke_callsite_rva,
            "targets": {"callback_add": cb_add_rva, "callback_mul": cb_mul_rva},
        },
        "dispatch_vcalls": [
            {"callsite_rva": rva, "insn": insn} for rva, insn in dispatch_vcalls
        ],
        "hook_cases": {
            "hook_clean_frame": {
                "rva": clean_rva,
                "end_rva": clean_rf.end_rva,
                "prolog_size": clean_ui.prolog_size,
                "expected_safe_5b": tag == "v1",
                "expected_safe_14b": tag == "v1",
                "expected_rip_rel_in_14b": tag == "v2",
            },
            "hook_rip_in_prologue": {
                "rva": rip_rva,
                "end_rva": rip_rf.end_rva,
                "expected_rip_rel_in_prologue": True,
            },
            "hook_short_leaf": {
                "rva": short_rva,
                "end_rva": short_rf.end_rva,
                "size": 3,
                "expected_too_short": True,
            },
            "hook_branch_into_prologue": {
                "rva": branch_rva,
                "end_rva": branch_rf.end_rva,
                "branch_target_offset": 2,
                "expected_branch_into_prologue": True,
            },
            "hook_chained_cold": {
                "primary_rva": primary_rf.begin_rva,
                "primary_end_rva": primary_rf.end_rva,
                "cold_rva": cold_rf.begin_rva,
                "cold_end_rva": cold_rf.end_rva,
                "primary_unwind_info_rva": primary_rf.unwind_info_rva,
                "chained_unwind_info_rva": cold_rf.unwind_info_rva,
            },
        },
        "icf_twins": [
            {
                "names": ["icf_twin_a", "icf_twin_b"],
                "rvas": [exports["icf_twin_a"], exports["icf_twin_b"]],
                "size": len(bytes_a),
            }
        ],
        "inferred_leaf": {
            "caller": "call_inferred_leaf",
            "caller_rva": call_inferred_rva,
            "leaf": "inferred_leaf_helper",
            "leaf_rva": inferred_leaf_rva,
        },
    }


# ---------------------------------------------------------------------------
# Address Library v5 (HEADER_V5) & v2 (HEADER_V2) Generators + Verifiers
# Exact binary specs verified against libxse/commonlib-shared (src/REL/IDDB.cpp)
# and Starfield-Reverse-Engineering/CommonLibSF (src/REL/ID.cpp).
# ---------------------------------------------------------------------------


def write_versionlib_v5(
    path: Path,
    module_name: str,
    version: tuple[int, int, int, int],
    entries: dict[int, int],
    offset_count: int = 1025,
) -> None:
    """Write Address Library format 5 (HEADER_V5: 96-byte header + u32[offset_count])."""
    name_bytes = module_name.encode("ascii")
    assert len(name_bytes) < 64
    header = struct.pack(
        "<i4I64siii",
        5,  # file_version = 5
        version[0],
        version[1],
        version[2],
        version[3],
        name_bytes.ljust(64, b"\0"),
        8,  # pointer_size = 8
        0,  # data_format = 0 (raw u32 RVA table)
        offset_count,
    )
    assert len(header) == 96
    table = [0] * offset_count
    for eid, rva in entries.items():
        assert 0 <= eid < offset_count
        table[eid] = rva
    payload = struct.pack(f"<{offset_count}I", *table)
    path.write_bytes(header + payload)


def read_versionlib_v5(path: Path) -> tuple[dict[str, Any], dict[int, int]]:
    raw = path.read_bytes()
    fv, v0, v1, v2, v3, name_raw, ptr_sz, data_fmt, count = struct.unpack_from("<i4I64siii", raw, 0)
    assert fv == 5, f"Expected format 5, got {fv}"
    assert data_fmt == 0, f"Expected data_format 0, got {data_fmt}"
    assert len(raw) == 96 + count * 4
    vals = struct.unpack_from(f"<{count}I", raw, 96)
    mapping = {i: off for i, off in enumerate(vals) if off != 0}
    meta = {
        "format": fv,
        "version": [v0, v1, v2, v3],
        "name": name_raw.split(b"\0", 1)[0].decode("ascii"),
        "pointer_size": ptr_sz,
        "data_format": data_fmt,
        "offset_count": count,
    }
    return meta, mapping


def write_versionlib_v2(
    path: Path,
    module_name: str,
    version: tuple[int, int, int, int],
    entries: list[tuple[int, int]],
) -> None:
    """Write Address Library format 2 (HEADER_V2 + delta-compressed stream)."""
    sorted_entries = sorted(entries, key=lambda kv: kv[0])
    name_bytes = module_name.encode("ascii")
    ptr_size = 8
    buf = bytearray()
    buf += struct.pack("<I4II", 2, version[0], version[1], version[2], version[3], len(name_bytes))
    buf += name_bytes
    buf += struct.pack("<II", ptr_size, len(sorted_entries))

    prev_id = 0
    prev_off = 0
    for idx, (eid, off) in enumerate(sorted_entries):
        # Encode ID delta/abs (low nibble)
        if idx > 0 and eid == prev_id + 1:
            lo = 1
            id_extra = b""
        elif idx > 0 and 0 < eid - prev_id <= 0xFF:
            lo = 2
            id_extra = struct.pack("<B", eid - prev_id)
        elif eid <= 0xFFFF:
            lo = 6
            id_extra = struct.pack("<H", eid)
        else:
            lo = 7
            id_extra = struct.pack("<I", eid)

        # Encode offset delta/abs (high nibble; bit 3 = pointer_size scaled!)
        hi = 7
        off_extra = struct.pack("<I", off)
        if idx > 0:
            # Try pointer-scaled delta first when both offsets are 8-byte aligned
            if off % ptr_size == 0 and prev_off % ptr_size == 0:
                scaled_cur = off // ptr_size
                scaled_prev = prev_off // ptr_size
                diff = scaled_cur - scaled_prev
                if diff == 1:
                    hi, off_extra = 8 | 1, b""
                elif 0 < diff <= 0xFF:
                    hi, off_extra = 8 | 2, struct.pack("<B", diff)
                elif -0xFF <= diff < 0:
                    hi, off_extra = 8 | 3, struct.pack("<B", -diff)
                elif 0 < diff <= 0xFFFF:
                    hi, off_extra = 8 | 4, struct.pack("<H", diff)
                elif -0xFFFF <= diff < 0:
                    hi, off_extra = 8 | 5, struct.pack("<H", -diff)
            else:
                diff = off - prev_off
                if diff == 1:
                    hi, off_extra = 1, b""
                elif 0 < diff <= 0xFF:
                    hi, off_extra = 2, struct.pack("<B", diff)
                elif -0xFF <= diff < 0:
                    hi, off_extra = 3, struct.pack("<B", -diff)
                elif 0 < diff <= 0xFFFF:
                    hi, off_extra = 4, struct.pack("<H", diff)
                elif -0xFFFF <= diff < 0:
                    hi, off_extra = 5, struct.pack("<H", -diff)

        buf.append(((hi & 0xF) << 4) | (lo & 0xF))
        buf += id_extra
        buf += off_extra
        prev_id = eid
        prev_off = off

    path.write_bytes(bytes(buf))


def read_versionlib_v2(path: Path) -> tuple[dict[str, Any], dict[int, int]]:
    raw = path.read_bytes()
    pos = 0
    fmt, v0, v1, v2, v3, name_len = struct.unpack_from("<I4II", raw, pos)
    pos += 24
    assert fmt == 2
    name = raw[pos : pos + name_len].decode("ascii")
    pos += name_len
    ptr_sz, addr_count = struct.unpack_from("<II", raw, pos)
    pos += 8

    mapping: dict[int, int] = {}
    prev_id = 0
    prev_off = 0
    for _ in range(addr_count):
        t = raw[pos]
        pos += 1
        lo = t & 0xF
        hi = (t >> 4) & 0xF

        if lo == 0:
            eid = struct.unpack_from("<Q", raw, pos)[0]; pos += 8
        elif lo == 1:
            eid = prev_id + 1
        elif lo == 2:
            eid = prev_id + raw[pos]; pos += 1
        elif lo == 3:
            eid = prev_id - raw[pos]; pos += 1
        elif lo == 4:
            eid = prev_id + struct.unpack_from("<H", raw, pos)[0]; pos += 2
        elif lo == 5:
            eid = prev_id - struct.unpack_from("<H", raw, pos)[0]; pos += 2
        elif lo == 6:
            eid = struct.unpack_from("<H", raw, pos)[0]; pos += 2
        elif lo == 7:
            eid = struct.unpack_from("<I", raw, pos)[0]; pos += 4
        else:
            raise ValueError(f"Unhandled v2 lo nibble {lo}")

        tmp = (prev_off // ptr_sz) if (hi & 8) else prev_off
        hi_low = hi & 7
        if hi_low == 0:
            off = struct.unpack_from("<Q", raw, pos)[0]; pos += 8
        elif hi_low == 1:
            off = tmp + 1
        elif hi_low == 2:
            off = tmp + raw[pos]; pos += 1
        elif hi_low == 3:
            off = tmp - raw[pos]; pos += 1
        elif hi_low == 4:
            off = tmp + struct.unpack_from("<H", raw, pos)[0]; pos += 2
        elif hi_low == 5:
            off = tmp - struct.unpack_from("<H", raw, pos)[0]; pos += 2
        elif hi_low == 6:
            off = struct.unpack_from("<H", raw, pos)[0]; pos += 2
        elif hi_low == 7:
            off = struct.unpack_from("<I", raw, pos)[0]; pos += 4
        else:
            raise ValueError(f"Unhandled v2 hi nibble {hi}")

        if hi & 8:
            off *= ptr_sz
        mapping[eid] = off
        prev_id = eid
        prev_off = off

    assert pos == len(raw), f"Trailing bytes in v2 versionlib: {len(raw) - pos}"
    meta = {
        "format": fmt,
        "version": [v0, v1, v2, v3],
        "name": name,
        "pointer_size": ptr_sz,
        "address_count": addr_count,
    }
    return meta, mapping


def build_versionlibs(v1: dict[str, Any]) -> dict[str, Any]:
    ex = v1["exports"]
    cls = v1["classes"]
    valid_spec: list[dict[str, Any]] = [
        {"id": 1001, "rva": ex["entry_alpha"], "kind": "function", "name": "entry_alpha"},
        {"id": 1002, "rva": ex["mid_beta"], "kind": "function", "name": "mid_beta"},
        {"id": 1003, "rva": ex["leaf_gamma"], "kind": "function", "name": "leaf_gamma"},
        {"id": 1004, "rva": ex["tail_caller"], "kind": "function", "name": "tail_caller"},
        {"id": 1005, "rva": ex["tail_target"], "kind": "function", "name": "tail_target"},
        {"id": 1006, "rva": ex["register_callback"], "kind": "function", "name": "register_callback"},
        {"id": 1007, "rva": ex["invoke_callback"], "kind": "function", "name": "invoke_callback"},
        {"id": 1008, "rva": ex["callback_add"], "kind": "function", "name": "callback_add"},
        {"id": 1009, "rva": ex["callback_mul"], "kind": "function", "name": "callback_mul"},
        {"id": 1010, "rva": ex["make_derived"], "kind": "function", "name": "make_derived"},
        {"id": 1011, "rva": ex["make_leaf"], "kind": "function", "name": "make_leaf"},
        {"id": 1012, "rva": ex["dispatch_all"], "kind": "function", "name": "dispatch_all"},
        {"id": 1013, "rva": ex["hook_clean_frame"], "kind": "function", "name": "hook_clean_frame"},
        {"id": 1014, "rva": ex["hook_rip_in_prologue"], "kind": "function", "name": "hook_rip_in_prologue"},
        {"id": 1015, "rva": ex["hook_chained_cold"], "kind": "function", "name": "hook_chained_cold"},
        {"id": 1016, "rva": cls["BaseA"]["vtables"][0]["vtable_rva"], "kind": "vtable", "name": "BaseA::vftable"},
        {"id": 1017, "rva": cls["Derived"]["vtables"][0]["vtable_rva"], "kind": "vtable", "name": "Derived::vftable[BaseA]"},
        {"id": 1018, "rva": cls["Derived"]["vtables"][1]["vtable_rva"], "kind": "vtable", "name": "Derived::vftable[BaseB]"},
        {"id": 1019, "rva": cls["LeafDerived"]["vtables"][0]["vtable_rva"], "kind": "vtable", "name": "LeafDerived::vftable[BaseA]"},
        {"id": 1020, "rva": cls["LeafDerived"]["vtables"][1]["vtable_rva"], "kind": "vtable", "name": "LeafDerived::vftable[BaseB]"},
    ]
    valid_map = {e["id"]: e["rva"] for e in valid_spec}

    v5_path = BUILD_DIR / "fixture_v1.versionlib.bin"
    v2_path = BUILD_DIR / "fixture_v1_v2fmt.versionlib.bin"
    bad_v5_path = BUILD_DIR / "fixture_v1_bad.versionlib.bin"

    write_versionlib_v5(v5_path, "fixture_v1.dll", (1, 0, 0, 0), valid_map, offset_count=1025)
    write_versionlib_v2(v2_path, "fixture_v1.dll", (1, 0, 0, 0), list(valid_map.items()))

    # Self-verify v5 & v2 round-trip identically!
    v5_meta, v5_read = read_versionlib_v5(v5_path)
    v2_meta, v2_read = read_versionlib_v2(v2_path)
    assert v5_read == valid_map, "v5 versionlib round-trip mismatch"
    assert v2_read == valid_map, "v2 versionlib round-trip mismatch"
    assert v5_meta["name"] == "fixture_v1.dll" and v2_meta["name"] == "fixture_v1.dll"

    # Build intentionally bad v5 versionlib for negative tests.
    bad_entries = [
        {"id": 1001, "rva": ex["entry_alpha"], "defect": "valid"},
        {"id": 1002, "rva": ex["entry_alpha"] + 7, "defect": "mid_function"},
        {"id": 1003, "rva": v1["size_of_image"] + 0x10000, "defect": "out_of_image"},
        {"id": 1004, "rva": ex["icf_twin_a"], "defect": "icf_alias_a"},
        {"id": 1005, "rva": ex["icf_twin_b"], "defect": "icf_alias_b"},
        {"id": 1006, "rva": ex["entry_alpha"], "defect": "duplicate_rva"},
        {"id": 1007, "rva": v1["strings"]["CALLSCOPE_ANCHOR_ALPHA"]["rva"], "defect": "non_code_rdata"},
    ]
    bad_map = {e["id"]: e["rva"] for e in bad_entries}
    write_versionlib_v5(bad_v5_path, "fixture_v1.dll", (1, 0, 0, 0), bad_map, offset_count=1025)
    _, bad_read = read_versionlib_v5(bad_v5_path)
    assert bad_read == bad_map

    return {
        "v5_path": "fixtures/build/fixture_v1.versionlib.bin",
        "v2_path": "fixtures/build/fixture_v1_v2fmt.versionlib.bin",
        "bad_v5_path": "fixtures/build/fixture_v1_bad.versionlib.bin",
        "v5_header": v5_meta,
        "v2_header": v2_meta,
        "valid_entries": valid_spec,
        "bad_entries": bad_entries,
    }


# ---------------------------------------------------------------------------
# Exact Win64 Minidump (MDMP) Generator + Independent Virtual Unwind Verifier
# ---------------------------------------------------------------------------


def compute_frame_unwind_layout(pe: Pe32Plus, func_rva: int) -> tuple[UnwindInfo, int, list[tuple[int, int]]]:
    """Compute exact stack layout of a post-prologue Win64 frame from .xdata.

    Returns (unwind_info, total_frame_bytes_below_retaddr, saved_reg_slots)
    where saved_reg_slots is [(offset_from_post_prologue_rsp, reg_num)].
    """
    pdata = pe.parse_pdata()
    rf = next((r for r in pdata if r.begin_rva == func_rva), None)
    assert rf is not None, f"No .pdata entry for {func_rva:#x}"
    ui = pe.parse_unwind_info(rf.unwind_info_rva)
    assert ui.frame_reg == 0, f"Unexpected frame register {ui.frame_reg} in {func_rva:#x}"

    # Walk unwind codes in execution-reverse order (exact order stored in .xdata):
    # Each alloc increases RSP; each push_nonvol pops a reg from current RSP and adds 8.
    rsp_delta = 0
    saved_regs: list[tuple[int, int]] = []
    for c in ui.codes:
        if c.op == UWOP_ALLOC_SMALL or c.op == UWOP_ALLOC_LARGE:
            rsp_delta += c.extra
        elif c.op == UWOP_PUSH_NONVOL:
            saved_regs.append((rsp_delta, c.info))
            rsp_delta += 8
        elif c.op in (UWOP_SAVE_NONVOL, UWOP_SAVE_NONVOL_FAR):
            saved_regs.append((c.extra, c.info))
        elif c.op in (UWOP_SAVE_XMM128, UWOP_SAVE_XMM128_FAR, UWOP_EPILOG, UWOP_SPARE_CODE):
            pass
        else:
            raise RuntimeError(f"Unsupported unwind op {c.op} in fixture frame {func_rva:#x}")

    return ui, rsp_delta, saved_regs


def build_and_verify_minidump(v1: dict[str, Any]) -> dict[str, Any]:
    dll_path = BUILD_DIR / "fixture_v1.dll"
    pe = Pe32Plus(dll_path.read_bytes())
    ex = v1["exports"]
    chain = v1["chain_calls"]

    # Real 3-frame call chain: leaf_gamma (0) -> mid_beta (1) -> entry_alpha (2)
    f0_func = ex["leaf_gamma"]
    f1_func = ex["mid_beta"]
    f2_func = ex["entry_alpha"]

    ui0, f0_delta, f0_regs = compute_frame_unwind_layout(pe, f0_func)
    ui1, f1_delta, f1_regs = compute_frame_unwind_layout(pe, f1_func)
    ui2, f2_delta, f2_regs = compute_frame_unwind_layout(pe, f2_func)

    # All 3 frames must have real non-zero stack allocation (proving real .xdata unwind).
    assert f0_delta >= 0x20 and f1_delta >= 0x20 and f2_delta >= 0x20, (
        f"Expected non-trivial frames, got deltas {f0_delta:#x}, {f1_delta:#x}, {f2_delta:#x}"
    )

    f0_rip_rva = f0_func + ui0.prolog_size + 3  # inside leaf_gamma body, past prologue
    f1_rip_rva = chain["mid_after_leaf_ret_rva"]  # exact return site in mid_beta
    f2_rip_rva = chain["entry_after_mid_ret_rva"]  # exact return site in entry_alpha

    # Layout stack inside [STACK_BASE_VA, STACK_BASE_VA + STACK_SIZE)
    stack = bytearray(STACK_SIZE)
    initial_rsp = STACK_BASE_VA + 0x80

    def write_stack_u64(va: int, val: int) -> None:
        off = va - STACK_BASE_VA
        assert 0 <= off <= STACK_SIZE - 8, f"Stack write {va:#x} out of range"
        struct.pack_into("<Q", stack, off, val)

    # Frame 0 (leaf_gamma): rsp = initial_rsp
    f0_rsp = initial_rsp
    for off, reg in f0_regs:
        write_stack_u64(f0_rsp + off, 0xD000000000000000 | (0 << 8) | reg)
    f0_ret_slot = f0_rsp + f0_delta
    write_stack_u64(f0_ret_slot, IMAGE_BASE + f1_rip_rva)

    # Deliberately plant a STALE return address inside Frame 0's local/shadow area!
    # A naive raw-stack pointer scanner will see this valid `.text` code address,
    # whereas exact `.pdata`/`.xdata` unwinding skips right over Frame 0's alloc area!
    stale_stack_va = f0_rsp + 0x08
    stale_target_rva = ex["tail_target"] + 4
    stale_target_va = IMAGE_BASE + stale_target_rva
    assert stale_stack_va < f0_ret_slot
    assert all(f0_rsp + off != stale_stack_va for off, _ in f0_regs), "Stale slot collided with saved reg"
    write_stack_u64(stale_stack_va, stale_target_va)

    # Frame 1 (mid_beta): rsp = f0_ret_slot + 8
    f1_rsp = f0_ret_slot + 8
    for off, reg in f1_regs:
        write_stack_u64(f1_rsp + off, 0xD000000000000000 | (1 << 8) | reg)
    f1_ret_slot = f1_rsp + f1_delta
    write_stack_u64(f1_ret_slot, IMAGE_BASE + f2_rip_rva)

    # Frame 2 (entry_alpha): rsp = f1_ret_slot + 8
    f2_rsp = f1_ret_slot + 8
    for off, reg in f2_regs:
        write_stack_u64(f2_rsp + off, 0xD000000000000000 | (2 << 8) | reg)
    f2_ret_slot = f2_rsp + f2_delta
    write_stack_u64(f2_ret_slot, 0)  # clean unwind terminator

    # Build AMD64 CONTEXT (1232 bytes = 0x4D0)
    context = bytearray(CONTEXT_AMD64_SIZE)
    struct.pack_into("<II", context, 0x30, CONTEXT_AMD64_FULL, 0x1F80)
    struct.pack_into("<6HI", context, 0x38, 0x33, 0x2B, 0x2B, 0x53, 0x2B, 0x2B, 0x202)
    # Seed distinct GPR values; set Rsp (reg 4 -> 0x98) and Rip (0xF8).
    for reg_idx in range(16):
        val = 0xC000000000000000 | reg_idx
        struct.pack_into("<Q", context, 0x78 + reg_idx * 8, val)
    struct.pack_into("<Q", context, 0x98, initial_rsp)  # Rsp
    struct.pack_into("<Q", context, 0xF8, IMAGE_BASE + f0_rip_rva)  # Rip

    # Assemble MDMP binary layout cleanly:
    #   0x000: MINIDUMP_HEADER (32B)
    #   0x020: MINIDUMP_DIRECTORY[3] (36B)
    #   0x044 -> pad to 0x050
    #   0x050: ThreadListStream (4 + 48 = 52B) -> pad to 0x090
    #   0x090: ModuleListStream (4 + 108 = 112B) -> pad to 0x110
    #   0x110: MINIDUMP_STRING for module name -> pad to 0x160
    #   0x160: CONTEXT_AMD64 (1232B = 0x4D0) -> ends 0x630
    #   0x630: Memory64ListStream header (32B) -> ends 0x650
    #   0x650: Raw stack memory bytes (1024B = 0x400) -> ends 0xA50
    thread_list_rva = 0x050
    module_list_rva = 0x090
    module_name_rva = 0x110
    context_rva = 0x160
    mem64_list_rva = 0x630
    stack_data_rva = 0x650

    module_name = "C:\\fixture\\fixture_v1.dll"
    mod_utf16 = module_name.encode("utf-16-le")
    mod_string_blob = struct.pack("<I", len(mod_utf16)) + mod_utf16 + b"\0\0"
    assert module_name_rva + len(mod_string_blob) <= context_rva

    thread_id = 0x1000
    thread_list_blob = struct.pack("<I", 1) + struct.pack(
        "<IIIIQQIIII",
        thread_id,
        0,  # SuspendCount
        0x20,  # PriorityClass
        0,  # Priority
        0x0000007F00001000,  # Teb
        STACK_BASE_VA,  # Stack.StartOfMemoryRange
        STACK_SIZE,  # Stack.Memory.DataSize
        stack_data_rva,  # Stack.Memory.Rva
        CONTEXT_AMD64_SIZE,  # ThreadContext.DataSize
        context_rva,  # ThreadContext.Rva
    )
    assert len(thread_list_blob) == 4 + 48

    # VS_FIXEDFILEINFO (13 u32s = 52B): version 1.0.0.0
    vs_info = (0xFEEF04BD, 0x00010000, 0x00010000, 0x00000000, 0x00010000, 0x00000000, 0x3F, 0, 0x40004, 2, 0, 0, 0)
    module_list_blob = struct.pack("<I", 1) + struct.pack(
        "<QIIII13I4IQQ",
        IMAGE_BASE,
        pe.size_of_image,
        0,  # CheckSum
        0,  # TimeDateStamp
        module_name_rva,
        *vs_info,
        0, 0,  # CvRecord
        0, 0,  # MiscRecord
        0, 0,  # Reserved0, Reserved1
    )
    assert len(module_list_blob) == 4 + 108

    mem64_list_blob = struct.pack(
        "<QQQQ",
        1,  # NumberOfMemoryRanges
        stack_data_rva,  # BaseRva (RVA64)
        STACK_BASE_VA,  # Range[0].StartOfMemoryRange
        STACK_SIZE,  # Range[0].DataSize
    )
    assert len(mem64_list_blob) == 32

    header_blob = struct.pack(
        "<IIIIIIQ",
        MINIDUMP_SIGNATURE,
        MINIDUMP_VERSION,
        3,  # NumberOfStreams
        32,  # StreamDirectoryRva
        0,  # CheckSum
        0,  # TimeDateStamp (deterministic)
        0,  # Flags
    )
    dir_blob = (
        struct.pack("<III", STREAM_THREAD_LIST, len(thread_list_blob), thread_list_rva)
        + struct.pack("<III", STREAM_MODULE_LIST, len(module_list_blob), module_list_rva)
        + struct.pack("<III", STREAM_MEMORY64_LIST, len(mem64_list_blob), mem64_list_rva)
    )

    dmp = bytearray(stack_data_rva + STACK_SIZE)
    dmp[0 : len(header_blob)] = header_blob
    dmp[32 : 32 + len(dir_blob)] = dir_blob
    dmp[thread_list_rva : thread_list_rva + len(thread_list_blob)] = thread_list_blob
    dmp[module_list_rva : module_list_rva + len(module_list_blob)] = module_list_blob
    dmp[module_name_rva : module_name_rva + len(mod_string_blob)] = mod_string_blob
    dmp[context_rva : context_rva + len(context)] = context
    dmp[mem64_list_rva : mem64_list_rva + len(mem64_list_blob)] = mem64_list_blob
    dmp[stack_data_rva : stack_data_rva + len(stack)] = stack

    dmp_path = BUILD_DIR / "fixture_v1.dmp"
    dmp_path.write_bytes(bytes(dmp))

    # Independent self-check: parse MDMP from scratch and run virtual unwind!
    unwound = verify_minidump_virtual_unwind(dmp_path, pe)
    expected_funcs = [f0_func, f1_func, f2_func]
    expected_rips = [f0_rip_rva, f1_rip_rva, f2_rip_rva]
    expected_rsps = [f0_rsp, f1_rsp, f2_rsp]
    assert len(unwound) == 3, f"Expected exactly 3 unwound frames, got {len(unwound)}: {unwound}"
    for idx, frame in enumerate(unwound):
        assert frame["func_rva"] == expected_funcs[idx], f"Frame {idx} func mismatch: {frame}"
        assert frame["rip_rva"] == expected_rips[idx], f"Frame {idx} rip mismatch: {frame}"
        assert frame["rsp"] == expected_rsps[idx], f"Frame {idx} rsp mismatch: {frame}"

    # Verify stale pointer is genuinely present on stack memory and rejected by unwinder!
    stale_off = stale_stack_va - STACK_BASE_VA
    assert struct.unpack_from("<Q", dmp, stack_data_rva + stale_off)[0] == stale_target_va
    assert all(f["rip_rva"] != stale_target_rva for f in unwound)

    return {
        "path": "fixtures/build/fixture_v1.dmp",
        "sha256": hashlib.sha256(dmp_path.read_bytes()).hexdigest(),
        "module_name": module_name,
        "module_base": IMAGE_BASE,
        "thread_id": thread_id,
        "stack_base_va": STACK_BASE_VA,
        "stack_size": STACK_SIZE,
        "initial_rsp": initial_rsp,
        "initial_rip_rva": f0_rip_rva,
        "expected_frames": [
            {"index": 0, "function": "leaf_gamma", "func_rva": f0_func, "rip_rva": f0_rip_rva, "rsp": f0_rsp},
            {"index": 1, "function": "mid_beta", "func_rva": f1_func, "rip_rva": f1_rip_rva, "rsp": f1_rsp},
            {"index": 2, "function": "entry_alpha", "func_rva": f2_func, "rip_rva": f2_rip_rva, "rsp": f2_rsp},
        ],
        "planted_stale_pointer": {
            "stack_va": stale_stack_va,
            "target_va": stale_target_va,
            "target_rva": stale_target_rva,
            "target_function": "tail_target",
        },
    }


def verify_minidump_virtual_unwind(dmp_path: Path, pe: Pe32Plus) -> list[dict[str, int]]:
    """Independent pure-Python MDMP reader + Win64 .pdata/.xdata virtual unwinder."""
    raw = dmp_path.read_bytes()
    sig, _ver, nstreams, dir_rva, _csum, _ts, _flags = struct.unpack_from("<IIIIIIQ", raw, 0)
    assert sig == MINIDUMP_SIGNATURE

    streams: dict[int, tuple[int, int]] = {}
    for i in range(nstreams):
        stype, sz, rva = struct.unpack_from("<III", raw, dir_rva + i * 12)
        streams[stype] = (rva, sz)

    assert STREAM_THREAD_LIST in streams and STREAM_MODULE_LIST in streams and STREAM_MEMORY64_LIST in streams

    # Parse ModuleListStream
    ml_rva, _ = streams[STREAM_MODULE_LIST]
    nmods = struct.unpack_from("<I", raw, ml_rva)[0]
    assert nmods == 1
    mod_base, mod_size = struct.unpack_from("<QI", raw, ml_rva + 4)
    assert mod_base == pe.image_base and mod_size == pe.size_of_image

    # Parse Memory64ListStream
    m64_rva, _ = streams[STREAM_MEMORY64_LIST]
    nranges, base_rva = struct.unpack_from("<QQ", raw, m64_rva)
    assert nranges == 1
    mem_va, mem_sz = struct.unpack_from("<QQ", raw, m64_rva + 16)
    mem_bytes = raw[base_rva : base_rva + mem_sz]

    def read_mem_u64(va: int) -> int | None:
        if mem_va <= va <= mem_va + mem_sz - 8:
            return struct.unpack_from("<Q", mem_bytes, va - mem_va)[0]
        return None

    # Parse ThreadListStream -> CONTEXT_AMD64
    tl_rva, _ = streams[STREAM_THREAD_LIST]
    nthreads = struct.unpack_from("<I", raw, tl_rva)[0]
    assert nthreads == 1
    ctx_sz, ctx_rva = struct.unpack_from("<II", raw, tl_rva + 4 + 40)
    assert ctx_sz == CONTEXT_AMD64_SIZE

    regs = [struct.unpack_from("<Q", raw, ctx_rva + 0x78 + i * 8)[0] for i in range(16)]
    rip = struct.unpack_from("<Q", raw, ctx_rva + 0xF8)[0]

    pdata = pe.parse_pdata()
    frames: list[dict[str, int]] = []
    for _step in range(32):
        if not (mod_base <= rip < mod_base + mod_size):
            break
        rip_rva = rip - mod_base
        rf = next((r for r in pdata if r.begin_rva <= rip_rva < r.end_rva), None)
        if rf is None:
            break
        frames.append({"func_rva": rf.begin_rva, "rip_rva": rip_rva, "rsp": regs[4]})

        ui = pe.parse_unwind_info(rf.unwind_info_rva)
        prolog_off = rip_rva - rf.begin_rva
        for c in ui.codes:
            if c.code_offset > prolog_off:
                continue
            if c.op in (UWOP_ALLOC_SMALL, UWOP_ALLOC_LARGE):
                regs[4] += c.extra
            elif c.op == UWOP_PUSH_NONVOL:
                val = read_mem_u64(regs[4])
                assert val is not None
                regs[c.info] = val
                regs[4] += 8
            elif c.op in (UWOP_SAVE_NONVOL, UWOP_SAVE_NONVOL_FAR):
                val = read_mem_u64(regs[4] + c.extra)
                assert val is not None
                regs[c.info] = val

        ret_va = read_mem_u64(regs[4])
        if ret_va is None or ret_va == 0:
            break
        regs[4] += 8
        rip = ret_va

    return frames


# ---------------------------------------------------------------------------
# Dynamic Trace JSONL (trace.edge.v1) Generator + Verifier
# ---------------------------------------------------------------------------


def build_trace_jsonl(v1: dict[str, Any]) -> dict[str, Any]:
    ex = v1["exports"]
    cls = v1["classes"]
    syms = v1["internal_symbols"]
    vcalls = v1["dispatch_vcalls"]

    # Locate exact callsite RVAs in dispatch_all:
    #   a->compute(x, 7) is slot 2 -> `[rax+0x10]`
    #   b->render(x)     is slot 0 on BaseB -> the 4th virtual call (index 3: tick, tag, compute, render, aux)
    compute_vcall = next((v["callsite_rva"] for v in vcalls if "+0x10]" in v["insn"]), None)
    assert compute_vcall is not None, f"Could not find slot-2 compute vcall in {vcalls}"
    # render is the first vcall after compute_vcall
    render_vcall = next((v["callsite_rva"] for v in vcalls if v["callsite_rva"] > compute_vcall), None)
    assert render_vcall is not None, f"Could not find BaseB::render vcall in {vcalls}"

    derived_primary_col = cls["Derived"]["vtables"][0]["col_rva"]
    derived_secondary_col = cls["Derived"]["vtables"][1]["col_rva"]
    leaf_primary_col = cls["LeafDerived"]["vtables"][0]["col_rva"]
    leaf_secondary_col = cls["LeafDerived"]["vtables"][1]["col_rva"]

    edges = [
        {
            "schema": "trace.edge.v1",
            "caller_rva": ex["invoke_callback"],
            "callsite_rva": v1["callbacks"]["invoke_callsite_rva"],
            "callee_rva": ex["callback_add"],
            "kind": "indirect_call",
            "count": 42,
            "rcx_col_rva": None,
            "note": "invoke_callback -> callback_add",
        },
        {
            "schema": "trace.edge.v1",
            "caller_rva": ex["invoke_callback"],
            "callsite_rva": v1["callbacks"]["invoke_callsite_rva"],
            "callee_rva": ex["callback_mul"],
            "kind": "indirect_call",
            "count": 17,
            "rcx_col_rva": None,
            "note": "invoke_callback -> callback_mul",
        },
        {
            "schema": "trace.edge.v1",
            "caller_rva": ex["dispatch_all"],
            "callsite_rva": compute_vcall,
            "callee_rva": syms["Derived::compute"],
            "kind": "virtual_call",
            "count": 100,
            "rcx_col_rva": derived_primary_col,
            "note": "dispatch_all -> Derived::compute",
        },
        {
            "schema": "trace.edge.v1",
            "caller_rva": ex["dispatch_all"],
            "callsite_rva": compute_vcall,
            "callee_rva": syms["LeafDerived::compute"],
            "kind": "virtual_call",
            "count": 64,
            "rcx_col_rva": leaf_primary_col,
            "note": "dispatch_all -> LeafDerived::compute",
        },
        {
            "schema": "trace.edge.v1",
            "caller_rva": ex["dispatch_all"],
            "callsite_rva": render_vcall,
            "callee_rva": syms["Derived::render"],
            "kind": "virtual_call",
            "count": 31,
            "rcx_col_rva": derived_secondary_col,
            "note": "dispatch_all -> Derived::render (BaseB secondary COL)",
        },
        {
            "schema": "trace.edge.v1",
            "caller_rva": ex["dispatch_all"],
            "callsite_rva": render_vcall,
            "callee_rva": syms["LeafDerived::render"],
            "kind": "virtual_call",
            "count": 19,
            "rcx_col_rva": leaf_secondary_col,
            "note": "dispatch_all -> LeafDerived::render (BaseB secondary COL)",
        },
    ]

    trace_path = BUILD_DIR / "fixture_v1.trace.jsonl"
    lines = [json.dumps(e, separators=(",", ":")) for e in edges]
    trace_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Self-verify JSONL parsing
    parsed = [json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(parsed) == len(edges)
    assert all(p["schema"] == "trace.edge.v1" for p in parsed)

    return {
        "path": "fixtures/build/fixture_v1.trace.jsonl",
        "schema": "trace.edge.v1",
        "edge_count": len(edges),
        "edges": edges,
    }


# ---------------------------------------------------------------------------
# Cross-Build Relocation Expectations & Main Orchestrator
# ---------------------------------------------------------------------------


def build_relocation_expectations(v1: dict[str, Any], v2: dict[str, Any]) -> dict[str, Any]:
    ex1 = v1["exports"]
    ex2 = v2["exports"]

    common = sorted(set(ex1.keys()) & set(ex2.keys()))
    for name in common:
        assert ex1[name] != ex2[name], f"Expected RVA shift between v1 and v2 for {name}: {ex1[name]:#x}"

    # Verify vtable slot shift for compute (2 -> 3) in Derived & LeafDerived.
    d1_slots = v1["classes"]["Derived"]["vtables"][0]["slots"]
    d2_slots = v2["classes"]["Derived"]["vtables"][0]["slots"]
    l1_slots = v1["classes"]["LeafDerived"]["vtables"][0]["slots"]
    l2_slots = v2["classes"]["LeafDerived"]["vtables"][0]["slots"]
    assert d1_slots[2] == v1["internal_symbols"]["Derived::compute"]
    assert d2_slots[3] == v2["internal_symbols"]["Derived::compute"]
    assert l1_slots[2] == v1["internal_symbols"]["LeafDerived::compute"]
    assert l2_slots[3] == v2["internal_symbols"]["LeafDerived::compute"]

    return {
        "all_common_export_rvas_shifted": True,
        "common_export_count": len(common),
        "matched_functions": {
            "leaf_gamma": {
                "v1_rva": ex1["leaf_gamma"],
                "v2_rva": ex2["leaf_gamma"],
                "expected_status": "SAFE",
            },
            "tail_target": {
                "v1_rva": ex1["tail_target"],
                "v2_rva": ex2["tail_target"],
                "expected_status": "SAFE",
            },
            "callback_add": {
                "v1_rva": ex1["callback_add"],
                "v2_rva": ex2["callback_add"],
                "expected_status": "SAFE",
            },
            "callback_mul": {
                "v1_rva": ex1["callback_mul"],
                "v2_rva": ex2["callback_mul"],
                "expected_status": "SAFE",
            },
            "entry_alpha": {
                "v1_rva": ex1["entry_alpha"],
                "v2_rva": ex2["entry_alpha"],
                "expected_status": "SAFE",
            },
            "hook_clean_frame": {
                "v1_rva": ex1["hook_clean_frame"],
                "v2_rva": ex2["hook_clean_frame"],
                "expected_status": "PROLOGUE_CHANGED",
            },
        },
        "inlined_functions": [
            {
                "name": "mid_beta",
                "v1_rva": ex1["mid_beta"],
                "inlined_into": "entry_alpha",
                "v2_caller_rva": ex2["entry_alpha"],
                "expected_status": "INLINED_INTO_CALLERS",
            }
        ],
        "vtable_slot_shifts": [
            {
                "class": "BaseA",
                "method": "compute",
                "v1_slot": 2,
                "v2_slot": 3,
                "delta": 1,
                "expected_status": "VTABLE_SLOT_SHIFTED",
            },
            {
                "class": "Derived",
                "method": "compute",
                "v1_slot": 2,
                "v2_slot": 3,
                "delta": 1,
                "expected_status": "VTABLE_SLOT_SHIFTED",
            },
            {
                "class": "LeafDerived",
                "method": "compute",
                "v1_slot": 2,
                "v2_slot": 3,
                "delta": 1,
                "expected_status": "VTABLE_SLOT_SHIFTED",
            },
        ],
    }


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="callscope_fixtures_") as tmp:
        tmp_dir = Path(tmp)
        v1, v2 = build_dll_pair(tmp_dir)
        versionlib = build_versionlibs(v1)
        minidump = build_and_verify_minidump(v1)
        trace = build_trace_jsonl(v1)
        reloc_exp = build_relocation_expectations(v1, v2)

        manifest = {
            "schema": "callscope.fixture_manifest.v1",
            "image_base": IMAGE_BASE,
            "image_base_hex": f"{IMAGE_BASE:#x}",
            "v1": v1,
            "v2": v2,
            "relocation_expectations": reloc_exp,
            "versionlib": versionlib,
            "minidump": minidump,
            "trace": trace,
        }
        manifest_path = BUILD_DIR / "fixture_manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    print("callscope fixtures built and verified successfully:")
    for p in sorted(BUILD_DIR.iterdir()):
        digest = hashlib.sha256(p.read_bytes()).hexdigest()[:16]
        print(f"  {p.name:36s} {p.stat().st_size:7d} bytes  sha256={digest}...")
    return 0


if __name__ == "__main__":
    sys.exit(main())
