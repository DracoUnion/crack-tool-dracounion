#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizpatch.pe — 共享 PE 解析器 (pure stdlib)

为 wizpatch 所有命令提供统一的 PE 结构解析:
  DOS/COFF/可选头, 节区表, 数据目录(导入/导出/资源/重定位/TLS/调试/.NET),
  VA<->RVA<->文件偏移 双向换算, 字符串/十六进制/搜索, VA/RVA/offset 映射.

全部为纯标准库, 无第三方依赖.
"""

from __future__ import annotations

import math
import struct
from collections import Counter
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

IMAGE_DOS_SIGNATURE = 0x5A4D          # "MZ"
IMAGE_NT_SIGNATURE = 0x00004550       # "PE\0\0"
OPT_HDR32_MAGIC = 0x10B               # PE32
OPT_HDR64_MAGIC = 0x20B               # PE32+
SIZEOF_SECTION_HEADER = 40

DATA_DIRECTORY_NAMES: List[str] = [
    "Export", "Import", "Resource", "Exception", "Security", "BaseReloc",
    "Debug", "Arch", "GlobalPtr", "TLS", "LoadConfig", "BoundImport",
    "IAT", "DelayImport", "CLR", "Reserved",
]

# 节区特征位
IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000
IMAGE_SCN_MEM_EXECUTE = 0x20000000

# 重定位类型
RELOC_TYPES = {
    0: "ABSOLUTE", 1: "HIGH", 2: "LOW", 3: "HIGHLOW", 4: "HIGHADJ",
    5: "MIPS_JMPADDR", 6: "SECTION", 7: "ARM_MOV32", 8: "ARM_THUMB_JMP24",
    10: "IA64_IMM64", 11: "DIR64", 12: "DIR32NB", 13: "SECTION64",
    14: "ARM_MOV32T", 15: "ARM_THUMB_MOV32T", 16: "ARM_THUMB_JMP11",
    17: "ARM_THUMB_JMP19", 18: "ARM_THUMB_JMP24X", 19: "ARM64_REL32",
    20: "ARM64_REL32_6", 21: "ARM64_REL32_20", 22: "ARM64_REL32_44",
    23: "ARM64_REL32_44X", 24: "ARM64_REL32_56", 25: "ARM64_REL32_62",
    26: "ARM64_REL32_LD_PAGE", 27: "ARM64_REL32_LD_PAGE_6",
    28: "ARM64_REL32_LD_PAGE_20", 29: "ARM64_REL32_LD_PAGE_44",
    30: "ARM64_REL32_LD_PAGE_44X", 31: "ARM64_REL32_LD_PAGE_56",
    32: "ARM64_REL32_LD_PAGE_62",
}

# 调试目录类型
DEBUG_TYPES = {
    0: "UNKNOWN", 1: "COFF", 2: "CODEVIEW", 3: "FPO", 4: "MISC",
    5: "EXCEPTION", 6: "FIXUP", 7: "OMAP_TO_SRC", 8: "OMAP_FROM_SRC",
    9: "BORLAND", 11: "CLSID_HEADER", 12: "VC_FEATURE", 13: "POGO",
    14: "ILTCG", 15: "MPX", 16: "REPRO",
}


def _ent(b: bytes) -> float:
    if not b:
        return 0.0
    c = Counter(b)
    n = len(b)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


@dataclass
class Section:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_address: int
    characteristics: int
    _raw_bytes: bytes = field(default_factory=bytes, repr=False, compare=False)

    @property
    def is_readable(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_MEM_READ)

    @property
    def is_writable(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_MEM_WRITE)

    @property
    def is_executable(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_MEM_EXECUTE)

    @property
    def entropy(self) -> float:
        return _ent(self._raw_bytes) if self._raw_bytes else 0.0

    @property
    def flags(self) -> str:
        return "".join(
            ("R" if self.is_readable else "-",
             "W" if self.is_writable else "-",
             "X" if self.is_executable else "-")
        )


@dataclass
class ImportEntry:
    dll: str
    functions: List[str]
    oat_rva: int          # OriginalFirstThunk / ILT
    iat_rva: int          # FirstThunk / IAT


@dataclass
class ExportEntry:
    name: str
    ordinal: int
    rva: int
    forwarder: bool


@dataclass
class RelocBlock:
    page_rva: int
    block_size: int
    entries: List[Tuple[int, int]]  # (type, final_rva)


@dataclass
class PeImage:
    path: str
    data: bytes
    is_pe: bool = False
    error: Optional[str] = None
    is64: bool = False
    machine: int = 0
    num_sections: int = 0
    timestamp: int = 0
    characteristics: int = 0
    entry_rva: int = 0
    image_base: int = 0
    size_of_image: int = 0
    size_of_headers: int = 0
    section_alignment: int = 0
    file_alignment: int = 0
    checksum: int = 0
    subsystem: int = 0
    dll: bool = False
    dll_characteristics: int = 0
    number_of_rva_and_sizes: int = 0
    sections: List[Section] = field(default_factory=list)
    data_dirs: List[Tuple[int, int]] = field(default_factory=list)
    # .NET CLR
    is_dotnet: bool = False
    clr_rva: int = 0
    clr_size: int = 0
    clr_major: int = 0
    clr_minor: int = 0
    overlay_off: Optional[int] = None

    # --- 便捷属性 -----------------------------------------------------
    @property
    def entry(self) -> int:
        return self.entry_rva

    @property
    def base(self) -> int:
        return self.image_base

    def section_containing_rva(self, rva: int) -> Optional[Section]:
        for s in self.sections:
            if s.virtual_address <= rva < s.virtual_address + max(
                s.virtual_size, s.raw_size
            ):
                return s
        return None

    # --- 地址换算 (补丁器核心) ---------------------------------------
    def rva_to_off(self, rva: int) -> Optional[int]:
        """RVA -> 文件偏移. 落在头部内的直接返回偏移; 否则按节区换算."""
        if rva is None:
            return None
        if rva < self.size_of_headers:
            return rva
        s = self.section_containing_rva(rva)
        if s is None:
            return None
        delta = rva - s.virtual_address
        if delta < s.raw_size:
            return s.raw_address + delta
        return None

    def va_to_off(self, va: int) -> Optional[int]:
        """VA (绝对地址) -> 文件偏移."""
        if self.image_base is None:
            return None
        if va < self.image_base:
            return None
        return self.rva_to_off(va - self.image_base)

    def off_to_rva(self, off: int) -> Optional[int]:
        """文件偏移 -> RVA."""
        if off is None:
            return None
        if off < self.size_of_headers:
            return off
        s = None
        for sec in self.sections:
            if sec.raw_address <= off < sec.raw_address + sec.raw_size:
                s = sec
                break
        if s is None:
            return None
        return s.virtual_address + (off - s.raw_address)

    def off_to_va(self, off: int) -> Optional[int]:
        """文件偏移 -> VA."""
        rva = self.off_to_rva(off)
        if rva is None:
            return None
        return self.image_base + rva

    def read_at_rva(self, rva: int, n: int) -> bytes:
        off = self.rva_to_off(rva)
        if off is None or off < 0 or off + n > len(self.data):
            return b""
        return self.data[off:off + n]

    def read_at_va(self, va: int, n: int) -> bytes:
        off = self.va_to_off(va)
        if off is None:
            return b""
        return self.data[off:off + n]

    def u32_at_rva(self, rva: int) -> int:
        b = self.read_at_rva(rva, 4)
        return int.from_bytes(b, "little") if len(b) == 4 else 0

    def u16_at_rva(self, rva: int) -> int:
        b = self.read_at_rva(rva, 2)
        return int.from_bytes(b, "little") if len(b) == 2 else 0

    def read_cstr_at_rva(self, rva: int, limit: int = 512) -> str:
        off = self.rva_to_off(rva)
        if off is None:
            return ""
        end = off
        while end < len(self.data) and end - off < limit and self.data[end] != 0:
            end += 1
        return self.data[off:end].decode("latin1", "replace")

    # --- 摘要 ----------------------------------------------------------
    def summary(self) -> dict:
        return {
            "path": self.path,
            "size": len(self.data),
            "is_pe": self.is_pe,
            "bits": 64 if self.is64 else 32,
            "machine": hex(self.machine),
            "entry": hex(self.entry_rva),
            "image_base": hex(self.image_base),
            "size_of_image": hex(self.size_of_image),
            "size_of_headers": hex(self.size_of_headers),
            "section_alignment": hex(self.section_alignment),
            "file_alignment": hex(self.file_alignment),
            "checksum": hex(self.checksum),
            "timestamp": hex(self.timestamp),
            "subsystem": self.subsystem,
            "dll": self.dll,
            "dll_characteristics": hex(self.dll_characteristics),
            "num_sections": self.num_sections,
            "number_of_rva_and_sizes": self.number_of_rva_and_sizes,
            "is_dotnet": self.is_dotnet,
            "clr": {
                "rva": hex(self.clr_rva),
                "size": hex(self.clr_size),
                "major": self.clr_major,
                "minor": self.clr_minor,
            } if self.is_dotnet else None,
            "sections": [
                {
                    "name": s.name,
                    "va": hex(s.virtual_address),
                    "vsize": s.virtual_size,
                    "raw": hex(s.raw_address),
                    "raw_size": s.raw_size,
                    "entropy": round(s.entropy, 3),
                    "flags": s.flags,
                }
                for s in self.sections
            ],
            "data_dirs": [
                {"name": DATA_DIRECTORY_NAMES[i] if i < len(DATA_DIRECTORY_NAMES)
                    else "Dir%d" % i,
                 "rva": hex(va), "size": hex(sz), "present": bool(va or sz)}
                for i, (va, sz) in enumerate(self.data_dirs)
            ],
        }


def parse_pe(data: bytes, path: str = "") -> PeImage:
    """解析 PE 文件, 返回 PeImage. 非 PE 也返回对象, is_pe=False 并记录 error."""
    pe = PeImage(path=path, data=data)
    if len(data) < 0x40 or data[:2] != b"MZ":
        pe.is_pe = False
        pe.error = "not a PE (no MZ)"
        return pe
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    pe.e_lfanew = e_lfanew
    if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        pe.is_pe = False
        pe.error = "not a PE (no PE signature)"
        return pe
    fh = e_lfanew + 4
    (pe.machine, pe.num_sections, pe.timestamp, _,
     pe.characteristics, szopt, _) = struct.unpack_from("<HHIIIHH", data, fh)
    pe.dll = bool(pe.characteristics & 0x2000)
    opt = fh + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == OPT_HDR32_MAGIC:
        pe.is64 = False
        pe.entry_rva = struct.unpack_from("<I", data, opt + 16)[0]
        pe.image_base = struct.unpack_from("<I", data, opt + 28)[0]
        pe.section_alignment = struct.unpack_from("<I", data, opt + 32)[0]
        pe.file_alignment = struct.unpack_from("<I", data, opt + 36)[0]
        pe.size_of_image = struct.unpack_from("<I", data, opt + 56)[0]
        pe.size_of_headers = struct.unpack_from("<I", data, opt + 60)[0]
        pe.checksum = struct.unpack_from("<I", data, opt + 64)[0]
        pe.subsystem = struct.unpack_from("<H", data, opt + 68)[0]
        pe.dll_characteristics = struct.unpack_from("<H", data, opt + 70)[0]
        dd_off = opt + 96
    elif magic == OPT_HDR64_MAGIC:
        pe.is64 = True
        pe.entry_rva = struct.unpack_from("<I", data, opt + 16)[0]
        pe.image_base = struct.unpack_from("<Q", data, opt + 24)[0]
        pe.section_alignment = struct.unpack_from("<I", data, opt + 32)[0]
        pe.file_alignment = struct.unpack_from("<I", data, opt + 36)[0]
        pe.size_of_image = struct.unpack_from("<I", data, opt + 56)[0]
        pe.size_of_headers = struct.unpack_from("<I", data, opt + 60)[0]
        pe.checksum = struct.unpack_from("<I", data, opt + 64)[0]
        pe.subsystem = struct.unpack_from("<H", data, opt + 68)[0]
        pe.dll_characteristics = struct.unpack_from("<H", data, opt + 70)[0]
        dd_off = opt + 112
    else:
        pe.is_pe = False
        pe.error = "unsupported optional header magic 0x%04X" % magic
        return pe
    pe.number_of_rva_and_sizes = struct.unpack_from("<I", data, opt + 92)[0]
    ndir = min(pe.number_of_rva_and_sizes, 16)
    for i in range(ndir):
        va, sz = struct.unpack_from("<II", data, dd_off + i * 8)
        pe.data_dirs.append((va, sz))
    # .NET CLR 目录 (索引 14 = COM_DESCRIPTOR)
    if len(pe.data_dirs) > 14:
        clr_rva, clr_sz = pe.data_dirs[14]
        if clr_rva:
            pe.is_dotnet = True
            pe.clr_rva = clr_rva
            pe.clr_size = clr_sz
            off = pe.rva_to_off(clr_rva)
            if off is not None and off + 48 <= len(data):
                pe.clr_major = struct.unpack_from("<H", data, off + 4)[0]
                pe.clr_minor = struct.unpack_from("<H", data, off + 6)[0]
    st = opt + szopt
    max_end = 0
    for i in range(pe.num_sections):
        o = st + i * SIZEOF_SECTION_HEADER
        if o + SIZEOF_SECTION_HEADER > len(data):
            break
        raw_name = data[o:o + 8]
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", "replace")
        vsize, va, rsize, rptr = struct.unpack_from("<IIII", data, o + 8)
        chars = struct.unpack_from("<I", data, o + 36)[0]
        raw_bytes = data[rptr:rptr + rsize] if rptr + rsize <= len(data) else b""
        pe.sections.append(
            Section(name, vsize, va, rsize, rptr, chars, _raw_bytes=raw_bytes)
        )
        max_end = max(max_end, rptr + rsize)
    pe.is_pe = True
    pe.overlay_off = max_end if max_end and max_end < len(data) else None
    return pe


def load_pe(path: str) -> Tuple[Optional[bytes], Optional[str]]:
    try:
        with open(path, "rb") as f:
            data = f.read()
        return data, None
    except OSError as exc:
        return None, str(exc)


def open_pe(path: str) -> Tuple[Optional[PeImage], Optional[str]]:
    data, err = load_pe(path)
    if err is not None:
        return None, err
    pe = parse_pe(data, path)
    if not pe.is_pe:
        return None, pe.error or "未知 PE 解析错误"
    return pe, None


# ===================== 导入表 / 导出表 / 绑定导入 / 重定位 =====================


def parse_imports(pe: PeImage) -> List[ImportEntry]:
    if not pe.is_pe or len(pe.data_dirs) < 2:
        return []
    imp_rva, _ = pe.data_dirs[1]
    if not imp_rva:
        return []
    off = pe.rva_to_off(imp_rva)
    if off is None:
        return []
    data = pe.data
    mods: List[ImportEntry] = []
    i = 0
    while off + i * 20 + 20 <= len(data):
        ent = data[off + i * 20: off + i * 20 + 20]
        ilt, ts, fc, name_rva, iat = struct.unpack_from("<IIIII", ent, 0)
        if not (ilt or name_rva or iat):
            break
        dll = pe.read_cstr_at_rva(name_rva) if name_rva else "?"
        oat_rva = ilt if ilt else 0
        iat_rva = iat if iat else 0
        funcs: List[str] = []
        j = 0
        while True:
            t = pe.rva_to_off(oat_rva + j * 4) if oat_rva else None
            if t is None or t + 4 > len(data):
                break
            val = struct.unpack_from("<I", data, t)[0]
            if val == 0:
                break
            if val & 0x80000000:
                funcs.append("Ordinal_%d" % (val & 0xFFFF))
            else:
                fn = pe.read_cstr_at_rva(val)
                funcs.append(fn)
            j += 1
        mods.append(ImportEntry(dll, funcs, oat_rva, iat_rva))
        i += 1
    return mods


def parse_exports(pe: PeImage) -> Tuple[List[ExportEntry], str]:
    if not pe.is_pe or len(pe.data_dirs) < 1:
        return [], ""
    exp_rva, _ = pe.data_dirs[0]
    if not exp_rva:
        return [], ""
    off = pe.rva_to_off(exp_rva)
    if off is None or off + 40 > len(pe.data):
        return [], ""
    data = pe.data
    (chars, ts, maj, mnr, name_rva, base, nfuncs, nnames,
     addr_funcs, addr_names, addr_ords) = struct.unpack_from(
        "<IIHHIIIIIII", data, off)
    dll = pe.read_cstr_at_rva(name_rva)
    out: List[ExportEntry] = []
    func_addrs = []
    fo = pe.rva_to_off(addr_funcs)
    if fo is not None:
        for k in range(nfuncs):
            t = fo + k * 4
            if t + 4 <= len(data):
                func_addrs.append(struct.unpack_from("<I", data, t)[0])
            else:
                func_addrs.append(0)
    name_ord: dict = {}
    no = pe.rva_to_off(addr_names)
    oo = pe.rva_to_off(addr_ords)
    if no is not None and oo is not None:
        for k in range(nnames):
            nm_t = no + k * 4
            or_t = oo + k * 2
            if nm_t + 4 <= len(data) and or_t + 2 <= len(data):
                nm_rva = struct.unpack_from("<I", data, nm_t)[0]
                idx = struct.unpack_from("<H", data, or_t)[0]
                name_ord[idx] = pe.read_cstr_at_rva(nm_rva)
    for k in range(nfuncs):
        rva = func_addrs[k] if k < len(func_addrs) else 0
        name = name_ord.get(k, "")
        out.append(ExportEntry(
            name=name or "",
            ordinal=base + k,
            rva=rva,
            forwarder=bool(name == "" and rva != 0),
        ))
    return out, dll


def parse_bound_imports(pe: PeImage) -> List[dict]:
    if not pe.is_pe or len(pe.data_dirs) < 12:
        return []
    imp_rva, size = pe.data_dirs[11]
    if not imp_rva:
        return []
    off = pe.rva_to_off(imp_rva)
    if off is None:
        return []
    data = pe.data
    out: List[dict] = []
    count = size // 24
    for k in range(count):
        oo = off + k * 24
        if oo + 24 > len(data):
            break
        (name_rva, ts, mods, crc) = struct.unpack_from("<IIII", data, oo)
        out.append({
            "dll": pe.read_cstr_at_rva(name_rva) if name_rva else "?",
            "timestamp": ts,
            "num_bound_modules": mods,
            "crc": crc,
        })
    return out


def parse_reloc(pe: PeImage) -> List[RelocBlock]:
    if not pe.is_pe or len(pe.data_dirs) < 6:
        return []
    rva, size = pe.data_dirs[5]
    if not rva:
        return []
    out: List[RelocBlock] = []
    pos = rva
    end = rva + size
    data = pe.data
    while pos < end:
        o = pe.rva_to_off(pos)
        if o is None or o + 8 > len(data):
            break
        page_rva = struct.unpack_from("<I", data, o)[0]
        block_size = struct.unpack_from("<I", data, o + 4)[0]
        if block_size < 8:
            break
        entries: List[Tuple[int, int]] = []
        n = (block_size - 8) // 2
        for k in range(n):
            v = pe.u16_at_rva(o + 8 + k * 2)
            t = (v >> 12) & 0xF
            off = v & 0xFFF
            entries.append((t, page_rva + off))
        out.append(RelocBlock(page_rva, block_size, entries))
        pos += block_size
    return out


def parse_tls(pe: PeImage) -> Optional[dict]:
    if not pe.is_pe or len(pe.data_dirs) < 10:
        return None
    rva, _ = pe.data_dirs[9]
    if not rva:
        return None
    o = pe.rva_to_off(rva)
    if o is None:
        return None
    data = pe.data
    if pe.is64:
        if o + 24 > len(data):
            return None
        (start, end, addr, calloc, zero, pad) = struct.unpack_from("<QQQQII", data, o)
    else:
        if o + 20 > len(data):
            return None
        (start, end, addr, calloc, zero, pad) = struct.unpack_from("<IIIIII", data, o)
    return {
        "start_address_of_raw_data": hex(start),
        "end_address_of_raw_data": hex(end),
        "address_of_index": hex(addr),
        "address_of_callbacks": hex(calloc),
        "size_of_zero_fill": hex(zero),
        "padding": pad,
    }


def parse_debug(pe: PeImage) -> List[dict]:
    if not pe.is_pe or len(pe.data_dirs) < 7:
        return []
    rva, size = pe.data_dirs[6]
    if not rva:
        return []
    o = pe.rva_to_off(rva)
    if o is None:
        return []
    data = pe.data
    out: List[dict] = []
    pos = o
    end = o + size
    while pos + 28 <= len(data) and pos < end:
        (ctype, tds, mv, rva_dbg, sz_dbg) = struct.unpack_from("<IIIII", data, pos)
        out.append({
            "type": ctype,
            "type_hex": hex(ctype),
            "type_name": DEBUG_TYPES.get(ctype, "TYPE_%d" % ctype),
            "time_date_stamp": hex(tds),
            "major_version": mv,
            "rva": hex(rva_dbg),
            "size": sz_dbg,
        })
        pos += 28
    return out


# ===================== 资源目录 =====================


def _res_name(pe: PeImage, rva: int) -> str:
    if rva is None:
        return ""
    o = pe.rva_to_off(rva)
    if o is None or o + 2 > len(pe.data):
        return ""
    high = pe.u16_at_rva(rva)
    if high & 0x8000:
        return "#%d" % (high & 0x7FFF)
    length = high
    if length == 0:
        return ""
    raw = pe.read_at_rva(rva + 2, length * 2)
    try:
        s = raw.decode("utf-16-le", "replace")
    except Exception:
        s = ""
    printable = "".join(chr(c) for c in raw if 32 <= c < 127)
    if printable:
        return printable
    return "<ustr len=%d>" % length


def _walk_res(pe: PeImage, dir_rva: int, depth: int, out: List[str],
              visited: set, shown: List[int]) -> None:
    if depth > 6 or shown[0] > 400:
        return
    if dir_rva in visited:
        return
    visited.add(dir_rva)
    o = pe.rva_to_off(dir_rva)
    if o is None or o + 8 > len(pe.data):
        return
    o2 = o + 8
    named = pe.u16_at_rva(o2)
    idents = pe.u16_at_rva(o2 + 2)
    total = named + idents
    base = o2 + 4
    for k in range(total):
        if shown[0] > 400:
            out.append("  " * depth + "  ... (更多条目已省略)")
            return
        ent_o = base + k * 8
        if ent_o + 8 > len(pe.data):
            break
        name_rva = pe.u32_at_rva(ent_o)
        data_rva = pe.u32_at_rva(ent_o + 4)
        is_dir = bool(data_rva & 0x80000000)
        data_rva &= 0x7FFFFFFF
        name_rva &= 0x7FFFFFFF
        name = _res_name(pe, name_rva)
        indent = "  " * depth
        if is_dir:
            out.append("%sDIRECTORY %s (RVA 0x%X)" % (indent, name, dir_rva))
            _walk_res(pe, data_rva, depth + 1, out, visited, shown)
            shown[0] += 1
        else:
            de = pe.rva_to_off(data_rva)
            if de is None:
                continue
            data_offset = pe.u32_at_rva(de)
            data_size = pe.u32_at_rva(de + 4)
            code_page = pe.u32_at_rva(de + 8)
            out.append("%s  DATA %s size=0x%X codepage=0x%X dataRVA=0x%X" % (
                indent, name, data_size, code_page, data_offset))
            shown[0] += 1


def parse_resources(pe: PeImage) -> List[str]:
    if not pe.is_pe or len(pe.data_dirs) < 3:
        return []
    rva, _ = pe.data_dirs[2]
    if not rva:
        return []
    out: List[str] = []
    _walk_res(pe, rva, 0, out, set(), [0])
    return out


# ===================== 字符串 / 十六进制 / 搜索 =====================


def extract_strings(data: bytes, minlen: int = 4) -> List[Tuple[int, str, str]]:
    results: List[Tuple[int, str, str]] = []
    n = len(data)
    printable = bytes(range(0x20, 0x7F))
    i = 0
    while i < n:
        j = i
        while j < n and data[j:j + 1] in printable:
            j += 1
        if j - i >= minlen:
            results.append((i, "ascii", data[i:j].decode("ascii", errors="replace")))
        i = j + 1
    results.sort(key=lambda x: x[0])
    return results


def search_bytes(data: bytes, pattern: bytes) -> List[int]:
    offs: List[int] = []
    start = 0
    while True:
        idx = data.find(pattern, start)
        if idx < 0:
            break
        offs.append(idx)
        start = idx + 1
    return offs


def search_hex(data: bytes, hexstr: str) -> List[int]:
    tokens = hexstr.replace(",", " ").split()
    pat = bytearray()
    mask = bytearray()
    for tok in tokens:
        if tok == "??":
            pat.append(0)
            mask.append(0xFF)
        else:
            pat.append(int(tok, 16) & 0xFF)
            mask.append(0xFF)
    pat = bytes(pat)
    mask = bytes(mask)
    plen = len(pat)
    offs: List[int] = []
    if plen == 0:
        return offs
    n = len(data)
    i = 0
    while i <= n - plen:
        ok = True
        for j in range(plen):
            if (data[i + j] & mask[j]) != pat[j]:
                ok = False
                break
        if ok:
            offs.append(i)
        i += 1
    return offs


# ===================== 轻量 x86 反汇编视图 =====================

MNEMONIC_1B = {
    0x90: "nop", 0xC3: "ret", 0xCC: "int3", 0xCB: "retf",
    0x50: "push eax", 0x51: "push ecx", 0x52: "push edx", 0x53: "push ebx",
    0x54: "push esp", 0x55: "push ebp", 0x56: "push esi", 0x57: "push edi",
    0x58: "pop eax", 0x59: "pop ecx", 0x5A: "pop edx", 0x5B: "pop ebx",
    0x5C: "pop esp", 0x5D: "pop ebp", 0x5E: "pop esi", 0x5F: "pop edi",
    0xC2: "ret imm16", 0xC9: "leave", 0xF4: "hlt",
    0xE8: "call rel32", 0xE9: "jmp rel32", 0xEB: "jmp short",
    0x74: "je", 0x75: "jne", 0x76: "jbe", 0x77: "ja",
    0x72: "jb", 0x73: "jae", 0x78: "js", 0x79: "jns",
    0x7C: "jl", 0x7D: "jge", 0x7E: "jle", 0x7F: "jg",
    0xA1: "mov eax,[imm32]", 0xA3: "mov [imm32],eax",
    0x89: "mov r/m,r", 0x8B: "mov r,r/m", 0x8D: "lea r,[mem]",
    0x83: "grp1 r/m,imm8", 0x81: "grp1 r/m,imm32", 0xC7: "mov r/m,imm32",
    0xFF: "grp5 (call/jmp/push/inc/dec)", 0x85: "test r/m,r",
    0x84: "test r/m8,r8", 0x3B: "cmp r,r/m", 0x39: "cmp r/m,r",
    0x01: "add r/m,r", 0x03: "add r,r/m", 0x29: "sub r/m,r",
    0x2B: "sub r,r/m", 0x31: "xor r/m,r", 0x33: "xor r,r/m",
    0x09: "or r/m,r", 0x0B: "or r,r/m", 0x21: "and r/m,r",
    0x23: "and r,r/m", 0x69: "imul r,r/m,imm32", 0x6B: "imul r,r/m,imm8",
    0x68: "push imm32", 0x6A: "push imm8", 0xB8: "mov eax,imm32",
}


def disasm_one(data: bytes, off: int) -> Tuple[str, int]:
    """返回 (文本, 长度)。极简反汇编, 仅够视图展示."""
    if off >= len(data):
        return ("", 1)
    b = data[off]
    if b in (0xE8, 0xE9) and off + 5 <= len(data):
        rel = struct.unpack_from("<i", data, off + 1)[0]
        return ("%s 0x%08X" % (MNEMONIC_1B[b], (off + 5 + rel) & 0xFFFFFFFF), 5)
    if b == 0xEB and off + 2 <= len(data):
        rel = struct.unpack_from("<b", data, off + 1)[0]
        return ("jmp short 0x%08X" % ((off + 2 + rel) & 0xFFFFFFFF), 2)
    if 0x70 <= b <= 0x7F and off + 2 <= len(data):
        rel = struct.unpack_from("<b", data, off + 1)[0]
        return ("%s 0x%08X" % (MNEMONIC_1B.get(b, "jcc"), (off + 2 + rel) & 0xFFFFFFFF), 2)
    if b == 0xC2 and off + 3 <= len(data):
        return ("ret 0x%04X" % struct.unpack_from("<H", data, off + 1)[0], 3)
    if b in MNEMONIC_1B:
        return (MNEMONIC_1B[b], 1)
    return ("db 0x%02X" % b, 1)


# ===================== 双文件 PE 比对 =====================


def compare_raw(a: bytes, b: bytes, max_diffs: int = 4096) -> Tuple[List[int], int, int]:
    n = min(len(a), len(b))
    diffs: List[int] = []
    for i in range(n):
        if a[i] != b[i]:
            diffs.append(i)
            if len(diffs) >= max_diffs:
                break
    return diffs, len(a), len(b)


def compare_pe(path_a: str, path_b: str) -> dict:
    data_a, err_a = load_pe(path_a)
    data_b, err_b = load_pe(path_b)
    if err_a is not None or err_b is not None:
        return {
            "file_a": path_a, "file_b": path_b,
            "error": err_a or err_b,
        }
    pa = parse_pe(data_a, path_a)
    pb = parse_pe(data_b, path_b)
    if not pa.is_pe or not pb.is_pe:
        return {
            "file_a": path_a, "file_b": path_b,
            "error": (pa.error or "not a PE") if not pa.is_pe
            else (pb.error or "not a PE"),
        }
    diffs, la, lb = compare_raw(data_a, data_b)
    sections = []
    for i in range(max(len(pa.sections), len(pb.sections))):
        sa = pa.sections[i] if i < len(pa.sections) else None
        sb = pb.sections[i] if i < len(pb.sections) else None

        def fmt(s):
            if not s:
                return "%08X %08X %08X %08X" % (0, 0, 0, 0)
            return "%08X %08X %08X %08X" % (
                s.virtual_address, s.virtual_size, s.raw_address, s.raw_size)
        fa, fb = fmt(sa), fmt(sb)
        sections.append({
            "idx": i,
            "name_a": sa.name if sa else "-",
            "name_b": sb.name if sb else "-",
            "a": fa, "b": fb, "same": fa == fb,
        })
    raw_diffs = []
    for off in diffs[:40]:
        sec = pa.section_containing_rva(off)
        raw_diffs.append({
            "offset": off,
            "section": sec.name if sec else "?",
            "a": data_a[off],
            "b": data_b[off] if off < lb else None,
        })
    return {
        "file_a": path_a,
        "file_b": path_b,
        "machine_a": hex(pa.machine), "machine_b": hex(pb.machine),
        "entry_a": hex(pa.entry_rva), "entry_b": hex(pb.entry_rva),
        "image_base_a": hex(pa.image_base), "image_base_b": hex(pb.image_base),
        "subsystem_a": pa.subsystem, "subsystem_b": pb.subsystem,
        "sections_a": pa.num_sections, "sections_b": pb.num_sections,
        "size_a": la, "size_b": lb,
        "raw_diff_count": len(diffs),
        "sections_compare": sections,
        "raw_diffs": raw_diffs,
    }
