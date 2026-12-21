#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizunpacker.pe — 共享 PE 解析器 (pure stdlib)

为 wizunpacker 所有命令提供统一的 PE 结构解析:
  DOS/COFF/可选头, 节区表, 数据目录(导入/导出/资源/重定位/TLS/调试),
  .NET CLR 目录, 字符串提取, 熵计算, RVA<->偏移换算.

全部算法参考 crack-tool-py 中各脱壳工具的 parse_pe 逆向逻辑,
并汇总为单一实现, 避免重复造轮子.
"""

from __future__ import annotations

import math
import mmap
import struct
from collections import Counter
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

IMAGE_DOS_SIGNATURE = 0x5A4D          # "MZ"
IMAGE_NT_SIGNATURE = 0x00004550       # "PE\0\0"
OPT_HDR32_MAGIC = 0x10B               # PE32
OPT_HDR64_MAGIC = 0x20B               # PE32+
SIZEOF_SECTION_HEADER = 40

# 数据目录索引 -> 名称 (与 winnt.h IMAGE_DIRECTORY_ENTRY_* 一致)
DATA_DIRECTORY_NAMES: List[str] = [
    "Export", "Import", "Resource", "Exception", "Security", "Reloc",
    "Debug", "Architecture", "GlobalPtr", "TLS", "LoadConfig",
    "BoundImport", "IAT", "DelayImport", "ComDescriptor", "Reserved",
]

# 节区特征位
IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000
IMAGE_SCN_MEM_EXECUTE = 0x20000000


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

    # _raw_bytes 由 PeImage 解析后填充 (解耦 parse 时不再重复切片)
    _raw_bytes: bytes = field(default_factory=bytes, repr=False, compare=False)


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
    entries: List[Tuple[int, int]]  # (type, offset)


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
    number_of_rva_and_sizes: int = 0
    sections: List[Section] = field(default_factory=list)
    data_dirs: List[Tuple[int, int]] = field(default_factory=list)
    # .NET CLR
    is_dotnet: bool = False
    clr_rva: int = 0
    clr_size: int = 0
    clr_major: int = 0
    clr_minor: int = 0

    # --- 便捷属性 -----------------------------------------------------
    @property
    def entry(self) -> int:
        return self.entry_rva

    @property
    def entry_off(self) -> Optional[int]:
        return self.rva_to_off(self.entry_rva)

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

    def section_containing_va(self, va: int) -> Optional[Section]:
        base = self.image_base
        for s in self.sections:
            if s.virtual_address <= va - base < s.virtual_address + max(
                s.virtual_size, s.raw_size
            ):
                return s
        return None

    def rva_to_off(self, rva: int) -> Optional[int]:
        """RVA -> 文件偏移; 落在头部内的直接返回偏移; 否则按节区换算."""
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

    def read_at_rva(self, rva: int, n: int) -> bytes:
        off = self.rva_to_off(rva)
        if off is None or off < 0 or off + n > len(self.data):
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
            "checksum": hex(self.checksum),
            "timestamp": hex(self.timestamp),
            "subsystem": self.subsystem,
            "dll": self.dll,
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
                    "flags": "".join(
                        ("R" if s.is_readable else "-",
                         "W" if s.is_writable else "-",
                         "X" if s.is_executable else "-")
                    ),
                }
                for s in self.sections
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
    pe.dos_stub_size = e_lfanew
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
    # overlay 起点 = 所有节区 raw 数据之后的第一个字节
    pe.overlay_off = max_end if max_end and max_end < len(data) else None
    return pe


def load_pe(path: str) -> Tuple[Optional[bytes], Optional[str]]:
    """读取文件为 bytes (mmap 回退), 返回 (data, error)."""
    try:
        with open(path, "rb") as f:
            try:
                data = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            except (ValueError, OSError):
                data = f.read()
        if isinstance(data, mmap.mmap):
            data = bytes(data)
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


# ===================== 导入表 / 导出表 / 重定位 =====================


def parse_imports(pe: PeImage) -> List[ImportEntry]:
    """解析导入目录 (数据目录索引 1)."""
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
                fo = pe.rva_to_off(val + 2) if (val & 0x80000000) == 0 else None
                # 导入之名: 如果是 32 位且高位置 0, val 是 Hint/Name RVA
                fo2 = pe.rva_to_off(val) if not (val & 0x80000000) else None
                if fo2 is not None and fo2 + 2 <= len(data) and data[fo2:fo2 + 2] == b"\x00\x00":
                    fn = pe.read_cstr_at_rva(val + 2)
                else:
                    fn = pe.read_cstr_at_rva(val)
                funcs.append(fn)
            j += 1
        mods.append(ImportEntry(dll, funcs, oat_rva, iat_rva))
        i += 1
    return mods


def parse_exports(pe: PeImage) -> Tuple[List[ExportEntry], str]:
    """解析导出目录 (数据目录索引 0)."""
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
    # 函数地址表
    func_addrs = []
    fo = pe.rva_to_off(addr_funcs)
    if fo is not None:
        for k in range(nfuncs):
            t = fo + k * 4
            if t + 4 <= len(data):
                func_addrs.append(struct.unpack_from("<I", data, t)[0])
            else:
                func_addrs.append(0)
    # 名称 -> 序号映射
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
        # forwarder: RVA 落在导出节区内且非代码 (简化: 名称为空且字节非以常见模块名开头)
        out.append(ExportEntry(
            name=name or "",
            ordinal=base + k,
            rva=rva,
            forwarder=bool(name == "" and rva != 0),
        ))
    return out, dll


def parse_reloc(pe: PeImage) -> List[RelocBlock]:
    """解析基址重定位表 (数据目录索引 5)."""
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
        out.append(RelocBlock(page_rva, entries))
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
    # 调试目录每项 28 字节
    pos = o
    end = o + size
    while pos + 28 <= len(data) and pos < end:
        (ctype, tds, mv, rva_dbg, sz_dbg) = struct.unpack_from("<IIIII", data, pos)
        out.append({
            "type": ctype,
            "type_hex": hex(ctype),
            "time_date_stamp": hex(tds),
            "major_version": mv,
            "rva": hex(rva_dbg),
            "size": sz_dbg,
        })
        pos += 28
    return out


def extract_strings(data: bytes, minlen: int = 4,
                    ascii_: bool = True, unicode_: bool = True
                    ) -> List[Tuple[int, str, str]]:
    """提取可打印字符串. 返回 (偏移, 编码, 内容), 按偏移升序."""
    results: List[Tuple[int, str, str]] = []
    n = len(data)
    printable = bytes(range(0x20, 0x7F))
    if ascii_:
        i = 0
        while i < n:
            j = i
            while j < n and data[j:j + 1] in printable:
                j += 1
            if j - i >= minlen:
                results.append((i, "ascii", data[i:j].decode("ascii", errors="replace")))
            i = j + 1
    if unicode_:
        i = 0
        while i + 1 < n:
            j = i
            while j + 1 < n and data[j:j + 1] in printable and data[j + 1:j + 2] == b"\x00":
                j += 2
            if (j - i) // 2 >= minlen:
                try:
                    s = data[i:j].decode("utf-16le", errors="replace")
                except Exception:
                    s = ""
                results.append((i, "utf-16le", s))
            i = j + 2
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
