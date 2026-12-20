#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizpeid.pe - 统一 PE 解析器

整合自 crack-tool-py 中五个查壳工具的 PE 解析逻辑：
  - ScanId (.NET/CLR 头)
  - Exeinfo PE (完整 PE 结构 + 数据目录)
  - ProtectionID (PiD) (节区/导入/导出)
  - DIE (Detect It Easy) (节区扫描)
  - PEiD 0.96 (入口点 RVA -> 文件偏移换算)

纯 Python 标准库，无第三方依赖。
"""

import mmap
import struct
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


# PE 结构常量
IMAGE_DOS_SIGNATURE = 0x5A4D          # "MZ"
IMAGE_NT_SIGNATURE = 0x00004550       # "PE\0\0"

IMAGE_NT_OPTIONAL_HDR32_MAGIC = 0x10B
IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x20B

IMAGE_SIZEOF_SECTION_HEADER = 40

# 节区属性
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000
IMAGE_SCN_MEM_EXECUTE = 0x20000000

# 数据目录索引
DIR_EXPORT = 0
DIR_IMPORT = 1
DIR_RESOURCE = 2
DIR_EXCEPTION = 3
DIR_SECURITY = 4
DIR_BASERELOC = 5
DIR_DEBUG = 6
DIR_ARCH = 7
DIR_GLOBALPTR = 8
DIR_TLS = 9
DIR_LOAD_CONFIG = 10
DIR_BOUND_IMPORT = 11
DIR_IAT = 12
DIR_DELAY_IMPORT = 13
DIR_CLR = 14
DIR_RESERVED = 15

DATA_DIRECTORY_NAMES = [
    "Export", "Import", "Resource", "Exception", "Security", "BaseReloc",
    "Debug", "Arch", "GlobalPtr", "TLS", "LoadConfig", "BoundImport",
    "IAT", "DelayImport", "CLR", "Reserved",
]

DEBUG_TYPES = {
    0: "UNKNOWN", 1: "COFF", 2: "CODEVIEW", 3: "FPO", 4: "MISC",
    5: "EXCEPTION", 6: "FIXUP", 7: "OMAP_TO_SRC", 8: "OMAP_FROM_SRC",
    9: "BORLAND", 11: "CLSID_HEADER", 12: "VC_FEATURE", 13: "POGO",
    14: "ILTCG", 15: "MPX", 16: "REPRO",
}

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


@dataclass
class Section:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_address: int
    characteristics: int

    def contains_rva(self, rva: int) -> bool:
        return self.virtual_address <= rva < self.virtual_address + max(
            self.virtual_size, self.raw_size or 0
        )


@dataclass
class PeFile:
    path: str
    data: bytes
    is_pe: bool = True
    error: Optional[str] = None

    # DOS / COFF / 可选头
    e_lfanew: int = 0
    machine: int = 0
    num_sections: int = 0
    timestamp: int = 0
    characteristics: int = 0
    magic: int = 0
    is_pe32: bool = False

    # 可选头字段
    entry_point_rva: int = 0
    image_base: int = 0
    size_of_image: int = 0
    size_of_headers: int = 0
    checksum: int = 0
    subsystem: int = 0
    dll_characteristics: int = 0

    # 数据目录
    dirs: List[Tuple[int, int]] = field(default_factory=list)

    # 节区
    sections: List[Section] = field(default_factory=list)

    # CLR / .NET
    clr_rva: int = 0
    clr_major: Optional[int] = None
    clr_minor: Optional[int] = None
    is_dotnet: bool = False


def _read_u16(data: bytes, off: int) -> int:
    return data[off] | (data[off + 1] << 8)


def _read_u32(data: bytes, off: int) -> int:
    return data[off] | (data[off + 1] << 8) | (data[off + 2] << 16) | (data[off + 3] << 24)


def parse_pe(data: bytes, path: str) -> PeFile:
    """解析 PE 文件，提取完整结构供扫描与报告使用。"""
    pe = PeFile(path=path, data=data)

    if len(data) < 64:
        pe.is_pe = False
        pe.error = "file too small to be a PE"
        return pe

    # DOS 头
    if data[0:2] != b"MZ":
        pe.is_pe = False
        pe.error = "not a PE file (no MZ signature)"
        return pe

    pe.e_lfanew = _read_u32(data, 0x3C)
    if pe.e_lfanew + 24 > len(data):
        pe.is_pe = False
        pe.error = "invalid e_lfanew"
        return pe

    # PE 签名
    if data[pe.e_lfanew:pe.e_lfanew + 4] != b"PE\x00\x00":
        pe.is_pe = False
        pe.error = "not a PE file (no PE signature)"
        return pe

    # COFF 文件头
    coff = pe.e_lfanew + 4
    (pe.machine, pe.num_sections, _, _, pe.timestamp,
     _, pe.characteristics) = struct.unpack_from("<HHIIIHH", data, coff)

    opt_size = struct.unpack_from("<H", data, coff + 16)[0]
    opt_off = coff + 20
    if opt_size < 96:
        pe.is_pe = False
        pe.error = "optional header too small"
        return pe

    pe.magic = _read_u16(data, opt_off)
    if pe.magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC:
        pe.is_pe32 = True
        pe.entry_point_rva = _read_u32(data, opt_off + 16)
        pe.image_base = _read_u32(data, opt_off + 28)
        pe.size_of_image = _read_u32(data, opt_off + 56)
        pe.size_of_headers = _read_u32(data, opt_off + 60)
        pe.checksum = _read_u32(data, opt_off + 64)
        pe.subsystem = _read_u16(data, opt_off + 68)
        pe.dll_characteristics = _read_u16(data, opt_off + 70)
        dd_off = opt_off + 96
    elif pe.magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC:
        pe.is_pe32 = False
        pe.entry_point_rva = _read_u32(data, opt_off + 16)
        pe.image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
        pe.size_of_image = _read_u32(data, opt_off + 56)
        pe.size_of_headers = _read_u32(data, opt_off + 60)
        pe.checksum = _read_u32(data, opt_off + 64)
        pe.subsystem = _read_u16(data, opt_off + 68)
        pe.dll_characteristics = _read_u16(data, opt_off + 70)
        dd_off = opt_off + 112
    else:
        pe.is_pe = False
        pe.error = f"unsupported optional header magic 0x{pe.magic:04X}"
        return pe

    # 数据目录 (16 项)
    pe.dirs = []
    for i in range(16):
        va, sz = struct.unpack_from("<II", data, dd_off + i * 8)
        pe.dirs.append((va, sz))

    # 节区表
    sec_table_off = opt_off + opt_size
    sections: List[Section] = []
    for i in range(pe.num_sections):
        o = sec_table_off + i * IMAGE_SIZEOF_SECTION_HEADER
        if o + IMAGE_SIZEOF_SECTION_HEADER > len(data):
            break
        name_raw = data[o:o + 8]
        name = name_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        virtual_size, virtual_address, raw_size, raw_address = \
            struct.unpack_from("<IIII", data, o + 8)
        chars = _read_u32(data, o + 36)
        sections.append(Section(
            name=name,
            virtual_size=virtual_size,
            virtual_address=virtual_address,
            raw_size=raw_size,
            raw_address=raw_address,
            characteristics=chars,
        ))
    pe.sections = sections

    # CLR 目录 (数据目录索引 14) — 在节区表解析之后，以便 rva_to_offset 能正确换算
    clr_rva, _ = pe.dirs[DIR_CLR]
    pe.clr_rva = clr_rva
    if clr_rva:
        offset = pe.rva_to_offset(clr_rva)
        if offset is not None and offset + 48 <= len(data):
            pe.clr_major = _read_u16(data, offset + 4)
            pe.clr_minor = _read_u16(data, offset + 6)
            pe.is_dotnet = True

    return pe


def _rva_to_offset_internal(self: PeFile, rva: int) -> Optional[int]:
    if rva is None:
        return None
    for s in self.sections:
        if s.contains_rva(rva):
            return s.raw_address + (rva - s.virtual_address)
    if rva < self.size_of_headers:
        return rva
    return None


# 绑定为实例方法
PeFile.rva_to_offset = _rva_to_offset_internal


def section_of_offset(pe: PeFile, offset: int) -> Optional[Section]:
    """返回包含给定文件偏移的节区（用于 ep_only 扫描范围）。"""
    for sec in pe.sections:
        if sec.raw_address <= offset < sec.raw_address + max(sec.raw_size, sec.virtual_size):
            return sec
    return None


def read_cstr(pe: PeFile, rva: int, limit: int = 512) -> str:
    o = pe.rva_to_offset(rva)
    if o is None:
        return ""
    end = o
    data = pe.data
    while end < len(data) and end - o < limit and data[end] != 0:
        end += 1
    return data[o:end].decode("latin1", "replace")


def u32_at(pe: PeFile, rva: int) -> int:
    o = pe.rva_to_offset(rva)
    if o is None or o + 4 > len(pe.data):
        return 0
    return int.from_bytes(pe.data[o:o + 4], "little")


def u16_at(pe: PeFile, rva: int) -> int:
    o = pe.rva_to_offset(rva)
    if o is None or o + 2 > len(pe.data):
        return 0
    return int.from_bytes(pe.data[o:o + 2], "little")


def imports(pe: PeFile) -> List[Tuple[str, List[str]]]:
    """解析导入表 (数据目录索引 1)。"""
    rva, _ = pe.dirs[DIR_IMPORT]
    result: List[Tuple[str, List[str]]] = []
    if not rva:
        return result
    o = pe.rva_to_offset(rva)
    if o is None:
        return result
    i = 0
    while True:
        ent = pe.data[o + i * 20:o + i * 20 + 20]
        if len(ent) < 20:
            break
        oft, ts, fc, name_rva, ft = struct.unpack_from("<IIIII", ent, 0)
        if not (oft or name_rva or ft):
            break
        dll = read_cstr(pe, name_rva)
        thunk_rva = oft if oft else ft
        funcs: List[str] = []
        j = 0
        while True:
            b = pe.data[pe.rva_to_offset(thunk_rva + j * 4):pe.rva_to_offset(thunk_rva + j * 4) + 4] \
                if pe.rva_to_offset(thunk_rva + j * 4) is not None else b""
            if not b or len(b) < 4:
                break
            v = int.from_bytes(b, "little")
            if v == 0:
                break
            if v & 0x80000000:
                fname = f"Ordinal_{v & 0xFFFF}"
            else:
                fname = read_cstr(pe, v + 2)
            funcs.append(fname)
            j += 1
        result.append((dll, funcs))
        i += 1
    return result


def exports(pe: PeFile) -> Tuple[List[Tuple[str, int, int]], str]:
    """解析导出表 (数据目录索引 0)。返回 (列表, DLL 名)。"""
    rva, _ = pe.dirs[DIR_EXPORT]
    out: List[Tuple[str, int, int]] = []
    if not rva:
        return out, ""
    o = pe.rva_to_offset(rva)
    if o is None:
        return out, ""
    (chars, ts, maj, mnr, name_rva, base, nfuncs, nnames,
     addr_funcs, addr_names, addr_ords) = struct.unpack_from(
        "<IIHHIIIIIII", pe.data, o)
    dll = read_cstr(pe, name_rva)
    funcs = []
    for k in range(nfuncs):
        fo = pe.rva_to_offset(addr_funcs)
        f = int.from_bytes(pe.data[fo:fo + 4], "little") if fo is not None else 0
        funcs.append(f)
    names = {}
    for k in range(nnames):
        no = pe.rva_to_offset(addr_names)
        oo = pe.rva_to_offset(addr_ords)
        if no is None or oo is None:
            break
        nm_rva = int.from_bytes(pe.data[no + k * 4:no + k * 4 + 4], "little")
        idx = int.from_bytes(pe.data[oo + k * 2:oo + k * 2 + 2], "little")
        names[idx] = read_cstr(pe, nm_rva)
    for k in range(nfuncs):
        out.append((names.get(k, ""), base + k, funcs[k]))
    return out, dll


def resources(pe: PeFile) -> List[str]:
    """解析资源目录 (数据目录索引 2)。"""
    rva, _ = pe.dirs[DIR_RESOURCE]
    out: List[str] = []
    if not rva:
        return out
    visited = set()

    def _res_name(rva_val: int) -> str:
        if rva_val is None:
            return ""
        o = pe.rva_to_offset(rva_val)
        if o is None:
            return ""
        high = u16_at(pe, rva_val)
        if high & 0x8000:
            return f"#{high & 0x7FFF}"
        length = u16_at(pe, rva_val + 2) if False else int.from_bytes(
            pe.data[o + 2:o + 4], "little") if o + 4 <= len(pe.data) else 0
        if length == 0:
            return ""
        raw = pe.data[o + 2:o + 2 + length * 2]
        try:
            s = raw.decode("utf-16-le", "replace")
        except Exception:
            s = ""
        printable = "".join(c for c in s if 32 <= ord(c) < 127)
        return printable if printable else f"<ustr len={length}>"

    def _walk(dir_rva: int, depth: int) -> None:
        if depth > 6 or dir_rva in visited:
            return
        visited.add(dir_rva)
        o = pe.rva_to_offset(dir_rva)
        if o is None:
            return
        o2 = o + 8
        named = int.from_bytes(pe.data[o2:o2 + 2], "little")
        idents = int.from_bytes(pe.data[o2 + 2:o2 + 4], "little")
        total = named + idents
        base = o2 + 4
        shown = 0
        for k in range(total):
            if shown > 400:
                out.append("  " * depth + "  ... (更多条目已省略)")
                break
            ent_o = base + k * 8
            if ent_o + 8 > len(pe.data):
                break
            name_rva = int.from_bytes(pe.data[ent_o:ent_o + 4], "little")
            data_rva = int.from_bytes(pe.data[ent_o + 4:ent_o + 8], "little")
            is_dir = bool(data_rva & 0x80000000)
            data_rva &= 0x7FFFFFFF
            name_rva &= 0x7FFFFFFF
            name = _res_name(name_rva)
            indent = "  " * depth
            if is_dir:
                out.append(f"{indent}DIRECTORY {name} (RVA 0x{dir_rva:X})")
                _walk(data_rva, depth + 1)
                shown += 1
            else:
                de = pe.rva_to_offset(data_rva)
                if de is None:
                    continue
                data_offset = int.from_bytes(pe.data[de:de + 4], "little")
                data_size = int.from_bytes(pe.data[de + 4:de + 8], "little")
                code_page = int.from_bytes(pe.data[de + 8:de + 12], "little")
                out.append(
                    f"{indent}  DATA {name} size=0x{data_size:X} "
                    f"codepage=0x{code_page:X} dataRVA=0x{data_offset:X}"
                )
                shown += 1

    _walk(rva, 0)
    return out


def reloc(pe: PeFile) -> List[str]:
    """解析基址重定位表 (数据目录索引 5)。"""
    rva, size = pe.dirs[DIR_BASERELOC]
    out: List[str] = []
    if not rva:
        return out
    pos = rva
    end = rva + size
    while pos < end:
        o = pe.rva_to_offset(pos)
        if o is None:
            break
        page_rva = int.from_bytes(pe.data[o:o + 4], "little")
        block_size = int.from_bytes(pe.data[o + 4:o + 8], "little")
        if block_size < 8:
            break
        out.append(f"BLOCK pageRVA=0x{page_rva:X} blockSize=0x{block_size:X}")
        n = (block_size - 8) // 2
        for k in range(n):
            v = int.from_bytes(pe.data[o + 8 + k * 2:o + 8 + k * 2 + 2], "little")
            t = (v >> 12) & 0xF
            off = v & 0xFFF
            out.append(
                f"  type={RELOC_TYPES.get(t, f'TYPE_{t}'):s}(0x{t:X}) "
                f"offset=0x{off:X} finalRVA=0x{page_rva + off:X}"
            )
        pos += block_size
    return out


def tls(pe: PeFile) -> List[str]:
    """解析 TLS 目录 (数据目录索引 9)。"""
    rva, _ = pe.dirs[DIR_TLS]
    out: List[str] = []
    if not rva:
        return out
    o = pe.rva_to_offset(rva)
    if o is None:
        return out
    if pe.is_pe32:
        start, end, addr, calloc, zero, pad = struct.unpack_from(
            "<IIIIII", pe.data, o)
    else:
        start, end, addr, calloc, zero, pad = struct.unpack_from(
            "<QQQQII", pe.data, o)
    out.append(f"StartAddressOfRawData=0x{start:X}")
    out.append(f"EndAddressOfRawData=0x{end:X}")
    out.append(f"AddressOfIndex=0x{addr:X}")
    out.append(f"AddressOfCallBacks=0x{calloc:X}")
    out.append(f"SizeOfZeroFill=0x{zero}")
    out.append(f"Padding={pad}")
    return out


def debug(pe: PeFile) -> List[str]:
    """解析调试目录 (数据目录索引 6)。"""
    rva, size = pe.dirs[DIR_DEBUG]
    out: List[str] = []
    if not rva:
        return out
    count = size // 28
    for k in range(count):
        o = pe.rva_to_offset(rva + k * 28)
        if o is None:
            break
        (characteristics, ts, maj, mnr, typ, data_rva, data_size) = \
            struct.unpack_from("<IIIIIII", pe.data, o)
        out.append(
            f"DEBUG[{k}] type={DEBUG_TYPES.get(typ, f'TYPE_{typ}'):s}(0x{typ:X}) "
            f"ts=0x{ts:X} ver={maj}.{mnr} dataRVA=0x{data_rva:X} "
            f"dataSize=0x{data_size:X}"
        )
    return out


def extract_strings(blob, minlen: int = 5) -> List[str]:
    """从二进制中提取 ASCII 字符串。"""
    if not isinstance(blob, (bytes, bytearray)):
        blob = bytes(blob)
    res: List[str] = []
    cur = bytearray()
    for c in blob:
        if 32 <= c < 127:
            cur.append(c)
        else:
            if len(cur) >= minlen:
                res.append(cur.decode("latin1"))
            cur = bytearray()
    if len(cur) >= minlen:
        res.append(cur.decode("latin1"))
    return res
