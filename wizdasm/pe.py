"""PE 文件解析核心 (对齐 crack-tool-py StudPE/LordPE/PETools/Scylla/CmpPE).

纯标准库. 提供 ``PEImage`` 类: 懒加载 (mmap 优先, 退化为读取全部),
解析 DOS/COFF/可选头 (PE32/PE32+), 节区表, 数据目录, 导入/导出表,
资源目录树, 基址重定位, TLS, 调试目录, CLR (.NET) 头, 以及 RVA<->文件偏移
转换与节区熵计算.
"""

from __future__ import annotations

import mmap
import os
import struct
from dataclasses import dataclass, field
from math import log2
from typing import Dict, List, Optional, Tuple


def u16(b: bytes, o: int) -> int:
    return struct.unpack_from("<H", b, o)[0]


def u32(b: bytes, o: int) -> int:
    return struct.unpack_from("<I", b, o)[0]


def u64(b: bytes, o: int) -> int:
    return struct.unpack_from("<Q", b, o)[0]

# --------------------------------------------------------------------------- #
# PE 结构常量
# --------------------------------------------------------------------------- #
IMAGE_DOS_SIGNATURE = 0x5A4D          # "MZ"
IMAGE_NT_SIGNATURE = 0x00004550       # "PE\0\0"

IMAGE_NT_OPTIONAL_HDR32_MAGIC = 0x10B
IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x20B

IMAGE_SIZEOF_SECTION_HEADER = 40
IMAGE_SIZEOF_IMPORT_DESCRIPTOR = 20
IMAGE_SIZEOF_EXPORT_DIRECTORY = 40
IMAGE_SIZEOF_BASE_RELOCATION = 8
IMAGE_SIZEOF_TLS_DIRECTORY32 = 40
IMAGE_SIZEOF_TLS_DIRECTORY64 = 72
IMAGE_SIZEOF_DEBUG_DIRECTORY = 72
IMAGE_SIZEOF_LOAD_CONFIG_DIRECTORY32 = 64
IMAGE_SIZEOF_LOAD_CONFIG_DIRECTORY64 = 88

# 节区特征
IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

SECTION_FLAGS_NAMES = {
    IMAGE_SCN_CNT_CODE: "CODE",
    IMAGE_SCN_CNT_INITIALIZED_DATA: "INITIALIZED_DATA",
    IMAGE_SCN_CNT_UNINITIALIZED_DATA: "UNINITIALIZED_DATA",
    IMAGE_SCN_MEM_EXECUTE: "EXECUTE",
    IMAGE_SCN_MEM_READ: "READ",
    IMAGE_SCN_MEM_WRITE: "WRITE",
}

# 数据目录索引 -> 名称 (对齐 CmpPE 的 15 类 + COM/保留)
DATA_DIR_NAMES = [
    "ExportTable", "ImportTable", "ResourceTable", "ExceptionTable",
    "CertificateTable", "BaseRelocationTable", "Debug", "Architecture",
    "GlobalPtr", "TLSTable", "LoadConfigTable", "BoundImport", "IAT",
    "DelayImportDescriptor", "CLRRuntimeHeader", "Reserved",
]

# 机器类型
MACHINE_NAMES = {
    0x014C: "i386 (x86 32-bit)",
    0x0162: "R3000",
    0x0166: "R4000",
    0x0168: "R10000",
    0x0184: "Alpha",
    0x01A2: "Hitachi SH3",
    0x01A3: "Hitachi SH3 DSP",
    0x01A6: "Hitachi SH4",
    0x01A8: "Hitachi SH5",
    0x01C0: "Alpha 64-bit",
    0x01C6: "MIPS16",
    0x01D3: "Matsushita AM33",
    0x01E4: "CEE",
    0x01F0: "PowerPC",
    0x01F1: "PowerPC FP",
    0x0200: "IA64 (Itanium)",
    0x0266: "MIPS with FPU",
    0x0284: "ALPHA64",
    0x0366: "MIPS with FPU (variant)",
    0x0466: "MIPS16 with FPU",
    0x0520: "RISC-V 32-bit",
    0x0521: "RISC-V 64-bit",
    0x0522: "RISC-V 128-bit",
    0x0866: "x64 (AMD64)",
    0x0C00: "CEE (IL)",
    0x0C63: "LOONGARCH 32-bit",
    0x0C64: "LOONGARCH 64-bit",
    0x0CEC: "CEE (IL) variant",
    0x0EE0: "ARM64 (little endian)",
    0x0F70: "x86 emulation (ARM64)",
    0x9540: "Node.js",
    0xAA64: "ARM64 (variant)",
    0xC0EE: "CLR pure IL",
}

# 子系统
SUBSYSTEM_NAMES = {
    0: "Unknown",
    1: "Native",
    2: "Windows GUI",
    3: "Windows CUI",
    5: "OS/2 CUI",
    7: "POSIX CUI",
    9: "Windows CE GUI",
    10: "EFI Application",
    11: "EFI Boot Service Driver",
    12: "EFI Runtime Driver",
    13: "EFI ROM",
    14: "XBOX",
    16: "Windows Boot Application",
}

# 资源类型
RT_NAMES = {
    1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG",
    6: "STRING", 7: "FONTDIR", 8: "FONT", 9: "ACCELERATOR", 10: "RCDATA",
    11: "MESSAGETABLE", 12: "GROUP_CURSOR", 14: "GROUP_ICON", 16: "VERSION",
    19: "NAMETABLE", 20: "GROUPCURSOR", 21: "FONT", 22: "IMAGELIST",
    23: "GROUP_ICON_EX", 24: "MANIFEST", 25: "PLUGPLAY",
    26: "VXD", 27: "ANICURSOR", 28: "ANIICON", 29: "HTML",
    30: "RT_MANIFEST_EX",
}


class PeError(Exception):
    """PE 解析错误。"""


@dataclass
class Section:
    """PE 节区。"""
    name: str
    virtual_address: int
    virtual_size: int
    raw_address: int       # PointerToRawData
    raw_size: int          # SizeOfRawData
    characteristics: int
    entropy: float = 0.0

    @property
    def flags(self) -> List[str]:
        out: List[str] = []
        for bit, nm in SECTION_FLAGS_NAMES.items():
            if self.characteristics & bit:
                out.append(nm)
        return out

    def contains_va(self, va: int) -> bool:
        vsize = max(self.virtual_size, self.raw_size)
        return self.virtual_address <= va < self.virtual_address + vsize

    def contains_rva(self, rva: int) -> bool:
        return self.contains_va(rva)


@dataclass
class ImportEntry:
    module: str
    name: Optional[str]
    ordinal: Optional[int]
    ilt_rva: int
    iat_rva: int
    bound: bool = False


@dataclass
class ExportEntry:
    name: Optional[str]
    ordinal: int
    rva: int
    forwarder: bool = False


@dataclass
class ResourceEntry:
    type_id: int
    type_name: str
    name_id: int
    name: str
    lang_id: int
    sublang_id: int
    offset_rva: int
    size: int
    codepage: int


@dataclass
class RelocBlock:
    page_rva: int
    entries: List[Tuple[int, int]]  # (type, offset)


@dataclass
class DebugEntry:
    characteristics: int
    time_date_stamp: int
    major_version: int
    minor_version: int
    type: int
    size_of_data: int
    address_of_raw_data: int
    pointer_to_raw_data: int


@dataclass
class CLRHeader:
    cb: int
    major_runtime_version: int
    minor_runtime_version: int
    metadata_rva: int
    metadata_size: int
    flags: int
    entry_point_token: int
    resources_rva: int
    resources_size: int
    strong_name_signature_rva: int
    strong_name_signature_size: int
    code_manager_table_rva: int
    code_manager_table_size: int
    vtable_fixups_rva: int
    vtable_fixups_size: int
    export_address_table_jumps_rva: int
    export_address_table_jumps_size: int
    managed_native_header_rva: int
    managed_native_header_size: int


class PEImage:
    """PE 映像. data 为 mmap 或 bytes。"""

    def __init__(self, path: str, data: Optional[bytes] = None):
        self.path = path
        self.data = data
        self._mmap: Optional[mmap.mmap] = None
        self._owns_data = False
        self.valid = False
        self.error: Optional[str] = None
        self.bits: int = 32
        self.machine: int = 0
        self.machine_name: str = ""
        self.num_sections: int = 0
        self.time_date_stamp: int = 0
        self.pointer_to_symbol_table: int = 0
        self.number_of_symbols: int = 0
        self.size_of_optional_header: int = 0
        self.characteristics: int = 0
        self.magic: int = 0
        self.major_linker_version: int = 0
        self.minor_linker_version: int = 0
        self.size_of_code: int = 0
        self.size_of_initialized_data: int = 0
        self.size_of_uninitialized_data: int = 0
        self.address_of_entry_point: int = 0
        self.base_of_code: int = 0
        self.base_of_data: int = 0
        self.image_base: int = 0
        self.section_alignment: int = 0
        self.file_alignment: int = 0
        self.major_operating_system_version: int = 0
        self.minor_operating_system_version: int = 0
        self.major_image_version: int = 0
        self.minor_image_version: int = 0
        self.major_subsystem_version: int = 0
        self.minor_subsystem_version: int = 0
        self.win32_version_value: int = 0
        self.size_of_image: int = 0
        self.size_of_headers: int = 0
        self.checksum: int = 0
        self.subsystem: int = 0
        self.subsystem_name: str = ""
        self.dll_characteristics: int = 0
        self.size_of_stack_reserve: int = 0
        self.size_of_stack_commit: int = 0
        self.size_of_heap_reserve: int = 0
        self.size_of_heap_commit: int = 0
        self.loader_flags: int = 0
        self.number_of_rva_and_sizes: int = 0
        self.entry: int = 0          # entry RVA (alias)
        self.base: int = 0           # image base (alias)
        self.sections: List[Section] = field(default_factory=list)
        self.data_dirs: List[Tuple[int, int]] = field(default_factory=list)
        self._opt_start: int = 0
        self._is_pe32plus: bool = False
        self._sec_off: int = 0

        self._parse()

    # -- 接入数据 -----------------------------------------------------------
    @property
    def _buf(self):
        if self._mmap is not None:
            return self._mmap
        if self.data is not None:
            return self.data
        if not self._owns_data and self.path:
            try:
                with open(self.path, "rb") as f:
                    try:
                        self._mmap = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
                        return self._mmap
                    except ValueError:
                        self.data = f.read()
                        self._owns_data = True
                        return self.data
            except OSError:
                self.data = b""
        return self.data or b""

    def close(self):
        if self._mmap is not None:
            try:
                self._mmap.close()
            except Exception:
                pass
            self._mmap = None

    # -- 解析 --------------------------------------------------------------
    def _parse(self):
        try:
            buf = self._buf
            if len(buf) < 0x40:
                self.error = "file too small"
                return
            if buf[0:2] != b"MZ":
                self.error = "not MZ"
                return
            e_lfanew = u32(buf, 0x3C)
            if e_lfanew + 24 > len(buf):
                self.error = "e_lfanew out of range"
                return
            if buf[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
                self.error = "not PE"
                return
            nt = e_lfanew
            # COFF 文件头 @ nt+4
            self.machine = u16(buf, nt + 4)
            self.machine_name = MACHINE_NAMES.get(self.machine, f"0x{self.machine:04X}")
            self.num_sections = u16(buf, nt + 6)
            self.time_date_stamp = u32(buf, nt + 8)
            self.pointer_to_symbol_table = u32(buf, nt + 12)
            self.number_of_symbols = u32(buf, nt + 16)
            self.size_of_optional_header = u16(buf, nt + 20)
            self.characteristics = u16(buf, nt + 22)

            # 可选头
            self._opt_start = nt + 24
            self.magic = u16(buf, self._opt_start)
            self._is_pe32plus = (self.magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
            self.bits = 64 if self._is_pe32plus else 32

            self.major_linker_version = buf[self._opt_start + 2]
            self.minor_linker_version = buf[self._opt_start + 3]
            self.size_of_code = u32(buf, self._opt_start + 4)
            self.size_of_initialized_data = u32(buf, self._opt_start + 8)
            self.size_of_uninitialized_data = u32(buf, self._opt_start + 12)
            self.address_of_entry_point = u32(buf, self._opt_start + 16)
            self.base_of_code = u32(buf, self._opt_start + 20)

            if self._is_pe32plus:
                self.base_of_data = 0
                self.image_base = u64(buf, self._opt_start + 24)
                self.section_alignment = u32(buf, self._opt_start + 32)
                self.file_alignment = u32(buf, self._opt_start + 36)
                self.major_operating_system_version = u16(buf, self._opt_start + 40)
                self.minor_operating_system_version = u16(buf, self._opt_start + 42)
                self.major_image_version = u16(buf, self._opt_start + 44)
                self.minor_image_version = u16(buf, self._opt_start + 46)
                self.major_subsystem_version = u16(buf, self._opt_start + 48)
                self.minor_subsystem_version = u16(buf, self._opt_start + 50)
                self.win32_version_value = u32(buf, self._opt_start + 52)
                self.size_of_image = u32(buf, self._opt_start + 56)
                self.size_of_headers = u32(buf, self._opt_start + 60)
                self.checksum = u32(buf, self._opt_start + 64)
                self.subsystem = u16(buf, self._opt_start + 68)
                self.dll_characteristics = u16(buf, self._opt_start + 70)
                self.size_of_stack_reserve = u64(buf, self._opt_start + 72)
                self.size_of_stack_commit = u64(buf, self._opt_start + 80)
                self.size_of_heap_reserve = u64(buf, self._opt_start + 88)
                self.size_of_heap_commit = u64(buf, self._opt_start + 96)
                self.loader_flags = u32(buf, self._opt_start + 104)
                self.number_of_rva_and_sizes = u32(buf, self._opt_start + 108)
                dir_table_off = self._opt_start + 112
            else:
                self.base_of_data = u32(buf, self._opt_start + 24)
                self.image_base = u32(buf, self._opt_start + 28)
                self.section_alignment = u32(buf, self._opt_start + 32)
                self.file_alignment = u32(buf, self._opt_start + 36)
                self.major_operating_system_version = u16(buf, self._opt_start + 40)
                self.minor_operating_system_version = u16(buf, self._opt_start + 42)
                self.major_image_version = u16(buf, self._opt_start + 44)
                self.minor_image_version = u16(buf, self._opt_start + 46)
                self.major_subsystem_version = u16(buf, self._opt_start + 48)
                self.minor_subsystem_version = u16(buf, self._opt_start + 50)
                self.win32_version_value = u32(buf, self._opt_start + 52)
                self.size_of_image = u32(buf, self._opt_start + 56)
                self.size_of_headers = u32(buf, self._opt_start + 60)
                self.checksum = u32(buf, self._opt_start + 64)
                self.subsystem = u16(buf, self._opt_start + 68)
                self.dll_characteristics = u16(buf, self._opt_start + 70)
                self.size_of_stack_reserve = u32(buf, self._opt_start + 72)
                self.size_of_stack_commit = u32(buf, self._opt_start + 76)
                self.size_of_heap_reserve = u32(buf, self._opt_start + 80)
                self.size_of_heap_commit = u32(buf, self._opt_start + 84)
                self.loader_flags = u32(buf, self._opt_start + 88)
                self.number_of_rva_and_sizes = u32(buf, self._opt_start + 92)
                dir_table_off = self._opt_start + 96

            self.entry = self.address_of_entry_point
            self.base = self.image_base
            self.subsystem_name = SUBSYSTEM_NAMES.get(
                self.subsystem, f"{self.subsystem}"
            )

            # 节区表
            self._sec_off = dir_table_off + self.number_of_rva_and_sizes * 8
            self.sections = []
            need = self._sec_off + self.num_sections * IMAGE_SIZEOF_SECTION_HEADER
            if need > len(buf):
                self.error = "section table truncated"
                self.valid = False
                return
            for i in range(self.num_sections):
                o = self._sec_off + i * IMAGE_SIZEOF_SECTION_HEADER
                name = buf[o:o + 8].rstrip(b"\x00").decode("latin1", errors="replace")
                vsize = u32(buf, o + 8)
                va = u32(buf, o + 12)
                rsize = u32(buf, o + 16)
                raw = u32(buf, o + 20)
                # rsize 为 0 时用 vsize 近似
                ent = self._section_entropy(buf, va, vsize, raw, rsize)
                self.sections.append(Section(
                    name=name, virtual_address=va, virtual_size=vsize,
                    raw_address=raw, raw_size=rsize,
                    characteristics=u32(buf, o + 36), entropy=ent,
                ))

            # 数据目录
            self.data_dirs = []
            for i in range(min(self.number_of_rva_and_sizes, 16)):
                o = dir_table_off + i * 8
                rva = u32(buf, o)
                size = u32(buf, o + 4)
                self.data_dirs.append((rva, size))

            self.valid = True
        except PeError as e:
            self.error = str(e)
        except Exception as e:  # pragma: no cover - 防御性
            self.error = f"parse error: {e}"

    # -- 内部 --------------------------------------------------------------
    def _section_entropy(self, buf, va: int, vsize: int, raw: int, rsize: int) -> float:
        if not rsize:
            return 0.0
        end = min(raw + rsize, len(buf))
        if end <= raw:
            return 0.0
        chunk = buf[raw:end]
        if not chunk:
            return 0.0
        freq = [0] * 256
        for byte in chunk:
            freq[byte] += 1
        length = len(chunk)
        ent = 0.0
        for count in freq:
            if count:
                p = count / length
                ent -= p * log2(p)
        return round(ent, 4)

    def _read(self, off: int, size: int) -> bytes:
        buf = self._buf
        end = off + size
        if end > len(buf):
            return b""
        return buf[off:end]

    # -- 公开 API -----------------------------------------------------------
    def section_containing_va(self, va: int) -> Optional[Section]:
        for sec in self.sections:
            if sec.contains_va(va):
                return sec
        return None

    def section_containing_rva(self, rva: int) -> Optional[Section]:
        return self.section_containing_va(rva)

    def va_to_off(self, va: int) -> Optional[int]:
        """虚拟地址 -> 文件偏移 (按节区映射；不在节区内则返回 None)。"""
        sec = self.section_containing_va(va)
        if sec is None:
            return None
        return sec.raw_address + (va - sec.virtual_address)

    def rva_to_off(self, rva: int) -> Optional[int]:
        return self.va_to_off(rva)

    def off_to_rva(self, off: int) -> Optional[int]:
        for sec in self.sections:
            if sec.raw_address <= off < sec.raw_address + max(sec.raw_size, sec.virtual_size):
                return sec.virtual_address + (off - sec.raw_address)
        return None

    # -- 导入表 -------------------------------------------------------------
    def parse_imports(self) -> List[ImportEntry]:
        """返回导入表条目 (模块 -> 函数)。"""
        entries: List[ImportEntry] = []
        if not self.valid:
            return entries
        rva, size = self.data_dirs[1] if len(self.data_dirs) > 1 else (0, 0)
        if not rva:
            return entries
        off = self.rva_to_off(rva)
        if off is None:
            return entries
        buf = self._buf
        i = 0
        while True:
            o = off + i * IMAGE_SIZEOF_IMPORT_DESCRIPTOR
            if o + IMAGE_SIZEOF_IMPORT_DESCRIPTOR > len(buf):
                break
            # 原始先查表 (OriginalFirstThunk / ILT)
            orig_first_thunk = u32(buf, o + 0)
            time_date_stamp = u32(buf, o + 4)
            forwarder_chain = u32(buf, o + 8)
            name_rva = u32(buf, o + 12)
            first_thunk = u32(buf, o + 16)  # IAT
            if all(v == 0 for v in (
                    orig_first_thunk, name_rva, first_thunk)):
                break
            name_off = self.rva_to_off(name_rva)
            module = ""
            if name_off is not None:
                end = buf.find(b"\x00", name_off)
                if end < 0:
                    end = len(buf)
                module = buf[name_off:end].decode("latin1", errors="replace")

            # 逐个 thunk
            thunk_rva = orig_first_thunk if orig_first_thunk else first_thunk
            thunk_off = self.rva_to_off(thunk_rva) if thunk_rva else None
            ptr_size = 8 if self._is_pe32plus else 4
            j = 0
            while thunk_off is not None:
                to = thunk_off + j * ptr_size
                if self._is_pe32plus:
                    val = u64(buf, to)
                else:
                    val = u32(buf, to)
                if val == 0:
                    break
                iat_rva = first_thunk + j * ptr_size
                if self._is_pe32plus and (val & 0x8000000000000000):
                    ordinal = val & 0xFFFF
                    entries.append(ImportEntry(module, None, ordinal,
                                               orig_first_thunk, iat_rva))
                elif (not self._is_pe32plus) and (val & 0x80000000):
                    ordinal = val & 0xFFFF
                    entries.append(ImportEntry(module, None, ordinal,
                                               orig_first_thunk, iat_rva))
                else:
                    # 按名称导入: val 是 Hint/Name 表 RVA
                    hint_off = self.rva_to_off(val)
                    name = None
                    ordinal = None
                    if hint_off is not None:
                        hint = u16(buf, hint_off)
                        end = buf.find(b"\x00", hint_off + 2)
                        if end < 0:
                            end = len(buf)
                        name = buf[hint_off + 2:end].decode("latin1", errors="replace")
                        ordinal = hint
                    entries.append(ImportEntry(module, name, ordinal,
                                               orig_first_thunk, iat_rva))
                j += 1
            i += 1
        return entries

    # -- 导出表 -------------------------------------------------------------
    def parse_exports(self) -> List[ExportEntry]:
        entries: List[ExportEntry] = []
        if not self.valid:
            return entries
        rva, size = self.data_dirs[0] if self.data_dirs else (0, 0)
        if not rva:
            return entries
        off = self.rva_to_off(rva)
        if off is None:
            return entries
        buf = self._buf
        num_functions = u32(buf, off + 24)
        num_names = u32(buf, off + 28)
        address_of_functions = u32(buf, off + 32)
        address_of_names = u32(buf, off + 36)
        address_of_name_ordinals = u32(buf, off + 40)
        ordinal_base = u32(buf, off + 20)

        # 防御：名字数不应超过函数数，异常时截断，避免越界/乱码
        num_names = min(num_names, num_functions)

        aof_off = self.rva_to_off(address_of_functions) if address_of_functions else None
        aon_off = self.rva_to_off(address_of_names) if address_of_names else None
        aoo_off = (self.rva_to_off(address_of_name_ordinals)
                   if address_of_name_ordinals else None)

        results: List[ExportEntry] = []
        if (num_names and aon_off is not None and aoo_off is not None
                and aof_off is not None):
            for k in range(num_names):
                no = aon_off + k * 4
                oo = aoo_off + k * 2
                if no + 4 > len(buf) or oo + 2 > len(buf):
                    break
                name_rva = u32(buf, no)
                ord_index = u16(buf, oo)
                if ord_index >= num_functions:
                    continue
                fo = aof_off + ord_index * 4
                if fo + 4 > len(buf):
                    break
                func_rva = u32(buf, fo)
                name_off = self.rva_to_off(name_rva)
                name = None
                if name_off is not None and name_off + 1 <= len(buf):
                    end = buf.find(bytes([0]), name_off)
                    if end < 0:
                        end = len(buf)
                    raw = buf[name_off:end]
                    try:
                        cand = raw.decode("latin1", errors="replace")
                    except Exception:
                        cand = ""
                    # 只保留看起来可打印的 ASCII 名称，其余显示为 (noname)
                    if cand and all(0x20 <= c < 0x7F
                                    for c in cand.encode("latin1", "replace")):
                        name = cand
                results.append(ExportEntry(
                    name=name,
                    ordinal=ordinal_base + ord_index,
                    rva=func_rva,
                    forwarder=False,
                ))
        return results

    # -- 资源目录 -----------------------------------------------------------
    def parse_resources(self) -> List[ResourceEntry]:
        entries: List[ResourceEntry] = []
        if not self.valid:
            return entries
        rva, size = self.data_dirs[2] if len(self.data_dirs) > 2 else (0, 0)
        if not rva:
            return entries
        root_off = self.rva_to_off(rva)
        if root_off is None:
            return entries
        buf = self._buf

        def dir_entries(dir_off: int):
            """产出 (id_or_name_rva, is_name, data_offset_rva, subdir_offset_rva)。"""
            characteristics = u32(buf, dir_off + 0)
            time_date_stamp = u32(buf, dir_off + 4)
            major = u16(buf, dir_off + 8)
            minor = u16(buf, dir_off + 10)
            named_count = u16(buf, dir_off + 12)
            id_count = u16(buf, dir_off + 14)
            entry_off = dir_off + 16
            res = []
            for i in range(named_count + id_count):
                eo = entry_off + i * 8
                name_id_rva = u32(buf, eo + 0)
                data_or_subdir = u32(buf, eo + 4)
                is_name = bool(name_id_rva & 0x80000000)
                res.append((name_id_rva & 0x7FFFFFFF, is_name, data_or_subdir))
            return res

        def name_string(rva: int) -> str:
            off = self.rva_to_off(rva)
            if off is None:
                return ""
            # 资源名称结构: u16 length + 该长度个字符 (UTF-16)
            length = u16(buf, off)
            start = off + 2
            end = start + length * 2
            raw = buf[start:end]
            try:
                return raw.decode("utf-16le", errors="replace")
            except Exception:
                return ""

        def walk(dir_off: int, type_id: int = 0, type_name: str = "",
                 name_id: int = 0, name_str: str = ""):
            for name_id_rva, is_name, data_or_subdir in dir_entries(dir_off):
                if is_name:
                    # 子目录
                    sub_off = self.rva_to_off(data_or_subdir & 0x7FFFFFFF)
                    if sub_off is None:
                        continue
                    if type_id == 0:
                        # 第一级: 资源类型
                        t = name_id_rva
                        tname = RT_NAMES.get(t, str(t))
                        walk(sub_off, type_id=t, type_name=tname)
                    elif name_id == 0:
                        # 第二级: 资源名称
                        n = name_id_rva
                        nstr = name_string(rva_to_off_fixed(name_id_rva)) if False else ""
                        # 这里 name_id_rva 是 RVA, 需转
                        nstr = name_string(self.rva_to_off(name_id_rva) or name_id_rva)
                        walk(sub_off, type_id=type_id, type_name=type_name,
                             name_id=n, name_str=nstr)
                    else:
                        # 第三级: 语言 -> 数据条目
                        lang_id = name_id_rva & 0xFFFF
                        sublang_id = (name_id_rva >> 16) & 0xFFFF
                        data_entry_off = self.rva_to_off(data_or_subdir)
                        if data_entry_off is None:
                            continue
                        offset_rva = u32(buf, data_entry_off + 0)
                        size = u32(buf, data_entry_off + 4)
                        codepage = u32(buf, data_entry_off + 8)
                        entries.append(ResourceEntry(
                            type_id=type_id, type_name=type_name,
                            name_id=name_id, name=name_str,
                            lang_id=lang_id, sublang_id=sublang_id,
                            offset_rva=offset_rva, size=size, codepage=codepage,
                        ))
                else:
                    # id-based 条目，简化处理
                    pass

        walk(root_off)
        return entries

    # -- 基址重定位 ---------------------------------------------------------
    def parse_reloc(self) -> List[RelocBlock]:
        blocks: List[RelocBlock] = []
        if not self.valid:
            return blocks
        rva, size = self.data_dirs[5] if len(self.data_dirs) > 5 else (0, 0)
        if not rva:
            return blocks
        off = self.rva_to_off(rva)
        if off is None:
            return blocks
        buf = self._buf
        pos = off
        end = len(buf)
        while pos + IMAGE_SIZEOF_BASE_RELOCATION <= end:
            page_rva = u32(buf, pos + 0)
            block_size = u32(buf, pos + 4)
            if page_rva == 0 and block_size == 0:
                break
            count = (block_size - IMAGE_SIZEOF_BASE_RELOCATION) // 2
            pos += IMAGE_SIZEOF_BASE_RELOCATION
            ents: List[Tuple[int, int]] = []
            for _ in range(count):
                if pos + 2 > end:
                    break
                w = u16(buf, pos)
                pos += 2
                rtype = w >> 12
                offset = w & 0x0FFF
                ents.append((rtype, offset))
            blocks.append(RelocBlock(page_rva=page_rva, entries=ents))
            if block_size <= IMAGE_SIZEOF_BASE_RELOCATION:
                break
            pos = off + block_size
            off = pos
        return blocks

    # -- TLS ----------------------------------------------------------------
    def parse_tls(self) -> Optional[dict]:
        if not self.valid:
            return None
        rva, size = self.data_dirs[9] if len(self.data_dirs) > 9 else (0, 0)
        if not rva:
            return None
        off = self.rva_to_off(rva)
        if off is None:
            return None
        buf = self._buf
        if self._is_pe32plus:
            return {
                "start_address_of_raw_data": u64(buf, off + 0),
                "end_address_of_raw_data": u64(buf, off + 8),
                "address_of_index": u64(buf, off + 16),
                "address_of_callbacks": u64(buf, off + 24),
                "size_of_zero_fill": u32(buf, off + 32),
                "characteristics": u32(buf, off + 36),
            }
        return {
            "start_address_of_raw_data": u32(buf, off + 0),
            "end_address_of_raw_data": u32(buf, off + 4),
            "address_of_index": u32(buf, off + 8),
            "address_of_callbacks": u32(buf, off + 12),
            "size_of_zero_fill": u32(buf, off + 16),
            "characteristics": u32(buf, off + 20),
        }

    # -- 调试目录 -----------------------------------------------------------
    def parse_debug(self) -> List[DebugEntry]:
        out: List[DebugEntry] = []
        if not self.valid:
            return out
        rva, size = self.data_dirs[6] if len(self.data_dirs) > 6 else (0, 0)
        if not rva:
            return out
        off = self.rva_to_off(rva)
        if off is None:
            return out
        buf = self._buf
        end = min(off + size, len(buf))
        pos = off
        while pos + IMAGE_SIZEOF_DEBUG_DIRECTORY <= end:
            out.append(DebugEntry(
                characteristics=u32(buf, pos + 0),
                time_date_stamp=u32(buf, pos + 4),
                major_version=u16(buf, pos + 8),
                minor_version=u16(buf, pos + 10),
                type=u32(buf, pos + 12),
                size_of_data=u32(buf, pos + 16),
                address_of_raw_data=u32(buf, pos + 20),
                pointer_to_raw_data=u32(buf, pos + 24),
            ))
            pos += IMAGE_SIZEOF_DEBUG_DIRECTORY
        return out

    # -- CLR (.NET) ---------------------------------------------------------
    def is_dotnet(self) -> bool:
        if not self.valid:
            return False
        rva, size = self.data_dirs[14] if len(self.data_dirs) > 14 else (0, 0)
        return bool(rva and size)

    def parse_clr(self) -> Optional[CLRHeader]:
        if not self.is_dotnet():
            return None
        rva, size = self.data_dirs[14]
        off = self.rva_to_off(rva)
        if off is None:
            return None
        buf = self._buf
        cb = u32(buf, off + 0)
        major_runtime_version = u16(buf, off + 4)
        minor_runtime_version = u16(buf, off + 6)
        metadata_rva = u32(buf, off + 8)
        metadata_size = u32(buf, off + 12)
        flags = u32(buf, off + 16)
        entry_point_token = u32(buf, off + 20)
        resources_rva = u32(buf, off + 24)
        resources_size = u32(buf, off + 28)
        strong_name_signature_rva = u32(buf, off + 32)
        strong_name_signature_size = u32(buf, off + 36)
        code_manager_table_rva = u32(buf, off + 40)
        code_manager_table_size = u32(buf, off + 44)
        vtable_fixups_rva = u32(buf, off + 48)
        vtable_fixups_size = u32(buf, off + 52)
        export_address_table_jumps_rva = u32(buf, off + 56)
        export_address_table_jumps_size = u32(buf, off + 60)
        managed_native_header_rva = u32(buf, off + 64)
        managed_native_header_size = u32(buf, off + 68)
        return CLRHeader(
            cb=cb, major_runtime_version=major_runtime_version,
            minor_runtime_version=minor_runtime_version,
            metadata_rva=metadata_rva, metadata_size=metadata_size,
            flags=flags, entry_point_token=entry_point_token,
            resources_rva=resources_rva, resources_size=resources_size,
            strong_name_signature_rva=strong_name_signature_rva,
            strong_name_signature_size=strong_name_signature_size,
            code_manager_table_rva=code_manager_table_rva,
            code_manager_table_size=code_manager_table_size,
            vtable_fixups_rva=vtable_fixups_rva,
            vtable_fixups_size=vtable_fixups_size,
            export_address_table_jumps_rva=export_address_table_jumps_rva,
            export_address_table_jumps_size=export_address_table_jumps_size,
            managed_native_header_rva=managed_native_header_rva,
            managed_native_header_size=managed_native_header_size,
        )

    # -- Rich 头 (简单) -----------------------------------------------------
    def parse_rich(self) -> Optional[List[Tuple[int, int, int]]]:
        """返回 [(id, version, count), ...] Rich 头条目。简化实现。"""
        if not self.valid:
            return None
        buf = self._buf
        # 找 "DanS" 标记
        dan = buf.find(b"DanS")
        if dan < 0:
            return None
        # Rich 头从 e_lfanew 之前的某处开始；这里扫描前 0x200 字节找 checksum
        start = max(0, dan - 0x200)
        region = buf[start:dan + 4]
        # 找连续的 DanS/DanS 对
        out = []
        off = 0
        while off + 8 <= len(region):
            rid = u32(region, off)
            ver = u32(region, off + 4)
            if rid == 0x536E6144 and ver == 0x536E6144:  # DanS
                break
            # 条目是 8 字节
            out.append((rid, ver, u32(region, off + 8) if off + 12 <= len(region) else 0))
            off += 8
        return out or None

    def summary(self) -> dict:
        return {
            "path": self.path,
            "valid": self.valid,
            "error": self.error,
            "bits": self.bits,
            "machine": self.machine_name,
            "num_sections": self.num_sections,
            "entry": f"0x{self.entry:X}" if self.entry else None,
            "image_base": f"0x{self.base:X}",
            "size_of_image": self.size_of_image,
            "size_of_headers": self.size_of_headers,
            "checksum": f"0x{self.checksum:X}",
            "time_date_stamp": f"0x{self.time_date_stamp:X}",
            "subsystem": self.subsystem_name,
            "dll": bool(self.characteristics & 0x2000),
            "dotnet": self.is_dotnet(),
            "sections": [
                {
                    "name": s.name,
                    "va": f"0x{s.virtual_address:X}",
                    "vsize": s.virtual_size,
                    "raw": f"0x{s.raw_address:X}",
                    "raw_size": s.raw_size,
                    "entropy": s.entropy,
                    "flags": ",".join(s.flags) or "-",
                }
                for s in self.sections
            ],
        }
