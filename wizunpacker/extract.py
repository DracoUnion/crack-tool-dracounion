#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizunpacker.extract — 嵌入文件抽取 (EnigmaVB 虚拟文件系统 / Molebox overlay)

纯静态抽取, 不运行目标:
  - EnigmaVB: 解析 .enigma1/.enigma2 虚拟文件系统, aPLib 解压, 路径穿越防护
  - Molebox:  解析 overlay 文件分配表, LZSS 解压 + LCG 解密, 路径穿越防护

失败返回 (False, error) 供上层回退/报告.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from .decompress import aplib_decompress, molebox_adler32, molebox_lcg_decrypt, molebox_lzss_decompress
from .pe import PeImage

EVB_SIGNATURE = 0x00424525  # 小端 "EVB%"


@dataclass
class ExtractedFile:
    path: str            # 输出目录下的相对路径
    size: int
    method: str          # "aplib" | "lzss" | "copy"


# --------------------------------------------------------------------------- #
# EnigmaVB 虚拟文件系统
# --------------------------------------------------------------------------- #
@dataclass
class _EvbEntry:
    index: int
    type: int
    directory: str
    name: str
    packed_size: int = 0
    raw_size: int = 0
    data_offset: int = 0
    is_dir: bool = False


def _read_wstr(data: bytes, off: int) -> Tuple[str, int]:
    chars = []
    p = off
    while p + 1 < len(data):
        w = struct.unpack_from("<H", data, p)[0]
        p += 2
        if w == 0:
            break
        chars.append(chr(w))
    return "".join(chars), p - off


def _u32(data: bytes, off: int) -> int:
    if off < 0 or off + 4 > len(data):
        return 0
    return struct.unpack_from("<I", data, off)[0]


def _analyze_enigma(pe: PeImage) -> Tuple[bool, str, int, int, List[_EvbEntry]]:
    """返回 (is_enigma, reason, header_base, entries_count, entries)."""
    data = pe.data
    if len(pe.sections) < 3:
        return False, "节数 < 3", 0, 0, []
    s1 = next((s for s in pe.sections if s.name == ".enigma1"), None)
    s2 = next((s for s in pe.sections if s.name == ".enigma2"), None)
    if not s1 or not s2:
        return False, "缺少 .enigma1/.enigma2 节", 0, 0, []
    if pe.sections[-1].name != ".enigma2":
        return False, "最后一节不是 .enigma2", 0, 0, []
    if pe.sections[-2].name != ".enigma1":
        return False, "倒数第二节不是 .enigma1", 0, 0, []
    expected = s2.raw_address + s2.virtual_size
    if expected != len(data):
        return False, "文件大小不匹配", 0, 0, []
    base = s1.raw_address
    is_new = data[base + 8] != 0 if base + 8 < len(data) else False
    found = False
    entries_offset = 0
    if not is_new:
        if _u32(data, base + 0x9C) == EVB_SIGNATURE:
            entries_offset = _u32(data, base + 0x98)
            found = True
    else:
        for sh in (0, 8, 0x14):
            if _u32(data, base + 0xB4 + sh) == EVB_SIGNATURE:
                entries_offset = _u32(data, base + 0xB4 + sh - 4)
                found = True
                break
    if not found:
        return False, '未找到 "EVB%" 签名', 0, 0, []
    # 压缩标志
    comp_off = base + (0xA0 if is_new else 0x88)
    compressed = data[comp_off] != 0 if comp_off < len(data) else False
    # 条目解析
    table = base + entries_offset
    entries: List[_EvbEntry] = []
    p = table
    index = 0
    while p + 12 <= len(data):
        count = _u32(data, p)
        n_entries = _u32(data, p + 8)
        p += 12
        if n_entries == 0 and count == 0:
            break
        directory, used = _read_wstr(data, p)
        p += used
        for _ in range(n_entries):
            if p >= len(data):
                break
            etype = data[p]
            p += 1
            if etype == 1:
                name_len = data[p] if p < len(data) else 0
                p += 1
                name = ""
                for _i in range(name_len):
                    if p + 1 < len(data):
                        w = struct.unpack_from("<H", data, p)[0]
                        p += 2
                        if w:
                            name += chr(w)
                p += 8 * 3 + 4 + 1
                _cname, used = _read_wstr(data, p)
                p += used
                raw_size = struct.unpack_from("<Q", data, p)[0] if p + 8 <= len(data) else 0
                p += 8
                packed_size = struct.unpack_from("<Q", data, p)[0] if p + 8 <= len(data) else 0
                p += 8
                entries.append(_EvbEntry(index, etype, directory, name, packed_size, raw_size, p))
                p += packed_size
            elif etype == 2:
                p += 2
                raw_size = struct.unpack_from("<Q", data, p)[0] if p + 8 <= len(data) else 0
                p += 8
                p += 8 + 8 + 8 + 4 + 1
                _cname, used = _read_wstr(data, p)
                p += used
                p += 8
                packed_size = struct.unpack_from("<Q", data, p)[0] if p + 8 <= len(data) else 0
                p += 8
                entries.append(_EvbEntry(index, etype, directory, _cname, packed_size, raw_size, p))
                p += packed_size
            elif etype == 3:
                p += 1
                p += 8 * 3 + 4
                _cname, used = _read_wstr(data, p)
                p += used
                entries.append(_EvbEntry(index, etype, directory, _cname, is_dir=True))
            else:
                break
            index += 1
    return True, "EnigmaVB 虚拟文件系统已识别", base, len(entries), entries


def _safe_join(out_dir: str, rel: str) -> Optional[str]:
    """路径穿越防护: 规范化后必须仍在 out_dir 内."""
    rel = rel.replace("/", "\\")
    parts = [pp for pp in rel.split("\\") if pp not in ("", ".", "..")]
    if not parts:
        return None
    dest = os.path.normpath(os.path.join(out_dir, *parts))
    out_dir_n = os.path.normpath(out_dir)
    if os.path.commonpath([dest, out_dir_n]) != out_dir_n:
        return None
    return dest


def extract_enigma_vb(pe: PeImage, out_dir: str) -> Tuple[bool, str, List[ExtractedFile]]:
    is_enigma, reason, base, count, entries = _analyze_enigma(pe)
    if not is_enigma:
        return False, reason, []
    data = pe.data
    os.makedirs(out_dir, exist_ok=True)
    written: List[ExtractedFile] = []
    for e in entries:
        if e.is_dir or e.type == 3:
            continue
        src_off = e.data_offset
        packed = data[src_off:src_off + e.packed_size] if e.packed_size else b""
        if e.raw_size == 0:
            content = packed
            method = "copy"
        else:
            try:
                content = aplib_decompress(packed, e.raw_size)
                method = "aplib"
            except Exception:
                content = packed[: e.raw_size] if e.raw_size else packed
                method = "copy(aplib-failed)"
        dest_rel = (e.directory + "\\" + e.name) if e.directory else e.name
        dest = _safe_join(out_dir, dest_rel)
        if dest is None:
            continue
        os.makedirs(os.path.dirname(dest) or out_dir, exist_ok=True)
        with open(dest, "wb") as f:
            f.write(content)
        written.append(ExtractedFile(
            path=os.path.relpath(dest, out_dir), size=len(content), method=method))
    return True, "抽取 %d 个文件 -> %s" % (len(written), out_dir), written


# --------------------------------------------------------------------------- #
# Molebox overlay 文件表
# --------------------------------------------------------------------------- #
@dataclass
class _MoleboxFile:
    name: str
    md5: bytes
    size: int
    block_sizes: List[int] = field(default_factory=list)
    raw_offset: int = 0
    compressed: bool = False


def _read_cstr(data: bytes, off: int, limit: int = 0x100) -> Tuple[str, int]:
    end = off
    while end < len(data) and end - off < limit and data[end] != 0:
        end += 1
    return data[off:end].decode("latin1", "replace"), end + 1


def _detect_molebox(pe: PeImage) -> Tuple[bool, str, int, Optional[int]]:
    """返回 (detected, reason, file_count, overlay_off)."""
    data = pe.data
    if pe.is64:
        return False, "64-bit PE", 0, None
    ep_sigs = [
        bytes.fromhex("60E84F000000"),
        bytes.fromhex("E9D0300000E9CB300000E84AFFFFFF"),
        bytes.fromhex("E9D0330000E9CB330000E84AFFFFFF"),
        bytes.fromhex("E980320000E97B320000E84AFFFFFF"),
        bytes.fromhex("E9004A0000E9FB490000E84AFFFFFF"),
        bytes.fromhex("E9AC480000E9A7480000E84AFFFFFF"),
        bytes.fromhex("E9EC510000E9E7510000E84AFFFFFF"),
        bytes.fromhex("E90C510000E907510000E84AFFFFFF"),
        bytes.fromhex("E954580000E94F580000E84AFFFFFF"),
        bytes.fromhex("E80000000060E84F000000"),
    ]
    code = 0
    if pe.entry_off is not None:
        region = data[pe.entry_off:pe.entry_off + 0x400]
        for pat in ep_sigs:
            if pat in region:
                code = 1
                break
    overlay_off = getattr(pe, "overlay_off", None)
    if overlay_off is None:
        return False, "no overlay", 0, None
    cb_ok = False
    ep_sec = _section_of_rva_dump(pe.sections, pe.entry_rva)
    if ep_sec is not None:
        delta = 0x5A if code == 1 else 0x5F
        off = ep_sec.raw_address + delta
        if off + 12 <= len(data):
            raw_size, comp_size, expected = struct.unpack_from("<III", data, off)
            start = off + 12
            if start + comp_size <= len(data):
                try:
                    dec = molebox_lzss_decompress(data[start:start + comp_size], raw_size)
                    if len(dec) == raw_size and molebox_adler32(dec) == expected:
                        cb_ok = True
                except Exception:
                    pass
    if not code and not cb_ok:
        return False, "not a Molebox file", 0, overlay_off
    # 控制块解析得到文件数
    file_count = 0
    if ep_sec is not None:
        delta = 0x5A if code == 1 else 0x5F
        off = ep_sec.raw_address + delta
        if off + 12 <= len(data):
            raw_size, comp_size, expected = struct.unpack_from("<III", data, off)
            start = off + 12
            if start + comp_size <= len(data):
                try:
                    dec = molebox_lzss_decompress(data[start:start + comp_size], raw_size)
                    if len(dec) == raw_size and molebox_adler32(dec) == expected:
                        # 控制块: +0x2E 次版本, +0x2A 标志; 文件数在头部 5 个 dword 之后
                        hdr = 0x32 + 0x40
                        if len(dec) >= hdr + 4 + 20:
                            _ds, _bo, _et, file_count, _hf = struct.unpack_from("<IIIII", dec, hdr + 4)
                except Exception:
                    pass
    return True, "Molebox detected", file_count, overlay_off


def _section_of_rva_dump(sections, rva: int):
    for s in sections:
        if s.virtual_address <= rva < s.virtual_address + max(s.virtual_size, s.raw_size):
            return s
    return None


def _parse_molebox_file_table(pe: PeImage, overlay_off: int, box_offset: int,
                              data_start: int, file_count: int) -> List[_MoleboxFile]:
    data = pe.data
    base = overlay_off + box_offset
    off = base
    table_end = overlay_off + data_start
    entries: List[_MoleboxFile] = []
    for _ in range(file_count):
        if off >= len(data):
            break
        name, off = _read_cstr(data, off)
        if not name:
            break
        if off + 16 > len(data):
            break
        md5 = data[off:off + 16]
        off += 16
        block_sizes: List[int] = []
        total = 0
        while off + 4 <= min(table_end, len(data)):
            bs = struct.unpack_from("<I", data, off)[0]
            off += 4
            block_sizes.append(bs & 0x7FFFFFFF)
            total += bs & 0x7FFFFFFF
            if (bs & 0x80000000) == 0 and total >= 0x10000:
                break
        size = total
        entries.append(_MoleboxFile(name=name, md5=md5, size=size,
                                    block_sizes=block_sizes, raw_offset=off,
                                    compressed=False))
        off += size
    return entries


def _extract_molebox_entry(pe: PeImage, entry: _MoleboxFile) -> bytes:
    data = pe.data
    off = entry.raw_offset
    out = bytearray()
    for bs in entry.block_sizes:
        comp = bool(bs & 0x80000000)
        length = bs & 0x7FFFFFFF
        if off + length > len(data):
            length = len(data) - off
        block = bytearray(data[off:off + length])
        off += length
        if comp:
            block = bytearray(molebox_lzss_decompress(bytes(block), 0x10000))
        out += block
    return bytes(out[: entry.size])


def extract_molebox(pe: PeImage, out_dir: str) -> Tuple[bool, str, List[ExtractedFile]]:
    detected, reason, file_count, overlay_off = _detect_molebox(pe)
    if not detected:
        return False, reason, []
    # 需要 box_offset/data_start: 从控制块头部读取 (复用 _detect_molebox 的解析)
    data = pe.data
    ep_sig = bytes.fromhex("60E84F000000")
    code = 0
    if pe.entry_off is not None:
        region = data[pe.entry_off:pe.entry_off + 0x400]
        for pat in [ep_sig, bytes.fromhex("E9D0300000E9CB300000E84AFFFFFF")]:
            if pat in region:
                code = 1
                break
    ep_sec = _section_of_rva_dump(pe.sections, pe.entry_rva)
    box_offset = 0
    data_start = 0
    if ep_sec is not None:
        delta = 0x5A if code == 1 else 0x5F
        off = ep_sec.raw_address + delta
        if off + 12 <= len(data):
            raw_size, comp_size, expected = struct.unpack_from("<III", data, off)
            start = off + 12
            if start + comp_size <= len(data):
                try:
                    dec = molebox_lzss_decompress(data[start:start + comp_size], raw_size)
                    if len(dec) == raw_size and molebox_adler32(dec) == expected:
                        hdr = 0x32 + 0x40
                        if len(dec) >= hdr + 4 + 20:
                            (data_start, box_offset, _et, _fc, _hf) = struct.unpack_from(
                                "<IIIII", dec, hdr + 4)
                except Exception:
                    pass
    entries = _parse_molebox_file_table(pe, overlay_off, box_offset, data_start, file_count)
    if not entries:
        return False, "no files parsed (unsupported layout)", []
    os.makedirs(out_dir, exist_ok=True)
    written: List[ExtractedFile] = []
    for e in entries:
        dest = _safe_join(out_dir, e.name)
        if dest is None:
            continue
        try:
            content = _extract_molebox_entry(pe, e)
        except Exception:
            continue
        os.makedirs(os.path.dirname(dest) or out_dir, exist_ok=True)
        with open(dest, "wb") as f:
            f.write(content)
        written.append(ExtractedFile(path=os.path.relpath(dest, out_dir),
                                     size=len(content), method="lzss"))
    return True, "抽取 %d 个文件 -> %s" % (len(written), out_dir), written
