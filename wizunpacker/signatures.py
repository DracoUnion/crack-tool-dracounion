#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizunpacker.signatures — 壳/保护器检测签名 (pure stdlib)

把 crack-tool-py 里各脱壳工具的检测逻辑 (ASPack/UPX/FSG/PECompact/ASProtect/
ExeCryptor/Mpress/EnigmaVB/Molebox/Obsidium/RLPack/Themida/.NET) 汇总为统一的
扫描接口. 每个壳返回一个 PackerResult (壳名, 置信度, 依据指标, 版本, 是否可脱壳,
脱壳方式).

检测逻辑均忠实复刻原工具的逆向依据 (节区名/水印/熵/魔数/启发式序言计数等),
不执行目标程序, 纯静态分析, 可直接对真实样本测试.
"""

from __future__ import annotations

import math
import re
import struct
import zlib
from dataclasses import dataclass, field
from typing import List, Optional

from .pe import PeImage, DATA_DIRECTORY_NAMES

EXIT_SUCCESS = 0
EXIT_FAILURE = 1


@dataclass
class PackerResult:
    packer: str                  # 壳名, 未知为 "unknown"
    confidence: float            # 0.0 ~ 1.0
    indicators: List[str] = field(default_factory=list)
    version: Optional[str] = None
    unpackable: bool = False     # 是否有对应的脱壳/抽取路径
    method: Optional[str] = None  # "static" | "run-and-dump" | None
    detail: dict = field(default_factory=dict)


# --------------------------------------------------------------------------- #
# 通用小工具
# --------------------------------------------------------------------------- #
def _ent(b: bytes) -> float:
    if not b:
        return 0.0
    c = __import__("collections").Counter(b)
    n = len(b)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def _section_entropy(pe: PeImage, s) -> float:
    return _ent(pe.data[s.raw_address:s.raw_address + s.raw_size])


def _find_watermark(data: bytes, marks) -> Optional[str]:
    for m in marks:
        if m in data:
            return m.decode("latin1", "replace")
    return None


def _extract_version(data: bytes, pattern) -> Optional[str]:
    if isinstance(pattern, str):
        pattern = pattern.encode("latin1")
    m = re.search(pattern, data)
    if m:
        return m.group(0).decode("latin1").strip()
    return None


# --------------------------------------------------------------------------- #
# 各壳检测
# --------------------------------------------------------------------------- #
def detect_upx(pe: PeImage) -> PackerResult:
    """UPX: 节名 UPX0/UPX1/UPX2/UPX3, 或 l_info "UPX!" 魔数."""
    data = pe.data
    upx_secs = [s.name for s in pe.sections
                if s.name.upper() in ("UPX0", "UPX1", "UPX2", "UPX3")]
    hdr = _parse_upx_header(data)
    name_hit = len(upx_secs) >= 1
    magic_hit = hdr is not None
    conf = 0.0
    inds: List[str] = []
    if name_hit:
        conf = 0.9
        inds.append("sections: %s" % ", ".join(upx_secs))
    if magic_hit:
        conf = max(conf, 0.95)
        inds.append("UPX! l_info @0x%X (method=%s format=%s)" % (
            hdr["offset"], hdr["method_name"], hdr["format_name"]))
    ver = hdr["version_str"] if hdr else _extract_version(
        data, rb"UPX[ ]?v?[0-9]+[.,][0-9]+[a-z]?")
    return PackerResult(
        packer="UPX", confidence=conf, indicators=inds, version=ver,
        unpackable=bool(name_hit or magic_hit),
        method="static" if (name_hit or magic_hit) else None,
        detail={"upx_sections": upx_secs, "upx_header": hdr},
    )


def _parse_upx_header(data: bytes) -> Optional[dict]:
    UPX_METHODS = {
        2: "NRV2B_LE32", 3: "NRV2B_8", 4: "NRV2B_LE16",
        5: "NRV2D_LE32", 6: "NRV2D_8", 7: "NRV2D_LE16",
        8: "NRV2E_LE32", 9: "NRV2E_8", 10: "NRV2E_LE16",
        11: "CL1B_LE32", 12: "CL1B_8", 13: "CL1B_LE16", 14: "LZMA",
    }
    UPX_FORMATS = {9: "win32/pe", 10: "linux/elf32", 0x0C: "win64/pe"}
    pos = 0
    best = None
    while True:
        i = data.find(b"UPX!", pos)
        if i < 0:
            break
        pos = i + 4
        if i + 32 > len(data):
            continue
        (version, fmt, method, level) = struct.unpack_from("<BBBB", data, i + 4)
        (u_adler, c_adler, u_len, c_len, u_file_size) = \
            struct.unpack_from("<IIIII", data, i + 8)
        if method not in UPX_METHODS:
            continue
        if c_len == 0 or c_len > len(data):
            continue
        if u_len == 0 or u_len > 0x40000000:
            continue
        if i + 32 + c_len > len(data) + 0x1000:
            continue
        cdata = data[i + 32:i + 32 + c_len]
        if len(cdata) == c_len and (zlib.adler32(cdata) & 0xFFFFFFFF) == c_adler:
            return {
                "offset": i, "version": version,
                "version_str": "UPX 3.%d" % (91 + (version - 13)) if version >= 13
                else "UPX v%dB" % version,
                "format": fmt, "format_name": UPX_FORMATS.get(fmt, "unknown(%d)" % fmt),
                "method": method, "method_name": UPX_METHODS[method],
                "level": level, "u_len": u_len, "c_len": c_len,
                "u_file_size": u_file_size,
                "u_adler": "0x%08X" % u_adler, "c_adler": "0x%08X" % c_adler,
                "u_adler_int": u_adler & 0xFFFFFFFF,
                "c_adler_int": c_adler & 0xFFFFFFFF,
            }
        if best is None:
            best = {"offset": i, "version": version, "format": fmt, "method": method,
                    "level": level, "u_len": u_len, "c_len": c_len,
                    "u_adler": "0x%08X" % u_adler, "c_adler": "0x%08X" % c_adler}
    return best


def detect_aspack(pe: PeImage) -> PackerResult:
    """ASPack: 节名 .aspack/.adata/.aspackr; 否则启发式序言计数 + dirt 评分."""
    data = pe.data
    names = [s.name.lower() for s in pe.sections]
    loader = None
    for s in pe.sections:
        if s.name.lower() in (".aspack", ".adata", ".aspackr"):
            loader = s
            break
    inds: List[str] = []
    conf = 0.0
    if loader:
        conf = 0.9
        inds.append("loader section: %s @0x%X" % (loader.name, loader.virtual_address))
    # 启发式: 入口点区段 55 8B EC 序言计数
    ep_sec = pe.section_containing_rva(pe.entry_rva)
    if ep_sec:
        start = ep_sec.raw_address
        end = min(len(data), ep_sec.raw_address + (ep_sec.raw_size or ep_sec.virtual_size))
        prologues = _prologue_count(data[start:end])
    else:
        prologues = _prologue_count(data[pe.rva_to_off(pe.entry_rva) or 0:])
    packed = prologues == 0
    if packed:
        inds.append("prologue count==0 in entry section -> packed heuristic")
        conf = max(conf, 0.6)
    # dirt 评分
    dirt = _aspack_dirt_score(pe)
    if dirt > 0:
        inds.append("ASPack dirt score: %d" % dirt)
        conf = max(conf, 0.7)
    ver = _extract_version(data, rb"ASPack[ ]?v?[0-9]+[.,][0-9]+[a-z]?")
    detected = bool(loader) or (packed and (dirt > 0 or loader is not None))
    return PackerResult(
        packer="ASPack", confidence=conf if detected else 0.0,
        indicators=inds, version=ver,
        unpackable=detected,
        method="static" if loader else ("run-and-dump" if detected else None),
        detail={"loader": loader.name if loader else None,
                "prologue_count": prologues, "dirt_score": dirt},
    )


def _prologue_count(seg: bytes) -> int:
    """统计 55 8B EC (push ebp; mov ebp, esp) 标准序言."""
    count = 0
    i = 0
    n = len(seg)
    while i < n:
        if i + 4 <= n:
            dw = struct.unpack_from("<I", seg, i)[0] & 0xFFFFFF
            if dw == 0xEC8B55:
                count += 1
                i += 3
                continue
        i += 1
    return count


def _aspack_dirt_score(pe: PeImage) -> int:
    score = 0
    for s in pe.sections:
        if s.is_writable and s.is_executable and 0 < s.raw_size <= 8:
            score += 1
        if s.virtual_size == 0x100000:
            score += 1
    return score


def detect_pecompact(pe: PeImage) -> PackerResult:
    """PECompact: 节名 CODE/.pec/PEC2; 水印 PECompact; 少节 + 高熵入口节."""
    data = pe.data
    wm = _find_watermark(data, (b"PECompact", b"PECompact2", b"PE Compact"))
    code_sec = next((s for s in pe.sections if s.name.upper() == "CODE"), None)
    ep_sec = pe.section_containing_rva(pe.entry_rva)
    high = [s.name for s in pe.sections
            if s.raw_size and _section_entropy(pe, s) > 7.2]
    ep_high = bool(ep_sec and ep_sec.raw_size and _section_entropy(pe, ep_sec) > 7.2)
    few = len(pe.sections) <= 3
    inds: List[str] = []
    conf = 0.0
    if wm:
        conf = 0.95
        inds.append("watermark: %s" % wm)
    if code_sec:
        conf = max(conf, 0.7)
        inds.append("CODE section present")
    if ep_high:
        conf = max(conf, 0.6)
        inds.append("entry section high entropy")
    if few and high:
        conf = max(conf, 0.5)
        inds.append("few sections (%d) + high-entropy: %s" % (len(pe.sections), ", ".join(high)))
    detected = bool(wm) or (few and (code_sec is not None or ep_high) and bool(high))
    return PackerResult(
        packer="PECompact", confidence=conf if detected else 0.0,
        indicators=inds,
        unpackable=detected,
        method="run-and-dump" if detected else None,
        detail={"watermark": wm, "entry_section": ep_sec.name if ep_sec else None,
                "high_entropy_sections": high, "code_section": code_sec.name if code_sec else None},
    )


def detect_asprotect(pe: PeImage) -> PackerResult:
    """ASProtect: 水印 ASProtect/ASPack/ASPR; 节 .aspr/.asprotect/.aspack/.adata;
    入口落在可写节."""
    data = pe.data
    wm = _find_watermark(data, (b"ASProtect", b"ASPack", b"ASPR"))
    targets = [s for s in pe.sections
               if s.name.lower() in (".aspack", ".adata", ".aspr", ".asprotect")]
    if not targets:
        targets = [s for s in pe.sections
                   if s.is_writable and s.is_executable
                   and _section_entropy(pe, s) > 7.2 and s.raw_size > 0]
    ep_sec = pe.section_containing_rva(pe.entry_rva)
    ep_writable = bool(ep_sec and ep_sec.is_writable)
    inds: List[str] = []
    conf = 0.0
    if wm:
        conf = 0.9
        inds.append("watermark: %s" % wm)
    if targets:
        conf = max(conf, 0.8)
        inds.append("ASProtect sections: %s" % ", ".join(s.name for s in targets))
    if ep_writable:
        conf = max(conf, 0.6)
        inds.append("entry in writable section")
    detected = bool(wm) or bool(targets) or ep_writable
    return PackerResult(
        packer="ASProtect", confidence=conf if detected else 0.0,
        indicators=inds,
        unpackable=detected,
        method="run-and-dump" if detected else None,
        detail={"watermark": wm, "entry_section": ep_sec.name if ep_sec else None,
                "entry_writable": ep_writable,
                "aspr_sections": [s.name for s in targets]},
    )


def detect_execryptor(pe: PeImage) -> PackerResult:
    """ExeCryptor: 节 .packed; 高熵; 标记 ExeCryptor/.packed/"Debugger Detected"."""
    data = pe.data
    wm = next((m.decode("latin1") for m in (b"ExeCryptor", b".packed", b"Debugger Detected")
               if m in data), None)
    pk = [s for s in pe.sections
          if s.name.lower() == ".packed" or (s.raw_size and _section_entropy(pe, s) > 7.5)]
    ep_sec = pe.section_containing_rva(pe.entry_rva)
    ep_high = bool(ep_sec and ep_sec.raw_size and _section_entropy(pe, ep_sec) > 7.2)
    inds: List[str] = []
    conf = 0.0
    if wm == ".packed" or pk:
        conf = 0.85
        inds.append("packed sections: %s" % [s.name for s in pk])
    if ep_high:
        conf = max(conf, 0.6)
        inds.append("entry section high entropy")
    if wm and wm != ".packed":
        inds.append("marker: %s" % wm)
    detected = bool(pk) or ep_high or (wm == ".packed")
    return PackerResult(
        packer="ExeCryptor", confidence=conf if detected else 0.0,
        indicators=inds,
        unpackable=detected,
        method="run-and-dump" if detected else None,
        detail={"marker": wm, "packed_sections": [s.name for s in pk],
                "entry_section": ep_sec.name if ep_sec else None},
    )


def detect_mpress(pe: PeImage) -> PackerResult:
    """Mpress(.NET): 压缩数据块位于 e_lfanew+348+16, c[4]=='M', c[6]=='Z' (LZMAT 头)."""
    data = pe.data
    inds: List[str] = []
    conf = 0.0
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0] if data[:2] == b"MZ" and len(data) > 60 else -1
    if e_lfanew >= 0 and data[e_lfanew:e_lfanew + 4] == b"PE\0\0":
        off = e_lfanew + 348 + 16
        if off < len(data) and off >= 768:
            c = data[off:off + 8]
            if len(c) == 8 and c[4] == 77 and c[6] == 90:  # 'M', 'Z'
                conf = 0.9
                inds.append("Mpress LZMAT block @0x%X (c[4]='M', c[6]='Z')" % off)
    is_dotnet = pe.is_dotnet
    if is_dotnet:
        inds.append(".NET assembly (CLR v%d.%d)" % (pe.clr_major, pe.clr_minor))
        conf = max(conf, 0.5)
    detected = conf >= 0.9
    return PackerResult(
        packer="Mpress(.NET)", confidence=conf if detected else 0.0,
        indicators=inds,
        unpackable=detected,
        method="static" if detected else None,
        detail={"dotnet": is_dotnet},
    )


def detect_enigma_vb(pe: PeImage) -> PackerResult:
    """Enigma Virtual Box: 节 .enigma1/.enigma2 + "EVB%" 签名."""
    data = pe.data
    sec1 = pe.section_containing_rva(0)  # placeholder
    s1 = next((s for s in pe.sections if s.name == ".enigma1"), None)
    s2 = next((s for s in pe.sections if s.name == ".enigma2"), None)
    inds: List[str] = []
    conf = 0.0
    if s1 and s2:
        conf = 0.6
        inds.append("sections .enigma1/.enigma2 present")
        expected = s2.raw_address + s2.virtual_size
        if expected == len(data):
            conf = 0.85
            inds.append(".enigma2 end == file size")
        # EVB 签名
        base = s1.raw_address
        found = False
        if base + 8 < len(data):
            is_new = data[base + 8] != 0
            if not is_new:
                if struct.unpack_from("<I", data, base + 0x9C)[0] == 0x00424525:
                    found = True
            else:
                for sh in (0, 8, 0x14):
                    if struct.unpack_from("<I", data, base + 0xB4 + sh)[0] == 0x00424525:
                        found = True
                        break
        if found:
            conf = 0.95
            inds.append('"EVB%" signature found')
    detected = conf >= 0.85
    return PackerResult(
        packer="EnigmaVB", confidence=conf if detected else 0.0,
        indicators=inds,
        unpackable=detected,
        method="static" if detected else None,
        detail={"enigma1": s1.name if s1 else None, "enigma2": s2.name if s2 else None},
    )


def detect_molebox(pe: PeImage) -> PackerResult:
    """Molebox: 入口点引导特征码 + 控制块 (LZSS + adler32) + overlay 文件表."""
    data = pe.data
    ep_sigs = [
        (bytes.fromhex("60E84F000000"), 1),
        (bytes.fromhex("E9D0300000E9CB300000E84AFFFFFF"), 1),
        (bytes.fromhex("E9D0330000E9CB330000E84AFFFFFF"), 2),
        (bytes.fromhex("E980320000E97B320000E84AFFFFFF"), 5),
        (bytes.fromhex("E9004A0000E9FB490000E84AFFFFFF"), 3),
        (bytes.fromhex("E9AC480000E9A7480000E84AFFFFFF"), 3),
        (bytes.fromhex("E9EC510000E9E7510000E84AFFFFFF"), 4),
        (bytes.fromhex("E90C510000E907510000E84AFFFFFF"), 4),
        (bytes.fromhex("E954580000E94F580000E84AFFFFFF"), 4),
        (bytes.fromhex("E80000000060E84F000000"), 7),
    ]
    inds: List[str] = []
    conf = 0.0
    code = 0
    if pe.entry_off is not None:
        region = data[pe.entry_off:pe.entry_off + 0x400]
        for pat, c in ep_sigs:
            if pat in region:
                code = c
                break
    if code:
        conf = 0.7
        inds.append("Molebox EP boot signature (code %d)" % code)
    # 控制块位于入口节 rawptr + 0x5A(ver1) / +0x5F
    cb_ok = False
    ep_sec = pe.section_containing_rva(pe.entry_rva)
    if ep_sec is not None:
        delta = 0x5A if code == 1 else 0x5F
        off = ep_sec.raw_address + delta
        if off + 12 <= len(data):
            raw_size, comp_size, expected = struct.unpack_from("<III", data, off)
            start = off + 12
            if start + comp_size <= len(data):
                # 快速尝试 LZSS 解压 + adler32 校验
                try:
                    dec = _molebox_lzss_decompress(data[start:start + comp_size], raw_size)
                    if len(dec) == raw_size and _adler32(dec) == expected:
                        cb_ok = True
                        conf = 0.95
                        inds.append("control block decompresses OK, adler32 matches")
                except Exception:
                    pass
    detected = bool(code) or cb_ok
    return PackerResult(
        packer="Molebox", confidence=conf if detected else 0.0,
        indicators=inds,
        unpackable=detected,
        method="static" if detected else None,
        detail={"ep_code": code, "control_block_ok": cb_ok},
    )


def _molebox_lzss_decompress(src: bytes, out_len: int) -> bytes:
    LZSS_N = 4096
    LZSS_F = 18
    out = bytearray()
    ring = bytearray(b" " * LZSS_N)
    r = LZSS_N - LZSS_F
    flags = 0
    si = 0
    n = len(src)
    while len(out) < out_len:
        if flags == 0:
            if si >= n:
                break
            flags = src[si] | 0xFF00
            si += 1
        if flags & 1:
            if si >= n:
                break
            c = src[si]
            si += 1
            out.append(c)
            ring[r] = c
            r = (r + 1) & (LZSS_N - 1)
        else:
            if si + 1 >= n:
                break
            b1 = src[si]
            b2 = src[si + 1]
            si += 2
            pos = b1 | ((b2 & 0xF0) << 4)
            length = (b2 & 0x0F) + 2
            for _ in range(length + 1):
                c = ring[(pos + 0) & (LZSS_N - 1)]
                out.append(c)
                ring[r] = c
                r = (r + 1) & (LZSS_N - 1)
                pos = (pos + 1) & (LZSS_N - 1)
                if len(out) >= out_len:
                    break
        flags >>= 1
    return bytes(out[:out_len])


def _adler32(data: bytes) -> int:
    a = 1
    b = 0
    for byte in data:
        a = (a + byte) % 0xFFF1
        b = (b + a) % 0xFFF1
    return (b << 16) | a


def detect_obsidium(pe: PeImage) -> PackerResult:
    """Obsidium/VMProtect: 节 .vmp0/.vmp1/.vmp2/.obsidium/.winndy; 版本字符串."""
    data = pe.data
    vmp = [s.name for s in pe.sections
           if s.name.lower() in (".vmp0", ".vmp1", ".vmp2", ".obsidium", ".winndy")]
    versions = ["Obsidium_1_0_0_69", "Obsidium_1_1_1_4", "Obsidium_1_2_5_0",
                "Obsidium_1_2_5_8", "Obsidium_1_3_0_0", "Obsidium_1_3_0_13"]
    ver = None
    for v in versions:
        if v.encode() in data:
            ver = v
            break
    inds: List[str] = []
    conf = 0.0
    if vmp:
        conf = 0.8
        inds.append("VMP sections: %s" % ", ".join(vmp))
    if ver:
        conf = max(conf, 0.9)
        inds.append("version string: %s" % ver)
    detected = bool(vmp) or bool(ver)
    return PackerResult(
        packer="Obsidium/VMProtect", confidence=conf if detected else 0.0,
        indicators=inds, version=ver,
        unpackable=detected,
        method="run-and-dump" if detected else None,
        detail={"vmp_sections": vmp, "supported_versions": versions},
    )


def detect_rlpack(pe: PeImage) -> PackerResult:
    """RLPack: 标记 RLPACK1.20/1.21/RLPACK1.2/RLPACK."""
    data = pe.data
    markers = (b"RLPACK1.20", b"RLPACK1.21", b"RLPACK1.2", b"RLPACK")
    ver = None
    for m in markers:
        if m in data:
            ver = m.decode("latin1", "replace")
            break
    ep_sec = pe.section_containing_rva(pe.entry_rva)
    ep_high = bool(ep_sec and ep_sec.raw_size and _section_entropy(pe, ep_sec) > 7.2)
    inds: List[str] = []
    conf = 0.0
    if ver:
        conf = 0.9
        inds.append("marker: %s" % ver)
    if ep_high and len(pe.sections) <= 3:
        conf = max(conf, 0.6)
        inds.append("entry high entropy, few sections")
    detected = bool(ver) or (ep_high and len(pe.sections) <= 3)
    return PackerResult(
        packer="RLPack", confidence=conf if detected else 0.0,
        indicators=inds, version=ver,
        unpackable=detected,
        method="run-and-dump" if detected else None,
        detail={"version": ver, "entry_section": ep_sec.name if ep_sec else None,
                "ep_high_entropy": ep_high},
    )


def detect_themida(pe: PeImage) -> PackerResult:
    """Themida/WinLicense: 节 .themida/.winlicense/.okdodo/.adata/...; 水印 Themida/WinLicense/OKDODO."""
    data = pe.data
    themida_secs = (".themida", ".winlicense", ".okdodo", ".adata", ".themida1",
                    ".winlic1", ".tmd")
    tsec = [s.name for s in pe.sections if s.name.lower() in themida_secs]
    wm = next((m.decode("latin1") for m in (b"Themida", b"WinLicense", b"OKDODO", b".okdodo")
               if m in data), None)
    ep_sec = pe.section_containing_rva(pe.entry_rva)
    ep_high = bool(ep_sec and ep_sec.raw_size and _section_entropy(pe, ep_sec) > 7.2)
    inds: List[str] = []
    conf = 0.0
    if wm:
        conf = 0.9
        inds.append("marker: %s" % wm)
    if tsec:
        conf = max(conf, 0.85)
        inds.append("Themida sections: %s" % ", ".join(tsec))
    if ep_high:
        conf = max(conf, 0.6)
        inds.append("entry section high entropy")
    detected = bool(wm) or bool(tsec) or ep_high
    return PackerResult(
        packer="Themida/WinLicense", confidence=conf if detected else 0.0,
        indicators=inds,
        unpackable=detected,
        method="run-and-dump" if detected else None,
        detail={"marker": wm, "themida_sections": tsec,
                "entry_section": ep_sec.name if ep_sec else None,
                "num_sections": pe.num_sections},
    )


def detect_dotnet(pe: PeImage) -> PackerResult:
    """.NET: CLR 目录存在."""
    if not pe.is_dotnet:
        return PackerResult(packer=".NET", confidence=0.0, indicators=[],
                            unpackable=False, method=None)
    inds = [".NET assembly (CLR v%d.%d)" % (pe.clr_major, pe.clr_minor),
            "CLR directory RVA 0x%X" % pe.clr_rva]
    return PackerResult(
        packer=".NET", confidence=0.85, indicators=inds,
        version="CLR v%d.%d" % (pe.clr_major, pe.clr_minor),
        unpackable=True, method="static",
        detail={"clr_rva": hex(pe.clr_rva), "clr_size": hex(pe.clr_size),
                "major": pe.clr_major, "minor": pe.clr_minor},
    )


# --------------------------------------------------------------------------- #
# 综合扫描
# --------------------------------------------------------------------------- #
DETECTORS = [
    detect_upx,
    detect_aspack,
    detect_pecompact,
    detect_asprotect,
    detect_execryptor,
    detect_mpress,
    detect_enigma_vb,
    detect_molebox,
    detect_obsidium,
    detect_rlpack,
    detect_themida,
    detect_dotnet,
]


def scan(pe: PeImage, report_all: bool = False) -> dict:
    """对已解析的 PE 运行全部检测器, 返回按置信度排序的结果."""
    results = [d(pe) for d in DETECTORS]
    hits = [r for r in results if r.confidence > 0]
    hits.sort(key=lambda r: r.confidence, reverse=True)
    best = hits[0] if hits else PackerResult(
        packer="unknown", confidence=0.0,
        indicators=["no packer/protector signature matched"],
        unpackable=False, method=None)
    out = {
        "file": pe.path,
        "is_pe": pe.is_pe,
        "bits": 64 if pe.is64 else 32,
        "entry": hex(pe.entry_rva),
        "image_base": hex(pe.image_base),
        "sections": [s.name for s in pe.sections],
        "best": {
            "packer": best.packer,
            "confidence": best.confidence,
            "indicators": best.indicators,
            "version": best.version,
            "unpackable": best.unpackable,
            "method": best.method,
        },
    }
    if report_all or hits:
        out["all"] = [
            {
                "packer": r.packer, "confidence": r.confidence,
                "indicators": r.indicators, "version": r.version,
                "unpackable": r.unpackable, "method": r.method,
            } for r in hits
        ]
    return out
