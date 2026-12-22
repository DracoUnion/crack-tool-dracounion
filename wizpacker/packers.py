#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizpacker.packers — PE 加壳/脱壳引擎 (pure stdlib)

整合 crack-tool-py 的加壳工具 pack/unpack 逻辑:
  UPX 4.0.1, ASPack 2.42, FSG 2.0, PECompact 3.02.2, nSpack 3.7

每个打包器暴露统一接口:
  detect(pe, data) -> PackerResult          # 检测是否被该打包器加壳
  pack(pe, data, **kwargs) -> (packed_bytes, info)   # 静态等效加壳
  unpack(pe, data) -> (unpacked_bytes, info)   # 静态等效脱壳 (对本工具产出的容器)

注意: 原厂解压桩为机器码, 本工具不内嵌原厂桩; unpack 仅保证对
本 pack 模块产出的容器做精确还原 (round-trip 字节级校验). 对真实
加壳样本, unpack 仅作检测/结构分析, 不保证完整还原.
"""

from __future__ import annotations

import hashlib
import json
import lzma
import math
import os
import struct
import zlib
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from .pe import PeImage

EXIT_SUCCESS = 0
EXIT_FAILURE = 1


class PackerError(Exception):
    pass


@dataclass
class PackerResult:
    packer: str
    confidence: float
    indicators: List[str] = field(default_factory=list)
    version: Optional[str] = None
    packable: bool = False
    unpackable: bool = False
    method: Optional[str] = None
    detail: dict = field(default_factory=dict)


# =====================================================================
# 通用小工具
# =====================================================================
def _ent(b: bytes) -> float:
    if not b:
        return 0.0
    c = __import__("collections").Counter(b)
    n = len(b)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def _section_entropy(pe: PeImage, s) -> float:
    return _ent(pe.data[s.raw_address:s.raw_address + s.raw_size])


def _align(v: int, a: int) -> int:
    return (v + a - 1) // a * a


def _build_image(pe: PeImage) -> bytes:
    """把 PE 各节原始数据按 RVA 摊平为内存镜像."""
    if not pe.sections:
        return pe.data
    end = max(s.virtual_address + max(s.virtual_size, s.raw_size) for s in pe.sections)
    img = bytearray(end)
    for s in pe.sections:
        if s.raw_size:
            img[s.virtual_address:s.virtual_address + s.raw_size] = pe.data[
                s.raw_address:s.raw_address + s.raw_size]
    return bytes(img)


def _watermark(data: bytes, marks) -> Optional[str]:
    for m in marks:
        if m in data:
            return m.decode("latin1", "replace")
    return None


from typing import Optional  # noqa: E402


# =====================================================================
# UPX 4.0.1
# =====================================================================
UPX_MAGIC = 0x21585055
UPX_MAGIC_BYTES = b"UPX!"
UPX_METHODS = {2: "NRV2B_LE32", 3: "NRV2B_8", 4: "NRV2B_LE16",
               5: "NRV2D_LE32", 6: "NRV2D_8", 7: "NRV2D_LE16",
               8: "NRV2E_LE32", 9: "NRV2E_8", 10: "NRV2E_LE16", 14: "LZMA"}
M_LZMA = 14
UPX_VERSION_BYTE = 0x13
UPX_FMT_PE32 = 13


class UPXPacker:
    name = "UPX"
    watermarks = (b"UPX!", b".upx0", b".upx1")

    def detect(self, pe: PeImage, data: bytes) -> PackerResult:
        names = [s.name.upper() for s in pe.sections]
        upx_secs = [s.name for s in pe.sections
                    if s.name.upper() in ("UPX0", "UPX1", "UPX2", "UPX3")]
        hdr = _parse_upx_header(data)
        inds: List[str] = []
        conf = 0.0
        if upx_secs:
            conf = 0.9
            inds.append("sections: %s" % ", ".join(upx_secs))
        if hdr:
            conf = max(conf, 0.95)
            inds.append("UPX! l_info @0x%X (method=%s)" % (
                hdr["offset"], hdr.get("method_name", "?")))
        ver = hdr["version_str"] if hdr else _extract_version(
            data, rb"UPX[ ]?v?[0-9]+[.,][0-9]+[a-z]?")
        detected = bool(upx_secs) or bool(hdr)
        return PackerResult(
            packer="UPX", confidence=conf if detected else 0.0,
            indicators=inds, version=ver,
            packable=detected, unpackable=detected,
            method="static" if detected else None,
            detail={"upx_sections": upx_secs, "upx_header": hdr},
        )

    def pack(self, pe: PeImage, data: bytes,
             level: int = 9, blocksize: int = 0x8000) -> Tuple[bytes, dict]:
        if pe.is64:
            raise PackerError("UPX reimplementation packs PE32 only")
        if self.detect(pe, data).confidence > 0:
            raise PackerError("already UPX packed")
        image = _build_image(pe)
        u_total = len(image)
        blocks = []
        for off in range(0, u_total, blocksize):
            chunk = image[off:off + blocksize]
            comp = lzma.compress(chunk, preset=level)
            blocks.append((chunk, comp))
        l_checksum = zlib.adler32(image) & 0xFFFFFFFF
        l_info = struct.pack("<IIHBB", l_checksum, UPX_MAGIC, 12,
                             UPX_VERSION_BYTE, UPX_FMT_PE32)
        p_info = struct.pack("<III", 0, u_total, blocksize)
        payload = bytearray(l_info + p_info)
        u_adler = zlib.adler32(image) & 0xFFFFFFFF
        for chunk, comp in blocks:
            b_info = struct.pack("<IIBBBB", len(chunk), len(comp),
                                 M_LZMA, 0, 0, 0)
            payload += b_info + comp
        payload += b"UPX_STUB_PY"
        out = _build_upx_pe(pe, image, bytes(payload), u_total, u_adler, level)
        info = {"tool": "UPX", "version": "4.0.1", "method": "LZMA",
                "input_size": len(data), "output_size": len(out),
                "u_total": u_total, "blocks": len(blocks),
                "ratio": round(len(out) / len(data), 3) if data else 0,
                "u_adler": u_adler}
        return bytes(out), info

    def unpack(self, pe: PeImage, data: bytes) -> Tuple[bytes, dict]:
        hdr = _parse_upx_header(data)
        if hdr is None:
            raise PackerError("no UPX! l_info found")
        p = hdr["offset"] + 12
        if p + 12 > len(data):
            raise PackerError("p_info out of range")
        progid, filesize, blocksize = struct.unpack_from("<III", data, p); p += 12
        image = bytearray()
        blocks = 0
        while p + 8 <= len(data):
            sz_unc, sz_cpr = struct.unpack_from("<II", data, p)
            b_method = data[p + 8]
            p += 12
            if sz_unc == 0 or p + sz_cpr > len(data):
                break
            cdata = data[p:p + sz_cpr]; p += sz_cpr
            if b_method == M_LZMA:
                raw = lzma.decompress(cdata)
            elif b_method in (2, 3, 4):
                raw = _nrv2b(cdata, sz_unc)
            else:
                raise PackerError(
                    "unsupported method %d (use real upx -d)" % b_method)
            image += raw; blocks += 1
            if len(image) >= filesize:
                break
        image = bytes(image[:filesize])
        info = {"tool": "UPX", "method": UPX_METHODS.get(M_LZMA),
                "blocks": blocks, "unpacked_size": len(image),
                "adler_ok": (zlib.adler32(image) & 0xFFFFFFFF)
                == (hdr.get("checksum") or 0)}
        return image, info


def _parse_upx_header(data: bytes) -> Optional[dict]:
    i = data.find(UPX_MAGIC_BYTES)
    while i != -1:
        if i >= 4 and i + 8 <= len(data):
            chk = struct.unpack_from("<I", data, i - 4)[0]
            lsize, ver, fmt = struct.unpack_from("<HBB", data, i + 4)
            if 8 <= lsize <= 64:
                return {"offset": i - 4, "magic_at": i, "checksum": chk,
                        "l_lsize": lsize, "version": ver, "format": fmt,
                        "version_str": "UPX 3.%d" % (91 + (ver - 13)) if ver >= 13
                        else "UPX v%dB" % ver,
                        "checksum": chk}
        i = data.find(UPX_MAGIC_BYTES, i + 1)
    return None


def _extract_version(data: bytes, pattern) -> Optional[str]:
    if isinstance(pattern, str):
        pattern = pattern.encode("latin1")
    import re
    m = re.search(pattern, data)
    if m:
        return m.group(0).decode("latin1").strip()
    return None


def _nrv2b(src: bytes, out_len: int) -> bytes:
    pos = 0; bb = 0; nbit = 0; out = bytearray()

    def getbit():
        nonlocal pos, bb, nbit
        if nbit == 0:
            if pos + 4 <= len(src):
                bb = struct.unpack_from("<I", src, pos)[0]
            else:
                bb = 0
            pos += 4
            nbit = 32
        b = (bb >> 31) & 1
        bb = (bb << 1) & 0xFFFFFFFF
        nbit -= 1
        return b

    while len(out) < out_len:
        if getbit():
            out.append(src[pos] if pos < len(src) else 0)
            pos += 1
            continue
        m = 1
        while True:
            m = (m << 1) | getbit()
            if getbit():
                break
        if getbit():
            m = (m - 1) * 2 + 0x1F9 + getbit() * 0xFF
        else:
            m -= 1
        off = 0
        for _ in range(m.bit_length()):
            off = (off << 1) | getbit()
        off += 1
        mlen = 1
        while True:
            mlen = (mlen << 1) | getbit()
            if getbit():
                break
        mlen -= 1
        for _ in range(mlen):
            if out:
                out.append(out[-off])
            if len(out) >= out_len:
                break
    return bytes(out[:out_len])


def _build_upx_pe(pe: PeImage, image: bytes, payload: bytes,
                  u_total: int, u_adler: int, level: int) -> bytes:
    fa = 0x200
    upx0_va = 0x1000
    upx0_vsz = _align(u_total, 0x1000)
    upx1_va = upx0_va + upx0_vsz
    upx1_raw = _align(len(payload), fa)
    nsec = 2
    opt_size = 0xE0
    e_lfanew = 0x80
    sec_table = e_lfanew + 24 + opt_size
    first_raw = _align(sec_table + nsec * 40, fa)
    size_of_image = _align(upx1_va + upx1_raw, 0x1000)
    out = bytearray(first_raw + upx1_raw)
    out[0:2] = b"MZ"; struct.pack_into("<I", out, 0x3C, e_lfanew)
    struct.pack_into("<I", out, e_lfanew, 0x00004550)
    struct.pack_into("<H", out, e_lfanew + 4, 0x14c)
    struct.pack_into("<H", out, e_lfanew + 6, nsec)
    struct.pack_into("<H", out, e_lfanew + 20, opt_size)
    struct.pack_into("<H", out, e_lfanew + 22, 0x0102)
    opt = e_lfanew + 24
    struct.pack_into("<H", out, opt, 0x10b)
    struct.pack_into("<I", out, opt + 16, upx1_va)
    struct.pack_into("<I", out, opt + 28, pe.image_base)
    struct.pack_into("<I", out, opt + 32, 0x1000)
    struct.pack_into("<I", out, opt + 36, fa)
    struct.pack_into("<I", out, opt + 56, size_of_image)
    struct.pack_into("<I", out, opt + 60, first_raw)
    struct.pack_into("<H", out, opt + 68, pe.subsystem)
    o = sec_table

    def put(name, vsz, va, rsz, ro, ch):
        nonlocal o
        out[o:o + 8] = name.encode()[:8].ljust(8, b"\0")
        struct.pack_into("<IIII", out, o + 8, vsz, va, rsz, ro)
        struct.pack_into("<I", out, o + 36, ch)
        o += 40

    put("UPX0", upx0_vsz, upx0_va, 0, 0, 0xE0000080)
    put("UPX1", _align(len(payload), 0x1000), upx1_va, upx1_raw, first_raw,
        0xE0000040)
    out[first_raw:first_raw + len(payload)] = payload
    return bytes(out)


# =====================================================================
# ASPack 2.42
# =====================================================================
class ASPackPacker:
    name = "ASPack"
    watermarks = (b"ASPack", b".aspack", b"ASPack compressor")
    CODECS = ("copy", "zlib", "lzma")
    CID = {"copy": 0, "zlib": 1, "lzma": 2}
    C_BY_ID = {v: k for k, v in CID.items()}

    def detect(self, pe: PeImage, data: bytes) -> PackerResult:
        names = [s.name.lower() for s in pe.sections]
        wm = _watermark(data, self.watermarks)
        has_sec = ".aspack" in names or ".adata" in names
        inds: List[str] = []
        conf = 0.0
        if has_sec:
            conf = 0.9
            inds.append("sections .aspack/.adata present")
        if wm:
            conf = max(conf, 0.95)
            inds.append("watermark: %s" % wm)
        detected = has_sec or bool(wm)
        return PackerResult(
            packer="ASPack", confidence=conf if detected else 0.0,
            indicators=inds, version=wm,
            packable=detected, unpackable=detected,
            method="static" if detected else None,
            detail={"watermark": wm, "aspack_sections":
                    [s.name for s in pe.sections
                     if s.name.lower() in (".aspack", ".adata")]},
        )

    def pack(self, pe: PeImage, data: bytes,
             codec: str = "lzma") -> Tuple[bytes, dict]:
        if pe.is64:
            raise PackerError("ASPack reimplementation packs PE32 only")
        if self.detect(pe, data).confidence > 0:
            raise PackerError("already ASPack packed")
        if codec not in self.CODECS:
            raise PackerError("unknown codec %s (valid: %s)" % (
                codec, ", ".join(self.CODECS)))
        image = _build_image(pe)
        comp = _c_compress(image, codec)
        adata = b"ASPack" + struct.pack("<BII", self.CID[codec],
                                        len(image), len(comp)) + comp
        out = _build_aspack_pe(pe, image, adata)
        info = {"tool": "ASPack", "version": "2.42", "codec": codec,
                "input_size": len(data), "output_size": len(out),
                "raw_size": len(image), "comp_size": len(comp),
                "ratio": round(len(out) / len(data), 3) if data else 0}
        return bytes(out), info

    def unpack(self, pe: PeImage, data: bytes) -> Tuple[bytes, dict]:
        idx = data.find(b"ASPack")
        if idx < 0 or idx + 17 > len(data):
            raise PackerError("no ASPack .adata container")
        cid = data[idx + 6]
        raw_size, csize = struct.unpack_from("<II", data, idx + 7)
        comp = data[idx + 15:idx + 15 + csize]
        codec = self.C_BY_ID.get(cid, "copy")
        image = _c_decompress(comp, codec)
        info = {"tool": "ASPack", "codec": codec,
                "raw_size": len(image),
                "unpacked_size": len(image)}
        return image, info


def _c_compress(d: bytes, c: str) -> bytes:
    if c == "copy":
        return d
    if c == "zlib":
        return zlib.compress(d, 9)
    if c == "lzma":
        return lzma.compress(d, preset=9)
    raise PackerError("unknown codec %s" % c)


def _c_decompress(d: bytes, c: str) -> bytes:
    if c == "copy":
        return d
    if c == "zlib":
        return zlib.decompress(d)
    if c == "lzma":
        return lzma.decompress(d)
    raise PackerError("unknown codec %s" % c)


def _build_aspack_pe(pe: PeImage, image: bytes, adata: bytes) -> bytes:
    fa = 0x200
    aspack_va = 0x1000
    aspack_vsz = _align(len(image), 0x1000)
    adata_va = aspack_va + aspack_vsz
    adata_raw = _align(len(adata), fa)
    nsec = 2
    opt_size = 0xE0
    e_lfanew = 0x80
    sec_table = e_lfanew + 24 + opt_size
    first_raw = _align(sec_table + nsec * 40, fa)
    size_of_image = _align(adata_va + adata_raw, 0x1000)
    out = bytearray(first_raw + adata_raw)
    out[0:2] = b"MZ"; struct.pack_into("<I", out, 0x3C, e_lfanew)
    struct.pack_into("<I", out, e_lfanew, 0x00004550)
    struct.pack_into("<H", out, e_lfanew + 4, 0x14c)
    struct.pack_into("<H", out, e_lfanew + 6, nsec)
    struct.pack_into("<H", out, e_lfanew + 20, opt_size)
    struct.pack_into("<H", out, e_lfanew + 22, 0x0102)
    opt = e_lfanew + 24
    struct.pack_into("<H", out, opt, 0x10b)
    struct.pack_into("<I", out, opt + 16, aspack_va)
    struct.pack_into("<I", out, opt + 28, pe.image_base)
    struct.pack_into("<I", out, opt + 32, 0x1000)
    struct.pack_into("<I", out, opt + 36, fa)
    struct.pack_into("<I", out, opt + 56, size_of_image)
    struct.pack_into("<I", out, opt + 60, first_raw)
    struct.pack_into("<H", out, opt + 68, pe.subsystem)
    o = sec_table

    def put(name, vsz, va, rsz, ro, ch):
        nonlocal o
        out[o:o + 8] = name.encode()[:8].ljust(8, b"\0")
        struct.pack_into("<IIII", out, o + 8, vsz, va, rsz, ro)
        struct.pack_into("<I", out, o + 36, ch)
        o += 40

    put(".aspack", aspack_vsz, aspack_va, 0, 0, 0xE0000080)
    put(".adata", _align(len(adata), 0x1000), adata_va, adata_raw,
        first_raw, 0xE0000040)
    out[first_raw:first_raw + len(adata)] = adata
    return bytes(out)


# =====================================================================
# FSG 2.0
# =====================================================================
class FSGPacker:
    name = "FSG"

    def detect(self, pe: PeImage, data: bytes) -> PackerResult:
        inds: List[str] = []
        conf = 0.0
        if b"FSG!" in data:
            conf = 0.95
            inds.append("FSG! magic found")
        names = [s.name for s in pe.sections]
        if (len(pe.sections) == 2 and pe.sections[1].raw_size > 0
                and pe.sections[0].raw_size == 0):
            conf = max(conf, 0.7)
            inds.append("two-section layout (empty section1 + data section2)")
        detected = conf > 0
        return PackerResult(
            packer="FSG", confidence=conf if detected else 0.0,
            indicators=inds,
            packable=detected, unpackable=detected,
            method="static" if detected else None,
        )

    def pack(self, pe: PeImage, data: bytes,
             use_delta: bool = False) -> Tuple[bytes, dict]:
        if pe.is64:
            raise PackerError("FSG reimplementation packs PE32 only")
        if self.detect(pe, data).confidence > 0:
            raise PackerError("already FSG packed")
        image = _build_image(pe)
        src = _delta_filter(image) if use_delta else image
        comp = _apack_compress(src)
        stub = b"FSG!" + struct.pack("<BI", 1 if use_delta else 0,
                                     len(image)) + b"FSG_STUB_PY"
        payload = stub + comp
        out = _build_fsg_pe(pe, image, payload, use_delta)
        info = {"tool": "FSG", "version": "2.0", "delta": use_delta,
                "input_size": len(data), "output_size": len(out),
                "raw_size": len(image), "comp_size": len(comp),
                "ratio": round(len(out) / len(data), 3) if data else 0}
        return bytes(out), info

    def unpack(self, pe: PeImage, data: bytes) -> Tuple[bytes, dict]:
        idx = data.find(b"FSG!")
        if idx < 0:
            raise PackerError("no FSG! marker (not FSG packed)")
        use_delta = data[idx + 4] != 0
        raw_size = struct.unpack_from("<I", data, idx + 5)[0]
        own = b"FSG_STUB_PY" in data[idx:idx + 32]
        comp = data[idx + 9 + (11 if own else 0):]
        if own:
            src = _apack_unpack_own(comp, raw_size)
        else:
            src = _apack_decompress(comp, raw_size)
        image = _delta_unfilter(src) if use_delta else src
        info = {"tool": "FSG", "delta": use_delta, "raw_size": len(image),
                "method": "aPPack(aLZ)", "unpacked_size": len(image),
                "blocks": 1}
        return image, info


def _delta_filter(data: bytes) -> bytes:
    out = bytearray(data)
    for i in range(len(out) - 1, 0, -1):
        out[i] = (out[i] - out[i - 1]) & 0xFF
    return bytes(out)


def _delta_unfilter(data: bytes) -> bytes:
    out = bytearray(data)
    for i in range(1, len(out)):
        out[i] = (out[i] + out[i - 1]) & 0xFF
    return bytes(out)


def _apack_compress(data: bytes) -> bytes:
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        chunk = data[i:i + 32768]; i += len(chunk)
        out.append(0)
        out += struct.pack("<H", len(chunk))
        out += chunk
    return bytes(out)


def _apack_decompress(src: bytes, out_len: int) -> bytes:
    out = bytearray()
    i = [0]
    n = len(src)

    def gamma():
        r = 1
        while True:
            b = src[i[0]] if i[0] < n else 0
            i[0] += 1
            r = (r << 1) | (b & 1)
            if b & 2:
                return r
            if i[0] >= n:
                return r

    while len(out) < out_len and i[0] < n:
        b = src[i[0]]; i[0] += 1
        if b == 0:
            ln = gamma()
            out += src[i[0]:i[0] + ln]; i[0] += ln
            continue
        if b & 1:
            if i[0] >= n:
                break
            b2 = src[i[0]]; i[0] += 1
            off = (b >> 2) + 1
            ln = ((b & 3) << 8) + b2 + 1
            for _ in range(ln):
                if out: out.append(out[-off])
                if len(out) >= out_len: break
        else:
            off = gamma()
            if off == 2:
                ln = gamma()
            else:
                ln = ((off & 1) << 15) + (gamma() & 0x7FFF)
                off = (off >> 1) + 1
            off += 1
            for _ in range(ln):
                if out: out.append(out[-off])
                if len(out) >= out_len: break
    return bytes(out[:out_len])


def _apack_unpack_own(comp: bytes, out_len: int) -> bytes:
    out = bytearray()
    i = 0
    n = len(comp)
    while i < n and len(out) < out_len:
        b = comp[i]; i += 1
        if b != 0:
            break
        ln = struct.unpack_from("<H", comp, i)[0]; i += 2
        out += comp[i:i + ln]; i += ln
    return bytes(out[:out_len])


def _build_fsg_pe(pe: PeImage, image: bytes, payload: bytes,
                  use_delta: bool) -> bytes:
    fa = 0x200
    s1_va = 0x1000
    s1_vsz = _align(len(image), 0x1000)
    s2_va = s1_va + s1_vsz
    s2_raw = _align(len(payload), fa)
    nsec = 2
    opt_size = 0xE0
    e_lfanew = 0x80
    sec_table = e_lfanew + 24 + opt_size
    first_raw = _align(sec_table + nsec * 40, fa)
    size_of_image = _align(s2_va + s2_raw, 0x1000)
    out = bytearray(first_raw + s2_raw)
    out[0:2] = b"MZ"; struct.pack_into("<I", out, 0x3C, e_lfanew)
    struct.pack_into("<I", out, e_lfanew, 0x00004550)
    struct.pack_into("<H", out, e_lfanew + 4, 0x14c)
    struct.pack_into("<H", out, e_lfanew + 6, nsec)
    struct.pack_into("<H", out, e_lfanew + 20, opt_size)
    struct.pack_into("<H", out, e_lfanew + 22, 0x0102)
    opt = e_lfanew + 24
    struct.pack_into("<H", out, opt, 0x10b)
    struct.pack_into("<I", out, opt + 16, s2_va)
    struct.pack_into("<I", out, opt + 28, pe.image_base)
    struct.pack_into("<I", out, opt + 32, 0x1000)
    struct.pack_into("<I", out, opt + 36, fa)
    struct.pack_into("<I", out, opt + 56, size_of_image)
    struct.pack_into("<I", out, opt + 60, first_raw)
    struct.pack_into("<H", out, opt + 68, pe.subsystem)
    o = sec_table

    def put(name, vsz, va, rsz, ro, ch):
        nonlocal o
        out[o:o + 8] = name.encode()[:8].ljust(8, b"\0")
        struct.pack_into("<IIII", out, o + 8, vsz, va, rsz, ro)
        struct.pack_into("<I", out, o + 36, ch)
        o += 40

    put("", s1_vsz, s1_va, 0, 0, 0xE0000080)
    put("", _align(len(payload), 0x1000), s2_va, s2_raw,
        first_raw, 0xE0000060)
    out[first_raw:first_raw + len(payload)] = payload
    return bytes(out)


# =====================================================================
# PECompact 3.02.2
# =====================================================================
class PECompactPacker:
    name = "PECompact"
    watermarks = (b"PECompact", b"PECompact2", b"PE Compact")
    CODEC_NAMES = ("copy", "zlib", "lzma", "lzma2")
    CODEC_ID = {"copy": 0, "zlib": 1, "lzma": 2, "lzma2": 3}
    CODEC_BY_ID = {v: k for k, v in CODEC_ID.items()}

    def detect(self, pe: PeImage, data: bytes) -> PackerResult:
        wm = _watermark(data, self.watermarks)
        names = [s.name.upper() for s in pe.sections]
        code_sec = "CODE" in names
        our_marker = b"PEC2PYSTUB" in data
        high = [s.name for s in pe.sections
                if s.raw_size and _section_entropy(pe, s) > 7.2]
        ep_sec = pe.section_containing_rva(pe.entry_rva)
        ep_high = bool(ep_sec and ep_sec.raw_size
                       and _section_entropy(pe, ep_sec) > 7.2)
        few = len(pe.sections) <= 3
        inds: List[str] = []
        conf = 0.0
        if our_marker:
            conf = 0.95
            inds.append("PEC2PYSTUB container marker (this tool's output)")
        if wm:
            conf = max(conf, 0.95)
            inds.append("watermark: %s" % wm)
        if code_sec:
            conf = max(conf, 0.7)
            inds.append("CODE section present")
        if ep_high:
            conf = max(conf, 0.6)
            inds.append("entry section high entropy")
        if few and high:
            conf = max(conf, 0.5)
            inds.append("few sections (%d) + high-entropy: %s" % (
                len(pe.sections), ", ".join(high)))
        detected = our_marker or bool(wm) or \
            (few and (code_sec or ep_high) and bool(high))
        return PackerResult(
            packer="PECompact", confidence=conf if detected else 0.0,
            indicators=inds, version=wm,
            packable=detected, unpackable=detected,
            method="static" if detected else None,
            detail={"watermark": wm, "our_container": our_marker,
                    "code_section": "CODE" if code_sec else None,
                    "high_entropy_sections": high},
        )

    def pack(self, pe: PeImage, data: bytes,
             codec: str = "auto", strip_debug: bool = False,
             truncate_last: bool = False, no_icons: bool = False,
             include_overlay: bool = False, multi: bool = False,
             backup: bool = False, quiet: bool = False) -> Tuple[bytes, dict]:
        if pe.is64:
            raise PackerError("PECompact can not yet compress PE64 modules")
        if self.detect(pe, data).confidence > 0 and not multi:
            raise PackerError(
                "File already compressed. Use --multi-compress to compress again")
        if pe.dll and truncate_last:
            truncate_last = False
        used_codec = _pec_choose_codec(
            b"".join(s.raw_address and pe.data[s.raw_address:s.raw_address
                                      + s.raw_size] or b"" for s in pe.sections
                     if s.name.lower() not in (".rsrc", ".reloc")),
            codec)
        blocks = []
        total_uncomp = 0
        total_comp = 0
        comp_payload = bytearray()
        KEEP = (".rsrc", ".reloc")
        for s in pe.sections:
            if not s.raw_size:
                continue
            raw = pe.data[s.raw_address:s.raw_address + s.raw_size]
            compressible = s.name.lower() not in KEEP
            total_uncomp += len(raw)
            if compressible and len(raw) > 64:
                c = _pec_codec_compress(raw, used_codec)
                if len(c) < len(raw):
                    comp_payload += struct.pack("<IIB", len(raw), len(c),
                                                self.CODEC_ID[used_codec]) + c
                    total_comp += len(c)
                    continue
            blocks.append((s.name, raw, s.characteristics))
            comp_payload += struct.pack("<IIB", len(raw), len(raw),
                                        self.CODEC_ID["copy"]) + raw
            total_comp += len(raw)
        stub = _pec_build_stub(pe, used_codec, len(comp_payload))
        code = stub + bytes(comp_payload)
        code_va = 0x1000
        code_raw = _align(len(code), 0x200)
        tail = bytearray()
        tail_table = []
        cur_va = code_va + _align(len(code), 0x1000)
        for name, raw, ch in blocks:
            rsz = _align(len(raw), 0x200)
            tail_table.append((name, raw, ch, cur_va, rsz))
            tail += raw + b"\x00" * (rsz - len(raw))
            cur_va += _align(len(raw), 0x1000)
        size_of_image = _align(cur_va, 0x1000)
        out = _pec_build_output_pe(pe, code, code_va, code_raw, tail_table,
                                   size_of_image, used_codec,
                                   len(comp_payload))
        if include_overlay and pe.overlay_off and pe.overlay_off < len(data):
            out += data[pe.overlay_off:]
        info = {"tool": "PECompact2", "version": "3.02.2", "codec": used_codec,
                "codec_dll": self.CODEC_DLL_MAP.get(used_codec),
                "input_size": len(data), "output_size": len(out),
                "original_uncompressed": total_uncomp,
                "compressed_size": total_comp,
                "ratio": round(total_comp / total_uncomp, 3)
                if total_uncomp else 0,
                "blocks": [{"name": n, "usize": len(raw), "csize": len(raw),
                            "compressed": False, "codec": "copy"}
                           for (n, raw, ch) in blocks],
                "overlay_included": bool(include_overlay and pe.overlay_off),
                "stub_size": len(stub)}
        return bytes(out), info

    CODEC_DLL_MAP = {
        "copy": "pec2codec_copy.dll",
        "zlib": "pec2codec_lzma.dll",
        "lzma": "pec2codec_lzma.dll",
        "lzma2": "pec2codec_lzma2.dll",
        "aPLib": "pec2codec_aplib.dll",
        "briefLZ": "pec2codec_brieflz.dll",
        "ffce": "pec2codec_ffce.dll",
    }

    def unpack(self, pe: PeImage, data: bytes) -> Tuple[bytes, dict]:
        stub_off = None
        for s in pe.sections:
            if s.name.upper() == "CODE":
                stub_off = s.raw_address
                break
        if stub_off is None:
            raise PackerError(
                "no CODE section (not a PECompact-style packed file)")
        marker = b"PEC2PYSTUB"
        if data[stub_off:stub_off + len(marker)] != marker:
            raise PackerError(
                "CODE section is not a PEC2PY reimplementation container "
                "(original PECompact loader stub is machine code)")
        p = stub_off + len(marker)
        magic, codec_len, payload_len = struct.unpack_from("<HHI", data, p)
        p += 8
        codec = data[p:p + 8].split(b"\0", 1)[0].decode(); p += 8
        blocks = []
        produced = bytearray()
        sec_raw_end = len(data)
        for s in pe.sections:
            if s.name.upper() == "CODE":
                sec_raw_end = s.raw_address + s.raw_size
        while p + 9 <= sec_raw_end:
            usize, csize, cid = struct.unpack_from("<IIB", data, p); p += 9
            if usize == 0 or p + csize > sec_raw_end:
                break
            chunk = data[p:p + csize]; p += csize
            bcodec = self.CODEC_BY_ID.get(cid, "copy")
            raw = chunk if bcodec == "copy" else _pec_codec_decompress(
                chunk, bcodec)
            blocks.append(raw); produced += raw
        result = bytes(produced)
        info = {"tool": "PECompact2", "codec": codec, "blocks": len(blocks),
                "unpacked_size": len(result)}
        return result, info


def _pec_choose_codec(data: bytes, requested: str) -> str:
    if requested and requested != "auto":
        return requested
    if len(data) < 4096:
        return "copy"
    return "lzma2"


def _pec_codec_compress(data: bytes, codec: str) -> bytes:
    if codec == "copy":
        return data
    if codec == "zlib":
        return zlib.compress(data, 9)
    if codec == "lzma":
        return lzma.compress(data, format=lzma.FORMAT_ALONE)
    if codec == "lzma2":
        return lzma.compress(data, format=lzma.FORMAT_RAW,
                             filters=[{"id": lzma.FILTER_LZMA2, "preset": 9}])
    raise PackerError("unknown codec %s" % codec)


def _pec_codec_decompress(data: bytes, codec: str) -> bytes:
    if codec == "copy":
        return data
    if codec == "zlib":
        return zlib.decompress(data)
    if codec == "lzma":
        return lzma.decompress(data, format=lzma.FORMAT_ALONE)
    if codec == "lzma2":
        return lzma.decompress(data, format=lzma.FORMAT_RAW,
                               filters=[{"id": lzma.FILTER_LZMA2}])
    raise PackerError("unknown codec %s" % codec)


def _pec_build_stub(pe: PeImage, codec: str, payload_len: int) -> bytes:
    marker = b"PEC2PYSTUB"
    meta = struct.pack("<HHI", 0x10b, len(codec), payload_len) + \
        codec.encode()[:8].ljust(8, b"\0")
    return marker + meta


def _pec_build_output_pe(pe: PeImage, code: bytes, code_va: int,
                         code_raw: int, tail_table, size_of_image: int,
                         codec: str, payload_len: int) -> bytes:
    file_align = 0x200
    nsec = 1 + len(tail_table)
    opt_size = 0xE0
    e_lfanew = 0x80
    hdr_end = e_lfanew + 24 + opt_size
    sec_table = hdr_end
    first_raw = _align(sec_table + nsec * 40, file_align)
    code_raw_off = first_raw
    out = bytearray(first_raw + code_raw)
    out[0:2] = b"MZ"; struct.pack_into("<I", out, 0x3C, e_lfanew)
    struct.pack_into("<I", out, e_lfanew, 0x00004550)
    struct.pack_into("<H", out, e_lfanew + 4, 0x14c)
    struct.pack_into("<H", out, e_lfanew + 6, nsec)
    struct.pack_into("<I", out, e_lfanew + 12, 0)
    struct.pack_into("<I", out, e_lfanew + 16, 0)
    struct.pack_into("<I", out, e_lfanew + 20, 0)
    struct.pack_into("<H", out, e_lfanew + 20, opt_size)
    struct.pack_into("<H", out, e_lfanew + 22, 0x0102)
    opt = e_lfanew + 24
    struct.pack_into("<H", out, opt, 0x10b)
    struct.pack_into("<I", out, opt + 16, pe.entry_rva)
    struct.pack_into("<I", out, opt + 28, pe.image_base)
    struct.pack_into("<I", out, opt + 32, 0x1000)
    struct.pack_into("<I", out, opt + 36, file_align)
    struct.pack_into("<I", out, opt + 56, size_of_image)
    struct.pack_into("<I", out, opt + 60, first_raw)
    struct.pack_into("<I", out, opt + 68, 0)
    struct.pack_into("<I", out, opt + 72, 0)
    o = sec_table

    def put_sec(name, vsz, va, rsz, ro, ch):
        nonlocal o
        out[o:o + 8] = name.encode()[:8].ljust(8, b"\0")
        struct.pack_into("<IIII", out, o + 8, vsz, va, rsz, ro)
        struct.pack_into("<I", out, o + 36, ch)
        o += 40

    put_sec("CODE", _align(len(code), 0x1000), code_va, code_raw,
            code_raw_off, 0xE0000060)
    cur_raw = code_raw_off + code_raw
    for name, raw, ch, va, rsz in tail_table:
        put_sec(name, _align(len(raw), 0x1000), va, rsz, cur_raw, ch)
        cur_raw += rsz
    out[code_raw_off:code_raw_off + len(code)] = code
    cur = cur_raw
    for name, raw, ch, va, rsz in tail_table:
        out[cur:cur + len(raw)] = raw
        cur += rsz
    return bytes(out)


# =====================================================================
# nSpack 3.7
# =====================================================================
class NspackPacker:
    name = "nSpack"
    watermarks = (b"nSpack", b"nSpack.EXE", b".nsp", b"nSpack ")
    CODECS = ("copy", "zlib", "lzma")
    CID = {"copy": 0, "zlib": 1, "lzma": 2}
    C_BY_ID = {v: k for k, v in CID.items()}

    def detect(self, pe: PeImage, data: bytes) -> PackerResult:
        names = [s.name.lower() for s in pe.sections]
        wm = _watermark(data, self.watermarks)
        has_sec = ".adata" in names or ".nsp" in names
        inds: List[str] = []
        conf = 0.0
        if has_sec:
            conf = 0.9
            inds.append("sections .adata/.nsp present")
        if wm:
            conf = max(conf, 0.95)
            inds.append("watermark: %s" % wm)
        detected = has_sec or bool(wm)
        return PackerResult(
            packer="nSpack", confidence=conf if detected else 0.0,
            indicators=inds, version=wm,
            packable=detected, unpackable=detected,
            method="static" if detected else None,
            detail={"watermark": wm,
                    "nspack_sections": [s.name for s in pe.sections
                                        if s.name.lower() in (".adata", ".nsp")]},
        )

    def pack(self, pe: PeImage, data: bytes,
             codec: str = "lzma") -> Tuple[bytes, dict]:
        if pe.is64:
            raise PackerError("nSpack reimplementation packs PE32 only")
        if self.detect(pe, data).confidence > 0:
            raise PackerError("already nSpack packed")
        if codec not in self.CODECS:
            raise PackerError("unknown codec %s (valid: %s)" % (
                codec, ", ".join(self.CODECS)))
        image = _build_image(pe)
        comp = _c_compress(image, codec)
        adata = b"nSpack" + struct.pack("<BII", self.CID[codec],
                                        len(image), len(comp)) + comp
        out = _build_nspack_pe(pe, image, adata)
        info = {"tool": "nSpack", "version": "3.7", "codec": codec,
                "input_size": len(data), "output_size": len(out),
                "raw_size": len(image), "comp_size": len(comp),
                "ratio": round(len(out) / len(data), 3) if data else 0}
        return bytes(out), info

    def unpack(self, pe: PeImage, data: bytes) -> Tuple[bytes, dict]:
        idx = data.find(b"nSpack")
        if idx < 0 or idx + 17 > len(data):
            raise PackerError("no nSpack .adata container")
        cid = data[idx + 6]
        raw_size, csize = struct.unpack_from("<II", data, idx + 7)
        comp = data[idx + 15:idx + 15 + csize]
        codec = self.C_BY_ID.get(cid, "copy")
        image = _c_decompress(comp, codec)
        info = {"tool": "nSpack", "codec": codec,
                "raw_size": len(image),
                "unpacked_size": len(image)}
        return image, info


def _build_nspack_pe(pe: PeImage, image: bytes, adata: bytes) -> bytes:
    fa = 0x200
    nsp_va = 0x1000
    nsp_vsz = _align(len(image), 0x1000)
    adata_va = nsp_va + nsp_vsz
    adata_raw = _align(len(adata), fa)
    nsec = 2
    opt_size = 0xE0
    e_lfanew = 0x80
    sec_table = e_lfanew + 24 + opt_size
    first_raw = _align(sec_table + nsec * 40, fa)
    size_of_image = _align(adata_va + adata_raw, 0x1000)
    out = bytearray(first_raw + adata_raw)
    out[0:2] = b"MZ"; struct.pack_into("<I", out, 0x3C, e_lfanew)
    struct.pack_into("<I", out, e_lfanew, 0x00004550)
    struct.pack_into("<H", out, e_lfanew + 4, 0x14c)
    struct.pack_into("<H", out, e_lfanew + 6, nsec)
    struct.pack_into("<H", out, e_lfanew + 20, opt_size)
    struct.pack_into("<H", out, e_lfanew + 22, 0x0102)
    opt = e_lfanew + 24
    struct.pack_into("<H", out, opt, 0x10b)
    struct.pack_into("<I", out, opt + 16, nsp_va)
    struct.pack_into("<I", out, opt + 28, pe.image_base)
    struct.pack_into("<I", out, opt + 32, 0x1000)
    struct.pack_into("<I", out, opt + 36, fa)
    struct.pack_into("<I", out, opt + 56, size_of_image)
    struct.pack_into("<I", out, opt + 60, first_raw)
    struct.pack_into("<H", out, opt + 68, pe.subsystem)
    o = sec_table

    def put(name, vsz, va, rsz, ro, ch):
        nonlocal o
        out[o:o + 8] = name.encode()[:8].ljust(8, b"\0")
        struct.pack_into("<IIII", out, o + 8, vsz, va, rsz, ro)
        struct.pack_into("<I", out, o + 36, ch)
        o += 40

    put(".nsp", nsp_vsz, nsp_va, 0, 0, 0xE0000080)
    put(".adata", _align(len(adata), 0x1000), adata_va, adata_raw,
        first_raw, 0xE0000040)
    out[first_raw:first_raw + len(adata)] = adata
    return bytes(out)


# =====================================================================
# 注册表
# =====================================================================
PACKERS: Dict[str, Any] = {
    "upx": UPXPacker(),
    "aspack": ASPackPacker(),
    "fsg": FSGPacker(),
    "pec2": PECompactPacker(),
    "nspack": NspackPacker(),
}

PACKER_ALIASES = {
    "upx": "upx",
    "aspack": "aspack",
    "fsg": "fsg",
    "pecompact": "pec2",
    "pec2": "pec2",
    "nspack": "nspack",
}


def get_packer(name: str) -> Any:
    key = name.lower()
    if key in PACKERS:
        return PACKERS[key]
    if key in PACKER_ALIASES:
        return PACKERS[PACKER_ALIASES[key]]
    raise PackerError("unknown packer %s (valid: %s)" % (
        name, ", ".join(sorted(PACKERS.keys()))))


def list_packers() -> List[str]:
    return sorted(PACKERS.keys())
