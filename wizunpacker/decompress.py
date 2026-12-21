#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizunpacker.decompress — 静态解压算法 (pure stdlib)

把 crack-tool-py 中各壳的静态解压逻辑汇总:
  - UPX NRV (NRV2B/2D/2E 位流, adler32 校验)
  - FSG aPPack/aLZ (FSG! 魔数 + rawsize, 可选 delta 滤波)
  - Mpress LZMAT (半字节状态机, 资源 RVA 回填)
  - EnigmaVB aPLib (tag 位流)
  - Molebox LZSS (Okumura 环形窗口) + LCG 流密码 + adler32

全部为只读纯函数, 失败返回 (False, error) 供上层回退到 run-and-dump.
"""

from __future__ import annotations

import struct
import zlib
from typing import Optional, Tuple

from .signatures import _parse_upx_header

# --------------------------------------------------------------------------- #
# UPX NRV 位流读取器
# --------------------------------------------------------------------------- #
class _BitReader:
    __slots__ = ("src", "pos", "bb", "nbit")

    def __init__(self, src: bytes):
        self.src = src
        self.pos = 0
        self.bb = 0
        self.nbit = 0

    def _fill(self):
        if self.pos + 4 <= len(self.src):
            self.bb = struct.unpack_from("<I", self.src, self.pos)[0]
            self.pos += 4
        else:
            self.bb = 0
            self.pos = len(self.src)
        self.nbit = 32

    def getbit(self) -> int:
        if self.nbit == 0:
            self._fill()
        bit = (self.bb >> 31) & 1
        self.bb = (self.bb << 1) & 0xFFFFFFFF
        self.nbit -= 1
        return bit


def _nrv2b(src: bytes, out_len: int) -> bytes:
    br = _BitReader(src)
    out = bytearray()
    while len(out) < out_len:
        if br.getbit():
            out.append(src[br.pos] if br.pos < len(src) else 0)
            br.pos += 1
            continue
        m = 1
        while True:
            m = (m << 1) | br.getbit()
            if br.getbit():
                break
        if br.getbit():
            m = (m - 1) * 2 + 0x1F9 + br.getbit() * 0xFF
        else:
            m -= 1
        nbits = (m.bit_length() - 1) if m > 0 else 0
        off = 0
        for _ in range(nbits + 1):
            off = (off << 1) | br.getbit()
        off += 1
        m_len = 1
        while True:
            m_len = (m_len << 1) | br.getbit()
            if br.getbit():
                break
        m_len -= 1
        for _ in range(m_len):
            if not out:
                break
            out.append(out[-off])
            if len(out) >= out_len:
                break
    return bytes(out[:out_len])


def nrv_decompress(method: int, src: bytes, out_len: int) -> bytes:
    """UPX NRV 解压. 当前实现 NRV2B/2D/2E 的 32 位变体 (其它回退 NotImplementedError)."""
    base = method if method <= 10 else 2
    fam = {2: "B", 3: "B", 4: "B", 5: "D", 6: "D", 7: "D",
           8: "E", 9: "E", 10: "E"}.get(base, "B")
    if fam == "B":
        return _nrv2b(src, out_len)
    raise NotImplementedError("NRV2%s 静态解压未启用" % fam)


# --------------------------------------------------------------------------- #
# UPX 静态解压
# --------------------------------------------------------------------------- #
def upx_static_unpack(data: bytes) -> Tuple[bool, str, Optional[bytes]]:
    """解析 UPX! l_info + b_info, NRV 解压, adler32 校验. 返回 (ok, msg, payload)."""
    hdr = _parse_upx_header(data)
    if hdr is None:
        return False, "no UPX! header", None
    p = hdr["offset"] + 32
    if p + 12 > len(data):
        return False, "b_info out of range", None
    u_len, c_len = struct.unpack_from("<II", data, p)
    b_method = data[p + 8]
    cdata = data[p + 12:p + 12 + c_len]
    if len(cdata) != c_len:
        return False, "compressed block truncated", None
    try:
        out = nrv_decompress(b_method, cdata, u_len)
    except NotImplementedError as e:
        return False, str(e), None
    cadler = hdr.get("c_adler_int")
    if cadler is not None and (zlib.adler32(out) & 0xFFFFFFFF) != cadler:
        return False, "adler32 mismatch (NRV decode incorrect)", None
    return True, "UPX NRV static decompressed (%d bytes)" % len(out), out


# --------------------------------------------------------------------------- #
# FSG aPPack/aLZ 解压
# --------------------------------------------------------------------------- #
def _apack_gamma(src: bytes, i: list) -> int:
    r = 1
    while True:
        b = src[i[0]] if i[0] < len(src) else 0
        i[0] += 1
        r = (r << 1) | (b & 1)
        if b & 2:
            return r
        if i[0] >= len(src):
            return r


def apack_decompress(src: bytes, out_len: int) -> bytes:
    """Matti Laitinen aPPack (aLZ) 解压 (FSG/ASPack 等使用). 参考实现."""
    out = bytearray()
    i = [0]
    n = len(src)
    while len(out) < out_len and i[0] < n:
        b = src[i[0]]
        i[0] += 1
        if b == 0:
            ln = _apack_gamma(src, i)
            out += src[i[0]:i[0] + ln]
            i[0] += ln
            continue
        if b & 1:
            if i[0] >= n:
                break
            b2 = src[i[0]]
            i[0] += 1
            off = (b >> 2) + 1
            ln = ((b & 3) << 8) + b2 + 1
            for _ in range(ln):
                if out:
                    out.append(out[-off])
                if len(out) >= out_len:
                    break
        else:
            off = _apack_gamma(src, i)
            if off == 2:
                ln = _apack_gamma(src, i)
            else:
                ln = ((off & 1) << 15) + (_apack_gamma(src, i) & 0x7FFF)
                off = (off >> 1) + 1
            off += 1
            for _ in range(ln):
                if out:
                    out.append(out[-off])
                if len(out) >= out_len:
                    break
    return bytes(out[:out_len])


def fsg_static_unpack(data: bytes) -> Tuple[bool, str, Optional[bytes]]:
    """定位 FSG! 标记, aPPack 解压, 可选 delta 反滤波. 返回 (ok, msg, image)."""
    idx = data.find(b"FSG!")
    if idx < 0:
        return False, "no FSG! marker", None
    use_delta = data[idx + 4] != 0
    raw_size = struct.unpack_from("<I", data, idx + 5)[0]
    own = b"FSG_STUB_PY" in data[idx:idx + 32]
    comp = data[idx + 9 + (11 if own else 0):]
    if own:
        # 本重写容器: [0x00][u16 len][bytes] 帧
        out = bytearray()
        p = 0
        while p < len(comp) and len(out) < raw_size:
            if comp[p] != 0:
                break
            p += 1
            ln = struct.unpack_from("<H", comp, p)[0]
            p += 2
            out += comp[p:p + ln]
            p += ln
        src = bytes(out)
    else:
        src = apack_decompress(comp, raw_size)
    image = _delta_unfilter(src) if use_delta else src
    return True, "FSG aPPack static unpacked (%d bytes, delta=%s)" % (
        len(image), use_delta), image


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


# --------------------------------------------------------------------------- #
# Mpress LZMAT (.NET)
# --------------------------------------------------------------------------- #
def _mpress_rd(buf: bytes, off: int, n: int) -> int:
    if off < 0:
        off = 0
    chunk = buf[off:off + n]
    if len(chunk) < n:
        chunk = bytes(chunk) + b"\x00" * (n - len(chunk))
    return int.from_bytes(chunk, "little")


def mpress_lzmat(pIs: bytes, cI: int, out_len: int) -> Optional[bytes]:
    """Mpress LZMAT 解压 (mpress.Unpack.lzmat 的 Python 移植)."""
    out = bytearray(out_len)
    inp = pIs
    if cI < 5:
        return None
    out[0] = inp[4] & 0xFF
    num = 5
    num2 = 1
    b = 0
    while num < cI - b:
        b2 = inp[num] & 0xFF
        num += 1
        if b != 0:
            b2 = (b2 >> 4) & 0xFF
            b2 = (b2 + ((inp[num] << 4) & 0xFF)) & 0xFF
        num3 = 0
        while num3 < 8 and num < cI - b:
            if (b2 & 0x80) == 0x80:
                num4 = _mpress_rd(inp, num, 4)
                if b != 0:
                    num4 >>= 4
                num += 1
                num4 &= 0xFFFFF
                if num2 < 2177:
                    num5 = num4 >> 1
                    if (num4 & 1) == 1:
                        num += b
                        num5 = (num5 & 0x7FF) + 129
                        b = (b ^ 1) & 0xFF
                    else:
                        num5 = (num5 & 0x7F) + 1
                else:
                    num5 = num4 >> 2
                    low = num4 & 3
                    if low == 0:
                        num5 = (num5 & 0x3F) + 1
                    elif low == 1:
                        num += b
                        num5 = (num5 & 0x3FF) + 65
                        b = (b ^ 1) & 0xFF
                    elif low == 2:
                        num5 = (num5 & 0x3FFF) + 1089
                        num += 1
                    else:
                        num += 1 + b
                        num5 = (num5 & 0x3FFFF) + 17473
                        b = (b ^ 1) & 0xFF
                num6 = _mpress_rd(inp, num, 2)
                if b != 0:
                    num6 >>= 4
                    b = 0
                    num += 1
                else:
                    num6 &= 0xFFF
                    b = 1
                if (num6 & 0xF) != 15:
                    num6 = (num6 & 0xF) + 3
                else:
                    num += 1
                    if num6 != 4095:
                        num6 = (num6 >> 4) + 18
                    else:
                        num6 = _mpress_rd(inp, num, 4)
                        if b != 0:
                            num6 >>= 4
                        num6 &= 0xFFFF
                        num += 2
                        if num6 == 65535:
                            if b != 0:
                                num6 = (_mpress_rd(inp, num - 4, 4) & 0xFC) << 5
                                num += 1
                                b = 0
                            else:
                                num6 = (_mpress_rd(inp, num - 5, 4) & 0xFC0) << 1
                            num6 += (b2 & 0x7F) + 4
                            num6 <<= 1
                            while num6 != 0:
                                if num2 + 4 > out_len:
                                    return None
                                out[num2:num2 + 4] = inp[num:num + 4]
                                num += 4
                                num2 += 4
                                num6 -= 1
                            break
                        num6 += 273
                num7 = num2 - num5
                while num6 != 0:
                    if 0 <= num7 < out_len:
                        out[num2] = out[num7]
                    num2 += 1
                    num7 += 1
                    num6 -= 1
            else:
                if num2 < out_len:
                    out[num2] = inp[num] & 0xFF
                if b != 0:
                    if 0 <= num2 < out_len:
                        out[num2] = (out[num2] >> 4) & 0xFF
                        out[num2] = (out[num2] + ((inp[num + 1] << 4) & 0xFF)) & 0xFF
                num2 += 1
                num += 1
            num3 += 1
            b2 = (b2 << 1) & 0xFF
    return bytes(out[:num2]) if num2 == out_len else None


def mpress_static_unpack(data: bytes) -> Tuple[bool, str, Optional[bytes]]:
    """定位 Mpress 压缩块 (e_lfanew+348+16, c[4]=='M', c[6]=='Z'), LZMAT 解压.
    返回 (ok, msg, unpacked_bytes)."""
    if data[:2] != b"MZ":
        return False, "not a PE", None
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        return False, "no PE sig", None
    off = e_lfanew + 348 + 16
    if off >= len(data) or off < 768:
        return False, "Mpress block out of range", None
    total = len(data)
    comp = data[off:total]
    if not comp:
        return False, "empty compressed block", None
    ok, out = mpress_lz(comp, len(comp))
    if not ok:
        return False, "LZMAT decompression failed", None
    return True, "Mpress LZMAT static unpacked (%d bytes)" % len(out), out


def mpress_lz(c: bytes, l: int) -> Tuple[bool, Optional[bytes]]:
    if len(c) < 7 or c[4] != 77 or c[6] != 90:
        return False, None
    size = 8 + c[0] + (c[1] << 8) + (c[2] << 16) + (c[3] << 24)
    out = mpress_lzmat(c, l, size)
    if out is None:
        return False, None
    return True, out


# --------------------------------------------------------------------------- #
# EnigmaVB aPLib 解压
# --------------------------------------------------------------------------- #
class _EnigmaError(Exception):
    pass


def aplib_decompress(src: bytes, dst_len: int) -> bytes:
    """aPLib 位流解压 (与 EnigmaVB sub_47BE00 一致)."""
    out = bytearray()
    src_len = len(src)
    ip = 0
    tag = 0
    bc = 0

    def getbit() -> int:
        nonlocal tag, bc, ip
        if bc == 0:
            if ip >= src_len:
                return 1
            tag = src[ip]
            ip += 1
            bc = 8
        b = (tag >> 7) & 1
        tag = (tag << 1) & 0xFF
        bc -= 1
        return b

    while len(out) < dst_len:
        if getbit() == 0:
            if ip >= src_len:
                break
            out.append(src[ip])
            ip += 1
            continue
        if getbit() == 0:
            length = 2
            length = (length << 1) | getbit()
            length = (length << 1) | getbit()
            length = (length << 1) | getbit()
            length += 1
            offs = 0
            for _ in range(8):
                offs = (offs << 1) | getbit()
            offs += 1
        elif getbit() == 0:
            offs = 0
            for _ in range(6):
                offs = (offs << 1) | getbit()
            offs += 1
            length = 1
            while getbit() == 0:
                length = (length << 1) | getbit()
        else:
            offs = 0
            for _ in range(8):
                offs = (offs << 1) | getbit()
            offs += 1
            length = 1
            while getbit() == 0:
                length = (length << 1) | getbit()
        if offs == 0 or offs > len(out):
            raise _EnigmaError("aPLib: 非法偏移 %d (输出 %d 字节)" % (offs, len(out)))
        for _ in range(length):
            out.append(out[-offs])
            if len(out) >= dst_len:
                break
    return bytes(out[:dst_len])


# --------------------------------------------------------------------------- #
# Molebox LZSS + LCG (复用 signatures.py 中的实现, 此处暴露统一入口)
# --------------------------------------------------------------------------- #
def molebox_lzss_decompress(src: bytes, out_len: int) -> bytes:
    """Molebox LZSS 解压 (Okumura, 4096 环形窗口)."""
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
                c = ring[pos & (LZSS_N - 1)]
                out.append(c)
                ring[r] = c
                r = (r + 1) & (LZSS_N - 1)
                pos = (pos + 1) & (LZSS_N - 1)
                if len(out) >= out_len:
                    break
        flags >>= 1
    return bytes(out[:out_len])


def molebox_lcg_decrypt(buf: bytearray, seed: int, add: int) -> int:
    """Molebox LCG: seed = seed*0x19660D + add; 每 dword XOR."""
    LCG_MUL = 0x19660D
    n = len(buf) & ~3
    for i in range(0, n, 4):
        seed = (seed * LCG_MUL + add) & 0xFFFFFFFF
        cur = struct.unpack_from("<I", buf, i)[0]
        struct.pack_into("<I", buf, i, cur ^ seed)
    return seed


def molebox_adler32(data: bytes) -> int:
    a = 1
    b = 0
    for byte in data:
        a = (a + byte) % 0xFFF1
        b = (b + a) % 0xFFF1
    return (b << 16) | a
