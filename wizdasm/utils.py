"""公共工具函数: 退出码、字节序读取、字符串提取、十六进制转储、搜索、格式化."""

from __future__ import annotations

import os
import struct
import sys
from typing import Iterable, List, Optional, Tuple

# --------------------------------------------------------------------------- #
# 退出码
# --------------------------------------------------------------------------- #
EXIT_SUCCESS = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2


def u16(b: bytes, o: int) -> int:
    return struct.unpack_from("<H", b, o)[0]


def u32(b: bytes, o: int) -> int:
    return struct.unpack_from("<I", b, o)[0]


def u64(b: bytes, o: int) -> int:
    return struct.unpack_from("<Q", b, o)[0]


def i16(b: bytes, o: int) -> int:
    return struct.unpack_from("<h", b, o)[0]


def i32(b: bytes, o: int) -> int:
    return struct.unpack_from("<i", b, o)[0]


# --------------------------------------------------------------------------- #
# 字符串提取 (ASCII / UTF-16LE)
# --------------------------------------------------------------------------- #
def extract_strings(
    data: bytes, minlen: int = 4, ascii_: bool = True, unicode_: bool = True
) -> List[Tuple[int, str, str]]:
    """提取可打印字符串.

    返回 (偏移, 编码, 内容) 列表, 按偏移升序.
    ascii_: 提取单字节可打印字符串.
    unicode_: 提取 UTF-16LE 字符串 (每字符 2 字节, 高字节为 0 视为 ASCII).
    """
    results: List[Tuple[int, str, str]] = []
    n = len(data)
    printable = bytes(range(0x20, 0x7F))

    if ascii_:
        i = 0
        while i < n:
            # 找到一段连续可打印字节
            j = i
            while j < n and data[j:j + 1] in printable:
                j += 1
            if j - i >= minlen:
                s = data[i:j].decode("ascii", errors="replace")
                results.append((i, "ascii", s))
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


# --------------------------------------------------------------------------- #
# 十六进制转储
# --------------------------------------------------------------------------- #
def hexdump(data: bytes, base: int = 0, width: int = 16) -> Iterable[str]:
    """产出十六进制转储文本行: '<base+off>  <hex>  <ascii>'."""
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        hex_part = " ".join(f"{byte:02X}" for byte in chunk)
        hex_part = f"{hex_part:<{width * 3}}"
        asc_part = "".join(
            chr(byte) if 0x20 <= byte < 0x7F else "." for byte in chunk
        )
        yield f"{base + off:08X}  {hex_part}  {asc_part}"


# --------------------------------------------------------------------------- #
# 搜索
# --------------------------------------------------------------------------- #
def search_bytes(data: bytes, pattern: bytes) -> List[int]:
    """返回所有匹配模式的偏移（支持 b'\x00' 等，'??' 通配不在此处处理）。"""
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
    """按十六进制串搜索，'??' 表示任意字节通配。

    例如 "48 8B ?? 05"。返回偏移列表。
    """
    tokens = hexstr.replace(",", " ").split()
    pattern = bytearray()
    wild = bytearray()
    for tok in tokens:
        if tok == "??":
            pattern.append(0)
            wild.append(0xFF)
        else:
            pattern.append(int(tok, 16) & 0xFF)
            wild.append(0xFF)
    pat = bytes(pattern)
    mask = bytes(wild)
    offs: List[int] = []
    plen = len(pat)
    if plen == 0:
        return offs
    # 先按去掉通配的最小定长子串定位, 再全匹配
    start = 0
    n = len(data)
    while start <= n - plen:
        idx = data.find(pat[:1] if plen else b"", start)
        # 简化: 直接逐位置全掩码比对
        idx = -1
        for i in range(start, n - plen + 1):
            ok = True
            for j in range(plen):
                if (data[i + j] & mask[j]) != pat[j]:
                    ok = False
                    break
            if ok:
                idx = i
                break
        if idx < 0:
            break
        offs.append(idx)
        start = idx + 1
    return offs


def search_text(data: bytes, text: str, case_sensitive: bool = False) -> List[int]:
    """按文本搜索 (ASCII/UTF-16LE)。"""
    tb = text.encode("ascii", errors="replace")
    if not case_sensitive:
        data_c = data.lower()
        tb = tb.lower()
    offs = search_bytes(data_c, tb)
    # 同时尝试 UTF-16LE
    utf16 = text.encode("utf-16le")
    if not case_sensitive:
        utf16 = utf16.lower()
        data_c = data.lower()
    offs += search_bytes(data_c, utf16)
    return sorted(set(offs))


# --------------------------------------------------------------------------- #
# 格式化
# --------------------------------------------------------------------------- #
def human_size(num: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(num) < 1024.0:
            return f"{num:3.1f} {unit}"
        num /= 1024.0
    return f"{num:.1f} PB"


def plural(n: int, singular: str, plural_: Optional[str] = None) -> str:
    if plural_ is None:
        plural_ = singular + "s"
    return singular if n == 1 else plural_


def yesno(val: bool) -> str:
    return "yes" if val else "no"
