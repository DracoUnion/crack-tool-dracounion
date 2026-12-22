#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizeditor / hexcore — 十六进制引擎 (纯标准库, 无 GUI 依赖)
==================================================

汇总 crack-tool-py 里两个共用同一套十六进制核心的编辑器工具:
  - HexWorkshop_6.8.0.5419_py  (BreakPoint Software)
  - WinHex_19.9_py             (X-Ways Software)

提供可独立测试的纯函数:
  entropy(d)              香农熵 (每字节比特数)
  hexdump(data, base, n)  十六进制 + ASCII 双栏转储文本行
  find_bytes(data, pat)   定位全部命中偏移 (最多 4096)
  parse_needle(text)      把用户输入解析为字节串 (纯 hex 或文本)

GUI 层 (main.py) 在此之上拼装 打开/跳转/搜索/编辑/填充/复制/保存 等动作。
"""

from __future__ import annotations

import math
from typing import List, Tuple


def entropy(d: bytes | bytearray) -> float:
    """香农熵 (bits/byte), 用于文件信息栏。"""
    if not d:
        return 0.0
    freq = [0] * 256
    for x in d:
        freq[x] += 1
    n = len(d)
    e = 0.0
    for c in freq:
        if c:
            p = c / n
            e -= p * math.log2(p)
    return e


def hexdump(data: bytes | bytearray, base: int = 0, length: int | None = None) -> List[str]:
    """返回十六进制转储文本行列表 (16 字节/行, 前 8 列偏移 + hex + ASCII)。"""
    if length is None:
        length = len(data)
    out: List[str] = []
    end = min(len(data), base + length)
    off = base
    while off < end:
        chunk = data[off:off + 16]
        hexs = " ".join("%02X" % b for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append("%08X  %-47s  %s" % (off, hexs, asc))
        off += 16
    return out


def find_bytes(data: bytes | bytearray, pat: bytes) -> List[int]:
    """返回 pattern 的全部命中偏移 (上限 4096)。"""
    if not pat:
        return []
    res: List[int] = []
    i = data.find(pat)
    while i >= 0 and len(res) < 4096:
        res.append(i)
        i = data.find(pat, i + 1)
    return res


def parse_needle(text: str) -> Tuple[bytes, str]:
    """把用户搜索输入解析为字节串。

    全为 hex 且长度为偶数 -> 按十六进制解码 (kind='hex');
    否则 -> 按 latin-1 文本编码 (kind='text')。
    """
    t = text.strip()
    if t and all(c in "0123456789abcdefABCDEF" for c in t) and len(t) % 2 == 0:
        return bytes.fromhex(t), "hex"
    return t.encode("latin1", "ignore"), "text"


def replace_hex_text(text: str) -> bytes:
    """从 hex 双栏文本还原字节 (UltraEdit/EverEdit 保存 hex 模式时容错还原)。

    逐个 token 解析, 仅接受 2 位十六进制 token, 其余 (偏移列/空格/分隔符) 忽略。
    """
    bs = bytearray()
    for tok in text.split():
        if len(tok) == 2 and all(c in "0123456789ABCDEFabcdef" for c in tok):
            bs.append(int(tok, 16))
    return bytes(bs)
