#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizdnet / ildecode — 独立 IL 字节解码器 (纯标准库)
===================================================

汇总 crack-tool-py 的 ILByteDecoder_2.1_py 与 ILHelper_py (两者共用同一套
ECMA-335 操作码表, 都是「IL 机器码 -> 助记符」解码器)。

  decode(data)    IL 字节 -> [(offset, mnemonic, operand)]  (复用 metad.read_il)
  parse_hex(s)    "02 1C 58 2A" / "0x02, 0x1C" -> bytes
  to_text(data)   渲染为 "IL_%04X: mnemonic operand" 文本行

原程序支持从十六进制输入或二进制文件读取 IL 字节; 本模块保留两种来源。
"""

from __future__ import annotations

from typing import List, Tuple

from wizdnet import metad


def parse_hex(s: str) -> bytes:
    """把 "02 1C 58 2A" / "0x02, 0x1C" 解析为字节。允许 0x 前缀与逗号/空格分隔。"""
    s = s.strip().replace(",", " ").replace("0x", " ").replace("0X", " ")
    return bytes(int(p, 16) for p in s.split())


def decode(data: bytes | bytearray) -> List[Tuple[int, str, str]]:
    """把 IL 字节解码为 [(offset, mnemonic, operand)]。"""
    return metad.read_il(bytes(data))


def to_text(data: bytes | bytearray) -> str:
    """渲染为 ildasm 风格文本行。"""
    lines = []
    for off, mnem, operand in decode(data):
        if operand:
            lines.append("IL_%04X: %-14s %s" % (off, mnem, operand))
        else:
            lines.append("IL_%04X: %s" % (off, mnem))
    return "\n".join(lines)


def instruction_count(data: bytes | bytearray) -> int:
    return len(decode(data))
