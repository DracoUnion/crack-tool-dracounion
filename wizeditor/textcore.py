#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizeditor / textcore — 文本/代码编辑器核心 (纯标准库, 无 GUI 依赖)
===================================================================

汇总自 crack-tool-py 里共用同一套文本/十六进制核心的编辑器工具:
  - UltraEdit32_12.20a_汉化版_py   (IDM Computer Solutions)
  - EverEdit_3.7.1.4226_Portable_py (everedit.net)

提供可独立测试的纯函数:
  decode_bytes(data)      按 utf-8-sig/utf-8/gbk/latin1 依次尝试解码
  encode_text(text, enc)  按指定编码编码 (失败回退 utf-8)
  hex_view(data)          文本模式下的 hex 双栏视图 (UltraEdit 的 Hex 视图)
  load_uep/save_uep       .uep/.eep 偏好文件 (最近文件/编码/模式) 读写
  KEYWORDS / 高亮规则      极简语法高亮关键字集合 (供 GUI CodeHL 使用)
"""

from __future__ import annotations

import os
from typing import Dict, List, Tuple


def decode_bytes(data: bytes) -> Tuple[str, str]:
    """依次尝试 utf-8-sig / utf-8 / gbk / latin1 解码, 返回 (文本, 实际编码)。"""
    for enc in ("utf-8-sig", "utf-8", "gbk", "latin1"):
        try:
            return data.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return data.decode("latin1", "ignore"), "latin1"


def encode_text(text: str, enc: str) -> bytes:
    """按指定编码编码, 失败或未知编码时回退 utf-8。"""
    try:
        return text.encode(enc)
    except (UnicodeEncodeError, LookupError):
        return text.encode("utf-8")


def hex_view(data: bytes | bytearray) -> str:
    """整文件 hex 双栏视图文本 (16 字节/行)。等价 UltraEdit 的 Hex 视图。"""
    out: List[str] = []
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        h = " ".join("%02X" % b for b in chunk)
        a = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append("%08X  %-47s  %s" % (off, h, a))
    return "\n".join(out)


# --------------------------------------------------------------------------- #
#  偏好文件 (.uep / .eep): 简单 k=v 键值
# --------------------------------------------------------------------------- #
def save_uep(path: str, cfg: Dict[str, str]) -> None:
    with open(path, "w", encoding="utf-8") as f:
        for k, v in cfg.items():
            f.write("%s=%s\n" % (k, v))


def load_uep(path: str) -> Dict[str, str]:
    cfg: Dict[str, str] = {"encoding": "utf-8", "mode": "text", "recent": ""}
    if os.path.exists(path):
        for ln in open(path, encoding="utf-8", errors="ignore"):
            if "=" in ln:
                k, v = ln.split("=", 1)
                cfg[k.strip()] = v.strip()
    return cfg


# --------------------------------------------------------------------------- #
#  极简语法高亮: 关键字 / 注释 / 字符串 / 数字
# --------------------------------------------------------------------------- #
KEYWORDS = {"int", "char", "float", "double", "void", "return", "if", "else", "for",
            "while", "class", "struct", "def", "import", "function", "var", "let",
            "const", "public", "private", "static", "include", "printf"}


def highlight_rules() -> List[Tuple[str, str]]:
    """返回 [(正则, css 颜色)] 规则, 供 GUI 高亮器套用。

    顺序: 关键字 -> 字符串 -> 注释 -> 数字。颜色取自 UltraEdit/EverEdit 原版。
    """
    rules: List[Tuple[str, str]] = []
    for w in sorted(KEYWORDS):
        rules.append((r"\b%s\b" % w, "#2060ff"))
    rules.append((r'"[^"]*"', "#a06000"))
    rules.append((r"'[^']*'", "#a06000"))
    rules.append((r"//[^\n]*", "#409040"))
    rules.append((r"#[^\n]*", "#409040"))
    rules.append((r"\b\d+\b", "#c000c0"))
    return rules
