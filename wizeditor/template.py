#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizeditor / template — 010 Editor 二进制模板引擎 + Data Inspector
=================================================================

汇总自 crack-tool-py 的 010Editor_6.0.2_CracKed_Windows_py (SweetScape)。

010 Editor 的核心能力 = 十六进制编辑 + Binary Templates (.bt) + Data Inspector。
本模块复刻其中:
  - parse_template(text)   解析 .bt 模板 (typedef struct / 基本类型 / 数组)
                           -> [(type, name, array_len_or_None)]
  - apply_template(data)  按字段列表解析二进制为 (name, type, offset, value) 值
  - inspect(data, off)    Data Inspector: 在 off 处解释 u8/u16/u32/u64/i32/
                          f32/f64/ascii

支持类型映射到 struct 小端格式 (见 TYPE_FMT)。
"""

from __future__ import annotations

import re
import struct
from typing import List, Optional, Tuple

# 类型 -> (struct 格式符, 字节大小)
TYPE_FMT = {
    "char": ("B", 1), "uchar": ("B", 1), "byte": ("B", 1),
    "short": ("h", 2), "ushort": ("H", 2), "word": ("H", 2),
    "int": ("i", 4), "uint": ("I", 4), "dword": ("I", 4),
    "long": ("q", 8), "ulong": ("Q", 8), "qword": ("Q", 8),
    "float": ("f", 4), "double": ("d", 8),
}


def parse_template(text: str) -> List[Tuple[str, str, Optional[int]]]:
    """解析 .bt 模板, 返回扁平字段列表 [(type, name, array_len_or_None)]。

    支持: typedef struct { ... } Name; 与裸字段声明; 数组 type name[N]。
    先剥离注释, 再按 [;{}] 切分语句并匹配 "type name" / "type name[N]"。
    """
    text = re.sub(r"//[^\n]*", "", text)
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    fields: List[Tuple[str, str, Optional[int]]] = []
    for stmt in re.split(r"[;{}]", text):
        stmt = stmt.strip()
        if not stmt:
            continue
        # 跳过 "typedef struct ..." / "struct ..." 声明行本身
        if re.match(r"(?:typedef\s+)?struct\s+\w*$", stmt):
            continue
        mm = re.match(
            r"(u?char|byte|u?short|word|u?int|dword|u?long|qword|float|double)\s+(\w+)\s*(?:\[(\d+)\])?$",
            stmt,
        )
        if mm:
            typ = mm.group(1)
            name = mm.group(2)
            arr = int(mm.group(3)) if mm.group(3) else None
            fields.append((typ, name, arr))
    return fields


def apply_template(data: bytes | bytearray, fields: List[Tuple[str, str, Optional[int]]],
                   base: int = 0) -> List[Tuple[str, str, int, str]]:
    """按字段列表解析 data, 返回 [(name, type_str, offset, value_repr)]。"""
    out: List[Tuple[str, str, int, str]] = []
    off = base
    for typ, name, arr in fields:
        fmt, sz = TYPE_FMT.get(typ, ("B", 1))
        if arr:
            raw = data[off:off + sz * arr]
            out.append((name, "%s[%d]" % (typ, arr), off, raw.hex(" ") if raw else ""))
            off += sz * arr
        else:
            if off + sz > len(data):
                out.append((name, typ, off, "<out of range>"))
                break
            val = struct.unpack_from("<" + fmt, data, off)[0]
            if typ in ("float", "double"):
                sval = "%g" % val
            else:
                mask = sz * 8 - 1 if sz < 8 else 0xFFFFFFFFFFFFFFFF
                sval = "0x%X (%d)" % (val & mask, val)
            out.append((name, typ, off, sval))
            off += sz
    return out


def inspect(data: bytes | bytearray, off: int) -> List[Tuple[str, object]]:
    """Data Inspector: 在 off 处按多种类型解释 (小端)。

    返回 [(type_name, value)] — u8/u16/u32/u64/i32/f32/f64 + ascii 预览。
    越界的类型会被跳过。
    """
    res: List[Tuple[str, object]] = []
    for typ, fmt, sz in [("u8", "B", 1), ("u16", "H", 2), ("u32", "I", 4),
                         ("u64", "Q", 8), ("i32", "i", 4), ("f32", "f", 4),
                         ("f64", "d", 8)]:
        if off + sz <= len(data):
            res.append((typ, struct.unpack_from("<" + fmt, data, off)[0]))
    asc = data[off:off + 16]
    res.append(("ascii", "".join(chr(b) if 32 <= b < 127 else "." for b in asc)))
    return res
