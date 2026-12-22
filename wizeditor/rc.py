#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizeditor / rc — 资源反编译 / 提取 (纯标准库, 无 GUI 依赖)
==========================================================

汇总自 crack-tool-py 资源编辑器的资源反编译逻辑 (ResEdit /
ResourceHacker / ResScope / ResHacker)。

  rc_decompile(res)         资源列表 -> 简化 RC 脚本文本
  extract_icon_group(blob)  GROUP_ICON 中的图标条目 (尺寸/色深/bpp/文件id)
  _str_text / _ver_text    STRING / VERSION 资源文本化

res 中每项为 (type_name, name, lang, blob)。
"""

from __future__ import annotations

from typing import List, Tuple

from wizeditor.pe import u16


def _hex(b: bytes) -> str:
    return "\n".join("  " + " ".join("%02X" % x for x in b[i:i + 16])
                     for i in range(0, len(b), 16))


def _ver_text(b: bytes) -> str:
    try:
        s = b.decode("utf-16le", "ignore")
        keep = [w for w in s.replace("\x00", "\n").split("\n") if w.strip()]
        return "VERSIONINFO: " + " ".join(keep[:20])
    except Exception:
        return ""


def _str_text(b: bytes) -> str:
    out: List[str] = []
    for i in range(0, len(b) - 1, 2):
        ln = u16(b, i)
        s = b[i + 2:i + 2 + ln * 2].decode("utf-16le", "ignore")
        if s:
            out.append("  %d: %s" % (i // 2, s))
    return "\n".join(out)


def rc_decompile(res: List[Tuple[object, int, int, bytes]]) -> str:
    """把资源列表反编译为简化 RC 脚本文本 (每资源带注释 + 内容预览)。"""
    lines: List[str] = []
    for tname, name, lang, blob in res:
        lines.append("// %s  name=%s  lang=%s  size=%d" % (tname, name, lang, len(blob)))
        if tname == "VERSION":
            lines.append(_ver_text(blob))
        elif tname == "MANIFEST":
            lines.append(blob.decode("utf-8", "ignore"))
        elif tname == "STRING":
            lines.append(_str_text(blob))
        elif tname in ("MENU", "DIALOG", "RCDATA"):
            lines.append(_hex(blob[:256]))
        else:
            lines.append(_hex(blob[:64]))
        lines.append("")
    return "\n".join(lines)


def extract_icon_group(blob: bytes) -> List[Tuple[int, int, int, str, str]]:
    """GROUP_ICON 中的图标条目 (width, height, colors, image_id, offset)。

    前 6 字节为 ICONDIR header, 之后每 14 字节一条目。
    """
    if len(blob) < 6:
        return []
    n = u16(blob, 4)
    out: List[Tuple[int, int, int, str, str]] = []
    for i in range(n):
        o = 6 + i * 14
        if o + 14 > len(blob):
            break
        w = blob[o] or 256
        h = blob[o + 1] or 256
        out.append((w, h, blob[o + 2], blob[o + 6:o + 8].hex(), blob[o + 12:o + 14].hex()))
    return out
