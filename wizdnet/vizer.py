#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizdnet / vizer — Code Virtualizer (Oreans) 识别 / 结构分析 / 许可信封 (纯标准库)
================================================================================

汇总 crack-tool-py 的 CodeVirtualizer_2.2.2_py 与 Virtualizer_2.0.8_py (同引擎,
Oreans)。Code Virtualizer 把指定函数转成随机命名的虚拟机节 (如 qotpoxvy/tkdbrhfx),
高熵, 入口改到随机节; 水印 "Code Virtualizer", 许可存 CVLicense.dat (加密)。

  identify(pe)    随机命名节 + 高熵 + 水印 -> 判定 Code Virtualizer
  analyze(pe)     逐节熵/权限/数据目录/入口
  parse_license   CVLicense(.dat) 信封解析 (长度/熵/头部), 不伪造许可

诚实说明: VM 引擎为机器码, 本模块聚焦可逆向的识别与文件格式, 不重写虚拟化算法。
"""

from __future__ import annotations

import math
import os
import struct
from collections import Counter
from typing import List, Optional

WATERMARKS = (b"Code Virtualizer", b"CodeVirtualizer", b"CVLicense")
STD_SECTIONS = {".text", ".data", ".rdata", ".rsrc", ".reloc", ".idata", ".bss",
                ".CRT", ".tls", ".edata", ".pdata", ".textbss", ""}


class _Section:
    __slots__ = ("name", "va", "vsize", "raw_size", "raw_addr", "chars", "entropy")


def entropy(d) -> float:
    if not d:
        return 0.0
    c = Counter(d)
    n = len(d)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def parse_pe(data: bytes, path: str = "") -> dict:
    """解析 PE 头部/节区/数据目录, 返回 dict (含 sections 列表)。"""
    pe = {"path": path, "is_pe": False, "is64": False, "error": None,
          "image_base": 0, "entry_rva": 0, "size_of_image": 0,
          "subsystem": 0, "data_dirs": {}, "sections": []}
    if len(data) < 0x40 or data[:2] != b"MZ":
        pe["error"] = "not MZ"
        return pe
    e = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e:e + 4] != b"PE\0\0":
        pe["error"] = "no PE sig"
        return pe
    fh = e + 4
    nsec = struct.unpack_from("<H", data, fh + 2)[0]
    szopt = struct.unpack_from("<H", data, fh + 16)[0]
    opt = fh + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x10B:
        pe["entry_rva"] = struct.unpack_from("<I", data, opt + 16)[0]
        pe["image_base"] = struct.unpack_from("<I", data, opt + 28)[0]
        pe["size_of_image"] = struct.unpack_from("<I", data, opt + 56)[0]
        pe["subsystem"] = struct.unpack_from("<H", data, opt + 68)[0]
        dd = opt + 96
    elif magic == 0x20B:
        pe["is64"] = True
        pe["entry_rva"] = struct.unpack_from("<I", data, opt + 16)[0]
        pe["image_base"] = struct.unpack_from("<Q", data, opt + 24)[0]
        pe["size_of_image"] = struct.unpack_from("<I", data, opt + 56)[0]
        pe["subsystem"] = struct.unpack_from("<H", data, opt + 68)[0]
        dd = opt + 112
    else:
        pe["error"] = "bad opt magic"
        return pe
    for idx, nm in [(1, "import"), (2, "resource"), (5, "reloc"), (9, "tls")]:
        rva, sz = struct.unpack_from("<II", data, dd + idx * 8)
        pe["data_dirs"][nm] = (rva, sz)
    st = opt + szopt
    for i in range(nsec):
        o = st + i * 40
        nm = data[o:o + 8].split(b"\0", 1)[0].decode("ascii", "replace")
        vs, va, rs, ra = struct.unpack_from("<IIII", data, o + 8)
        ch = struct.unpack_from("<I", data, o + 36)[0]
        s = _Section()
        s.name = nm
        s.va = va
        s.vsize = vs
        s.raw_size = rs
        s.raw_addr = ra
        s.chars = ch
        s.entropy = entropy(data[ra:ra + rs]) if rs else 0.0
        pe["sections"].append(s)
    pe["is_pe"] = True
    return pe


def _watermark(data: bytes) -> Optional[str]:
    for w in WATERMARKS:
        if w in data:
            return w.decode()
    return None


def _weird_sections(pe: dict) -> List[str]:
    return [s.name for s in pe["sections"]
            if s.name and s.name not in STD_SECTIONS and not s.name.startswith(".")]


def _sec_of_rva(pe: dict, rva: int):
    for s in pe["sections"]:
        if s.va <= rva < s.va + max(s.vsize, s.raw_size):
            return s
    return None


def identify(path_or_data, path: str = "") -> dict:
    """判定是否 Code Virtualizer 保护。"""
    if isinstance(path_or_data, (bytes, bytearray)):
        data = bytes(path_or_data)
    else:
        data = open(path_or_data, "rb").read()
        path = path or path_or_data
    pe = parse_pe(data, path)
    if not pe["is_pe"]:
        return {"file": path, "is_pe": False, "error": pe["error"]}
    wm = _watermark(data)
    weird = _weird_sections(pe)
    ep_sec = _sec_of_rva(pe, pe["entry_rva"])
    ep_high = bool(ep_sec and ep_sec.entropy > 7.2)
    high = [s.name or "(unnamed)" for s in pe["sections"] if s.raw_size and s.entropy > 7.2]
    detected = bool(wm) or bool(weird) or (ep_high and high)
    return {"file": path, "is_pe": True, "is64": pe["is64"],
            "codevirtualizer_detected": detected, "watermark": wm,
            "random_named_sections": weird,
            "entry_section": ep_sec.name if ep_sec else None,
            "ep_high_entropy": ep_high, "high_entropy_sections": high,
            "num_sections": len(pe["sections"]),
            "image_base": hex(pe["image_base"]), "entry_rva": hex(pe["entry_rva"])}


def analyze(path_or_data, path: str = "") -> dict:
    """逐节熵/权限/数据目录/入口分析。"""
    if isinstance(path_or_data, (bytes, bytearray)):
        data = bytes(path_or_data)
    else:
        data = open(path_or_data, "rb").read()
        path = path or path_or_data
    pe = parse_pe(data, path)
    if not pe["is_pe"]:
        return {"file": path, "is_pe": False, "error": pe["error"]}
    ep_sec = _sec_of_rva(pe, pe["entry_rva"])
    weird = _weird_sections(pe)
    return {"file": path, "is64": pe["is64"], "subsystem": pe["subsystem"],
            "image_base": hex(pe["image_base"]), "entry_rva": hex(pe["entry_rva"]),
            "size_of_image": hex(pe["size_of_image"]),
            "data_directories": {k: {"rva": hex(v[0]), "size": v[1]}
                                 for k, v in pe["data_dirs"].items()},
            "sections": [{"name": s.name or "(unnamed)", "va": hex(s.va),
                          "vsize": hex(s.vsize), "rawsize": hex(s.raw_size),
                          "entropy": round(s.entropy, 3), "is_entry": (ep_sec is s),
                          "random_named": s.name in weird}
                         for s in pe["sections"]]}


def parse_license(path: str) -> dict:
    """解析 CVLicense.dat 信封 (长度/熵/头部), 不伪造许可。"""
    data = open(path, "rb").read()
    return {"file": path, "size": len(data), "entropy": round(entropy(data), 3),
            "header_hex": data[:16].hex(),
            "note": "CVLicense 为 Code Virtualizer 加密许可; 仅解析信封, 不伪造许可。"}
