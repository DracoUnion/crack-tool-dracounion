#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizeditor / pe — PE 资源目录解析核心 (纯标准库, 无 GUI 依赖)
============================================================

汇总自 crack-tool-py 里共用同一套 PE 资源目录解析核心的 4 个资源编辑器:
  - ResEdit_py               (x86/x64 Resource Editor)
  - ResourceHacker_py        (Angus Johnson)
  - ResScope_1.96_py         (Rainbow Workshop)
  - ResHacker_5.0Beta_py     (BigMicrow)

支持 32/64 位 PE, 解析资源目录三级树 (类型 -> 名称 -> 语言), 返回每个资源
的 (type_name, name, lang, data_bytes)。
"""

from __future__ import annotations

import struct
from typing import List, Tuple

# 资源类型 id -> 名称
RT = {
    1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG",
    6: "STRING", 7: "FONTDIR", 8: "FONT", 9: "ACCELERATOR", 10: "RCDATA",
    11: "MESSAGETABLE", 12: "GROUP_CURSOR", 14: "GROUP_ICON", 16: "VERSION",
    24: "MANIFEST",
}


def u16(b, o: int) -> int:
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o: int) -> int:
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o: int) -> int:
    return struct.unpack_from("<Q", b, o)[0]


class PE:
    """最小 PE 解析器, 仅覆盖资源目录编辑所需字段。"""

    def __init__(self, data: bytes):
        self.d = data
        self.valid = False
        self.bits = 32
        if data[:2] != b"MZ":
            return
        e = u32(data, 0x3C)
        if data[e:e + 4] != b"PE\x00\x00":
            return
        opt = e + 24
        self.bits = 64 if u16(data, opt) == 0x20B else 32
        self.base = u64(data, opt + 24) if self.bits == 64 else u32(data, opt + 28)
        ndd = u32(data, opt + (108 if self.bits == 64 else 92))
        dd = opt + (112 if self.bits == 64 else 96)
        self.res_rva = u32(data, dd + 2 * 8) if ndd >= 3 else 0
        self.res_size = u32(data, dd + 2 * 8 + 4) if ndd >= 3 else 0
        nsec = u16(data, e + 6)
        optsz = u16(data, e + 20)
        secoff = opt + optsz
        self.sections: List[Tuple[int, int, int, int]] = []
        for i in range(nsec):
            o = secoff + i * 40
            self.sections.append((u32(data, o + 12), u32(data, o + 8),
                                  u32(data, o + 20), u32(data, o + 16)))
        self.valid = True

    def rva2off(self, rva: int):
        """RVA -> 文件偏移; 不在任何节区返回 None。"""
        for va, vsz, raw, rsz in self.sections:
            if va <= rva < va + max(vsz, rsz):
                return raw + (rva - va)
        return None

    def _dir(self, base: int) -> List[Tuple[int, int]]:
        """解析一层资源目录, 返回 [(name_or_id, offset)]。"""
        d = self.d
        nnamed = u16(d, base + 12)
        nid = u16(d, base + 14)
        res: List[Tuple[int, int]] = []
        for i in range(nnamed + nid):
            o = base + 16 + i * 8
            name = u32(d, o)
            off = u32(d, o + 4)
            if name & 0x80000000:
                no = base + (name & 0x7FFFFFFF)
                ln = u16(d, no)
                nm = d[no + 2:no + 2 + ln * 2].decode("utf-16le", "ignore")
            else:
                nm = name
            res.append((nm, off))
        return res

    def resources(self) -> List[Tuple[object, int, int, bytes]]:
        """返回 [(type_name, name, lang, data_bytes)]。"""
        out: List[Tuple[object, int, int, bytes]] = []
        if not self.res_rva:
            return out
        base = self.rva2off(self.res_rva)
        if base is None:
            return out
        d = self.d
        types = self._dir(base)
        for tname_id, tsub in types:
            tname = RT.get(tname_id, str(tname_id)) if isinstance(tname_id, int) else tname_id
            tbase = base + (tsub & 0x7FFFFFFF)
            for n_id, nsub in self._dir(tbase):
                nbase = base + (nsub & 0x7FFFFFFF)
                for lang_id, dataent in self._dir(nbase):
                    doff = base + dataent
                    rva = u32(d, doff)
                    size = u32(d, doff + 4)
                    off = self.rva2off(rva)
                    blob = d[off:off + size] if off is not None else b""
                    out.append((tname, n_id, lang_id, blob))
        return out
