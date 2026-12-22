#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizjava — 原生 ELF .so 分析纯逻辑 (无 Qt 依赖, 可单独导入测试)
==================================================================

对应 crack-tool-py 的 JEB_4.26.0_demo_by_CXV_py 的 ELF 分支:
  解析 ELF .so (32/64 位, 小/大端): machine/节区表, 以及 (尽力) 导出/导入
  动态符号 (dynsym)。JEB 原重写仅取节区计数; 本模块补全节区名与动态符号
  以支撑 GUI 的"导出/导入符号"视图。
"""

from __future__ import annotations

import struct


class ElfError(Exception):
    pass


_MACHINE = {3: "EM_386", 62: "EM_X86_64", 40: "EM_ARM", 80: "EM_MIPS",
            183: "EM_AARCH64", 93: "EM_PPC64", 243: "EM_LOONGARCH"}


def _shdr_field(data, o, is64, end, name):
    """按显式偏移读 section header 字段 (32/64 位布局不同)。"""
    if is64:
        off = {"name": 0, "type": 4, "flags": 8, "addr": 16, "offset": 24,
               "size": 32, "link": 40, "info": 44, "entsize": 56}
        fmt = {"name": "I", "type": "I", "flags": "Q", "addr": "Q", "offset": "Q",
               "size": "Q", "link": "I", "info": "I", "entsize": "Q"}
    else:
        off = {"name": 0, "type": 4, "flags": 8, "addr": 12, "offset": 16,
               "size": 20, "link": 24, "info": 28, "entsize": 36}
        fmt = {"name": "I", "type": "I", "flags": "I", "addr": "I", "offset": "I",
               "size": "I", "link": "I", "info": "I", "entsize": "I"}
    return struct.unpack_from(end + fmt[name], data, o + off[name])[0]


def _read_str(tab: bytes, idx: int) -> str:
    e = tab.find(b"\0", idx)
    return tab[idx:e if e >= 0 else len(tab)].decode("utf-8", "replace")


def elf_analyze(data: bytes) -> dict:
    """解析 ELF, 返回 {is64,endian,machine,sections,export,import}。"""
    if data[:4] != b"\x7fELF":
        raise ElfError("非 ELF 文件")
    is64 = data[4] == 2
    little = data[5] == 1
    end = "<" if little else ">"
    machine = struct.unpack_from(end + "H", data, 18)[0]
    shoff = struct.unpack_from(end + ("Q" if is64 else "I"), data,
                               40 if is64 else 32)[0]
    shentsize, shnum, shstrndx = struct.unpack_from(end + "HHH", data,
                                                     58 if is64 else 46)
    # strtab
    strtab = data
    if 0 < shstrndx < shnum and shoff:
        so = shoff + shstrndx * shentsize
        loff = _shdr_field(data, so, is64, end, "offset")
        lsz = _shdr_field(data, so, is64, end, "size")
        strtab = data[loff:loff + lsz]
    sections = []
    for i in range(shnum):
        o = shoff + i * shentsize
        nm = _read_str(strtab, _shdr_field(data, o, is64, end, "name"))
        off = _shdr_field(data, o, is64, end, "offset")
        sz = _shdr_field(data, o, is64, end, "size")
        sections.append((nm, sz))
    exports, imports = _dynsym(data, shnum, shoff, shentsize, is64, end, sections)
    return {"is64": is64, "endian": "little" if little else "big",
            "machine": _MACHINE.get(machine, "EM_#%d" % machine),
            "sections": sections, "exports": exports, "imports": imports}


def _dynsym(data, shnum, shoff, shentsize, is64, end, sections):
    """尽力解析 .dynsym/.symtab, 分离导出 (值非 0) 与导入 (值 0)。"""
    exports: list = []
    imports: list = []
    for i, (nm, _size) in enumerate(sections):
        if nm not in (".dynsym", ".symtab"):
            continue
        o = shoff + i * shentsize
        if _shdr_field(data, o, is64, end, "type") != 0x0002:  # SHT_SYMTAB
            continue
        nsym = _shdr_field(data, o, is64, end, "size") // (24 if is64 else 16)
        link = _shdr_field(data, o, is64, end, "link")
        soff = _shdr_field(data, o, is64, end, "offset")
        strtab = data
        if link < shnum:
            lo = shoff + link * shentsize
            loff = _shdr_field(data, lo, is64, end, "offset")
            lsz = _shdr_field(data, lo, is64, end, "size")
            strtab = data[loff:loff + lsz]
        p = soff
        for _ in range(nsym):
            if is64:
                name_i, _s, info, _desc, _oth, _vis, _sh, val = \
                    struct.unpack_from(end + "IIIBBHII", data, p)
                p += 24
            else:
                name_i, val, _s, info, _oth, _sh = \
                    struct.unpack_from(end + "IIHBBH", data, p)
                p += 16
            nm2 = _read_str(strtab, name_i)
            if not nm2:
                continue
            bind = (info >> 4) & 0xF
            stype = info & 0xF
            if stype in (1, 2):  # OBJECT/FUNC
                if val == 0:
                    imports.append(nm2)
                elif bind == 1:  # GLOBAL
                    exports.append(nm2)
    return exports, imports


# ============================================================ 自检
def selftest() -> int:
    import struct as _s

    ok = 0
    fail = 0

    def check(n, c):
        nonlocal ok, fail
        print("  [%s] %s" % ("OK " if c else "ERR", n))
        if c:
            ok += 1
        else:
            fail += 1

    # 最小 32 位 ELF 头 (无节区)
    eh = bytearray(52)
    eh[0:4] = b"\x7fELF"
    eh[4] = 1
    eh[5] = 1
    _s.pack_into("<HH", eh, 16, 3, 3)  # EM_386, ET_DYN
    el = elf_analyze(bytes(eh))
    check("ELF 解析 machine=EM_386", el["machine"] == "EM_386")
    check("ELF 32 位小端", el["is64"] is False and el["endian"] == "little")
    try:
        elf_analyze(b"\x7fELX")
        check("非 ELF 抛异常", False)
    except ElfError:
        check("非 ELF 抛异常", True)
    print("结果: %d 通过, %d 失败" % (ok, fail))
    return 0 if fail == 0 else 1
