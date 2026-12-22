#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizpefix — 统一 Python CLI PE 分析/修复工具箱 (pure stdlib)
==================================================

把 crack-tool-py 里分散的 PE 工具 (不含查壳工具) 汇总到单一 CLI, 按子命令组织.

涵盖功能域 (对应 crack-tool-py 工具):
  PE 结构:        StudPE / LordPE / PETools / PEExplorer / CmpPE / ViewApi
                  -> info, headers, sections, imports, exports, resources,
                     reloc, tls, debug, bound, strings, hexdump, search, report
  导入/IAT 修复:  ImportREConstructor / ImportsFixer / IATRebulid /
                  CHimpREC / UniversalImportFixer
                  -> iat, rebuild-imports
  PE 比对/视图:   CmpPE+ (PySide6 GUI 原版, 此处保留 CLI 比对与轻量反汇编视图)
                  -> compare, disasm

用法:
  python -m wizpefix <子命令> <目标> [选项]
  python -m wizpefix --help
  python -m wizpefix <子命令> --help

示例:
  python -m wizpefix info notepad.exe
  python -m wizpefix sections notepad.exe --json
  python -m wizpefix imports notepad.exe
  python -m wizpefix iat notepad.exe
  python -m wizpefix exports notepad.exe
  python -m wizpefix bound notepad.exe
  python -m wizpefix resources notepad.exe
  python -m wizpefix reloc notepad.exe
  python -m wizpefix tls notepad.exe
  python -m wizpefix debug notepad.exe
  python -m wizpefix rebuild-imports notepad.exe fixed.exe
  python -m wizpefix strings notepad.exe
  python -m wizpefix hexdump notepad.exe 0x1000
  python -m wizpefix search notepad.exe "MZ"
  python -m wizpefix compare a.exe b.exe
  python -m wizpefix disasm notepad.exe 0x1000
  python -m wizpefix report notepad.exe out.txt

兼容 crack-tool-py 风格: python -m wizpefix <目标文件> <子命令> [..]
(若首参数是存在的文件且次参数是已知子命令, 自动交换为 <子命令> <文件>).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Callable, Dict, List, Optional

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

_HERE = os.path.dirname(os.path.abspath(__file__))
_PARENT = os.path.dirname(_HERE)
if _PARENT not in sys.path:
    sys.path.insert(0, _PARENT)

from wizpefix import (  # noqa: E402
    EXIT_FAILURE, EXIT_SUCCESS, EXIT_USAGE, __version__,
)
from wizpefix import pe as pe_mod  # noqa: E402


# --------------------------------------------------------------------------- #
# 输出辅助
# --------------------------------------------------------------------------- #
def _print(obj: Any, as_json: bool = False) -> None:
    if as_json:
        print(json.dumps(obj, ensure_ascii=False, indent=2))
    else:
        print(obj)


def _print_table(rows: List[List[str]], headers: List[str], as_json: bool = False) -> None:
    if as_json:
        _print([dict(zip(headers, r)) for r in rows], as_json=True)
        return
    if not rows:
        print("(none)")
        return
    widths = [len(h) for h in headers]
    for r in rows:
        for i, c in enumerate(r):
            widths[i] = max(widths[i], len(str(c)))
    line = "  ".join(h.ljust(w) for h, w in zip(headers, widths))
    print(line)
    print("  ".join("-" * w for w in widths))
    for r in rows:
        print("  ".join(str(c).ljust(w) for c, w in zip(r, widths)))


# --------------------------------------------------------------------------- #
# 辅助
# --------------------------------------------------------------------------- #
def _load(path: str):
    data, err = pe_mod.load_pe(path)
    if err is not None:
        print("[!] cannot read %s: %s" % (path, err), file=sys.stderr)
        return None, None
    pe = pe_mod.parse_pe(data, path)
    if not pe.is_pe:
        print("[!] %s: %s" % (path, pe.error or "not a PE"), file=sys.stderr)
        return None, None
    return data, pe


def _to_int(s: str) -> int:
    s = s.strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s, 10)


# --------------------------------------------------------------------------- #
# 子命令实现
# --------------------------------------------------------------------------- #
def cmd_info(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    s = pe.summary()
    if args.json:
        _print(s, as_json=True)
        return EXIT_SUCCESS
    print("== PE 头概要 ==")
    print("文件        : %s" % args.file)
    print("大小        : %d 字节" % s["size"])
    print("格式        : %s-bit (Machine=%s)" % (s["bits"], s["machine"]))
    print("基址        : %s  入口点: %s" % (s["image_base"], s["entry"]))
    print("镜像大小    : %s  头部大小: %s" % (s["size_of_image"], s["size_of_headers"]))
    print("节区对齐    : %s  文件对齐: %s" % (s["section_alignment"], s["file_alignment"]))
    print("校验和      : %s  时间戳: %s" % (s["checksum"], s["timestamp"]))
    print("子系统      : %s  DLL: %s" % (s["subsystem"], s["dll"]))
    print("DLL特征     : %s" % s["dll_characteristics"])
    print("节区数      : %s" % s["num_sections"])
    print("RVA条目数   : %s" % s["number_of_rva_and_sizes"])
    if s["is_dotnet"]:
        clr = s["clr"]
        print(".NET        : 是 (CLR v%d.%d, RVA=%s)" % (clr["major"], clr["minor"], clr["rva"]))
    else:
        print(".NET        : 否")
    print("\n数据目录:")
    _print_table(
        [[x["name"], x["rva"], x["size"], "yes" if x["present"] else "no"]
         for x in s["data_dirs"]],
        ["Name", "RVA", "Size", "Present"],
    )
    print("\n节区表:")
    _print_table(
        [[x["name"], x["va"], str(x["vsize"]), x["raw"], str(x["raw_size"]),
          str(x["entropy"]), x["flags"]] for x in s["sections"]],
        ["Name", "VA", "VSize", "Raw", "RawSize", "Entropy", "Flags"],
    )
    return EXIT_SUCCESS


def cmd_sections(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    rows = []
    for s in pe.sections:
        seg = pe.data[s.raw_address:s.raw_address + s.raw_size]
        rows.append([s.name, hex(s.virtual_address), str(s.virtual_size),
                     hex(s.raw_address), str(s.raw_size),
                     s.flags, "%.3f" % s.entropy])
    if args.json:
        _print([{"name": r[0], "va": r[1], "vsize": r[2], "raw": r[3],
                 "raw_size": r[4], "flags": r[5], "entropy": r[6]} for r in rows],
               as_json=True)
        return EXIT_SUCCESS
    print("== 节区表 ==")
    _print_table(rows, ["Name", "VA", "VSize", "Raw", "RawSize", "Flags", "Entropy"])
    return EXIT_SUCCESS


def cmd_imports(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    imports = pe_mod.parse_imports(pe)
    if args.json:
        _print([{"dll": imp.dll, "functions": imp.functions,
                 "oat_rva": hex(imp.oat_rva), "iat_rva": hex(imp.iat_rva)}
                for imp in imports], as_json=True)
        return EXIT_SUCCESS
    print("== 导入表 (DLL -> 函数) ==")
    if not imports:
        print("无导入表")
        return EXIT_SUCCESS
    for imp in imports:
        print("%s  (%d 个函数)  OAT=0x%X  IAT=0x%X" % (
            imp.dll, len(imp.functions), imp.oat_rva, imp.iat_rva))
        for fn in imp.functions:
            print("    %s" % fn)
    return EXIT_SUCCESS


def cmd_iat(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    imports = pe_mod.parse_imports(pe)
    rows = []
    for imp in imports:
        if not imp.iat_rva:
            continue
        j = 0
        while True:
            off = pe.rva_to_off(imp.iat_rva + j * 4)
            if off is None or off + 4 > len(pe.data):
                break
            val = int.from_bytes(pe.data[off:off + 4], "little")
            if val == 0:
                break
            name = imp.functions[j] if j < len(imp.functions) else "?"
            rows.append([hex(imp.iat_rva + j * 4), hex(pe.image_base + imp.iat_rva + j * 4),
                         hex(val), name])
            j += 1
    if args.json:
        _print([{"iat_rva": r[0], "iat_va": r[1], "value": r[2], "function": r[3]}
                for r in rows], as_json=True)
        return EXIT_SUCCESS
    print("== IAT 槽位 ==")
    if not rows:
        print("无 IAT 槽位")
        return EXIT_SUCCESS
    _print_table(rows, ["IAT RVA", "IAT VA", "Value", "Function"])
    return EXIT_SUCCESS


def cmd_exports(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    exports, dll = pe_mod.parse_exports(pe)
    if args.json:
        _print([{"name": e.name or "", "ordinal": e.ordinal,
                 "rva": hex(e.rva), "forwarder": e.forwarder} for e in exports],
               as_json=True)
        return EXIT_SUCCESS
    print("== 导出表 (模块: %s) ==" % dll)
    if not exports:
        print("无导出表")
        return EXIT_SUCCESS
    for e in exports:
        if e.name:
            print("  %-40s Ord:%04Xh  RVA=0x%X" % (e.name, e.ordinal, e.rva))
        else:
            print("  %-40s Ord:%04Xh  RVA=0x%X  (无名)" % ("<序号>", e.ordinal, e.rva))
    return EXIT_SUCCESS


def cmd_bound(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    bound = pe_mod.parse_bound_imports(pe)
    if args.json:
        _print(bound, as_json=True)
        return EXIT_SUCCESS
    print("== 绑定导入表 (BoundImport) ==")
    if not bound:
        print("无绑定导入表")
        return EXIT_SUCCESS
    for b in bound:
        print("  %-30s ts=0x%08X  numBoundModules=%d  crc=0x%08X" % (
            b["dll"], b["timestamp"], b["num_bound_modules"], b["crc"]))
    return EXIT_SUCCESS


def cmd_resources(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    resources = pe_mod.parse_resources(pe)
    if args.json:
        _print(resources, as_json=True)
        return EXIT_SUCCESS
    print("== 资源目录 ==")
    if not resources:
        print("无资源目录")
        return EXIT_SUCCESS
    for ln in resources:
        print(ln)
    return EXIT_SUCCESS


def cmd_reloc(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    reloc = pe_mod.parse_reloc(pe)
    if args.json:
        _print([{"page_rva": hex(b.page_rva), "block_size": hex(b.block_size),
                 "entries": [{"type": t, "final_rva": hex(r)} for t, r in b.entries]}
                for b in reloc], as_json=True)
        return EXIT_SUCCESS
    print("== 基址重定位表 ==")
    if not reloc:
        print("无重定位表")
        return EXIT_SUCCESS
    for b in reloc:
        print("BLOCK pageRVA=0x%X blockSize=0x%X  entries=%d" % (
            b.page_rva, b.block_size, len(b.entries)))
        for t, rva in b.entries:
            print("  type=%s(0x%X) offset -> finalRVA=0x%X" % (
                pe_mod.RELOC_TYPES.get(t, "TYPE_%d" % t), t, rva))
    return EXIT_SUCCESS


def cmd_tls(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    tls = pe_mod.parse_tls(pe)
    if args.json:
        _print(tls or {}, as_json=True)
        return EXIT_SUCCESS
    print("== TLS 目录 ==")
    if not tls:
        print("无 TLS 目录")
        return EXIT_SUCCESS
    for k, v in tls.items():
        print("  %s: %s" % (k, v))
    return EXIT_SUCCESS


def cmd_debug(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    debug = pe_mod.parse_debug(pe)
    if args.json:
        _print(debug, as_json=True)
        return EXIT_SUCCESS
    print("== 调试目录 ==")
    if not debug:
        print("无调试目录")
        return EXIT_SUCCESS
    for d in debug:
        print("  DEBUG[%s] type=%s(0x%s) ts=0x%s ver=%d.%d dataRVA=0x%s dataSize=0x%s" % (
            d["type"], d["type_name"], d["type_hex"], d["time_date_stamp"],
            d["major_version"], d["minor_version"], d["rva"], d["size"]))
    return EXIT_SUCCESS


def cmd_rebuild_imports(args) -> int:
    if not args.output:
        print("用法: rebuild-imports <输入> <输出>", file=sys.stderr)
        return EXIT_USAGE
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    data2 = bytearray(pe.data)
    count = 0
    imports = pe_mod.parse_imports(pe)
    for imp in imports:
        if not imp.iat_rva:
            continue
        j = 0
        while True:
            off = pe.rva_to_off(imp.iat_rva + j * 4)
            if off is None or off + 4 > len(data2):
                break
            val = int.from_bytes(data2[off:off + 4], "little")
            if val == 0:
                break
            import struct
            struct.pack_into("<I", data2, off, 0)
            count += 1
            j += 1
    with open(args.output, "wb") as f:
        f.write(bytes(data2))
    print("已重建 %d 个 IAT 槽位, 保存到: %s" % (count, args.output))
    return EXIT_SUCCESS


def cmd_strings(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    strs = pe_mod.extract_strings(pe.data, minlen=args.minlen)
    if args.json:
        _print([{"offset": hex(o), "enc": e, "text": t} for o, e, t in strs],
               as_json=True)
        return EXIT_SUCCESS
    print("== 字符串抽取 (%d) ==" % len(strs))
    for off, enc, s in strs:
        print("0x%08X [%s] %s" % (off, enc, s))
    return EXIT_SUCCESS


def cmd_hexdump(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    try:
        addr = int(args.addr, 0)
    except ValueError:
        print("invalid address", file=sys.stderr)
        return EXIT_FAILURE
    off = pe.rva_to_off(addr) if 0 < addr <= pe.size_of_image else None
    if off is None:
        off = addr if addr < len(pe.data) else None
    if off is None:
        print("address not mappable", file=sys.stderr)
        return EXIT_FAILURE
    length = args.length
    for i in range(0, length, 16):
        chunk = pe.data[off + i:off + i + 16]
        if not chunk:
            break
        hex_part = " ".join("%02X" % c for c in chunk)
        hex_part = "%-47s" % hex_part
        asc_part = "".join(chr(c) if 32 <= c < 127 else "." for c in chunk)
        print("%08X  %s  %s" % (addr + i, hex_part, asc_part))
    return EXIT_SUCCESS


def cmd_search(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    needle = args.pattern
    if needle.lower().startswith("0x"):
        pat = bytes.fromhex(needle[2:].replace(" ", ""))
        label = "hex"
    elif (all(ch in "0123456789abcdefABCDEF " for ch in needle)
          and len(needle.replace(" ", "")) % 2 == 0
          and len(needle.replace(" ", "")) >= 2):
        pat = bytes.fromhex(needle.replace(" ", ""))
        label = "hex"
    else:
        pat = needle.encode("latin1", "replace")
        label = "text"
    offs = pe_mod.search_bytes(pe.data, pat)
    if args.json:
        _print({"pattern": needle, "type": label,
                "offsets": ["0x%X" % o for o in offs]}, as_json=True)
        return EXIT_SUCCESS
    print("Search [%s] '%s' in %s: %d hit(s)" % (label, needle, args.file, len(offs)))
    for o in offs:
        print("  0x%08X" % o)
    return EXIT_SUCCESS


def cmd_disasm(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    try:
        addr = int(args.addr, 0)
    except ValueError:
        print("invalid address", file=sys.stderr)
        return EXIT_FAILURE
    off = pe.rva_to_off(addr) if 0 < addr <= pe.size_of_image else None
    if off is None:
        off = addr if addr < len(pe.data) else None
    if off is None:
        print("address not mappable", file=sys.stderr)
        return EXIT_FAILURE
    count = args.count
    print("== 轻量 x86 反汇编视图 (wizpefix) @ 0x%08X ==" % addr)
    n = 0
    cur = off
    while n < count and cur < len(pe.data):
        text, length = pe_mod.disasm_one(pe.data, cur)
        print("  0x%08X: %-24s %s" % (addr + (cur - off), text, ""))
        cur += length
        n += 1
    return EXIT_SUCCESS


def cmd_compare(args) -> int:
    result = pe_mod.compare_pe(args.file_a, args.file_b)
    if args.json:
        _print(result, as_json=True)
        return EXIT_SUCCESS if "error" not in result else EXIT_FAILURE
    if "error" in result:
        print("[!] %s" % result["error"], file=sys.stderr)
        return EXIT_FAILURE
    print("== PE 比对 (wizpefix) ==")
    print("文件 A: %s" % result["file_a"])
    print("文件 B: %s" % result["file_b"])
    print("Machine: A=%s B=%s" % (result["machine_a"], result["machine_b"]))
    print("Entry:   A=%s B=%s" % (result["entry_a"], result["entry_b"]))
    print("ImageBase: A=%s B=%s" % (result["image_base_a"], result["image_base_b"]))
    print("Subsystem: A=%s B=%s" % (result["subsystem_a"], result["subsystem_b"]))
    print("Sections: A=%d B=%d" % (result["sections_a"], result["sections_b"]))
    print("Size: A=%d B=%d" % (result["size_a"], result["size_b"]))
    print("Raw diff count: %d" % result["raw_diff_count"])
    print("\n节区比对:")
    _print_table(
        [[s["idx"], s["name_a"], s["name_b"], s["a"], s["b"],
          "yes" if s["same"] else "no"] for s in result["sections_compare"]],
        ["Idx", "Name A", "Name B", "A (VA VS RawPtr RawSize)", "B (..)", "Same"],
    )
    print("\n原始字节差异 (前 40):")
    for d in result["raw_diffs"]:
        print("  @0x%08X (%s) A=0x%02X B=0x%02X" % (
            d["offset"], d["section"], d["a"], d["b"] if d["b"] is not None else -1))
    return EXIT_SUCCESS


def cmd_report(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    s = pe.summary()
    imports = pe_mod.parse_imports(pe)
    exports, exp_dll = pe_mod.parse_exports(pe)
    bound = pe_mod.parse_bound_imports(pe)
    resources = pe_mod.parse_resources(pe)
    reloc = pe_mod.parse_reloc(pe)
    tls = pe_mod.parse_tls(pe)
    debug = pe_mod.parse_debug(pe)
    lines: List[str] = []
    lines.append("wizpefix PE 分析报告")
    lines.append("=" * 60)
    lines.append("文件: %s" % os.path.basename(args.file))
    lines.append("路径: %s" % args.file)
    lines.append("大小: %d 字节" % s["size"])
    lines.append("格式: %s-bit  Machine=%s  DLL=%s" % (s["bits"], s["machine"], s["dll"]))
    lines.append("基址: %s  入口点: %s  镜像大小: %s" % (
        s["image_base"], s["entry"], s["size_of_image"]))
    lines.append("节区对齐: %s  文件对齐: %s" % (s["section_alignment"], s["file_alignment"]))
    lines.append("校验和: %s  时间戳: %s" % (s["checksum"], s["timestamp"]))
    lines.append("子系统: %s  DLL特征: %s" % (s["subsystem"], s["dll_characteristics"]))
    lines.append("节区数: %s  .NET: %s" % (s["num_sections"], s["is_dotnet"]))
    lines.append("")
    lines.append("-- 节区 --")
    for x in s["sections"]:
        lines.append("  %-16s VA=%s VSZ=%s Raw=%s RSZ=%s Entropy=%s Flags=%s" % (
            x["name"], x["va"], x["vsize"], x["raw"], x["raw_size"], x["entropy"], x["flags"]))
    lines.append("")
    lines.append("-- 数据目录 --")
    for x in s["data_dirs"]:
        lines.append("  %-14s RVA=%s size=%s %s" % (
            x["name"], x["rva"], x["size"], "present" if x["present"] else "absent"))
    lines.append("")
    lines.append("-- 导入表 (%d 个模块) --" % len(imports))
    for imp in imports:
        lines.append("  %s  (%d)  OAT=0x%X  IAT=0x%X" % (
            imp.dll, len(imp.functions), imp.oat_rva, imp.iat_rva))
        for fn in imp.functions[:20]:
            lines.append("      %s" % fn)
        if len(imp.functions) > 20:
            lines.append("      ... (%d more)" % (len(imp.functions) - 20))
    lines.append("")
    lines.append("-- 导出表 (模块: %s, %d) --" % (exp_dll, len(exports)))
    for e in exports:
        lines.append("  %-40s Ord:%s  RVA=0x%X%s" % (
            e.name or "<noname>", e.ordinal, e.rva,
            " (forwarder)" if e.forwarder else ""))
    lines.append("")
    lines.append("-- 绑定导入 (BoundImport) (%d) --" % len(bound))
    for b in bound:
        lines.append("  %-30s ts=0x%08X  numBoundModules=%d  crc=0x%08X" % (
            b["dll"], b["timestamp"], b["num_bound_modules"], b["crc"]))
    lines.append("")
    lines.append("-- 资源目录 --")
    lines.extend(resources if resources else ["(无)"])
    lines.append("")
    lines.append("-- 重定位块 (%d) --" % len(reloc))
    for blk in reloc:
        lines.append("  page=0x%08X blockSize=0x%X  entries=%d" % (
            blk.page_rva, blk.block_size, len(blk.entries)))
    if tls:
        lines.append("")
        lines.append("-- TLS --")
        for k, v in tls.items():
            lines.append("  %s: %s" % (k, v))
    if debug:
        lines.append("")
        lines.append("-- 调试目录 (%d) --" % len(debug))
        for d in debug:
            lines.append("  DEBUG[%s] type=%s(0x%s) ts=0x%s dataRVA=0x%s size=0x%s" % (
                d["type"], d["type_name"], d["type_hex"], d["time_date_stamp"],
                d["rva"], d["size"]))
    text = "\n".join(lines)
    if args.output:
        with open(args.output, "w", encoding="utf-8", errors="replace") as f:
            f.write(text + "\n")
        print("报告已写出: %s" % args.output)
    else:
        print(text)
    return EXIT_SUCCESS


# --------------------------------------------------------------------------- #
# 参数构建
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wizpefix",
        description="Unified Python CLI PE analysis/fix toolkit (pure stdlib): "
                    "PE structure/imports/IAT/exports/resources/reloc/tls/debug/"
                    "bound, rebuild-imports, strings/hexdump/search, compare, disasm.",
    )
    p.add_argument("--version", action="store_true", help="show version")
    sub = p.add_subparsers(dest="command")

    def add_file(ap, with_output: bool = False):
        ap.add_argument("file", help="target PE file")
        ap.add_argument("--json", action="store_true", help="JSON output")
        if with_output:
            ap.add_argument("output", help="output file")

    # PE 结构
    ap = sub.add_parser("info", help="PE 头概要"); add_file(ap)
    ap = sub.add_parser("sections", help="节区表"); add_file(ap)
    ap = sub.add_parser("imports", help="导入表"); add_file(ap)
    ap = sub.add_parser("iat", help="IAT 槽位列表"); add_file(ap)
    ap = sub.add_parser("exports", help="导出表"); add_file(ap)
    ap = sub.add_parser("bound", help="绑定导入表 (BoundImport)"); add_file(ap)
    ap = sub.add_parser("resources", help="资源目录树"); add_file(ap)
    ap = sub.add_parser("reloc", help="基址重定位表"); add_file(ap)
    ap = sub.add_parser("tls", help="TLS 目录"); add_file(ap)
    ap = sub.add_parser("debug", help="调试目录"); add_file(ap)

    # 导入/IAT 修复
    ap = sub.add_parser("rebuild-imports", help="把 IAT 每项置 0 并保存 (模拟 IAT 重建/去绑定)")
    ap.add_argument("file"); ap.add_argument("output")

    # 实用工具
    ap = sub.add_parser("strings", help="提取 ASCII 字符串")
    ap.add_argument("file"); ap.add_argument("--minlen", type=int, default=4)
    ap.add_argument("--json", action="store_true")
    ap = sub.add_parser("hexdump", help="十六进制转储")
    ap.add_argument("file"); ap.add_argument("addr", help="RVA/VA 或文件偏移 (0x..)")
    ap.add_argument("--len", type=int, default=256, dest="length")
    ap.add_argument("--json", action="store_true")
    ap = sub.add_parser("search", help="按十六进制/文本搜索")
    ap.add_argument("file"); ap.add_argument("pattern", help="hex (e.g. 48 8B ?? 05) 或 文本")
    ap.add_argument("--json", action="store_true")

    # PE 比对 / 轻量反汇编
    ap = sub.add_parser("compare", help="双文件 PE 比对 (CmpPE+ 风格)")
    ap.add_argument("file_a"); ap.add_argument("file_b")
    ap.add_argument("--json", action="store_true")
    ap = sub.add_parser("disasm", help="轻量 x86 反汇编视图 (CmpPE+ 风格)")
    ap.add_argument("file"); ap.add_argument("addr", help="RVA/VA 或文件偏移 (0x..)")
    ap.add_argument("--count", type=int, default=32)

    # 报告
    ap = sub.add_parser("report", help="生成 PE 分析文本报告")
    ap.add_argument("file"); ap.add_argument("output", nargs="?", default=None)

    return p


_HANDLERS: Dict[str, Callable] = {
    "info": cmd_info, "sections": cmd_sections, "imports": cmd_imports,
    "iat": cmd_iat, "exports": cmd_exports, "bound": cmd_bound,
    "resources": cmd_resources, "reloc": cmd_reloc, "tls": cmd_tls,
    "debug": cmd_debug, "rebuild-imports": cmd_rebuild_imports,
    "strings": cmd_strings, "hexdump": cmd_hexdump, "search": cmd_search,
    "compare": cmd_compare, "disasm": cmd_disasm, "report": cmd_report,
}


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    if argv is None:
        argv = sys.argv[1:]
    argv = list(argv)
    if len(argv) >= 1 and argv[0] == "--version":
        print("wizpefix %s" % __version__)
        return EXIT_SUCCESS
    # 兼容 crack-tool-py 风格: python -m wizpefix <文件> <子命令> [..]
    if (len(argv) >= 2 and argv[0] not in ("--version", "--help", "-h")
            and os.path.exists(argv[0]) and argv[1] in _HANDLERS):
        argv = [argv[1], argv[0]] + argv[2:]
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return EXIT_USAGE
    handler = _HANDLERS.get(args.command)
    if handler is None:
        print("unknown command: %s" % args.command)
        return EXIT_USAGE
    try:
        return handler(args)
    except BrokenPipeError:
        return EXIT_SUCCESS
    except Exception as e:  # pragma: no cover
        print("error: %s" % e, file=sys.stderr)
        return EXIT_FAILURE


if __name__ == "__main__":
    sys.exit(main())
