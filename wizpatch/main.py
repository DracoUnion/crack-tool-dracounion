#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizpatch — 统一 Python CLI 补丁工具箱 (pure stdlib)
==================================================

把 crack-tool-py 里分散的补丁工具汇总到单一 CLI, 按子命令组织.

涵盖功能域 (对应 crack-tool-py 工具):
  字节级差分:        sakura_patch (樱花补丁)
                   -> diff / make / apply / verify
  项目式补丁:        AT4RE Patcher / dUP2
                   -> apply (offset/VA/RVA/searchreplace/text/registry/verify)
                     / verify / makeproject
  静态/加载器补丁:   Advanced Loader Generator / LAG Loader Generater
                   -> generate (自包含 loader) / applyfile (静态文件补丁)
  内联挂钩:          XH补丁制作工具 / HzorInline
                   -> hook / checkhook / build / free / script
  PE 比对/视图:      dUP2 / Baymax Patch Tools
                   -> compare / plugins / info / sections / imports / exports / iat
  实用工具:          strings / hexdump / search / sniff (串行号嗅探)

用法:
  python -m wizpatch <子命令> <目标> [选项]
  python -m wizpatch --help
  python -m wizpatch <子命令> --help

示例:
  python -m wizpatch info notepad.exe
  python -m wizpatch diff a.exe b.exe -o patch.py
  python -m wizpatch apply target.exe patch.json
  python -m wizpatch verify target.exe patch.json
  python -m wizpatch compare a.exe b.exe
  python -m wizpatch hook user32.dll MessageBoxA
  python -m wizpatch generate target.exe --patch spec.json -o loader.py
  python -m wizpatch applyfile target.exe spec.json
  python -m wizpatch build target.exe module.script -o out.exe
  python -m wizpatch report target.exe out.txt
  python -m wizpatch strings target.exe
  python -m wizpatch hexdump target.exe 0x1000
  python -m wizpatch search target.exe "MZ"
  python -m wizpatch sniff target.exe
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

from wizpatch import (  # noqa: E402
    EXIT_FAILURE, EXIT_SUCCESS, EXIT_USAGE, __version__,
)
from wizpatch import pe as pe_mod  # noqa: E402
from wizpatch import diff as diff_mod  # noqa: E402
from wizpatch import project as project_mod  # noqa: E402
from wizpatch import loader as loader_mod  # noqa: E402
from wizpatch import hook as hook_mod  # noqa: E402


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
    return int(s, 0) if s.lower().startswith("0x") else int(s, 10)


# --------------------------------------------------------------------------- #
# PE 分析子命令 (复用 wizpefix 风格)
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
        print("  DEBUG[%s] type=%s(0x%s) ts=0x%s ver=%d.%d dataRVA=0x%s size=0x%s" % (
            d["type"], d["type_name"], d["type_hex"], d["time_date_stamp"],
            d["major_version"], d["minor_version"], d["rva"], d["size"]))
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


def cmd_sniff(args) -> int:
    """串行号嗅探启发式 (AT4RE 风格)."""
    try:
        with open(args.file, "rb") as f:
            data = f.read()
    except OSError as e:
        print("Error: cannot read file: %s" % e, file=sys.stderr)
        return EXIT_FAILURE
    import re
    _SERIAL_RE = re.compile(r"\b[A-Z0-9]{4}(?:[- ][A-Z0-9]{4}){2,5}\b")
    _KEYISH_RE = re.compile(r"\b[A-Z0-9]{5,}(?:-[A-Z0-9]{5,}){1,}\b")
    _CONTEXT_WORDS = re.compile(
        r"serial|cd.?key|product.?key|registration|activation|license|licence|"
        r"keygen|unlock|register.?number|\bkey\b", re.IGNORECASE)

    def _extract_strings(data: bytes, minlen: int = 4):
        results = []
        n = len(data)
        printable = bytes(range(0x20, 0x7F))
        i = 0
        while i < n:
            j = i
            while j < n and data[j:j + 1] in printable:
                j += 1
            if j - i >= minlen:
                results.append((i, data[i:j].decode("latin-1", errors="replace")))
            i = j + 1
        # UTF-16LE
        i = 0
        while i + 1 < n:
            j = i
            chars = []
            while j + 1 < n and 0x20 <= data[j] < 0x7F and data[j + 1] == 0:
                chars.append(chr(data[j]))
                j += 2
            if len(chars) >= minlen:
                results.append((i, "".join(chars)))
            i = j + 1 if j == i else j + 2
        results.sort(key=lambda x: x[0])
        return results

    serial_candidates = []
    key_candidates = []
    context_hits = []
    seen = set()
    for off, text in _extract_strings(data, 4):
        for m in _SERIAL_RE.finditer(text):
            key = (off + m.start(), m.group(0))
            if key in seen:
                continue
            seen.add(key)
            serial_candidates.append((off + m.start(), m.group(0)))
        for m in _KEYISH_RE.finditer(text):
            key = ("k", off + m.start(), m.group(0))
            if key in seen:
                continue
            seen.add(key)
            key_candidates.append((off + m.start(), m.group(0)))
        if _CONTEXT_WORDS.search(text):
            context_hits.append((off, text))

    print("== 串行号嗅探启发式: %s ==" % args.file)
    print("大小 %d 字节, CRC32 %s" % (len(data), diff_mod.crc32_bytes(data)))
    print("")
    print("-- 串行号字符串 (XXXX-XXXX-...): %d ==" % len(serial_candidates))
    for off, s in serial_candidates[:40]:
        print("  @0x%08X  %s" % (off, s))
    if len(serial_candidates) > 40:
        print("  ... (%d more)" % (len(serial_candidates) - 40))
    print("")
    print("-- 关键字符串 (多块 alnum): %d ==" % len(key_candidates))
    for off, s in key_candidates[:40]:
        print("  @0x%08X  %s" % (off, s))
    if len(key_candidates) > 40:
        print("  ... (%d more)" % (len(key_candidates) - 40))
    print("")
    print("-- 上下文字符串 (serial/key/license 关键字): %d ==" % len(context_hits))
    for off, s in context_hits[:30]:
        snippet = s if len(s) <= 60 else s[:57] + "..."
        print("  @0x%08X  %s" % (off, snippet))
    if len(context_hits) > 30:
        print("  ... (%d more)" % (len(context_hits) - 30))
    print("")
    print("NOTE: 启发式结果, 仅供人工审核.")
    return EXIT_SUCCESS


# --------------------------------------------------------------------------- #
# 差分子命令 (sakura)
# --------------------------------------------------------------------------- #
def cmd_diff(args) -> int:
    try:
        orig = diff_mod.read_file(args.orig)
        mod = diff_mod.read_file(args.modified)
    except OSError as e:
        print("Error: %s" % e, file=sys.stderr)
        return EXIT_FAILURE
    doc = diff_mod.build_diff_doc(args.orig, args.modified, orig, mod)
    print("== 字节级差分 (sakura) ==")
    print("原始文件: %s (%d bytes, CRC32 %s)" % (
        doc["original"]["path"], doc["original"]["size"], doc["original"]["crc32"]))
    print("修改文件: %s (%d bytes, CRC32 %s)" % (
        doc["modified"]["path"], doc["modified"]["size"], doc["modified"]["crc32"]))
    print("差分段数: %d" % doc["patch_count"])
    out_py = args.output
    base, _ext = os.path.splitext(out_py)
    json_path = base + ".json"
    try:
        with open(out_py, "w", encoding="utf-8") as f:
            f.write(diff_mod.emit_patch_script(doc))
    except OSError as e:
        print("Error: cannot write patch script: %s" % e, file=sys.stderr)
        return EXIT_FAILURE
    try:
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(doc, f, ensure_ascii=False, indent=2)
    except OSError as e:
        print("Error: cannot write JSON diff: %s" % e, file=sys.stderr)
        return EXIT_FAILURE
    print("补丁脚本: %s" % out_py)
    print("JSON 差分: %s" % json_path)
    return EXIT_SUCCESS


def cmd_apply_diff(args) -> int:
    ok, msg = diff_mod.apply_diff(args.file, args.diff, args.output,
                                  verify=not args.no_verify)
    print(msg)
    return EXIT_SUCCESS if ok else EXIT_FAILURE


def cmd_verify_diff(args) -> int:
    ok, msg = diff_mod.verify_diff(args.file, args.diff)
    print(msg)
    return EXIT_SUCCESS if ok else EXIT_FAILURE


# --------------------------------------------------------------------------- #
# 项目式补丁 (AT4RE/dUP2)
# --------------------------------------------------------------------------- #
def cmd_apply_project(args) -> int:
    return project_mod.cmd_apply(args)


def cmd_verify_project(args) -> int:
    return project_mod.cmd_verify(args)


def cmd_makeproject(args) -> int:
    return project_mod.cmd_makeproject(args)


# --------------------------------------------------------------------------- #
# 加载器补丁 (advancedloader/LAG)
# --------------------------------------------------------------------------- #
def cmd_generate(args) -> int:
    ok, msg = loader_mod.generate(args.target, args.patch, args.output)
    print(msg)
    return EXIT_SUCCESS if ok else EXIT_FAILURE


def cmd_applyfile(args) -> int:
    ok, msg = loader_mod.applyfile(args.target, args.spec, args.output)
    print(msg)
    return EXIT_SUCCESS if ok else EXIT_FAILURE


# --------------------------------------------------------------------------- #
# 内联挂钩 (xhpatch/hzorinline)
# --------------------------------------------------------------------------- #
def cmd_hook(args) -> int:
    return hook_mod.cmd_hook(args)


def cmd_checkhook(args) -> int:
    return hook_mod.cmd_checkhook(args)


def cmd_build(args) -> int:
    return hook_mod.cmd_build(args)


def cmd_free(args) -> int:
    return hook_mod.cmd_free(args)


def cmd_script(args) -> int:
    return hook_mod.cmd_script(args)


# --------------------------------------------------------------------------- #
# PE 比对/报告/插件
# --------------------------------------------------------------------------- #
def cmd_compare(args) -> int:
    try:
        result = pe_mod.compare_pe(args.file_a, args.file_b)
    except Exception as e:
        print("Error: %s" % e, file=sys.stderr)
        return EXIT_FAILURE
    if args.json:
        _print(result, as_json=True)
        return EXIT_SUCCESS if "error" not in result else EXIT_FAILURE
    if "error" in result:
        print("[!] %s" % result["error"], file=sys.stderr)
        return EXIT_FAILURE
    print("== PE 比对 (wizpatch) ==")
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
            d["offset"], d["section"], d["a"],
            d["b"] if d["b"] is not None else -1))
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
    lines.append("wizpatch 补丁分析报告")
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


def cmd_plugins(args) -> int:
    """baymax 风格的 PlugIn/Tools 描述符检查."""
    plug_dir = args.dir or os.path.join(
        r"D:\Program Files\crack-tool-patcher",
        "BaymaxPatchTools_3.1.3",
        "Baymax Patch Tools3.1.3",
        "PlugIn",
    )
    tools_dir = args.dir or os.path.join(
        r"D:\Program Files\crack-tool-patcher",
        "BaymaxPatchTools_3.1.3",
        "Baymax Patch Tools3.1.3",
        "Tools",
    )
    print("== Baymax 插件检查 ==")
    print("PlugIn 目录: %s" % plug_dir)
    if os.path.isdir(plug_dir):
        for fn in sorted(os.listdir(plug_dir)):
            if fn.lower().endswith(".dll"):
                print("  插件: %s" % fn)
    else:
        print("  (未找到 PlugIn 目录)")
    print("Tools 目录: %s" % tools_dir)
    if os.path.isdir(tools_dir):
        for fn in sorted(os.listdir(tools_dir)):
            if fn.lower().endswith(".dll"):
                print("  工具: %s" % fn)
    else:
        print("  (未找到 Tools 目录)")
    return EXIT_SUCCESS


# --------------------------------------------------------------------------- #
# 参数构建
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wizpatch",
        description="Unified Python CLI patch toolkit (pure stdlib): "
                    "sakura diff/apply/verify, AT4RE/dUP2 project patcher, "
                    "Advanced Loader/LAG generate/applyfile, XH/HzorInline hook, "
                    "dUP2/Baymax compare/report.",
    )
    p.add_argument("--version", action="store_true", help="show version")
    sub = p.add_subparsers(dest="command")

    def add_file(ap, with_output: bool = False):
        ap.add_argument("file", help="target file")
        ap.add_argument("--json", action="store_true", help="JSON output")
        if with_output:
            ap.add_argument("output", help="output file")

    # PE 分析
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

    # 差分 (sakura)
    ap = sub.add_parser("diff", help="字节级差分 -> JSON + 自包含补丁脚本")
    ap.add_argument("orig"); ap.add_argument("modified")
    ap.add_argument("-o", "--output", default="patch.py",
                    help="输出补丁脚本路径 (默认 patch.py，同时写同名 .json)")
    ap = sub.add_parser("apply", help="应用 JSON 差分到目标文件")
    ap.add_argument("file"); ap.add_argument("diff")
    ap.add_argument("-o", "--output", default=None, help="输出路径 (默认原地覆盖)")
    ap.add_argument("--no-verify", action="store_true", help="跳过大小/CRC校验")
    ap = sub.add_parser("verify", help="校验目标文件是否匹配差分原始文件")
    ap.add_argument("file"); ap.add_argument("diff")

    # 项目式补丁 (AT4RE/dUP2)
    ap = sub.add_parser("apply-project", help="应用项目 JSON 补丁 (AT4RE/dUP2 风格)")
    ap.add_argument("file"); ap.add_argument("project")
    ap.add_argument("-o", "--output", default=None, help="输出路径")
    ap.add_argument("--apply-registry", action="store_true", help="写真实注册表")
    ap.add_argument("--no-preserve-time", action="store_true",
                    help="不保留原文件 mtime")
    ap = sub.add_parser("verify-project", help="仅运行项目文件校验")
    ap.add_argument("file"); ap.add_argument("project")
    ap = sub.add_parser("makeproject", help="生成入门项目 JSON (dUP2 风格)")
    ap.add_argument("offset"); ap.add_argument("data")
    ap.add_argument("--name", help="项目名")
    ap.add_argument("-o", "--output", default="project.json", help="输出项目路径")

    # 加载器补丁 (advancedloader/LAG)
    ap = sub.add_parser("generate", help="生成自包含 loader 脚本")
    ap.add_argument("target"); ap.add_argument("--patch", required=True, help="spec.json")
    ap.add_argument("-o", "--output", default="loader.py", help="输出 loader 脚本路径")
    ap = sub.add_parser("applyfile", help="静态文件补丁 (advancedloader/LAG 风格)")
    ap.add_argument("target"); ap.add_argument("spec", help="spec.json")
    ap.add_argument("-o", "--output", default=None, help="输出路径")

    # 内联挂钩 (XH/HzorInline)
    ap = sub.add_parser("hook", help="生成 5 字节 E9 内联挂钩方案")
    ap.add_argument("dll", nargs="?"); ap.add_argument("func", nargs="?")
    ap.add_argument("--list", action="store_true", help="列出全部可挂 API")
    ap.add_argument("--db-dir", help="Inline Hook 数据库目录")
    ap.add_argument("--hook-addr", help="API 入口 VA (默认 0x00401000)")
    ap.add_argument("--cave-addr", help="代码洞 VA (默认 0x00500000)")
    ap.add_argument("--tramp-addr", help="蹦床 VA (默认 cave+0x100)")
    ap.add_argument("--orig-bytes", help="被覆盖的原始 5 字节 (hex)")
    ap.add_argument("--assemble", action="store_true", help="打印 NASM 风格清单")
    ap = sub.add_parser("checkhook", help="列出指定 DLL 的可挂 API")
    ap.add_argument("dll"); ap.add_argument("--db-dir", help="Inline Hook 数据库目录")
    ap = sub.add_parser("build", help="HzorInline 脚本构建器")
    ap.add_argument("target"); ap.add_argument("script")
    ap.add_argument("-o", "--output", default=None, help="输出路径")
    ap = sub.add_parser("free", help="查找文件空闲空间 (连续 0 填充区)")
    ap.add_argument("file"); ap.add_argument("--min", type=int, default=16, dest="min")
    ap = sub.add_parser("script", help="处理模块脚本")
    ap.add_argument("script"); ap.add_argument("target", nargs="?", default=None)

    # 比对/报告/插件
    ap = sub.add_parser("compare", help="双文件 PE 比对")
    ap.add_argument("file_a"); ap.add_argument("file_b")
    ap.add_argument("--json", action="store_true")
    ap = sub.add_parser("report", help="生成补丁分析文本报告")
    ap.add_argument("file"); ap.add_argument("output", nargs="?", default=None)
    ap = sub.add_parser("plugins", help="Baymax PlugIn/Tools 描述符检查")
    ap.add_argument("--dir", help="插件目录")
    ap = sub.add_parser("sniff", help="串行号嗅探启发式 (AT4RE 风格)")
    ap.add_argument("file")

    return p


_HANDLERS: Dict[str, Callable] = {
    "info": cmd_info, "sections": cmd_sections, "imports": cmd_imports,
    "iat": cmd_iat, "exports": cmd_exports, "bound": cmd_bound,
    "resources": cmd_resources, "reloc": cmd_reloc, "tls": cmd_tls,
    "debug": cmd_debug, "strings": cmd_strings, "hexdump": cmd_hexdump,
    "search": cmd_search, "sniff": cmd_sniff,
    "diff": cmd_diff, "apply": cmd_apply_diff, "verify": cmd_verify_diff,
    "apply-project": cmd_apply_project, "verify-project": cmd_verify_project,
    "makeproject": cmd_makeproject,
    "generate": cmd_generate, "applyfile": cmd_applyfile,
    "hook": cmd_hook, "checkhook": cmd_checkhook,
    "build": cmd_build, "free": cmd_free, "script": cmd_script,
    "compare": cmd_compare, "report": cmd_report, "plugins": cmd_plugins,
}


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    if argv is None:
        argv = sys.argv[1:]
    argv = list(argv)
    if len(argv) >= 1 and argv[0] == "--version":
        print("wizpatch %s" % __version__)
        return EXIT_SUCCESS
    # 兼容 crack-tool-py 风格: python -m wizpatch <文件> <子命令> [..]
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
