#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizunpacker — 统一 Python CLI 脱壳工具 (pure stdlib)
==================================================

把 crack-tool-py 里分散的脱壳工具汇总到单一 CLI, 按子命令组织.

涵盖壳/保护器 (检测 + 脱壳/抽取):
  ASPack, UPX, FSG, PECompact, ASProtect, ExeCryptor,
  Mpress(.NET), Enigma Virtual Box, Molebox, Obsidium/VMProtect,
  RLPack, Themida/WinLicense, .NET (CLR 识别)

脱壳方式:
  - 静态解压 (UPX NRV / FSG aPPack / Mpress LZMAT / EnigmaVB aPLib / Molebox LZSS)
  - Windows run-and-dump (CreateProcess + ReadProcessMemory, ctypes)
  - 节区清零/导入表重建 (ASPack kill-loader-section, UIF IAT 重建)

用法:
  python -m wizunpacker <子命令> <目标> [选项]
  python -m wizunpacker --help
  python -m wizunpacker <子命令> --help

示例:
  python -m wizunpacker scan suspicious.exe --json
  python -m wizunpacker detect packed.exe --all
  python -m wizunpacker info packed.exe
  python -m wizunpacker sections packed.exe --json
  python -m wizunpacker imports packed.exe
  python -m wizunpacker unpack packed.exe out.exe
  python -m wizunpacker extract enigma.exe out_dir
  python -m wizunpacker iat packed.exe
  python -m wizunpacker rebuild-imports packed.exe fixed.exe
  python -m wizunpacker report packed.exe report.txt
  python -m wizunpacker strings packed.exe
  python -m wizunpacker hexdump packed.exe 0x1000
  python -m wizunpacker search packed.exe "UPX!"

兼容 crack-tool-py 风格: python -m wizunpacker <目标文件> <子命令> [..]
(若首参数是存在的文件且次参数是已知子命令, 自动交换为 <子命令> <文件>).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Callable, Dict, List, Optional, Tuple

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

# 确保以脚本方式运行时也能导入 wizunpacker 包
_HERE = os.path.dirname(os.path.abspath(__file__))
_PARENT = os.path.dirname(_HERE)
if _PARENT not in sys.path:
    sys.path.insert(0, _PARENT)

from wizunpacker import (  # noqa: E402
    EXIT_FAILURE, EXIT_SUCCESS, EXIT_USAGE, __version__,
)
from wizunpacker import pe as pe_mod  # noqa: E402
from wizunpacker import signatures as sig_mod  # noqa: E402
from wizunpacker import decompress as dec_mod  # noqa: E402
from wizunpacker import dump as dump_mod  # noqa: E402
from wizunpacker import extract as ext_mod  # noqa: E402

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
# 子命令实现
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


def cmd_scan(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    result = sig_mod.scan(pe, report_all=args.all)
    if args.json:
        _print(result, as_json=True)
    else:
        b = result["best"]
        print("== 壳/保护器检测 (wizunpacker) ==")
        print("文件        : %s" % os.path.basename(args.file))
        print("格式        : %s-bit PE" % (64 if pe.is64 else 32))
        print("入口点      : %s  基址: %s" % (b.get("entry", hex(pe.entry_rva)), hex(pe.image_base)))
        print("节区        : %s" % ", ".join(result["sections"]))
        print("最佳匹配    : %s  (置信度 %.2f)" % (b["packer"], b["confidence"]))
        if b["version"]:
            print("版本        : %s" % b["version"])
        print("可脱壳      : %s  方式: %s" % (b["unpackable"], b["method"] or "-"))
        if b["indicators"]:
            print("依据:")
            for ind in b["indicators"]:
                print("   - %s" % ind)
        if args.all and result.get("all"):
            print("\n全部匹配:")
            for r in result["all"]:
                print("  %-20s conf=%.2f  %s" % (r["packer"], r["confidence"],
                                                    ", ".join(r["indicators"]) or "(无)"))
    rc = EXIT_SUCCESS if result["best"]["packer"] != "unknown" else EXIT_FAILURE
    return rc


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
    print("校验和      : %s  时间戳: %s" % (s["checksum"], s["timestamp"]))
    print("子系统      : %s  DLL: %s" % (s["subsystem"], s["dll"]))
    print("节区数      : %s" % s["num_sections"])
    print("RVA 条目    : %s" % s["number_of_rva_and_sizes"])
    if s["is_dotnet"]:
        clr = s["clr"]
        print(".NET        : 是 (CLR v%d.%d, RVA=%s)" % (clr["major"], clr["minor"], clr["rva"]))
    else:
        print(".NET        : 否")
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
                     "".join(("R" if s.is_readable else "-",
                              "W" if s.is_writable else "-",
                              "X" if s.is_executable else "-")),
                     "%.3f" % s.entropy])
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


def cmd_unpack(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    scan_result = sig_mod.scan(pe)
    best = scan_result["best"]
    out_path = args.output or (os.path.splitext(args.file)[0] + ".unpacked" +
                               os.path.splitext(args.file)[1])

    # 1) 尝试按检测到的壳做静态解压
    static = _try_static_unpack(pe, data, best, out_path)
    if static[0]:
        if args.json:
            _print({"ok": True, "out": out_path, "method": static[1],
                    "packer": best["packer"], "size": static[2]}, as_json=True)
        else:
            print("[+] 静态脱壳 (%s) -> %s (%d 字节, 壳=%s)" % (
                static[1], out_path, static[2], best["packer"]))
        return EXIT_SUCCESS

    # 2) 回退到 Windows run-and-dump
    if os.name == "nt":
        r = dump_mod.run_and_dump(args.file, out_path)
        if r.ok:
            # ASPack 检测到时, 额外做 kill-loader-section 重建
            if best["packer"] == "ASPack":
                kr = dump_mod.kill_loader_section_static(out_path, out_path)
                r.detail = r.detail or {}
                r.detail["killed_loader"] = kr
            if args.json:
                _print({"ok": True, "out": out_path, "method": "run-and-dump",
                        "packer": best["packer"], "bytes": r.bytes, "detail": r.detail},
                       as_json=True)
            else:
                msg = "[+] run-and-dump -> %s (%d 字节)" % (out_path, r.bytes)
                if r.detail and r.detail.get("killed_loader", {}).get("ok"):
                    msg += "  [ASPack loader killed: %s]" % r.detail["killed_loader"]["killed"]
                print(msg)
            return EXIT_SUCCESS
        err = r.error
    else:
        err = ("不支持的壳(%s) 且当前非 Windows 无法 run-and-dump; "
               "仅可做静态分析 (scan/info/sections/imports)." % best["packer"])

    if args.json:
        _print({"ok": False, "error": err, "packer": best["packer"],
                "unpackable": best["unpackable"]}, as_json=True)
    else:
        print("[!] %s" % err)
    return EXIT_FAILURE


def _try_static_unpack(pe: PeImage, data: bytes, best: dict,
                       out_path: str) -> Tuple[bool, str, int]:
    """按最佳匹配的壳尝试静态解压. 返回 (ok, method, size)."""
    packer = best["packer"]
    if packer == "UPX":
        ok, msg, payload = dec_mod.upx_static_unpack(data)
        if ok and payload:
            with open(out_path, "wb") as f:
                f.write(payload)
            return True, "upx-nrv", len(payload)
    elif packer == "FSG":
        ok, msg, payload = dec_mod.fsg_static_unpack(data)
        if ok and payload:
            with open(out_path, "wb") as f:
                f.write(payload)
            return True, "fsg-appack", len(payload)
    elif packer == "Mpress(.NET)":
        ok, msg, payload = dec_mod.mpress_static_unpack(data)
        if ok and payload:
            with open(out_path, "wb") as f:
                f.write(payload)
            return True, "mpress-lzmat", len(payload)
    # EnigmaVB / Molebox 是 "抽取嵌入文件" 而非单一 PE 脱壳, 建议用 extract 命令
    return False, "", 0


def cmd_extract(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    scan_result = sig_mod.scan(pe)
    best = scan_result["best"]
    out_dir = args.output or (os.path.splitext(os.path.basename(args.file))[0] + "_unpacked")

    ok = False
    msg = ""
    written: List = []
    if best["packer"] == "EnigmaVB":
        ok, msg, written = ext_mod.extract_enigma_vb(pe, out_dir)
    elif best["packer"] == "Molebox":
        ok, msg, written = ext_mod.extract_molebox(pe, out_dir)
    else:
        msg = "仅 EnigmaVB / Molebox 支持 extract; 检测到壳: %s" % best["packer"]

    if args.json:
        _print({"ok": ok, "out_dir": out_dir, "packer": best["packer"],
                "count": len(written), "files": [w.path for w in written],
                "msg": msg}, as_json=True)
    else:
        print(msg)
        if ok:
            for w in written:
                print("  [+] %s (%d 字节, %s)" % (w.path, w.size, w.method))
    return EXIT_SUCCESS if ok else EXIT_FAILURE


def cmd_iat(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    slots = pe_mod.iat_entries if hasattr(pe_mod, "iat_entries") else None
    # pe.py 没有 iat_entries; 用 parse_imports 手工列出槽位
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


def cmd_rebuild_imports(args) -> int:
    if not args.output:
        print("用法: rebuild-imports <输入> <输出>", file=sys.stderr)
        return EXIT_USAGE
    r = dump_mod.rebuild_imports_zero(args.file, args.output)
    if args.json:
        _print(r, as_json=True)
    else:
        if r.get("ok"):
            print("[+] 已重建 %d 个 IAT 槽位 -> %s (模块: %s)" % (
                r["zeroed_slots"], r["out"], ", ".join(r["modules"])))
        else:
            print("[!] %s" % r.get("error"))
    return EXIT_SUCCESS if r.get("ok") else EXIT_FAILURE


def cmd_report(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    scan_result = sig_mod.scan(pe, report_all=True)
    imports = pe_mod.parse_imports(pe)
    exports, exp_dll = pe_mod.parse_exports(pe)
    reloc = pe_mod.parse_reloc(pe)
    tls = pe_mod.parse_tls(pe)
    debug = pe_mod.parse_debug(pe)
    s = pe.summary()
    lines: List[str] = []
    lines.append("wizunpacker 脱壳报告")
    lines.append("=" * 60)
    lines.append("文件: %s" % os.path.basename(args.file))
    lines.append("路径: %s" % args.file)
    lines.append("大小: %d 字节" % s["size"])
    lines.append("格式: %s-bit  Machine=%s  DLL=%s" % (s["bits"], s["machine"], s["dll"]))
    lines.append("基址: %s  入口点: %s  镜像大小: %s" % (
        s["image_base"], s["entry"], s["size_of_image"]))
    lines.append("节区数: %s  .NET: %s" % (s["num_sections"], s["is_dotnet"]))
    lines.append("")
    lines.append("-- 壳/保护器检测 --")
    b = scan_result["best"]
    lines.append("最佳匹配: %s  (置信度 %.2f)" % (b["packer"], b["confidence"]))
    if b["version"]:
        lines.append("版本: %s" % b["version"])
    lines.append("可脱壳: %s  方式: %s" % (b["unpackable"], b["method"] or "-"))
    for ind in b["indicators"]:
        lines.append("  - %s" % ind)
    if scan_result.get("all"):
        lines.append("")
        lines.append("全部匹配:")
        for r in scan_result["all"]:
            lines.append("  %-20s conf=%.2f  %s" % (
                r["packer"], r["confidence"], ", ".join(r["indicators"]) or "(无)"))
    lines.append("")
    lines.append("-- 节区 --")
    for x in s["sections"]:
        lines.append("  %-16s VA=%s VSZ=%s Raw=%s RSZ=%s Entropy=%s Flags=%s" % (
            x["name"], x["va"], x["vsize"], x["raw"], x["raw_size"], x["entropy"], x["flags"]))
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
    lines.append("-- 重定位块: %d --" % len(reloc))
    for blk in reloc:
        lines.append("  page=0x%08X  entries=%d" % (blk.page_rva, len(blk.entries)))
    if tls:
        lines.append("")
        lines.append("-- TLS --")
        for k, v in tls.items():
            lines.append("  %s: %s" % (k, v))
    if debug:
        lines.append("")
        lines.append("-- 调试目录 (%d) --" % len(debug))
        for d in debug:
            lines.append("  type=0x%X  time=0x%s  rva=0x%s  size=%s" % (
                d["type"], d["time_date_stamp"], d["rva"], d["size"]))
    text = "\n".join(lines)
    if args.output:
        with open(args.output, "w", encoding="utf-8", errors="replace") as f:
            f.write(text + "\n")
        print("报告已写出: %s" % args.output)
    else:
        print(text)
    return EXIT_SUCCESS


def cmd_strings(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    strs = pe_mod.extract_strings(pe.data, minlen=args.minlen,
                                  ascii_=not args.no_ascii,
                                  unicode_=not args.no_unicode)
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


# --------------------------------------------------------------------------- #
# 参数构建
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wizunpacker",
        description="Unified Python CLI unpacker (pure stdlib): ASPack/UPX/FSG/PECompact/"
                    "ASProtect/ExeCryptor/Mpress/EnigmaVB/Molebox/Obsidium/RLPack/"
                    "Themida/.NET.",
    )
    p.add_argument("--version", action="store_true", help="show version")
    sub = p.add_subparsers(dest="command")

    def add_common(ap):
        ap.add_argument("file", help="target file")
        ap.add_argument("--json", action="store_true", help="JSON output")

    # scan / detect (default)
    ap = sub.add_parser("scan", help="壳/保护器签名检测 (默认命令)"); add_common(ap)
    ap.add_argument("--all", action="store_true", help="列出全部匹配")
    ap = sub.add_parser("detect", help="scan 的别名"); add_common(ap)
    ap.add_argument("--all", action="store_true", help="列出全部匹配")

    # PE 分析
    ap = sub.add_parser("info", help="PE 头概要"); add_common(ap)
    ap = sub.add_parser("sections", help="节区表"); add_common(ap)
    ap = sub.add_parser("imports", help="导入表"); add_common(ap)

    # 脱壳
    ap = sub.add_parser("unpack", help="尽量脱壳并写出")
    ap.add_argument("file"); ap.add_argument("output", nargs="?", default=None)
    ap.add_argument("--json", action="store_true")

    # 抽取嵌入文件
    ap = sub.add_parser("extract", help="抽取嵌入文件 (EnigmaVB/Molebox)")
    ap.add_argument("file"); ap.add_argument("output", nargs="?", default=None)
    ap.add_argument("-o", metavar="dir", dest="output2", help="抽取输出目录")
    ap.add_argument("--json", action="store_true")

    # IAT
    ap = sub.add_parser("iat", help="列出 IAT 槽位"); add_common(ap)
    ap = sub.add_parser("rebuild-imports", help="IAT 置 0 保存 (去绑定)")
    ap.add_argument("file"); ap.add_argument("output"); ap.add_argument("--json", action="store_true")

    # 报告
    ap = sub.add_parser("report", help="生成脱壳报告")
    ap.add_argument("file"); ap.add_argument("output", nargs="?", default=None)
    ap.add_argument("--json", action="store_true")

    # 实用工具
    ap = sub.add_parser("strings", help="提取 ASCII/Unicode 字符串")
    ap.add_argument("file"); ap.add_argument("--minlen", type=int, default=4)
    ap.add_argument("--no-ascii", action="store_true")
    ap.add_argument("--no-unicode", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap = sub.add_parser("hexdump", help="十六进制转储")
    ap.add_argument("file"); ap.add_argument("addr", help="RVA/VA 或文件偏移 (0x..)")
    ap.add_argument("--len", type=int, default=256, dest="length")
    ap = sub.add_parser("search", help="按十六进制/文本搜索")
    ap.add_argument("file"); ap.add_argument("pattern", help="hex (e.g. 48 8B ?? 05) 或 文本")
    ap.add_argument("--json", action="store_true")

    return p


_HANDLERS: Dict[str, Callable] = {
    "scan": cmd_scan, "detect": cmd_scan,
    "info": cmd_info, "sections": cmd_sections, "imports": cmd_imports,
    "unpack": cmd_unpack, "extract": cmd_extract,
    "iat": cmd_iat, "rebuild-imports": cmd_rebuild_imports,
    "report": cmd_report,
    "strings": cmd_strings, "hexdump": cmd_hexdump, "search": cmd_search,
}


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    if argv is None:
        argv = sys.argv[1:]
    argv = list(argv)
    if getattr(argv, "__len__", lambda: 0)() >= 1 and argv[0] == "--version":
        print("wizunpacker %s" % __version__)
        return EXIT_SUCCESS
    # 兼容 crack-tool-py 风格: python -m wizunpacker <文件> <子命令> [..]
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
    # extract 的 -o 合并
    if args.command == "extract" and not args.output and getattr(args, "output2", None):
        args.output = args.output2
    try:
        return handler(args)
    except BrokenPipeError:
        return EXIT_SUCCESS
    except Exception as e:  # pragma: no cover
        print("error: %s" % e)
        return EXIT_FAILURE


if __name__ == "__main__":
    sys.exit(main())
