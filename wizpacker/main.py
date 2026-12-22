#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizpacker — 统一 Python CLI 加壳/保护器工具箱 (pure stdlib)
==================================================

把 crack-tool-py 里分散的加壳工具汇总到单一 CLI, 按子命令组织.

涵盖功能域 (对应 crack-tool-py 工具):
  PE 加壳:        UPX / ASPack / FSG / PECompact / nSpack
                  -> pack / unpack / info / test / codecs
  保护器识别:     Themida / VMProtect / Enigma / Obsidium / ASProtect
                  -> identify / analyze / license / version
  PE 分析:        info / sections / imports / exports / report
  实用工具:       strings / hexdump / search

用法:
  python -m wizpacker <子命令> <目标> [选项]
  python -m wizpacker --help
  python -m wizpacker <子命令> --help

示例:
  python -m wizpacker info notepad.exe
  python -m wizpacker sections notepad.exe --json
  python -m wizpacker identify notepad.exe
  python -m wizpacker analyze notepad.exe
  python -m wizpacker pack notepad.exe --packer upx -o packed.exe
  python -m wizpacker unpack packed.exe --packer upx -o unpacked.exe
  python -m wizpacker codecs
  python -m wizpacker license license.dat
  python -m wizpacker report notepad.exe out.txt
  python -m wizpacker strings notepad.exe
  python -m wizpacker hexdump notepad.exe 0x1000
  python -m wizpacker search notepad.exe "MZ"

兼容 crack-tool-py 风格: python -m wizpacker <目标文件> <子命令> [..]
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

from wizpacker import (  # noqa: E402
    EXIT_FAILURE, EXIT_SUCCESS, EXIT_USAGE, __version__,
)
from wizpacker import pe as pe_mod  # noqa: E402
from wizpacker import packers as packers_mod  # noqa: E402
from wizpacker import protectors as protectors_mod  # noqa: E402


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
# PE 分析子命令
# --------------------------------------------------------------------------- #
def cmd_info(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    s = pe.summary()
    if args.json:
        _print(s, as_json=True)
        return EXIT_SUCCESS
    # 合并检测
    pack_result = packers_mod.get_packer("upx").detect(pe, data)
    prot_results = []
    for pname in protectors_mod.list_protectors():
        pr = protectors_mod.get_protector(pname).detect(pe, data)
        if pr.confidence > 0:
            prot_results.append(pr)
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
    print("\n== 壳/保护器检测 ==")
    if prot_results:
        best = max(prot_results, key=lambda r: r.confidence)
        print("最佳匹配: %s  (置信度 %.2f)" % (best.packer, best.confidence))
        if best.version:
            print("版本      : %s" % best.version)
        for ind in best.indicators:
            print("  - %s" % ind)
    else:
        print("未检测到已知加壳器/保护器")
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


# --------------------------------------------------------------------------- #
# 壳/保护器子命令
# --------------------------------------------------------------------------- #
def cmd_identify(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    results: List[dict] = []
    for pname in packers_mod.list_packers():
        pr = packers_mod.get_packer(pname).detect(pe, data)
        if pr.confidence > 0:
            results.append({
                "kind": "packer",
                "packer": pr.packer,
                "confidence": pr.confidence,
                "indicators": pr.indicators,
                "version": pr.version,
                "unpackable": pr.unpackable,
                "method": pr.method,
                "detail": pr.detail,
            })
    for pname in protectors_mod.list_protectors():
        pr = protectors_mod.get_protector(pname).detect(pe, data)
        if pr.confidence > 0:
            results.append({
                "kind": "protector",
                "packer": pr.packer,
                "confidence": pr.confidence,
                "indicators": pr.indicators,
                "version": pr.version,
                "unpackable": pr.unpackable,
                "method": pr.method,
                "detail": pr.detail,
            })
    results.sort(key=lambda r: r["confidence"], reverse=True)
    if args.json:
        _print({"file": args.file, "matches": results}, as_json=True)
        return EXIT_SUCCESS
    print("== 壳/保护器检测 (wizpacker) ==")
    print("文件        : %s" % os.path.basename(args.file))
    if results:
        best = results[0]
        print("最佳匹配  : %s [%s]  (置信度 %.2f)" % (
            best["packer"], best["kind"], best["confidence"]))
        if best.get("version"):
            print("版本      : %s" % best["version"])
        print("方法      : %s" % (best.get("method") or "-"))
        if best.get("indicators"):
            print("依据:")
            for ind in best["indicators"]:
                print("   - %s" % ind)
        print("\n全部匹配:")
        for r in results:
            print("  %-20s [%s] conf=%.2f  %s" % (
                r["packer"], r["kind"], r["confidence"],
                ", ".join(r["indicators"]) or "(无)"))
    else:
        print("未检测到已知加壳器/保护器")
    return EXIT_SUCCESS


def cmd_scan(args) -> int:
    return cmd_identify(args)


def cmd_analyze(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    best = None
    best_conf = 0.0
    all_results: List[dict] = []
    for pname in protectors_mod.list_protectors():
        pr = protectors_mod.get_protector(pname).detect(pe, data)
        if pr.confidence > 0:
            all_results.append({
                "packer": pr.packer,
                "confidence": pr.confidence,
                "version": pr.version,
                "indicators": pr.indicators,
            })
            if pr.confidence > best_conf:
                best_conf = pr.confidence
                best = pr
    if args.json:
        analysis = {
            "file": args.file,
            "detected": {
                "packer": best.packer,
                "confidence": best.confidence,
                "version": best.version,
                "indicators": best.indicators,
            } if best else None,
            "all": all_results,
        }
        _print(analysis, as_json=True)
        return EXIT_SUCCESS
    print("== PE 结构分析 ==")
    print("文件        : %s" % args.file)
    if best:
        print("检测到保护器: %s  (置信度 %.2f)" % (best.packer, best.confidence))
        if best.version:
            print("版本        : %s" % best.version)
        for ind in best.indicators:
            print("  - %s" % ind)
    else:
        print("未检测到已知保护器")
    print()
    # 通用结构分析
    pe_info = {
        "file": pe.path,
        "size": pe.summary()["size"],
        "bits": pe.summary()["bits"],
        "machine": pe.summary()["machine"],
        "entry": pe.summary()["entry"],
        "image_base": pe.summary()["image_base"],
        "size_of_image": pe.summary()["size_of_image"],
        "num_sections": pe.summary()["num_sections"],
        "is_dotnet": pe.summary()["is_dotnet"],
        "sections": [
            {
                "name": s.name,
                "va": s.virtual_address,
                "vsize": s.virtual_size,
                "raw": s.raw_address,
                "raw_size": s.raw_size,
                "entropy": s.entropy,
                "flags": s.flags,
            }
            for s in pe.sections
        ],
    }
    print("基址        : %s" % pe_info["image_base"])
    print("入口点      : %s" % pe_info["entry"])
    print("子系统      : %s" % pe.subsystem)
    print("镜像大小    : %s" % pe.summary()["size_of_image"])
    print("时间戳      : %s" % pe.timestamp)
    print("节区数      : %d" % len(pe.sections))
    print("\n节区表:")
    _print_table(
        [[s.name, hex(s.virtual_address), str(s.virtual_size),
          hex(s.raw_address), str(s.raw_size), str(s.entropy), s.flags]
         for s in pe.sections],
        ["Name", "VA", "VSize", "Raw", "RawSize", "Entropy", "Flags"],
    )
    return EXIT_SUCCESS


# --------------------------------------------------------------------------- #
# pack / unpack
# --------------------------------------------------------------------------- #
def cmd_pack(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    try:
        packer = packers_mod.get_packer(args.packer)
    except packers_mod.PackerError as e:
        print("Error: %s" % e, file=sys.stderr)
        return EXIT_FAILURE
    kwargs = {}
    if args.packer == "upx":
        kwargs["level"] = args.level
        kwargs["blocksize"] = args.blocksize
    elif args.packer == "fsg":
        kwargs["use_delta"] = args.delta
    elif args.packer in ("aspack", "nspack"):
        kwargs["codec"] = args.codec
    elif args.packer == "pec2":
        kwargs = {
            "codec": args.codec,
            "strip_debug": args.strip_debug,
            "truncate_last": args.truncate_last_section,
            "no_icons": args.no_icons,
            "include_overlay": args.overlay,
            "multi": args.multi_compress,
            "backup": args.backup,
            "quiet": args.quiet,
        }
    try:
        out_bytes, info = packer.pack(pe, data, **kwargs)
    except packers_mod.PackerError as e:
        print(" ! ABORT: %s" % e, file=sys.stderr)
        return EXIT_FAILURE
    out_path = args.output or (os.path.splitext(args.file)[0] + "_packed.exe")
    with open(out_path, "wb") as f:
        f.write(out_bytes)
    info["output"] = out_path
    if args.json:
        _print(info, as_json=True)
    else:
        print("[%s] packed %s -> %s" % (info["tool"], args.file, out_path))
        if info.get("codec"):
            print("  codec: %s" % info["codec"])
        print("  %d -> %d bytes (ratio %s)" % (
            info["input_size"], info["output_size"], info.get("ratio", "?")))
    return EXIT_SUCCESS


def cmd_unpack(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    packer = None
    if args.packer:
        try:
            packer = packers_mod.get_packer(args.packer)
        except packers_mod.PackerError as e:
            print("Error: %s" % e, file=sys.stderr)
            return EXIT_FAILURE
    else:
        candidates = []
        for pkname in packers_mod.list_packers():
            pk = packers_mod.get_packer(pkname)
            res = pk.detect(pe, data)
            if res.unpackable and res.confidence > 0:
                candidates.append((res.confidence, pkname, pk))
        candidates.sort(key=lambda x: x[0], reverse=True)
        if candidates:
            packer = candidates[0][2]
    if packer is None:
        print("Error: no supported unpacker detected for this file", file=sys.stderr)
        return EXIT_FAILURE
    try:
        out_bytes, info = packer.unpack(pe, data)
    except packers_mod.PackerError as e:
        print(" ! ABORT: %s" % e, file=sys.stderr)
        return EXIT_FAILURE
    out_path = args.output or (os.path.splitext(args.file)[0] + "_unpacked.bin")
    with open(out_path, "wb") as f:
        f.write(out_bytes)
    info["output"] = out_path
    if args.json:
        _print(info, as_json=True)
    else:
        print("[%s] unpacked %d blocks -> %s (%d bytes)" % (
            info["tool"], info.get("blocks", 1), out_path,
            info.get("unpacked_size", info.get("raw_size", len(out_bytes)))))
        if "adler_ok" in info:
            print("  adler_ok: %s" % info["adler_ok"])
        if "codec" in info:
            print("  codec: %s" % info["codec"])
    return EXIT_SUCCESS


# --------------------------------------------------------------------------- #
# codecs
# --------------------------------------------------------------------------- #
def cmd_codecs(args) -> int:
    rows: List[List[str]] = []
    for pkname in packers_mod.list_packers():
        pk = packers_mod.get_packer(pkname)
        codecs = getattr(pk, "CODECS", None) or getattr(pk, "CODEC_NAMES", None)
        if codecs:
            for c in codecs:
                rows.append([pkname, c])
        else:
            rows.append([pkname, "(builtin)"])
    if args.json:
        _print(rows, as_json=True)
        return EXIT_SUCCESS
    print("== 可用编解码器 (per packer) ==")
    _print_table(rows, ["Packer", "Codec"])
    return EXIT_SUCCESS


# --------------------------------------------------------------------------- #
# license
# --------------------------------------------------------------------------- #
def cmd_license(args) -> int:
    try:
        result = protectors_mod.get_protector("themida").parse_license(args.file)
    except Exception as e:
        print("Error: %s" % e, file=sys.stderr)
        return EXIT_FAILURE
    if args.json:
        _print(result, as_json=True)
    else:
        for k, v in result.items():
            print("  %s: %s" % (k, v))
    return EXIT_SUCCESS


# --------------------------------------------------------------------------- #
# 实用工具
# --------------------------------------------------------------------------- #
def cmd_strings(args) -> int:
    data, pe = _load(args.file)
    if pe is None:
        return EXIT_FAILURE
    strs = pe_mod.extract_strings(pe.data, minlen=args.minlen,
                                  ascii=not args.no_ascii,
                                  unicode=not args.no_unicode)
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
# compare / report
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
    print("== PE 比对 (wizpacker) ==")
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
    print("\n原始字节差异 (前 %d):" % len(result["raw_diffs"]))
    for d in result["raw_diffs"]:
        av = "0x%02X" % d["a"] if d["a"] is not None else "-"
        bv = "0x%02X" % d["b"] if d["b"] is not None else "-"
        print("  @0x%08X (%s) A=%s B=%s" % (
            d["offset"], d["section"], av, bv))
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
    # 保护器检测
    prot_results = []
    for pname in protectors_mod.list_protectors():
        pr = protectors_mod.get_protector(pname).detect(pe, data)
        if pr.confidence > 0:
            prot_results.append({
                "packer": pr.packer,
                "confidence": pr.confidence,
                "version": pr.version,
                "indicators": pr.indicators,
            })
    lines: List[str] = []
    lines.append("wizpacker 加壳/保护器分析报告")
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
    lines.append("-- 保护器检测 --")
    if prot_results:
        for pr in prot_results:
            lines.append("  %-20s conf=%.2f  %s" % (
                pr["packer"], pr["confidence"], ", ".join(pr["indicators"]) or "(无)"))
            if pr.get("version"):
                lines.append("      版本: %s" % pr["version"])
    else:
        lines.append("  未检测到已知加壳器/保护器")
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
        prog="wizpacker",
        description="Unified Python CLI packer/protector toolkit (pure stdlib): "
                    "UPX/ASPack/FSG/PECompact/nSpack pack/unpack, "
                    "Themida/VMProtect/Enigma/Obsidium/ASProtect identify/analyze.",
    )
    p.add_argument("--version", action="store_true", help="show version")
    sub = p.add_subparsers(dest="command")

    def add_file(ap, with_output: bool = False):
        ap.add_argument("file", help="target file")
        ap.add_argument("--json", action="store_true", help="JSON output")
        if with_output:
            ap.add_argument("-o", "--output", default=None, help="output file")

    # PE 分析
    ap = sub.add_parser("info", help="PE header summary + packer/protector detection"); add_file(ap)
    ap = sub.add_parser("sections", help="section table"); add_file(ap)
    ap = sub.add_parser("imports", help="import table"); add_file(ap)
    ap = sub.add_parser("exports", help="export table"); add_file(ap)

    # 加壳 / 保护器
    ap = sub.add_parser("identify", help="identify packer/protector"); add_file(ap)
    ap = sub.add_parser("scan", help="identify packer/protector (alias)"); add_file(ap)
    ap = sub.add_parser("analyze", help="PE structure analysis"); add_file(ap)

    ap = sub.add_parser("pack", help="pack target with a packer")
    ap.add_argument("file"); ap.add_argument("--packer", required=True,
                                             help="packer name (upx/aspack/fsg/pec2/nspack)")
    ap.add_argument("-o", "--output", default=None, help="output file")
    ap.add_argument("--codec", default="lzma", help="compression codec (packer-specific)")
    ap.add_argument("--level", type=int, default=9, help="UPX LZMA level (1-9)")
    ap.add_argument("--blocksize", type=int, default=0x8000, help="UPX block size")
    ap.add_argument("--delta", action="store_true", help="FSG delta filter")
    ap.add_argument("--strip-debug", action="store_true", help="PECompact: strip debug")
    ap.add_argument("--truncate-last-section", action="store_true", help="PECompact: truncate last section")
    ap.add_argument("--no-icons", action="store_true", help="PECompact: exclude icons")
    ap.add_argument("--overlay", action="store_true", help="PECompact: include overlay")
    ap.add_argument("--multi-compress", action="store_true", help="PECompact: compress again")
    ap.add_argument("--backup", action="store_true", help="PECompact: backup original")
    ap.add_argument("--quiet", action="store_true", help="PECompact: quiet")
    ap.add_argument("--json", action="store_true")
    ap.set_defaults(func=cmd_pack)

    ap = sub.add_parser("unpack", help="unpack target (auto-detect or --packer)")
    ap.add_argument("file"); ap.add_argument("--packer", default=None, help="force packer name")
    ap.add_argument("-o", "--output", default=None, help="output file")
    ap.add_argument("--json", action="store_true")
    ap.set_defaults(func=cmd_unpack)

    ap = sub.add_parser("codecs", help="list pluggable codecs per packer")
    ap.add_argument("--json", action="store_true")
    ap.set_defaults(func=cmd_codecs)

    ap = sub.add_parser("license", help="parse license/config file envelope")
    ap.add_argument("file"); ap.add_argument("--json", action="store_true")
    ap.set_defaults(func=cmd_license)

    # 实用工具
    ap = sub.add_parser("strings", help="extract ASCII/Unicode strings")
    ap.add_argument("file"); ap.add_argument("--minlen", type=int, default=4)
    ap.add_argument("--no-ascii", action="store_true")
    ap.add_argument("--no-unicode", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap = sub.add_parser("hexdump", help="hex dump")
    ap.add_argument("file"); ap.add_argument("addr", help="RVA/VA or file offset (0x..)")
    ap.add_argument("--len", type=int, default=256, dest="length")
    ap = sub.add_parser("search", help="search by hex/text")
    ap.add_argument("file"); ap.add_argument("pattern", help="hex (e.g. 48 8B ?? 05) or text")
    ap.add_argument("--json", action="store_true")

    # 比对 / 报告
    ap = sub.add_parser("compare", help="compare two PEs")
    ap.add_argument("file_a"); ap.add_argument("file_b")
    ap.add_argument("--json", action="store_true")
    ap = sub.add_parser("report", help="generate full analysis text report")
    ap.add_argument("file"); ap.add_argument("output", nargs="?", default=None)

    return p


_HANDLERS: Dict[str, Callable] = {
    "info": cmd_info, "sections": cmd_sections, "imports": cmd_imports,
    "exports": cmd_exports, "identify": cmd_identify, "scan": cmd_scan,
    "analyze": cmd_analyze, "pack": cmd_pack, "unpack": cmd_unpack,
    "codecs": cmd_codecs, "license": cmd_license, "strings": cmd_strings,
    "hexdump": cmd_hexdump, "search": cmd_search,
    "compare": cmd_compare, "report": cmd_report,
}


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    if argv is None:
        argv = sys.argv[1:]
    argv = list(argv)
    if len(argv) >= 1 and argv[0] == "--version":
        print("wizpacker %s" % __version__)
        return EXIT_SUCCESS
    # 兼容 crack-tool-py 风格: python -m wizpacker <文件> <子命令> [..]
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