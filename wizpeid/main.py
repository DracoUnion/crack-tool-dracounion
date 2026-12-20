#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizpeid - 合并型 PE 查壳/检测工具 (Python CLI)

整合自 crack-tool-py 五个查壳工具的工作流：
  1. ScanId        -> .NET 程序集 / CLR 版本识别
  2. Exeinfo PE    -> PE 结构完整分析 + 壳签名扫描
  3. ProtectionID  -> 壳/保护器签名扫描 (PiD 风格)
  4. DIE           -> 壳签名扫描 (DIE 风格)
  5. PEiD          -> userdb.txt 通配签名匹配，支持 ep_only / --all / --json

用法:
  python main.py <目标文件> [命令] [参数] [选项]

命令:
  scan        壳/保护器签名扫描 (区段名 + 字符串 + PEiD 签名, 默认命令)
  info        PE 头概要
  sections    节区表
  imports     导入表 (DLL -> 函数)
  exports     导出表 (名称/序号/RVA)
  resources   资源目录树
  reloc       基址重定位表
  tls         TLS 目录
  debug       调试目录
  dotnet      .NET 程序集检测 (CLR 版本)
  strings     提取 ASCII 字符串
  hexdump     十六进制转储
  search      按字节/文本搜索
  report      生成 PE 检测文本报告
  help        显示本帮助

选项:
  --db <文件>     指定外部 PEiD userdb.txt 签名数据库
  --all           列出所有匹配的签名 (而非仅首条)
  --json          以 JSON 形式输出结构化结果
  -o <dir>        输出目录 (与 -r / report 配合)
  -r              递归扫描目录 (与多文件/目标配合)
  -h, --help      显示此帮助

示例:
  python main.py suspicious.exe
  python main.py suspicious.exe scan --all
  python main.py suspicious.exe info
  python main.py suspicious.exe report out.txt
  python main.py suspicious.exe dotnet
  python main.py suspicious.exe --db custom_userdb.txt --json
  python main.py -r -o outdir ./samples
"""

import argparse
import json
import mmap
import os
import sys
from typing import List, Optional, Tuple

# 确保可以将 wizpeid 作为包导入
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pe import (  # noqa: E402
    PeFile, parse_pe, section_of_offset, imports, exports, resources,
    reloc, tls, debug, extract_strings, DATA_DIRECTORY_NAMES,
    IMAGE_NT_OPTIONAL_HDR32_MAGIC, IMAGE_NT_OPTIONAL_HDR64_MAGIC,
)
from signatures import (  # noqa: E402
    SECTION_SIGS, STRING_SIGS, load_userdb, default_signatures,
    Signature, scan_signatures, scan_section_and_strings,
    BUILTIN_SIGNATURES,
)

EXIT_SUCCESS = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2


# =======================================================================
# 辅助
# =======================================================================
def _to_int(s: str) -> int:
    s = s.strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s, 10)


def _load_data(path: str) -> Tuple[Optional[bytes], Optional[str]]:
    try:
        with open(path, "rb") as f:
            try:
                data = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            except ValueError:
                data = f.read()
        return data, None
    except OSError as exc:
        return None, str(exc)


def _open_pe(path: str) -> Tuple[Optional[PeFile], Optional[str]]:
    data, err = _load_data(path)
    if err is not None:
        return None, err
    pe = parse_pe(data, path)  # type: ignore[arg-type]
    if not pe.is_pe:
        return None, pe.error or "未知 PE 解析错误"
    return pe, None


# =======================================================================
# 命令实现
# =======================================================================
def cmd_scan(pe: PeFile, target: str, db, report_all: bool, json_out: bool = False) -> int:
    if not json_out:
        print("== 壳/保护器签名扫描 (wizpeid 合并引擎) ==")
        print(f"文件            : {os.path.basename(target)}")
        fmt = "PE32+" if not pe.is_pe32 else "PE32"
        print(f"格式            : {fmt}  (Machine=0x{pe.machine:X})")

    ep_offset = 0
    if pe.clr_rva:
        ep_offset = pe.rva_to_offset(pe.entry_point_rva) or 0
    ep_section = section_of_offset(pe, ep_offset)
    if ep_section is not None:
        ep_start = ep_section.raw_address
        ep_end = ep_section.raw_address + max(ep_section.raw_size,
                                              ep_section.virtual_size)
    else:
        ep_start = ep_offset
        ep_end = len(pe.data)

    # 1) PEiD 签名匹配
    peid_matches = scan_signatures(
        pe.data, db, ep_start, ep_end, report_all=report_all)

    # 2) 区段名 + 字符串特征匹配
    section_str_hits = scan_section_and_strings(
        pe.data, pe.sections, ep_start, ep_end)

    # 合并去重，保持顺序
    found: List[str] = []
    for m in peid_matches:
        if m.name not in found:
            found.append(m.name)
    for name in section_str_hits:
        if name not in found:
            found.append(name)

    if json_out:
        result = {
            "file": target,
            "format": "PE32+" if not pe.is_pe32 else "PE32",
            "machine": hex(pe.machine),
            "sections": pe.num_sections,
            "detected": found if found else "Unknown",
            "peid_matches": [
                {"name": m.name, "offset": hex(m.offset), "scope": m.scope}
                for m in peid_matches
            ],
            "section_string_hits": section_str_hits,
        }
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return EXIT_SUCCESS

    if found:
        print(f"检测到        : {', '.join(found)}")
    else:
        print("检测到        : Unknown")
    print(f"节区数          : {pe.num_sections}")
    for s in pe.sections:
        print(f"  区段 {s.name:<12} VA=0x{s.virtual_address:08X} "
              f"VS=0x{s.virtual_size:06X} 名称={s.name}")
    if peid_matches:
        print("-- PEiD 签名匹配细节 --")
        for m in peid_matches:
            print(f"  {m.name} @ 0x{m.offset:08X} ({m.scope})")
    return EXIT_SUCCESS


def cmd_info(pe: PeFile, target: str) -> int:
    print("== PE 头概要 ==")
    print(f"文件            : {os.path.basename(target)}")
    print(f"大小            : {len(pe.data)} 字节")
    fmt = "PE32+" if not pe.is_pe32 else "PE32"
    print(f"格式            : {fmt}  (Machine=0x{pe.machine:X})")
    print(f"DOS e_lfanew    : 0x{pe.e_lfanew:X}")
    print(f"时间戳          : 0x{pe.timestamp:08X}")
    print(f"特征            : 0x{pe.characteristics:04X}")
    print(f"基址 ImageBase  : 0x{pe.image_base:X}")
    print(f"入口点 Entry    : RVA 0x{pe.entry_point_rva:X}  "
          f"(VA 0x{pe.image_base + pe.entry_point_rva:X})")
    print(f"镜像大小        : 0x{pe.size_of_image:X}")
    print(f"头部大小        : 0x{pe.size_of_headers:X}")
    print(f"校验和          : 0x{pe.checksum:08X}")
    print(f"子系统          : {pe.subsystem}")
    print(f"DLL 特征        : 0x{pe.dll_characteristics:04X}")
    print(f"节区数量        : {pe.num_sections}")
    print(f"RVA 条目数      : {len(pe.dirs)}")
    for i, (va, sz) in enumerate(pe.dirs):
        if va or sz:
            name = DATA_DIRECTORY_NAMES[i] if i < len(DATA_DIRECTORY_NAMES) \
                else f"Dir{i}"
            print(f"  {name:<14} RVA=0x{va:-8X} size=0x{sz:X}")
    if pe.is_dotnet:
        print(f".NET 检测       : 是 (CLR v{pe.clr_major}.{pe.clr_minor})")
    else:
        print(".NET 检测       : 否")
    return EXIT_SUCCESS


def cmd_sections(pe: PeFile, target: str) -> int:
    print("%-14s %-10s %-10s %-10s %-10s %s" %
          ("名称", "VirtualAddr", "VirtSize", "RawPtr", "RawSize", "属性"))
    for s in pe.sections:
        attr = "".join(("R" if s.characteristics & 0x40000000 else "-",
                        "X" if s.characteristics & 0x20000000 else "-",
                        "W" if s.characteristics & 0x80000000 else "-"))
        print("%-14s 0x%08X 0x%08X 0x%08X 0x%08X %s" %
              (s.name, s.virtual_address, s.virtual_size,
               s.raw_address, s.raw_size, attr))
    return EXIT_SUCCESS


def cmd_imports(pe: PeFile, target: str) -> int:
    imps = imports(pe)
    if not imps:
        print("无导入表")
        return EXIT_SUCCESS
    for dll, funcs in imps:
        print(f"{dll}  ({len(funcs)} 个函数)")
        for f in funcs:
            print(f"    {f}")
    return EXIT_SUCCESS


def cmd_exports(pe: PeFile, target: str) -> int:
    exps, dll = exports(pe)
    if not exps:
        print("无导出表")
        return EXIT_SUCCESS
    print(f"导出模块: {dll}")
    for name, ordinal, rva in exps:
        if name:
            print(f"  {name:<40} Ord:{ordinal:04X}h  RVA=0x{rva:X}")
        else:
            print(f"  {'<序号>':<40} Ord:{ordinal:04X}h  RVA=0x{rva:X}  (无名)")
    return EXIT_SUCCESS


def cmd_resources(pe: PeFile, target: str) -> int:
    out = resources(pe)
    if not out:
        print("无资源目录")
        return EXIT_SUCCESS
    for ln in out:
        print(ln)
    return EXIT_SUCCESS


def cmd_reloc(pe: PeFile, target: str) -> int:
    out = reloc(pe)
    if not out:
        print("无重定位表")
        return EXIT_SUCCESS
    for ln in out:
        print(ln)
    return EXIT_SUCCESS


def cmd_tls(pe: PeFile, target: str) -> int:
    out = tls(pe)
    if not out:
        print("无 TLS 目录")
        return EXIT_SUCCESS
    for ln in out:
        print(ln)
    return EXIT_SUCCESS


def cmd_debug(pe: PeFile, target: str) -> int:
    out = debug(pe)
    if not out:
        print("无调试目录")
        return EXIT_SUCCESS
    for ln in out:
        print(ln)
    return EXIT_SUCCESS


def cmd_dotnet(pe: PeFile, target: str) -> int:
    """ScanId 风格的 .NET 识别。"""
    if not pe.is_dotnet:
        print(f"{target}: 非 .NET 程序集（原生 PE/其它），跳过")
        return 1
    print(f"{target}: .NET 程序集 (CLR v{pe.clr_major}.{pe.clr_minor})")
    print(f"  CLR 目录 RVA  : 0x{pe.clr_rva:X}")
    print(f"  入口点 RVA    : 0x{pe.entry_point_rva:X}")
    print(f"  ImageBase     : 0x{pe.image_base:X}")
    return EXIT_SUCCESS


def cmd_strings(pe: PeFile, target: str, minlen: int) -> int:
    print("== 字符串抽取 ==")
    for s in extract_strings(pe.data, minlen):
        print(s)
    return EXIT_SUCCESS


def cmd_hexdump(pe: PeFile, target: str, rva: int, length: int) -> int:
    off = pe.rva_to_offset(rva)
    if off is None:
        print(f"错误: RVA 0x{rva:X} 不在任何节区", file=sys.stderr)
        return EXIT_FAILURE
    data = pe.data[off:off + length]
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        print("%08X  %-47s  %s" % (rva + i,
              " ".join(f"{c:02X}" for c in chunk),
              "".join(chr(c) if 32 <= c < 127 else "." for c in chunk)))
    return EXIT_SUCCESS


def cmd_search(pe: PeFile, target: str, needle: str) -> int:
    if needle.lower().startswith("0x"):
        pat = bytes.fromhex(needle[2:].replace(" ", ""))
    elif (all(ch in "0123456789abcdefABCDEF " for ch in needle)
          and len(needle.replace(" ", "")) % 2 == 0
          and len(needle.replace(" ", "")) >= 2):
        pat = bytes.fromhex(needle.replace(" ", ""))
    else:
        pat = needle.encode("latin1", "replace")
    idx = 0
    found = 0
    while True:
        i = pe.data.find(pat, idx)
        if i < 0:
            break
        rva = pe.rva_to_offset(i)
        print(f"命中: 文件偏移 0x{i:X}  RVA 0x{rva if rva is not None else 0:X}")
        found += 1
        idx = i + 1
    if not found:
        print(f"未找到: {needle!r}")
    return EXIT_SUCCESS


def cmd_report(pe: PeFile, target: str, out: Optional[str]) -> int:
    lines: List[str] = []
    lines.append("wizpeid 合并型 PE 检测报告")
    lines.append("=" * 60)
    lines.append(f"文件: {os.path.basename(target)}")
    fmt = "PE32+" if not pe.is_pe32 else "PE32"
    lines.append(f"  格式: {fmt}  Machine=0x{pe.machine:X}")
    lines.append(f"  ImageBase=0x{pe.image_base:X}  Entry=0x{pe.entry_point_rva:X}  "
                 f"SizeOfImage=0x{pe.size_of_image:X}")
    lines.append(f"  节区数={pe.num_sections}  时间戳=0x{pe.timestamp:08X}  "
                 f"校验和=0x{pe.checksum:08X}")
    if pe.is_dotnet:
        lines.append(f"  .NET: 是 (CLR v{pe.clr_major}.{pe.clr_minor})")
    else:
        lines.append("  .NET: 否")

    ep_offset = pe.rva_to_offset(pe.entry_point_rva) or 0
    ep_section = section_of_offset(pe, ep_offset)
    if ep_section is not None:
        ep_start = ep_section.raw_address
        ep_end = ep_section.raw_address + max(ep_section.raw_size,
                                              ep_section.virtual_size)
    else:
        ep_start = ep_offset
        ep_end = len(pe.data)

    db = default_signatures()
    peid_matches = scan_signatures(pe.data, db, ep_start, ep_end, report_all=True)
    section_str_hits = scan_section_and_strings(
        pe.data, pe.sections, ep_start, ep_end)

    found: List[str] = []
    for m in peid_matches:
        if m.name not in found:
            found.append(m.name)
    for name in section_str_hits:
        if name not in found:
            found.append(name)

    lines.append("")
    lines.append("-- 检测结果 --")
    if found:
        lines.append(f"  检测到: {', '.join(found)}")
    else:
        lines.append("  检测到: Unknown")

    lines.append("")
    lines.append("-- 节区 --")
    for s in pe.sections:
        lines.append(f"  {s.name:<12} VA=0x{s.virtual_address:08X} "
                     f"VS=0x{s.virtual_size:08X} RawPtr=0x{s.raw_address:08X} "
                     f"RawSize=0x{s.raw_size:08X}")

    lines.append("")
    lines.append("-- 数据目录 --")
    for i, (va, sz) in enumerate(pe.dirs):
        if va or sz:
            name = DATA_DIRECTORY_NAMES[i] if i < len(DATA_DIRECTORY_NAMES) \
                else f"Dir{i}"
            lines.append(f"  {name:<12} RVA=0x{va:08X} size=0x{sz:X}")

    lines.append("")
    lines.append("-- 导入表 --")
    for dll, funcs in imports(pe):
        lines.append(f"  {dll} ({len(funcs)})")
        for f in funcs[:20]:
            lines.append(f"    {f}")

    lines.append("")
    lines.append("-- 资源目录 --")
    lines.extend(resources(pe))

    lines.append("")
    lines.append("-- 重定位 --")
    lines.extend(reloc(pe))

    lines.append("")
    lines.append("-- TLS --")
    lines.extend(tls(pe))

    lines.append("")
    lines.append("-- 调试目录 --")
    lines.extend(debug(pe))

    text = "\n".join(lines)
    if out:
        with open(out, "w", encoding="utf-8", errors="replace") as f:
            f.write(text + "\n")
        print(f"报告已写出: {out}")
    else:
        print(text)
    return EXIT_SUCCESS


# =======================================================================
# 目录递归扫描
# =======================================================================
def _iter_files(root: str) -> List[str]:
    result: List[str] = []
    for dirpath, _dirs, files in os.walk(root):
        for fn in files:
            result.append(os.path.join(dirpath, fn))
    return result


# =======================================================================
# 入口
# =======================================================================
USAGE = """\
wizpeid - 合并型 PE 查壳/检测工具 (Python CLI)

用法:
  python main.py <目标文件> [命令] [参数] [选项]

命令:
  scan        壳/保护器签名扫描 (区段名 + 字符串 + PEiD 签名, 默认命令)
  info        PE 头概要
  sections    节区表
  imports     导入表 (DLL -> 函数)
  exports     导出表 (名称/序号/RVA)
  resources   资源目录树
  reloc       基址重定位表
  tls         TLS 目录
  debug       调试目录
  dotnet      .NET 程序集检测 (CLR 版本)
  strings     提取 ASCII 字符串
  hexdump     十六进制转储
  search      按字节/文本搜索
  report      生成 PE 检测文本报告
  help        显示本帮助

选项:
  --db <文件>     指定外部 PEiD userdb.txt 签名数据库
  --all           列出所有匹配的签名 (而非仅首条)
  --json          以 JSON 形式输出结构化结果
  -o <dir>        输出目录 (与 -r / report 配合)
  -r              递归扫描目录 (与多文件/目标配合)
  -h, --help      显示此帮助

示例:
  python main.py suspicious.exe
  python main.py suspicious.exe scan --all
  python main.py suspicious.exe info
  python main.py suspicious.exe report out.txt
  python main.py suspicious.exe dotnet
  python main.py suspicious.exe --db custom_userdb.txt --json
  python main.py -r -o outdir ./samples
"""


def main(argv: Optional[List[str]] = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        prog="wizpeid",
        description="wizpeid - 合并型 PE 查壳/检测工具 (Python CLI)",
        add_help=False,
    )
    parser.add_argument("target", nargs="?", help="目标文件或目录")
    parser.add_argument("cmd", nargs="?", help="子命令 (scan/info/sections/...)")
    parser.add_argument("cmd_args", nargs="*", help="子命令附加参数")
    parser.add_argument("--db", help="外部 PEiD userdb.txt 签名数据库路径")
    parser.add_argument("--all", action="store_true",
                        help="列出所有匹配的签名")
    parser.add_argument("--json", action="store_true",
                        help="以 JSON 形式输出结构化结果")
    parser.add_argument("-o", metavar="dir", help="输出目录")
    parser.add_argument("-r", action="store_true", help="递归扫描目录")
    parser.add_argument("-h", "--help", action="store_true",
                        help="显示此帮助")

    args = parser.parse_args(argv)

    if args.help or args.target is None:
        print(USAGE)
        return EXIT_SUCCESS

    # 载入签名数据库
    db = None
    if args.db:
        try:
            db = load_userdb(args.db)
        except RuntimeError as exc:
            print(f"[!] {exc}", file=sys.stderr)
            return EXIT_FAILURE
    if db is None:
        db = default_signatures()

    targets: List[str] = []
    if args.r and os.path.isdir(args.target):
        targets = _iter_files(args.target)
    elif os.path.isfile(args.target):
        targets = [args.target]
    elif os.path.isdir(args.target) and not args.r:
        print(f"错误: '{args.target}' 是目录，请加 -r 递归扫描",
              file=sys.stderr)
        return EXIT_FAILURE
    else:
        print(f"错误: 找不到文件或目录: {args.target}", file=sys.stderr)
        return EXIT_FAILURE

    rc = 0
    cmd = (args.cmd or "scan").lower()
    cmd_args = args.cmd_args

    for target in targets:
        pe, err = _open_pe(target)
        if err is not None:
            print(f"[!] {target}: {err}", file=sys.stderr)
            rc = 1
            continue

        try:
            if cmd == "scan":
                r = cmd_scan(pe, target, db, args.all, args.json)
            elif cmd == "info":
                r = cmd_info(pe, target)
            elif cmd == "sections":
                r = cmd_sections(pe, target)
            elif cmd == "imports":
                r = cmd_imports(pe, target)
            elif cmd == "exports":
                r = cmd_exports(pe, target)
            elif cmd == "resources":
                r = cmd_resources(pe, target)
            elif cmd == "reloc":
                r = cmd_reloc(pe, target)
            elif cmd == "tls":
                r = cmd_tls(pe, target)
            elif cmd == "debug":
                r = cmd_debug(pe, target)
            elif cmd == "dotnet":
                r = cmd_dotnet(pe, target)
            elif cmd == "strings":
                minlen = _to_int(cmd_args[0]) if cmd_args else 5
                r = cmd_strings(pe, target, minlen)
            elif cmd == "hexdump":
                rva = _to_int(cmd_args[0]) if cmd_args else pe.entry_point_rva
                length = _to_int(cmd_args[1]) if len(cmd_args) > 1 else 256
                r = cmd_hexdump(pe, target, rva, length)
            elif cmd == "search":
                if not cmd_args:
                    print("用法: search <hex|text>", file=sys.stderr)
                    r = EXIT_USAGE
                else:
                    r = cmd_search(pe, target, cmd_args[0])
            elif cmd == "report":
                out = (cmd_args[0] if cmd_args else
                       os.path.splitext(os.path.basename(target))[0] +
                       "_wizpeid_report.txt")
                r = cmd_report(pe, target, out)
            elif cmd in ("help", "-h", "--help"):
                print(USAGE)
                r = EXIT_SUCCESS
            else:
                print(f"未知命令: {cmd}", file=sys.stderr)
                r = EXIT_USAGE
        except Exception as exc:  # noqa: BLE001
            print(f"[!] {target}: 异常: {exc}", file=sys.stderr)
            r = 1

        if r != 0:
            rc = 1

        # 目录递归模式下，文件之间打印空行分隔
        if len(targets) > 1:
            print()

    return rc


if __name__ == "__main__":
    sys.exit(main())
