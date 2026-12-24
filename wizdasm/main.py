#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizdasm — 统一 Python CLI 反汇编/二进制分析工具
==================================================

把 crack-tool-py 里分散的反汇编/解包/PE 分析工具汇总到单一 CLI,
按子命令组织, 纯标准库 + 可选 capstone 实现.

涵盖功能域 (对应 crack-tool-py 工具):
  PE 分析:       StudPE / LordPE / PETools / PEExplorer / CmpPE / ViewApi
                 -> info, headers, sections, imports, exports, resources,
                    reloc, tls, debug, entropy, strings, hexdump, search, report
  壳检测:        PEiD / DIE / ExeinfoPE / ProtectionID / ScanId / DNiD
                 -> scan (区段名 + 字节/字符串签名)
  脱壳/IAT:      UPX / ASPack / PECompact / Nspack / Scylla /
                 ImportREConstructor / ImportsFixer / IATRebulid / CHimpREC
                 -> unpack / pack / iat / rebuild-imports
  反汇编:        W32Dasm / CmpDisasm (capstone)
                 -> disasm / entry / listing / xrefs
  反编译:        snowman (nc/core: irgen -> likec -> TreePrinter) 思路
                 -> decomp (反汇编文本 -> C, 纯标准库线性反编译器)
  .NET:          de4dot / dnSpy / ILSpy / Mono.Cecil / .NET Reactor
                 -> dotnet / net-info / net-strings
  Android/DEX:   dex2jar / baksmali / smali / JADX
                 -> dex-header / dex-classes / dex-strings / dex-disasm / dex2jar
  资源:          ResourceHacker / ResHacker / PEExplorer
                 -> res-list / res-export / res-replace
  比对:          ZynamicsBinDiff / CmpPE
                 -> diff / pe-diff
  指令:          AsmToMachineCode / AsmFun / Arm汇编转换器
                 -> asm-query / asm-list / asm-to-bytes / bytes-to-asm

用法:
  python main.py <子命令> [参数] [选项]
  python main.py --help
  python main.py <子命令> --help

示例:
  python main.py notepad.exe info
  python main.py notepad.exe sections --json
  python main.py notepad.exe disasm 0x1000 --count 10
  python main.py notepad.exe disasm              # 无 addr/count 时反汇编整个 .text
  python main.py notepad.exe decomp              # 不对: decomp 输入是反汇编文本文件
  python main.py out.txt decomp --name main      # 反汇编文本 -> C 代码
  python main.py notepad.exe scan
  python main.py classes.dex dex-classes
  python main.py a.exe b.exe pe-diff
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional

# Windows 控制台常为 gbk，统一改用 utf-8 并替换不可编码字符，避免打印
# 含非 gbk 字符的导出名/字符串时崩溃。
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

# 确保以脚本方式运行时也能导入 wizdasm 包
_HERE = os.path.dirname(os.path.abspath(__file__))
_PARENT = os.path.dirname(_HERE)
if _PARENT not in sys.path:
    sys.path.insert(0, _PARENT)

from wizdasm import EXIT_SUCCESS, EXIT_FAILURE, EXIT_USAGE
from wizdasm import pe as pe_mod
from wizdasm import utils
from wizdasm import disasm as disasm_mod
from wizdasm import shell as shell_mod
from wizdasm import iat as iat_mod
from wizdasm import resources as res_mod
from wizdasm import dotnet as dotnet_mod
from wizdasm import android as android_mod
from wizdasm import diff as diff_mod
from wizdasm import asmutil as asmutil_mod
from wizdasm import decomp as decomp_mod


# --------------------------------------------------------------------------- #
# 输出帮助
# --------------------------------------------------------------------------- #
def _print(obj: Any, as_json: bool = False):
    if as_json:
        print(json.dumps(obj, ensure_ascii=False, indent=2))
    else:
        print(obj)


def _print_table(rows: List[List[str]], headers: List[str], as_json: bool = False):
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
def cmd_info(args) -> int:
    pe = pe_mod.PEImage(args.file)
    if not pe.valid:
        print(f"invalid PE: {pe.error}")
        return EXIT_FAILURE
    if args.json:
        _print(pe.summary(), as_json=True)
        return EXIT_SUCCESS
    s = pe.summary()
    print(f"File : {args.file}")
    print(f"Valid: {s['valid']}  Bits: {s['bits']}  Machine: {s['machine']}")
    print(f"Sections: {s['num_sections']}  Entry: {s['entry']}  Base: {s['image_base']}")
    print(f"SizeOfImage: {s['size_of_image']}  SizeOfHeaders: {s['size_of_headers']}")
    print(f"Checksum: {s['checksum']}  TimeDateStamp: {s['time_date_stamp']}")
    print(f"Subsystem: {s['subsystem']}  DLL: {s['dll']}  .NET: {s['dotnet']}")
    print("\nSections:")
    _print_table(
        [[x["name"], x["va"], str(x["vsize"]), x["raw"], str(x["raw_size"]),
          str(x["entropy"]), x["flags"]] for x in s["sections"]],
        ["Name", "VA", "VSize", "Raw", "RawSize", "Entropy", "Flags"],
    )
    return EXIT_SUCCESS


def cmd_headers(args) -> int:
    pe = pe_mod.PEImage(args.file)
    if not pe.valid:
        print(f"invalid PE: {pe.error}")
        return EXIT_FAILURE
    if args.json:
        _print({
            "machine": pe.machine_name, "bits": pe.bits,
            "num_sections": pe.num_sections,
            "time_date_stamp": f"0x{pe.time_date_stamp:X}",
            "characteristics": f"0x{pe.characteristics:X}",
            "magic": f"0x{pe.magic:X}",
            "entry": f"0x{pe.address_of_entry_point:X}",
            "base_of_code": f"0x{pe.base_of_code:X}",
            "image_base": f"0x{pe.image_base:X}",
            "section_alignment": pe.section_alignment,
            "file_alignment": pe.file_alignment,
            "size_of_image": pe.size_of_image,
            "size_of_headers": pe.size_of_headers,
            "checksum": f"0x{pe.checksum:X}",
            "subsystem": pe.subsystem_name,
            "dll_characteristics": f"0x{pe.dll_characteristics:X}",
            "number_of_rva_and_sizes": pe.number_of_rva_and_sizes,
        }, as_json=True)
        return EXIT_SUCCESS
    print(f"Machine        : {pe.machine_name} (0x{pe.machine:04X})")
    print(f"Bits           : {pe.bits}")
    print(f"NumSections    : {pe.num_sections}")
    print(f"TimeDateStamp  : 0x{pe.time_date_stamp:X}")
    print(f"Characteristics: 0x{pe.characteristics:X}")
    print(f"Magic          : 0x{pe.magic:X} ({'PE32+' if pe._is_pe32plus else 'PE32'})")
    print(f"EntryPoint     : 0x{pe.address_of_entry_point:X}")
    print(f"BaseOfCode     : 0x{pe.base_of_code:X}")
    print(f"ImageBase      : 0x{pe.image_base:X}")
    print(f"SectionAlign   : {pe.section_alignment}  FileAlign: {pe.file_alignment}")
    print(f"SizeOfImage    : {pe.size_of_image}  SizeOfHeaders: {pe.size_of_headers}")
    print(f"Checksum       : 0x{pe.checksum:X}")
    print(f"Subsystem      : {pe.subsystem_name} ({pe.subsystem})")
    print(f"DllCharacteristics: 0x{pe.dll_characteristics:X}")
    print(f"NumberOfRvaAndSizes: {pe.number_of_rva_and_sizes}")
    print("\nData directories:")
    names = pe_mod.DATA_DIR_NAMES
    rows = []
    for i, (rva, size) in enumerate(pe.data_dirs):
        nm = names[i] if i < len(names) else f"Dir{i}"
        rows.append([str(i), nm, f"0x{rva:08X}" if rva else "0x00000000",
                     str(size), "yes" if rva else "no"])
    _print_table(rows, ["Idx", "Name", "RVA", "Size", "Present"])
    return EXIT_SUCCESS


def cmd_sections(args) -> int:
    pe = pe_mod.PEImage(args.file)
    if not pe.valid:
        print(f"invalid PE: {pe.error}")
        return EXIT_FAILURE
    if args.json:
        _print(pe.summary()["sections"], as_json=True)
        return EXIT_SUCCESS
    _print_table(
        [[s.name, f"0x{s.virtual_address:X}", str(s.virtual_size),
          f"0x{s.raw_address:X}", str(s.raw_size), str(s.entropy),
          ",".join(s.flags) or "-"] for s in pe.sections],
        ["Name", "VA", "VSize", "Raw", "RawSize", "Entropy", "Flags"],
    )
    return EXIT_SUCCESS


def cmd_imports(args) -> int:
    pe = pe_mod.PEImage(args.file)
    if not pe.valid:
        print(f"invalid PE: {pe.error}")
        return EXIT_FAILURE
    imports = pe.parse_imports()
    if args.json:
        _print([[imp.module, imp.name or "", str(imp.ordinal or ""),
                 f"0x{imp.ilt_rva:X}", f"0x{imp.iat_rva:X}"] for imp in imports],
               as_json=True)
        return EXIT_SUCCESS
    _print_table(
        [[imp.module, imp.name or f"ordinal:{imp.ordinal}",
          f"0x{imp.iat_rva:X}"] for imp in imports],
        ["Module", "Symbol", "IAT RVA"],
    )
    return EXIT_SUCCESS


def cmd_exports(args) -> int:
    pe = pe_mod.PEImage(args.file)
    if not pe.valid:
        print(f"invalid PE: {pe.error}")
        return EXIT_FAILURE
    exports = pe.parse_exports()
    if args.json:
        _print([[e.name or "", e.ordinal, f"0x{e.rva:X}", "yes" if e.forwarder else "no"]
                for e in exports], as_json=True)
        return EXIT_SUCCESS
    _print_table(
        [[e.name or "(noname)", str(e.ordinal), f"0x{e.rva:X}"] for e in exports],
        ["Name", "Ordinal", "RVA"],
    )
    return EXIT_SUCCESS


def cmd_resources(args) -> int:
    pe = pe_mod.PEImage(args.file)
    if not pe.valid:
        print(f"invalid PE: {pe.error}")
        return EXIT_FAILURE
    resources = pe.parse_resources()
    if args.json:
        _print([[r.type_name, r.name or f"id{r.name_id}", f"0x{r.offset_rva:X}",
                 r.size, f"0x{r.lang_id:04X}"] for r in resources], as_json=True)
        return EXIT_SUCCESS
    _print_table(
        [[r.type_name, r.name or f"id{r.name_id}", f"0x{r.offset_rva:X}",
          str(r.size), f"0x{r.lang_id:04X}"] for r in resources],
        ["Type", "Name", "Data RVA", "Size", "Lang"],
    )
    return EXIT_SUCCESS


def cmd_reloc(args) -> int:
    pe = pe_mod.PEImage(args.file)
    if not pe.valid:
        print(f"invalid PE: {pe.error}")
        return EXIT_FAILURE
    blocks = pe.parse_reloc()
    if args.json:
        _print([[b.page_rva, len(b.entries)] for b in blocks], as_json=True)
        return EXIT_SUCCESS
    print(f"Relocation blocks: {len(blocks)}")
    for b in blocks:
        print(f"  page=0x{b.page_rva:08X}  entries={len(b.entries)}")
    return EXIT_SUCCESS


def cmd_tls(args) -> int:
    pe = pe_mod.PEImage(args.file)
    if not pe.valid:
        print(f"invalid PE: {pe.error}")
        return EXIT_FAILURE
    tls = pe.parse_tls()
    if args.json:
        _print(tls or {}, as_json=True)
        return EXIT_SUCCESS
    if tls is None:
        print("no TLS directory")
        return EXIT_SUCCESS
    for k, v in tls.items():
        print(f"  {k}: 0x{v:X}" if isinstance(v, int) else f"  {k}: {v}")
    return EXIT_SUCCESS


def cmd_debug(args) -> int:
    pe = pe_mod.PEImage(args.file)
    if not pe.valid:
        print(f"invalid PE: {pe.error}")
        return EXIT_FAILURE
    dbg = pe.parse_debug()
    if args.json:
        _print([{"type": d.type, "address_of_raw_data": f"0x{d.address_of_raw_data:X}",
                 "pointer_to_raw_data": f"0x{d.pointer_to_raw_data:X}",
                 "size_of_data": d.size_of_data,
                 "time_date_stamp": f"0x{d.time_date_stamp:X}"} for d in dbg],
               as_json=True)
        return EXIT_SUCCESS
    print(f"Debug entries: {len(dbg)}")
    for d in dbg:
        print(f"  type=0x{d.type:X}  raw=0x{d.address_of_raw_data:X}  "
              f"ptr=0x{d.pointer_to_raw_data:X}  size={d.size_of_data}")
    return EXIT_SUCCESS


def cmd_dotnet(args) -> int:
    info = dotnet_mod.dotnet_summary(args.file)
    if args.json:
        _print(info, as_json=True)
        return EXIT_SUCCESS
    if not info.get("dotnet"):
        print(f"{args.file}: not a .NET assembly")
        if info.get("error"):
            print(f"  PE error: {info['error']}")
        return EXIT_SUCCESS
    print(f"{args.file}: .NET assembly")
    print(f"  CLR version : {info['clr_version']}")
    print(f"  Metadata RVA: {info['metadata_rva']}  Size: {info['metadata_size']}")
    print(f"  Flags       : {info['flags']}")
    print(f"  Entry token : {info['entry_point_token']}")
    print(f"  Resources   : {info['resources_rva']}")
    print(f"  Strong name : {info['strong_name']}")
    print(f"  PE bits     : {info['pe_bits']}  Machine: {info['pe_machine']}")
    return EXIT_SUCCESS


def cmd_net_strings(args) -> int:
    strings = dotnet_mod.net_strings(args.file, max_strings=args.max)
    if args.json:
        _print(strings, as_json=True)
        return EXIT_SUCCESS
    print(f".NET metadata strings ({len(strings)} shown):")
    for s in strings:
        print(f"  {s}")
    return EXIT_SUCCESS


def cmd_scan(args) -> int:
    results = shell_mod.scan_file(args.file)
    if args.json:
        _print([{"name": r.name, "source": r.source, "confidence": r.confidence}
                for r in results], as_json=True)
        return EXIT_SUCCESS
    print(f"Shell/protector scan: {args.file}")
    for r in results:
        print(f"  [{r.confidence:6s}] {r.name:32s} ({r.source})")
    return EXIT_SUCCESS


def cmd_strings(args) -> int:
    with open(args.file, "rb") as f:
        data = f.read()
    strs = utils.extract_strings(data, minlen=args.minlen,
                                 ascii_=not args.no_ascii,
                                 unicode_=not args.no_unicode)
    if args.json:
        _print([{"offset": f"0x{o:X}", "enc": e, "text": s} for o, e, s in strs],
               as_json=True)
        return EXIT_SUCCESS
    print(f"Strings ({len(strs)}):")
    for off, enc, s in strs:
        print(f"  0x{off:08X} [{enc}] {s}")
    return EXIT_SUCCESS


def cmd_hexdump(args) -> int:
    pe = pe_mod.PEImage(args.file)
    if not pe.valid:
        print(f"invalid PE: {pe.error}")
        return EXIT_FAILURE
    try:
        addr = int(args.addr, 0)
    except ValueError:
        print("invalid address")
        return EXIT_FAILURE
    # 若是 RVA 风格 (<= size_of_image 且非 0), 优先按 RVA 转换
    off = None
    if pe.valid and 0 < addr <= pe.size_of_image:
        off = pe.rva_to_off(addr)
    if off is None:
        off = addr if addr < len(pe.data or b"") else None
    if off is None:
        print("address not mappable")
        return EXIT_FAILURE
    length = args.length
    buf = pe._buf
    chunk = buf[off:off + length]
    for line in utils.hexdump(chunk, base=off):
        print(line)
    return EXIT_SUCCESS


def cmd_search(args) -> int:
    with open(args.file, "rb") as f:
        data = f.read()
    if args.text:
        offs = utils.search_text(data, args.pattern, case_sensitive=args.case)
        label = "text"
    else:
        offs = utils.search_hex(data, args.pattern)
        label = "hex"
    if args.json:
        _print({"pattern": args.pattern, "type": label, "offsets": [f"0x{o:X}" for o in offs]},
               as_json=True)
        return EXIT_SUCCESS
    print(f"Search [{label}] '{args.pattern}' in {args.file}: {len(offs)} hit(s)")
    for o in offs:
        print(f"  0x{o:08X}")
    return EXIT_SUCCESS


def cmd_entropy(args) -> int:
    pe = pe_mod.PEImage(args.file)
    if not pe.valid:
        print(f"invalid PE: {pe.error}")
        return EXIT_FAILURE
    if args.json:
        _print({"path": args.file, "sections": [{"name": s.name, "entropy": s.entropy}
                                                 for s in pe.sections]}, as_json=True)
        return EXIT_SUCCESS
    print(f"Entropy: {args.file}")
    for s in pe.sections:
        print(f"  {s.name:16s}  {s.entropy}")
    return EXIT_SUCCESS


def cmd_report(args) -> int:
    pe = pe_mod.PEImage(args.file)
    if not pe.valid:
        print(f"invalid PE: {pe.error}")
        return EXIT_FAILURE
    lines: List[str] = []
    lines.append(f"PE Analysis Report: {args.file}")
    lines.append("=" * 60)
    s = pe.summary()
    lines.append(f"Machine : {s['machine']} ({s['bits']}-bit)")
    lines.append(f"Entry   : {s['entry']}  Base : {s['image_base']}")
    lines.append(f"Subsystem: {s['subsystem']}  DLL : {s['dll']}  .NET : {s['dotnet']}")
    lines.append(f"Sections: {s['num_sections']}")
    lines.append("")
    lines.append("Section table:")
    for x in s["sections"]:
        lines.append(f"  {x['name']:16s} VA=0x{x['va'][2:]} VSZ={x['vsize']} "
                     f"RAW=0x{x['raw'][2:]} RSZ={x['raw_size']} "
                     f"Entropy={x['entropy']} Flags={x['flags']}")
    lines.append("")
    lines.append("Imports:")
    for imp in pe.parse_imports():
        lines.append(f"  {imp.module}!{imp.name or 'ordinal:'+str(imp.ordinal)}")
    lines.append("")
    lines.append("Exports:")
    for exp in pe.parse_exports():
        lines.append(f"  {exp.name or '(noname)'} ord={exp.ordinal} rva=0x{exp.rva:X}")
    out = "\n".join(lines)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(out)
        print(f"report written -> {args.output}")
    else:
        print(out)
    return EXIT_SUCCESS


# --- 反汇编 ----------------------------------------------------------------
def _resolve_disasm_va(pe: pe_mod.PEImage, addr: int):
    """把用户给的地址解析为 (file_off, va)。若是 RVA 风格则转。"""
    off = pe.rva_to_off(addr) if pe.valid and 0 < addr <= pe.size_of_image else None
    va = pe.base + addr if pe.valid else addr
    if off is None:
        off = addr if addr < len(pe.data or b"") else None
    return off, va


def _find_text_section(pe: pe_mod.PEImage):
    """定位 .text 段: 优先按名字, 否则取带 CODE 特征的首个节区, 再退化为首个节区。"""
    for sec in pe.sections:
        if sec.name.lower() == ".text":
            return sec
    for sec in pe.sections:
        if sec.characteristics & pe_mod.IMAGE_SCN_CNT_CODE:
            return sec
    return pe.sections[0] if pe.sections else None


def cmd_disasm(args) -> int:
    if not disasm_mod.Disassembler.available():
        print("capstone not installed; disassembly unavailable")
        return EXIT_FAILURE
    pe = pe_mod.PEImage(args.file)
    if not pe.valid:
        print(f"invalid PE: {pe.error}")
        return EXIT_FAILURE
    buf = pe._buf
    arch = "x64" if pe.bits == 64 else "x86"
    dis = disasm_mod.Disassembler(arch=arch, bits=pe.bits)

    if args.addr is None:
        # 未提供基址: 以 .text 段为起点; 未提供数量时反汇编整段
        sec = _find_text_section(pe)
        if sec is None:
            print("no .text section to disassemble")
            return EXIT_FAILURE
        off = sec.raw_address
        size = sec.raw_size or sec.virtual_size
        va = pe.base + sec.virtual_address
        count = args.count if args.count is not None else 0xFFFFFFFF
        end = off + size
        sec_name = f"{sec.name or '(text)'} @ 0x{va:X}"
    else:
        try:
            addr = int(args.addr, 0)
        except ValueError:
            print("invalid address")
            return EXIT_FAILURE
        off, va = _resolve_disasm_va(pe, addr)
        size = None
        end = None
        if off is None:
            print("address not mappable")
            return EXIT_FAILURE
        count = args.count if args.count is not None else 32
        sec_name = f"@ 0x{va:X}"

    print(f"Disasm {sec_name}"
            f"({size} bytes, arch={arch}, bits={pe.bits}):")
    insns = dis.disasm(buf[off:end], va=va,
                        count=count, max_bytes=size)
    
    if args.output:
        with open(args.output, 'w', encoding='utf8') as f:
            for ins in insns:
                f.write(f"  {ins}\n")
        print(f"disasm written -> {args.output}")
    else:
        for ins in insns:
            print(f"  {ins}")
    return EXIT_SUCCESS

def cmd_entry(args) -> int:
    if not disasm_mod.Disassembler.available():
        print("capstone not installed; disassembly unavailable")
        return EXIT_FAILURE
    pe = pe_mod.PEImage(args.file)
    if not pe.valid or not pe.entry:
        print("no entry point")
        return EXIT_FAILURE
    off = pe.rva_to_off(pe.entry)
    va = pe.base + pe.entry
    if off is None:
        print("entry not mappable")
        return EXIT_FAILURE
    buf = pe._buf
    arch = "x64" if pe.bits == 64 else "x86"
    dis = disasm_mod.Disassembler(arch=arch, bits=pe.bits)
    insns = dis.disasm(buf[off:], va=va, count=args.count)
    print(f"Entry point @ 0x{va:X} (arch={arch}):")
    for ins in insns:
        print(f"  {ins}")
    return EXIT_SUCCESS


def cmd_listing(args) -> int:
    if not disasm_mod.Disassembler.available():
        print("capstone not installed; listing unavailable")
        return EXIT_FAILURE
    pe = pe_mod.PEImage(args.file)
    if not pe.valid:
        print(f"invalid PE: {pe.error}")
        return EXIT_FAILURE
    # 定位 .text 段 (与 disasm 一致), 反汇编整段
    sec = _find_text_section(pe)
    if sec is None:
        print("no .text section to disassemble")
        return EXIT_FAILURE
    off = sec.raw_address
    size = sec.raw_size or sec.virtual_size
    va = pe.base + sec.virtual_address
    buf = pe._buf
    arch = "x64" if pe.bits == 64 else "x86"
    dis = disasm_mod.Disassembler(arch=arch, bits=pe.bits)
    insns = dis.disasm(buf[off:off + size], va=va,
                       count=0xFFFFFFFF, max_bytes=size)
    lines: List[str] = []
    lines.append("; W32Dasm-style listing (wizdasm)")
    lines.append(f"; file={args.file}  arch={arch} bits={pe.bits}")
    lines.append(f"; entry=0x{pe.entry:X}  base=0x{pe.base:X}")
    lines.append(f"; start=0x{va:X}")
    lines.append("-" * 70)
    for ins in insns:
        lines.append(f"    {ins}")
    out = "\n".join(lines)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(out)
        print(f"listing written -> {args.output}")
    else:
        print(out)
    return EXIT_SUCCESS


def cmd_xrefs(args) -> int:
    if not disasm_mod.Disassembler.available():
        print("capstone not installed; xref unavailable")
        return EXIT_FAILURE
    pe = pe_mod.PEImage(args.file)
    if not pe.valid:
        print(f"invalid PE: {pe.error}")
        return EXIT_FAILURE
    try:
        target = int(args.addr, 0)
    except ValueError:
        print("invalid address")
        return EXIT_FAILURE
    target_va = pe.base + target if pe.valid and 0 < target <= pe.size_of_image else target
    # 扫描代码节区的所有指令, 找 call/jmp/jcc 且目标 == target
    buf = pe._buf
    hits: List[str] = []
    for sec in pe.sections:
        if not (sec.characteristics & pe_mod.IMAGE_SCN_CNT_CODE):
            continue
        off = sec.raw_address
        va = pe.base + sec.virtual_address
        dis = disasm_mod.Disassembler(arch=("x64" if pe.bits == 64 else "x86"),
                                       bits=pe.bits)
        for ins in dis.disasm(buf[off:off + sec.raw_size], va=va, count=args.count):
            m = ins.mnemonic.lower()
            if m in ("call", "jmp", "je", "jne", "jz", "jnz", "ja", "jae", "jb",
                     "jbe", "jg", "jge", "jl", "jle", "jcxz", "jecxz", "jmp"):
                # 简化: 依据 op_str 中的绝对地址/十六进制匹配
                if f"0x{target_va:X}" in ins.op_str or str(target_va) in ins.op_str:
                    hits.append(f"  0x{ins.address:X}: {ins.mnemonic} {ins.op_str}")
    print(f"XREFs to 0x{target_va:X}: {len(hits)}")
    for h in hits:
        print(h)
    return EXIT_SUCCESS


# --- 脱壳 / IAT -------------------------------------------------------------
def cmd_unpack(args) -> int:
    ok, msg = shell_mod.unpack(args.file, args.output)
    print(msg)
    return EXIT_SUCCESS if ok else EXIT_FAILURE


def cmd_pack(args) -> int:
    ok, msg = shell_mod.pack(args.file, args.output, codec=args.codec)
    print(msg)
    return EXIT_SUCCESS if ok else EXIT_FAILURE


def cmd_iat(args) -> int:
    slots = iat_mod.list_iat_slots(args.file)
    if args.json:
        _print([{"module": m, "symbol": s, "rva": f"0x{r:X}", "va": f"0x{v:X}",
                 "value": f"0x{val:X}"} for m, s, r, v, val, _sz in slots],
               as_json=True)
        return EXIT_SUCCESS
    _print_table(
        [[m, s, f"0x{r:X}", f"0x{v:X}", f"0x{val:X}"] for m, s, r, v, val, _sz in slots],
        ["Module", "Symbol", "IAT RVA", "VA", "Value"],
    )
    return EXIT_SUCCESS


def cmd_rebuild_imports(args) -> int:
    msg = iat_mod.rebuild_imports(args.file, args.output)
    print(msg)
    return EXIT_SUCCESS


# --- Android / DEX ----------------------------------------------------------
def cmd_dex_header(args) -> int:
    info = android_mod.dex_header(args.file)
    if args.json:
        _print(info, as_json=True)
        return EXIT_SUCCESS
    for k, v in info.items():
        print(f"  {k}: {v}")
    return EXIT_SUCCESS


def cmd_dex_classes(args) -> int:
    classes = android_mod.dex_classes(args.file)
    if args.json:
        _print([[c.class_idx, c.super_class_idx] for c in classes], as_json=True)
        return EXIT_SUCCESS
    for c in classes:
        print(f"class idx={c.class_idx} super={c.super_class_idx} "
              f"fields={len(c.fields)} methods={len(c.methods)}")
    return EXIT_SUCCESS


def cmd_dex_strings(args) -> int:
    strings = android_mod.dex_strings(args.file)
    if args.json:
        _print(strings, as_json=True)
        return EXIT_SUCCESS
    for i, s in enumerate(strings):
        print(f"  [{i:04d}] {s}")
    return EXIT_SUCCESS


def cmd_dex_disasm(args) -> int:
    out = android_mod.dex_disasm(args.file)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(out)
        print(f"dex disasm written -> {args.output}")
    else:
        print(out)
    return EXIT_SUCCESS


def cmd_dex2jar(args) -> int:
    ok, msg = android_mod.dex2jar(args.file, args.output)
    print(msg)
    return EXIT_SUCCESS if ok else EXIT_FAILURE


# --- .NET -------------------------------------------------------------------
def cmd_net_info(args) -> int:
    info = dotnet_mod.dotnet_summary(args.file)
    if args.json:
        _print(info, as_json=True)
        return EXIT_SUCCESS
    if not info.get("dotnet"):
        print(f"{args.file}: not a .NET assembly")
        return EXIT_SUCCESS
    print(f"{args.file}: .NET assembly")
    print(f"  CLR version : {info['clr_version']}")
    print(f"  Metadata RVA: {info['metadata_rva']}  Size: {info['metadata_size']}")
    print(f"  Flags       : {info['flags']}")
    print(f"  Entry token : {info['entry_point_token']}")
    return EXIT_SUCCESS


# --- 资源 -------------------------------------------------------------------
def cmd_res_list(args) -> int:
    resources = res_mod.list_resources(args.file)
    if args.json:
        _print([[r.type_name, r.name or f"id{r.name_id}", f"0x{r.offset_rva:X}",
                 r.size, f"0x{r.lang_id:04X}"] for r in resources], as_json=True)
        return EXIT_SUCCESS
    _print_table(
        [[r.type_name, r.name or f"id{r.name_id}", f"0x{r.offset_rva:X}",
          str(r.size), f"0x{r.lang_id:04X}"] for r in resources],
        ["Type", "Name", "Data RVA", "Size", "Lang"],
    )
    return EXIT_SUCCESS


def cmd_res_export(args) -> int:
    written = res_mod.export_resource(args.file, args.output)
    print(f"exported {len(written)} resource(s) -> {args.output}")
    return EXIT_SUCCESS


def cmd_res_replace(args) -> int:
    try:
        type_id = int(args.type, 0)
        name_id = int(args.name, 0)
        lang_id = int(args.lang, 0)
    except ValueError:
        print("type/name/lang must be integers")
        return EXIT_FAILURE
    msg = res_mod.replace_resource(args.file, args.output, type_id, name_id,
                                   lang_id, args.datafile)
    print(msg)
    return EXIT_SUCCESS


# --- 比对 -------------------------------------------------------------------
def cmd_diff(args) -> int:
    result = diff_mod.compare_files(args.a, args.b, max_diffs=args.max)
    if args.json:
        _print({"same": result.same, "size_a": result.size_a, "size_b": result.size_b,
                "diff_count": result.diff_count, "first_diff":
                f"0x{result.first_diff:X}" if result.first_diff is not None else None,
                "diffs": [[f"0x{o:X}", f"0x{ba:X}", f"0x{bb:X}"]
                          for o, ba, bb in result.diffs]}, as_json=True)
        return EXIT_SUCCESS
    print(f"diff {args.a} vs {args.b}")
    print(f"  same={result.same}  size_a={result.size_a}  size_b={result.size_b}")
    print(f"  diff_count={result.diff_count}")
    if result.first_diff is not None:
        print(f"  first_diff=0x{result.first_diff:X}")
    for o, ba, bb in result.diffs[:50]:
        print(f"  0x{o:08X}: 0x{ba:02X} vs 0x{bb:02X}")
    return EXIT_SUCCESS


def cmd_pe_diff(args) -> int:
    info = diff_mod.pe_compare(args.a, args.b)
    if args.json:
        _print(info, as_json=True)
        return EXIT_SUCCESS
    for k, v in info.items():
        print(f"  {k}: {v}")
    return EXIT_SUCCESS


# --- 指令 -------------------------------------------------------------------
def cmd_asm_query(args) -> int:
    q = asmutil_mod.asm_query(args.mnemonic)
    if q is None:
        print(f"instruction not found: {args.mnemonic}")
        return EXIT_FAILURE
    b, desc, example = q
    print(f"mnemonic : {args.mnemonic}")
    print(f"bytes    : {b.hex(' ').upper()}")
    print(f"desc     : {desc}")
    print(f"example  : {example}")
    return EXIT_SUCCESS


def cmd_asm_list(args) -> int:
    for m in asmutil_mod.list_instructions():
        print(m)
    return EXIT_SUCCESS


def cmd_asm_to_bytes(args) -> int:
    ok, desc, b = asmutil_mod.asm_to_bytes(args.mnemonic)
    if not ok:
        print(desc)
        return EXIT_FAILURE
    print(f"{args.mnemonic} -> {b.hex(' ').upper()}  ({desc})")
    return EXIT_SUCCESS


def cmd_bytes_to_asm(args) -> int:
    with open(args.file, "rb") as f:
        data = f.read()
    try:
        addr = int(args.addr, 0)
    except ValueError:
        print("invalid address")
        return EXIT_FAILURE
    rows, err = asmutil_mod.bytes_to_asm(data, va=addr, count=args.count,
                                         arch=args.arch, bits=args.bits)
    if err:
        print(err)
        return EXIT_FAILURE
    print(f"bytes->asm @ 0x{addr:X} ({args.arch}/{args.bits}):")
    for address, byt, mnem, op in rows:
        print(f"  0x{address:08X}: {byt:<24} {mnem:<10} {op}")
    return EXIT_SUCCESS


# --- 反编译 (对齐 snowman irgen -> likec) ---------------------------------
def _stage_logger(verbose: bool, quiet: bool):
    """构造 decomp 各阶段进度/日志回调 (写 stderr, 不动 stdout)."""
    if quiet:
        return lambda *a, **k: None
    tty = sys.stderr.isatty()
    bar_w = 22

    def on_stage(idx, total, name, detail, ms):
        if verbose:
            det = "  " + ", ".join(f"{k}={v}" for k, v in detail.items())
            sys.stderr.write("[{:>2}/{}] {:8}  {:>8.0f}ms{}\n".format(
                idx + 1, total, name, ms, det))
        elif tty:
            fill = int(bar_w * (idx + 1) / total)
            bar = "#" * fill + "-" * (bar_w - fill)
            sys.stderr.write("\r[{}] {:>2}/{} {:8} {:>6.0f}ms".format(
                bar, idx + 1, total, name, ms))
            if idx + 1 == total:
                sys.stderr.write("\n")
        else:
            sys.stderr.write("[{:>2}/{}] {:8}  {:>8.0f}ms\n".format(
                idx + 1, total, name, ms))
        sys.stderr.flush()
    return on_stage


def cmd_decomp(args) -> int:
    if args.asm == "-":
        text = sys.stdin.read()
    else:
        try:
            with open(args.asm, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError as e:
            print(f"cannot read {args.asm}: {e}")
            return EXIT_FAILURE
    logger = _stage_logger(getattr(args, "verbose", False),
                           getattr(args, "quiet", False))
    used_engine = False
    if not args.linear:
        try:
            from wizdasm.engine import decompile as _engine
            c = _engine.decompile_text(text, arch=args.arch, bits=args.bits,
                                       name=args.name, on_stage=logger)
            used_engine = True
        except Exception:
            if not args.quiet:
                sys.stderr.write("[decomp] 引擎异常, 回退到线性反编译器\n")
            c = decomp_mod.decompile_to_c(text, arch=args.arch, bits=args.bits,
                                          name=args.name)
    else:
        c = decomp_mod.decompile_to_c(text, arch=args.arch, bits=args.bits,
                                      name=args.name)
    if args.json:
        _print({"arch": args.arch, "bits": args.bits, "name": args.name,
                "engine": used_engine, "c": c}, as_json=True)
        return EXIT_SUCCESS
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(c)
        print(f"decomp written -> {args.output}" + ("  (snowman engine)" if used_engine else ""))
    else:
        sys.stdout.write(c)
    return EXIT_SUCCESS


# --- 参数构建 ---------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wizdasm",
        description="Unified CLI disassembler / binary analyzer (pure stdlib + optional capstone).",
    )
    p.add_argument("--version", action="store_true", help="show version")
    from wizdasm import __version__
    sub = p.add_subparsers(dest="command")

    def add_common(ap):
        ap.add_argument("file", help="target file")
        ap.add_argument("--json", action="store_true", help="JSON output")

    # PE 分析
    ap = sub.add_parser("info", help="PE/文件概要"); add_common(ap)
    ap = sub.add_parser("headers", help="DOS/COFF/可选头字段"); add_common(ap)
    ap = sub.add_parser("sections", help="节区表"); add_common(ap)
    ap = sub.add_parser("imports", help="导入表"); add_common(ap)
    ap = sub.add_parser("exports", help="导出表"); add_common(ap)
    ap = sub.add_parser("resources", help="资源目录树"); add_common(ap)
    ap = sub.add_parser("reloc", help="基址重定位表"); add_common(ap)
    ap = sub.add_parser("tls", help="TLS 目录"); add_common(ap)
    ap = sub.add_parser("debug", help="调试目录"); add_common(ap)
    ap = sub.add_parser("dotnet", help=".NET / CLR 识别"); add_common(ap)
    ap = sub.add_parser("net-info", help=".NET 元数据摘要 (alias of dotnet)"); add_common(ap)
    ap = sub.add_parser("net-strings", help=".NET #Strings 字符串")
    ap.add_argument("file"); ap.add_argument("--max", type=int, default=50)
    ap.add_argument("--json", action="store_true")
    ap = sub.add_parser("scan", help="壳/保护器签名扫描"); add_common(ap)
    ap = sub.add_parser("strings", help="提取 ASCII/Unicode 字符串")
    ap.add_argument("file"); ap.add_argument("--minlen", type=int, default=4)
    ap.add_argument("--no-ascii", action="store_true")
    ap.add_argument("--no-unicode", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap = sub.add_parser("hexdump", help="十六进制转储")
    ap.add_argument("file"); ap.add_argument("addr", help="RVA 或 文件偏移 (0x..)")
    ap.add_argument("--len", type=int, default=256, dest="length")
    ap = sub.add_parser("search", help="按十六进制/文本搜索")
    ap.add_argument("file"); ap.add_argument("pattern", help="hex (e.g. 48 8B ?? 05) 或 文本")
    ap.add_argument("--text", action="store_true", help="把 pattern 当作文本搜索")
    ap.add_argument("--case", action="store_true", help="文本搜索区分大小写")
    ap.add_argument("--json", action="store_true")
    ap = sub.add_parser("entropy", help="节区熵"); add_common(ap)
    ap = sub.add_parser("report", help="生成文本报告")
    ap.add_argument("file"); ap.add_argument("output", nargs="?", default=None)

    # 反汇编
    ap = sub.add_parser("disasm", help="从地址反汇编 (需 capstone); 无 addr 时反汇编整个 .text 段")
    ap.add_argument("file")
    ap.add_argument("output", nargs="?", help="输出文件 (默认打印到 stdout)")
    ap.add_argument("--addr", default=None,
                   help="RVA/VA (0x..); 省略则从 .text 段起点反汇编")
    ap.add_argument("--count", type=int, default=None,
                   help="指令数; 省略 addr 与 count 时反汇编整个 .text 段")
    ap.add_argument("--arch", default="x86", choices=["x86", "x64", "arm", "arm64"])
    ap.add_argument("--bits", type=int, default=32, choices=[32, 64])
    ap = sub.add_parser("entry", help="从入口点反汇编 (需 capstone)")
    ap.add_argument("file"); ap.add_argument("--count", type=int, default=32)
    ap = sub.add_parser("listing", help="生成 W32Dasm 风格清单, 反汇编整个 .text 段 (需 capstone)")
    ap.add_argument("file"); ap.add_argument("output", nargs="?", default=None)
    ap = sub.add_parser("xrefs", help="扫描对地址的 CALL/JMP 交叉引用 (需 capstone)")
    ap.add_argument("file"); ap.add_argument("addr", help="目标地址 (0x..)")
    ap.add_argument("--count", type=int, default=512)

    # 脱壳 / IAT
    ap = sub.add_parser("unpack", help="尽量脱壳并写出")
    ap.add_argument("file"); ap.add_argument("output")
    ap = sub.add_parser("pack", help="极简打包 (演示)")
    ap.add_argument("file"); ap.add_argument("output")
    ap.add_argument("--codec", default="lzma", choices=["copy", "zlib", "lzma"])
    ap = sub.add_parser("iat", help="列出 IAT 槽位"); add_common(ap)
    ap = sub.add_parser("rebuild-imports", help="IAT 置 0 保存 (去绑定)")
    ap.add_argument("file"); ap.add_argument("output")

    # Android/DEX
    ap = sub.add_parser("dex-header", help="DEX 摘要")
    ap.add_argument("file"); ap.add_argument("--json", action="store_true")
    ap = sub.add_parser("dex-classes", help="列出 DEX 类/方法/字段")
    ap.add_argument("file"); ap.add_argument("--json", action="store_true")
    ap = sub.add_parser("dex-strings", help="DEX 字符串池")
    ap.add_argument("file"); ap.add_argument("--json", action="store_true")
    ap = sub.add_parser("dex-disasm", help="DEX -> smali 风格文本")
    ap.add_argument("file"); ap.add_argument("output", nargs="?", default=None)
    ap = sub.add_parser("dex2jar", help="委托本地 dex2jar")
    ap.add_argument("file"); ap.add_argument("output", nargs="?", default=None)

    # 资源
    ap = sub.add_parser("res-list", help="列出资源"); add_common(ap)
    ap = sub.add_parser("res-export", help="导出资源到目录")
    ap.add_argument("file"); ap.add_argument("output")
    ap = sub.add_parser("res-replace", help="替换资源 (粗略)")
    ap.add_argument("file"); ap.add_argument("output")
    ap.add_argument("type"); ap.add_argument("name"); ap.add_argument("lang")
    ap.add_argument("datafile")

    # 比对
    ap = sub.add_parser("diff", help="二进制比对")
    ap.add_argument("a"); ap.add_argument("b")
    ap.add_argument("--max", type=int, default=1000)
    ap.add_argument("--json", action="store_true")
    ap = sub.add_parser("pe-diff", help="PE 结构比对")
    ap.add_argument("a"); ap.add_argument("b"); ap.add_argument("--json", action="store_true")

    # 指令
    ap = sub.add_parser("asm-query", help="x86 指令查询")
    ap.add_argument("mnemonic")
    ap = sub.add_parser("asm-list", help="列出内置 x86 指令表")
    ap = sub.add_parser("asm-to-bytes", help="助记符 -> 机器码 (子集)")
    ap.add_argument("mnemonic")
    ap = sub.add_parser("bytes-to-asm", help="机器码 -> 助记符 (capstone)")
    ap.add_argument("file"); ap.add_argument("addr", help="起始地址 (0x..)")
    ap.add_argument("--count", type=int, default=32)
    ap.add_argument("--arch", default="x86", choices=["x86", "x64", "arm", "arm64"])
    ap.add_argument("--bits", type=int, default=32, choices=[32, 64])

    # 反编译 (对齐 snowman)
    ap = sub.add_parser("decomp", help="反汇编文本 -> C 代码 (线性反编译器, 对齐 snowman)")
    ap.add_argument("asm", help="反汇编文本文件, '-' 表示标准输入")
    ap.add_argument("--arch", default="x64", choices=["x86", "x64", "arm", "arm64"])
    ap.add_argument("--bits", type=int, default=64, choices=[32, 64])
    ap.add_argument("--name", default="func", help="C 函数名 (默认 func)")
    ap.add_argument("output", nargs="?", help="写出 C 文件 (默认打印到 stdout)")
    ap.add_argument("--linear", action="store_true",
                   help="用旧的线性反编译器 (默认用 snowman 引擎)")
    ap.add_argument("--quiet", "-q", action="store_true",
                   help="不输出各阶段进度/日志")
    ap.add_argument("--verbose", "-v", action="store_true",
                   help="输出各阶段耗时与统计 (funcs/blocks/locals/params 等)")
    ap.add_argument("--json", action="store_true", help="JSON 输出")

    return p


# 命令 -> 处理函数
_HANDLERS = {
    "info": cmd_info, "headers": cmd_headers, "sections": cmd_sections,
    "imports": cmd_imports, "exports": cmd_exports, "resources": cmd_resources,
    "reloc": cmd_reloc, "tls": cmd_tls, "debug": cmd_debug,
    "dotnet": cmd_dotnet, "net-info": cmd_net_info,
    "net-strings": cmd_net_strings, "scan": cmd_scan, "strings": cmd_strings,
    "hexdump": cmd_hexdump, "search": cmd_search, "entropy": cmd_entropy,
    "report": cmd_report,
    "disasm": cmd_disasm, "entry": cmd_entry, "listing": cmd_listing,
    "xrefs": cmd_xrefs,
    "unpack": cmd_unpack, "pack": cmd_pack, "iat": cmd_iat,
    "rebuild-imports": cmd_rebuild_imports,
    "dex-header": cmd_dex_header, "dex-classes": cmd_dex_classes,
    "dex-strings": cmd_dex_strings, "dex-disasm": cmd_dex_disasm,
    "dex2jar": cmd_dex2jar,
    "res-list": cmd_res_list, "res-export": cmd_res_export,
    "res-replace": cmd_res_replace,
    "diff": cmd_diff, "pe-diff": cmd_pe_diff,
    "asm-query": cmd_asm_query, "asm-list": cmd_asm_list,
    "asm-to-bytes": cmd_asm_to_bytes, "bytes-to-asm": cmd_bytes_to_asm,
    "decomp": cmd_decomp,
}


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    if argv is None:
        argv = sys.argv[1:]
    argv = list(argv)
    # 兼容 crack-tool-py 风格: python main.py <文件> <子命令> [..]
    # 若第一个参数是存在的文件且第二个是已知子命令, 自动交换为
    # argparse 标准的 <子命令> <文件> [..]
    if (len(argv) >= 2 and argv[0] != "--version" and argv[0] != "--help"
            and os.path.exists(argv[0]) and argv[1] in _HANDLERS):
        argv = [argv[1], argv[0]] + argv[2:]
    args = parser.parse_args(argv)
    if getattr(args, "version", False):
        from wizdasm import __version__
        print(f"wizdasm {__version__}")
        return EXIT_SUCCESS
    if not args.command:
        parser.print_help()
        return EXIT_USAGE
    handler = _HANDLERS.get(args.command)
    if handler is None:
        print(f"unknown command: {args.command}")
        return EXIT_USAGE
    try:
        return handler(args)
    except BrokenPipeError:
        return EXIT_SUCCESS
    except Exception as e:  # pragma: no cover
        print(f"error: {e}")
        return EXIT_FAILURE


if __name__ == "__main__":
    sys.exit(main())
