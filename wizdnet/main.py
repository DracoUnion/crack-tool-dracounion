#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizdnet — 统一 Python .NET CLI 工具箱 (纯标准库)
================================================

把 crack-tool-py 里分散的 .NET 工具汇总到单一 CLI, 按功能域组织子命令。

功能域 (对应 crack-tool-py 工具):
  识别/元数据   info types methods fields disasm      (dnlib 引擎)
  独立 IL 解码  ildecode                               (ILByteDecoder/ILHelper)
  反编译        decompile                              (ILSpy)
  对象模型      cecil                                  (Mono.Cecil)
  去混淆分析    deob                                   (de4dot)
  MPress 解包   unpack                                 (Mpress.NetUnpacker)
  虚拟化检测    vfind vanalyze vlic                    (CodeVirtualizer/Virtualizer)
  CLR 注入      inject priv                            (CLRInjection)
  Reactor 保护  obfuscate nr-verify nr-disasm nr-inspect
                license stacktrace                     (.NET_Reactor)

用法:
  python -m wizdnet <子命令> [选项]
  python -m wizdnet --selftest          # 无外部文件自检
  python -m wizdnet info <asm>          # 识别 .NET 程序集 + CLR 版本 + 表统计
  python -m wizdnet decompile <asm> --all -o out.cs
  python -m wizdnet ildecode "02 1C 58 2A"
  python -m wizdnet deob <asm>
  python -m wizdnet unpack <mpress_file>
  python -m wizdnet vfind <PE>
  python -m wizdnet obfuscate <asm> --encrypt-strings -o out.exe
  python -m wizdnet license generate -o lic.license
  python -m wizdnet license check lic.license

兼容 crack-tool-py 风格: 若首参数是存在的文件且次参数是已知子命令, 自动交换。
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Callable, Dict, List, Optional

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from wizdnet import EXIT_FAILURE, EXIT_SUCCESS, EXIT_USAGE, __version__
from wizdnet import metad, ildecode, decomp, cecil, deob, mpress, vizer, inject
from wizdnet import reactor


# --------------------------------------------------------------------------- #
# 输出辅助
# --------------------------------------------------------------------------- #
def _print(obj, as_json: bool = False) -> None:
    if as_json:
        print(json.dumps(obj, ensure_ascii=False, indent=2))
    else:
        print(obj)


def _load_meta(path: str):
    """加载 .NET 程序集 -> (PEImage, Metadata); 失败打印并返回 (None, None)。"""
    try:
        return metad.load(path)
    except Exception as e:
        print("[!] %s: %s" % (path, e), file=sys.stderr)
        return None, None


# --------------------------------------------------------------------------- #
# 识别 / 元数据 (dnlib 引擎)
# --------------------------------------------------------------------------- #
def cmd_info(args) -> int:
    ok, clr = metad.is_dotnet(args.file)
    if args.json:
        _print({"file": args.file, "is_dotnet": ok,
                "clr": ("v%d.%d" % (clr["major"], clr["minor"])) if ok else None}, as_json=True)
        return EXIT_SUCCESS if ok else EXIT_FAILURE
    if not ok:
        print("%s: 非 .NET 程序集 (原生 PE/其它)" % args.file)
        return EXIT_FAILURE
    print("%s: .NET 程序集 (CLR v%d.%d)" % (args.file, clr["major"], clr["minor"]))
    pe, md = _load_meta(args.file)
    if pe is None:
        return EXIT_FAILURE
    print("  sections   : %d" % pe.num_sections)
    print("  TypeDef=%d MethodDef=%d Field=%d" % (
        len(md.typedefs()), len(md.methods()), len(md.fields())))
    if args.raw:
        print("  #~ valid=0x%016X heapsizes=0x%02X" % (md.valid, md.heap_flags))
        for idx in sorted(md.row_counts):
            if idx < len(metad.TABLE_NAMES):
                print("    table %-18s rows=%d" % (metad.TABLE_NAMES[idx], md.row_counts[idx]))
    return EXIT_SUCCESS


def cmd_types(args) -> int:
    _, md = _load_meta(args.file)
    if md is None:
        return EXIT_FAILURE
    tds = md.typedefs()
    if args.json:
        _print([{"name": t["ns"] + "." + t["name"] if t["ns"] else t["name"],
                 "flags": "0x%X" % t["flags"]} for t in tds], as_json=True)
        return EXIT_SUCCESS
    for t in tds:
        print("  class %s%s" % (t["ns"] + "." if t["ns"] else "", t["name"]))
    return EXIT_SUCCESS


def cmd_methods(args) -> int:
    _, md = _load_meta(args.file)
    if md is None:
        return EXIT_FAILURE
    mds = md.methods()
    if args.json:
        _print([{"name": m["name"], "rva": "0x%X" % m["rva"],
                 "flags": "0x%04X" % m["flags"]} for m in mds], as_json=True)
        return EXIT_SUCCESS
    for m in mds:
        print("  method RVA=0x%06X %-30s flags=0x%04X" % (m["rva"], m["name"], m["flags"]))
    return EXIT_SUCCESS


def cmd_fields(args) -> int:
    _, md = _load_meta(args.file)
    if md is None:
        return EXIT_FAILURE
    fds = md.fields()
    if args.json:
        _print([{"name": f["name"], "flags": "0x%04X" % f["flags"]} for f in fds], as_json=True)
        return EXIT_SUCCESS
    for f in fds:
        print("  field %-30s flags=0x%04X" % (f["name"], f["flags"]))
    return EXIT_SUCCESS


def cmd_disasm(args) -> int:
    _, md = _load_meta(args.file)
    if md is None:
        return EXIT_FAILURE
    mds = md.methods()
    target = None
    if args.il is not None:
        idx = args.il - 1
        if 0 <= idx < len(mds):
            target = mds[idx]
    elif args.method:
        for m in mds:
            if m["name"] == args.method:
                target = m
                break
    if target is None:
        print("method not found", file=sys.stderr)
        return EXIT_FAILURE
    body = md.method_body(target["rva"])
    print("// %s @ RVA 0x%X" % (target["name"], target["rva"]))
    if body is None or body[1] == 0:
        print("  (no body / external)")
        return EXIT_SUCCESS
    hdr, csize, local, code = body
    print("// header=%d code_size=%d local_var_sig=0x%X" % (hdr, csize, local))
    for off, mnem, operand in metad.read_il(code):
        extra = ""
        if operand.startswith("0x") and len(operand) == 10:
            kind, nm = md.token_info(int(operand, 16))
            extra = "   // %s %s" % (kind, nm)
        print("  IL_%04X: %-14s %s%s" % (off, mnem, operand, extra))
    return EXIT_SUCCESS


# --------------------------------------------------------------------------- #
# 独立 IL 解码 (ILByteDecoder/ILHelper)
# --------------------------------------------------------------------------- #
def cmd_ildecode(args) -> int:
    if args.file:
        try:
            data = open(args.file, "rb").read()
        except OSError as e:
            print("Error: %s" % e, file=sys.stderr)
            return EXIT_FAILURE
    elif args.hex:
        try:
            data = ildecode.parse_hex(args.hex)
        except ValueError as e:
            print("Error: invalid hex input: %s" % e, file=sys.stderr)
            return EXIT_USAGE
    else:
        print("usage: ildecode <hex> | -f <bin>", file=sys.stderr)
        return EXIT_USAGE
    if args.json:
        _print([{"off": "0x%04X" % off, "mnemonic": mnem, "operand": op}
                for off, mnem, op in ildecode.decode(data)], as_json=True)
        return EXIT_SUCCESS
    print(ildecode.to_text(data))
    return EXIT_SUCCESS


# --------------------------------------------------------------------------- #
# 反编译 (ILSpy)
# --------------------------------------------------------------------------- #
def cmd_decompile(args) -> int:
    _, md = _load_meta(args.file)
    if md is None:
        return EXIT_FAILURE
    mds = md.methods()
    if args.list:
        for i, m in enumerate(mds):
            print("%4d  %s" % (i + 1, m["name"]))
        return EXIT_SUCCESS
    if args.il is not None:
        idx = args.il - 1
        if 0 <= idx < len(mds):
            lines = decomp.decompile_method(md, mds[idx])
            print(("\n".join(["// " + mds[idx]["name"]] +
                              ["    " + l for l in lines])) if lines else "(no body)")
        else:
            print("method not found", file=sys.stderr)
        return EXIT_SUCCESS
    if args.method:
        for m in mds:
            if m["name"] == args.method:
                lines = decomp.decompile_method(md, m)
                print(("\n".join(["// " + m["name"]] +
                                  ["    " + l for l in lines])) if lines else "(no body)")
                return EXIT_SUCCESS
        print("method not found", file=sys.stderr)
        return EXIT_FAILURE
    if args.all:
        text = decomp.decompile_all(md, mds)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(text + "\n")
            print("wrote %s" % args.output, file=sys.stderr)
        else:
            print(text)
        return EXIT_SUCCESS
    print("specify --method / --il / --list / --all (see --help)", file=sys.stderr)
    return EXIT_USAGE


# --------------------------------------------------------------------------- #
# 对象模型 (Mono.Cecil)
# --------------------------------------------------------------------------- #
def cmd_cecil(args) -> int:
    try:
        mod = cecil.ModuleDefinition.ReadModule(args.file)
    except Exception as e:
        print("Error: %s" % e, file=sys.stderr)
        return EXIT_FAILURE
    if args.il is not None:
        mds = mod._md.methods()
        idx = args.il - 1
        if 0 <= idx < len(mds):
            m = mds[idx]
            body = mod._md.method_body(m["rva"])
            print("// " + m["name"])
            if not body or body[1] == 0:
                print("  (no body)")
                return EXIT_SUCCESS
            for off, mn, op in metad.read_il(body[3]):
                print("  " + str(cecil.Instruction(off, mn, op, mod._md)))
        else:
            print("method not found", file=sys.stderr)
        return EXIT_SUCCESS
    if args.type:
        t = mod.get_type(args.type)
        if t is None:
            print("type not found", file=sys.stderr)
            return EXIT_FAILURE
        if args.method:
            for m in t.Methods:
                if m.Name == args.method:
                    print("// %s::%s" % (t.FullName, m.Name))
                    if m.Body:
                        for ins in m.Body.Instructions:
                            print("  " + str(ins))
                    else:
                        print("  (no body)")
                    return EXIT_SUCCESS
            print("method not found", file=sys.stderr)
            return EXIT_FAILURE
        print("type %s  (methods=%d fields=%d)" % (t.FullName, len(t.Methods), len(t.Fields)))
        for m in t.Methods:
            print("  method " + m.Name)
        return EXIT_SUCCESS
    for t in mod.Types:
        print("type %s  (methods=%d fields=%d)" % (t.FullName, len(t.Methods), len(t.Fields)))
    return EXIT_SUCCESS


# --------------------------------------------------------------------------- #
# 去混淆分析 (de4dot)
# --------------------------------------------------------------------------- #
def cmd_deob(args) -> int:
    ok, reason = deob.detect_obfuscation(args.file)
    if args.json:
        rep = deob.analyze(args.file) if metad.is_dotnet(args.file)[0] else {}
        _print({"file": args.file, "light_detect": {"obfuscated": ok, "reason": reason},
                "analysis": rep}, as_json=True)
        return EXIT_SUCCESS
    print("== 轻量混淆检测 (de4dot) ==")
    print("  %s: 疑似混淆=%s (%s)" % (args.file, "是" if ok else "否", reason))
    if not metad.is_dotnet(args.file)[0]:
        return EXIT_FAILURE
    rep = deob.analyze(args.file)
    print("\n== 详细混淆分析 ==")
    print(deob.format_report(rep))
    return EXIT_SUCCESS


# --------------------------------------------------------------------------- #
# MPress 解包
# --------------------------------------------------------------------------- #
def cmd_unpack(args) -> int:
    ok_count = mpress.unpack_many(list(args.files), verbose=not args.quiet)
    print("\nDone. %d/%d file(s) unpacked." % (ok_count, len(args.files)))
    return EXIT_SUCCESS if ok_count == len(args.files) else EXIT_FAILURE


# --------------------------------------------------------------------------- #
# Code Virtualizer 检测
# --------------------------------------------------------------------------- #
def cmd_vfind(args) -> int:
    r = vizer.identify(args.file)
    if args.json:
        _print(r, as_json=True)
        return EXIT_SUCCESS
    print("%s: CodeVirtualizer=%s random_sections=%s watermark=%s" % (
        args.file, r.get("codevirtualizer_detected"),
        r.get("random_named_sections"), r.get("watermark")))
    return EXIT_SUCCESS


def cmd_vanalyze(args) -> int:
    r = vizer.analyze(args.file)
    if args.json:
        _print(r, as_json=True)
        return EXIT_SUCCESS
    if not r.get("is_pe"):
        print("error: %s" % r.get("error"), file=sys.stderr)
        return EXIT_FAILURE
    print("%s: %d sections, EP %s" % (args.file, len(r["sections"]), r["entry_rva"]))
    for s in r["sections"]:
        print("  %-10s va=%s vsz=%s rsz=%s H=%.2f%s" % (
            s["name"], s["va"], s["vsize"], s["rawsize"], s["entropy"],
            " [random]" if s["random_named"] else ""))
    return EXIT_SUCCESS


def cmd_vlic(args) -> int:
    r = vizer.parse_license(args.file)
    if args.json:
        _print(r, as_json=True)
        return EXIT_SUCCESS
    print("%s: %d bytes (entropy %.3f) %s" % (args.file, r["size"], r["entropy"], r["note"]))
    return EXIT_SUCCESS


# --------------------------------------------------------------------------- #
# CLR 注入
# --------------------------------------------------------------------------- #
def cmd_inject(args) -> int:
    return inject.inject_dll(args.pid, args.dll, enable_priv=not args.no_priv)


def cmd_priv(_args) -> int:
    if not inject.available():
        print("仅 Windows 支持 CLR 注入 (ctypes.WinDLL 不可用)", file=sys.stderr)
        return EXIT_FAILURE
    try:
        inject.enable_debug_privilege()
        print("[Success] SeDebugPrivilege enabled")
        return EXIT_SUCCESS
    except Exception as e:
        print("Error: %s" % e, file=sys.stderr)
        return EXIT_FAILURE


# --------------------------------------------------------------------------- #
# .NET Reactor 保护引擎
# --------------------------------------------------------------------------- #
def _build_opts(a) -> reactor.ProjectOptions:
    opts = reactor.ProjectOptions()
    if getattr(a, "project", None):
        try:
            opts = reactor.ProjectOptions.load(a.project)
        except (OSError, ValueError) as e:
            print("Warning: could not load project %r: %s" % (a.project, e), file=sys.stderr)
    for flag in ("preserve_names", "rename_methods", "rename_classes", "rename_fields",
                 "encrypt_strings", "control_flow", "dead_code", "virtualize",
                 "msil_crypt", "anti_tamper", "anti_debug", "anti_reverse",
                 "protect_method_bodies", "strip_debug_symbols"):
        if getattr(a, flag, None):
            setattr(opts, flag, True)
    if getattr(a, "preserve_names", None):
        opts.rename_methods = opts.rename_classes = opts.rename_fields = False
    return opts


def cmd_obfuscate(args) -> int:
    opts = _build_opts(args)
    result = reactor.Protector(opts).protect(args.file, args.output)
    if not args.quiet:
        print(result.report())
    # 可选: 同时生成许可证
    if args.license:
        gen = reactor.LicenseGenerator(args.project or "nrcfg")
        gen.hardware_lock_enabled = opts.hardware_lock
        gen.hardware_id = reactor.get_hardware_id()
        gen.evaluation_lock_enabled = opts.evaluation_lock is not None
        gen.evaluation_time = opts.evaluation_lock or 0
        gen.expiration_date = opts.expiration_date
        gen.expiration_date_lock_enable = bool(opts.expiration_date)
        gen.number_of_instances = opts.max_instances or 0
        gen.number_of_instances_lock_enable = opts.max_instances is not None
        gen.number_of_uses = opts.max_uses or 0
        gen.number_of_uses_lock_enable = opts.max_uses is not None
        out = gen.create_license_file(args.license)
        if not args.quiet:
            print("License     : %s" % out)
    return EXIT_SUCCESS


def cmd_nr_verify(args) -> int:
    ok = reactor.verify_integrity(args.file)
    print("%s: integrity footer %s" % (args.file, "verified" if ok else "absent"))
    return EXIT_SUCCESS if ok else EXIT_FAILURE


def cmd_nr_disasm(args) -> int:
    try:
        pe = reactor.PEFile(args.file).parse()
    except reactor.PEFormatError as e:
        print("PE parse error: %s" % e, file=sys.stderr)
        return EXIT_FAILURE
    if not pe.clib:
        print("Not a managed .NET assembly")
        return EXIT_FAILURE
    import struct as _st
    str_w = 4 if (getattr(pe, "heap_sizes", 0) & 0x01) else 2
    mds = pe.tables.get("MethodDef", [])
    out = ["; MSIL disassembly of %s" % os.path.basename(args.file),
           "; %d MethodDef row(s)" % len(mds)]
    disasm_count = 0
    for i, row in enumerate(mds):
        name_idx = _st.unpack_from("<I" if str_w == 4 else "<H", row, 8)[0]
        mname = pe.decode_string_ref(name_idx)
        out.append("")
        out.append("// Method #%d  %s   (MethodDef row %d)" % (i, mname, i))
        try:
            raw = pe.get_method_body_bytes(row)
            if not raw:
                out.append("    ; no CIL body (interpreted or abstract)")
                continue
            body = reactor.disassemble(raw)
            out.append(body.disassemble() or "    ; empty body")
            disasm_count += 1
        except Exception as e:
            out.append("    ; body decode error: %s" % e)
    out.append("\n; total %d method body(ies) disassembled via MSIL engine" % disasm_count)
    text = "\n".join(out)
    if args.output:
        open(args.output, "w", encoding="utf-8").write(text + "\n")
        print("Wrote MSIL dump to %s" % args.output)
    else:
        print(text)
    return EXIT_SUCCESS


def cmd_nr_inspect(args) -> int:
    src = args.file
    if not os.path.isfile(src):
        print("no such file: %s" % src, file=sys.stderr)
        return EXIT_FAILURE
    data = open(src, "rb").read()
    print("File      : %s" % src)
    print("Size      : %s bytes" % format(len(data), ","))
    try:
        pe = reactor.PEFile(src).parse()
        if pe.clib:
            print("Format    : .NET PE (managed)")
            print("Machine   : 0x%04x" % pe.machine)
            print("CLI       : %s.%s, entry-token 0x%08X" % (
                pe.clib.get("MajorRuntime"), pe.clib.get("MinorRuntime"),
                pe.clib.get("EntryPointToken", 0)))
            print("Sections  : %s" % ", ".join(s[0] for s in pe.sections))
            print("MetaTables: %s" % ", ".join(sorted(pe.tables)))
            print("#Strings  : %d" % len(pe.strings))
        else:
            print("Format    : native PE (unmanaged)")
    except reactor.PEFormatError as e:
        print("PE parse error: %s" % e)
    print("Integrity : %s" % ("verified" if reactor.verify_integrity(src) else "absent"))
    return EXIT_SUCCESS


def cmd_license(args) -> int:
    sub = args.lic_sub
    if sub == "generate":
        gen = reactor.LicenseGenerator(args.project or "")
        gen.hardware_lock_enabled = bool(args.hardware_id)
        gen.hardware_id = args.hardware_id or reactor.get_hardware_id()
        gen.evaluation_lock_enabled = args.eval_lock is not None
        gen.evaluation_time = args.eval_lock or 0
        gen.evaluation_type = args.eval_type
        gen.expiration_date = args.expiration or ""
        gen.expiration_date_lock_enable = bool(args.expiration)
        gen.number_of_instances = args.instances or 0
        gen.number_of_instances_lock_enable = args.instances is not None
        gen.number_of_uses = args.uses or 0
        gen.number_of_uses_lock_enable = args.uses is not None
        for kv in (args.key_value or []):
            if "=" in kv:
                k, v = kv.split("=", 1)
                gen.additional_info[k] = v
        path = gen.create_license_file(args.output)
        print("Generated license file: %s" % path)
        return EXIT_SUCCESS
    if sub == "check":
        try:
            st = reactor.LicenseStatus.from_file(args.license_file, args.project or "")
            print(st.summary())
            if args.hardware_id:
                ok = st.check_hardware(args.hardware_id)
                print("Hardware check vs %r: %s" % (args.hardware_id, ok))
                return EXIT_SUCCESS if ok and st.Licensed else EXIT_FAILURE
            return EXIT_SUCCESS if st.Licensed else EXIT_FAILURE
        except reactor.LicenseError as e:
            print("License error: %s" % e, file=sys.stderr)
            return EXIT_FAILURE
    return EXIT_USAGE


def cmd_stacktrace(args) -> int:
    trace = open(args.file, encoding="utf-8", errors="replace").read()
    deob = reactor.StackTraceDeobfuscator(mapping_file=args.map or None)
    out = deob.deobfuscate(trace)
    if args.output:
        open(args.output, "w", encoding="utf-8").write(out + "\n")
        print("Wrote deobfuscated stack trace to %s" % args.output)
    else:
        print(out)
    return EXIT_SUCCESS


# --------------------------------------------------------------------------- #
# 自检 (无需外部文件)
# --------------------------------------------------------------------------- #
def selftest() -> int:
    # opcode 表 + MSIL 往返
    assert reactor.get_opcode(0x2A).name == "ret"
    assert reactor.get_opcode(0x28).name == "call"
    code = bytes([0x02, 0x17, 0x58, 0x2A])  # ldarg.0; ldc.i4.1; add; ret
    ins = reactor.disassemble(code).instructions
    assert [i.name for i in ins] == ["ldarg.0", "ldc.i4.1", "add", "ret"], ins
    rebuilt, _ = reactor.roundtrip(code)
    assert rebuilt == code, (rebuilt, code)

    # IL 独立解码
    txt = ildecode.to_text(ildecode.parse_hex("02 17 58 2A"))
    assert "ldarg.0" in txt and "ldc.i4.1" in txt and "ret" in txt, txt

    # 字符串加密往返
    se = reactor.StringEncryptTransform()
    blob = se.encrypt("hello")
    assert se.decrypt(blob) == "hello"

    # 混淆检测 (构造一个 "非 .NET" 场景应安全返回)
    ok, _ = metad.is_dotnet(os.path.abspath(__file__))
    assert ok is False, "wizdnet main.py 本身不是 .NET 程序集"

    print("[wizdnet selftest] opcodes/msil/roundtrip/ildecode/stringencrypt 全部通过")
    return 0


# --------------------------------------------------------------------------- #
# 参数构建
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wizdnet",
        description="wizdnet — unified Python .NET CLI toolkit (pure stdlib): "
                    "metadata/IL engine, decompile, cecil, deobfuscation analysis, "
                    "MPress unpack, Code Virtualizer detection, CLR injection, "
                    ".NET Reactor protection/licensing.",
    )
    p.add_argument("--version", action="store_true", help="show version")
    p.add_argument("--selftest", action="store_true", help="run built-in self test")
    sub = p.add_subparsers(dest="command")

    # 识别/元数据
    for name, h, hlp in [
        ("info", cmd_info, ".NET assembly info (CLR version + table stats)"),
        ("types", cmd_types, "list TypeDef"),
        ("methods", cmd_methods, "list MethodDef"),
        ("fields", cmd_fields, "list Field"),
        ("disasm", cmd_disasm, "disassemble one method's IL"),
    ]:
        ap = sub.add_parser(name, help=hlp)
        ap.add_argument("file", help=".NET assembly")
        if name == "info":
            ap.add_argument("--raw", action="store_true", help="print raw table stats")
        if name == "disasm":
            ap.add_argument("--method", help="method name to disassemble")
            ap.add_argument("--il", type=int, help="MethodDef index (1-based)")
        if name in ("info", "types", "methods", "fields"):
            ap.add_argument("--json", action="store_true")
        ap.set_defaults(func=h)

    # 独立 IL 解码
    ap = sub.add_parser("ildecode", help="decode raw IL bytes to mnemonics")
    ap.add_argument("hex", nargs="?", help="IL hex bytes (space separated)")
    ap.add_argument("-f", "--file", help="read IL bytes from a binary file")
    ap.add_argument("--json", action="store_true")
    ap.set_defaults(func=cmd_ildecode)

    # 反编译
    ap = sub.add_parser("decompile", help="decompile method IL to C# (expression core)")
    ap.add_argument("file", help=".NET assembly")
    ap.add_argument("--method", help="method name")
    ap.add_argument("--il", type=int, help="MethodDef index (1-based)")
    ap.add_argument("--list", action="store_true", help="list all methods")
    ap.add_argument("--all", action="store_true", help="decompile all methods with bodies")
    ap.add_argument("-o", "--output", help="write all-decompilation to file")
    ap.set_defaults(func=cmd_decompile)

    # 对象模型
    ap = sub.add_parser("cecil", help="Mono.Cecil-style read-side object model")
    ap.add_argument("file", help=".NET assembly")
    ap.add_argument("--type", help="type name (Name or FullName)")
    ap.add_argument("--method", help="method name")
    ap.add_argument("--il", type=int, help="MethodDef index (1-based)")
    ap.set_defaults(func=cmd_cecil)

    # 去混淆分析
    ap = sub.add_parser("deob", help="de4dot-style obfuscation analysis")
    ap.add_argument("file", help=".NET assembly")
    ap.add_argument("--json", action="store_true")
    ap.set_defaults(func=cmd_deob)

    # MPress 解包
    ap = sub.add_parser("unpack", help="unpack MPress-packed .NET assemblies")
    ap.add_argument("files", nargs="+", help="MPress-packed .NET file(s)")
    ap.add_argument("--quiet", action="store_true")
    ap.set_defaults(func=cmd_unpack)

    # Code Virtualizer
    for name, h, hlp in [("vfind", cmd_vfind, "detect Code Virtualizer protection"),
                          ("vanalyze", cmd_vanalyze, "per-section entropy analysis"),
                          ("vlic", cmd_vlic, "parse virtualizer license envelope")]:
        ap = sub.add_parser(name, help=hlp)
        ap.add_argument("file", help="PE (or license file for vlic)")
        ap.add_argument("--json", action="store_true")
        ap.set_defaults(func=h)

    # CLR 注入
    ap = sub.add_parser("inject", help="inject a DLL into a process (Windows)")
    ap.add_argument("pid", type=int, help="target process PID")
    ap.add_argument("dll", help="DLL path to inject")
    ap.add_argument("--no-priv", action="store_true", help="do not enable SeDebugPrivilege")
    ap.set_defaults(func=cmd_inject)
    ap = sub.add_parser("priv", help="enable SeDebugPrivilege")
    ap.set_defaults(func=cmd_priv)

    # .NET Reactor 保护
    ap = sub.add_parser("obfuscate", help="run the .NET Reactor protection pipeline")
    ap.add_argument("file", help=".NET assembly")
    ap.add_argument("-o", "--output", help="output path")
    ap.add_argument("--project", help="Reactor project file (.nrcfg)")
    for f in ("--preserve-names", "--rename-methods", "--rename-classes",
              "--rename-fields", "--encrypt-strings", "--control-flow", "--dead-code",
              "--virtualize", "--msil-crypt", "--anti-tamper", "--anti-debug",
              "--anti-reverse", "--protect-method-bodies", "--strip-debug-symbols"):
        ap.add_argument(f, action="store_true", dest=f[2:].replace("-", "_"))
    ap.add_argument("--license", help="also generate a license file")
    ap.add_argument("--quiet", action="store_true")
    ap.set_defaults(func=cmd_obfuscate)

    ap = sub.add_parser("nr-verify", help="verify a Reactor integrity footer")
    ap.add_argument("file")
    ap.set_defaults(func=cmd_nr_verify)

    ap = sub.add_parser("nr-disasm", help="full MSIL disassembly (Reactor engine)")
    ap.add_argument("file")
    ap.add_argument("-o", "--output", help="write dump to file")
    ap.set_defaults(func=cmd_nr_disasm)

    ap = sub.add_parser("nr-inspect", help="inspect assembly metadata & protection state")
    ap.add_argument("file")
    ap.set_defaults(func=cmd_nr_inspect)

    ap = sub.add_parser("license", help="manage Reactor license files")
    ap.add_argument("lic_sub", choices=["generate", "check"], metavar="<generate|check>")
    ap.add_argument("-o", "--output", default="license.license", help="output license file")
    ap.add_argument("--project", help="project file the license is anchored to")
    ap.add_argument("--hardware-id", help="hardware id")
    ap.add_argument("--eval-lock", type=int, help="evaluation lock units")
    ap.add_argument("--eval-type", choices=["days", "minutes"], default="days")
    ap.add_argument("--expiration", help="expiration date YYYY-MM-DD")
    ap.add_argument("--instances", type=int, help="max instances")
    ap.add_argument("--uses", type=int, help="max uses")
    ap.add_argument("--key-value", action="append", default=[], help="key=value")
    ap.add_argument("license_file", nargs="?", default=None, help="license file (check)")
    ap.set_defaults(func=cmd_license)

    ap = sub.add_parser("stacktrace", help="deobfuscate a .NET stack trace")
    ap.add_argument("file", help="stack trace text file")
    ap.add_argument("--map", help="name mapping file")
    ap.add_argument("-o", "--output", help="write to file")
    ap.set_defaults(func=cmd_stacktrace)

    return p


_HANDLERS: Dict[str, Callable] = {
    "info": cmd_info, "types": cmd_types, "methods": cmd_methods, "fields": cmd_fields,
    "disasm": cmd_disasm, "ildecode": cmd_ildecode, "decompile": cmd_decompile,
    "cecil": cmd_cecil, "deob": cmd_deob, "unpack": cmd_unpack, "vfind": cmd_vfind,
    "vanalyze": cmd_vanalyze, "vlic": cmd_vlic, "inject": cmd_inject, "priv": cmd_priv,
    "obfuscate": cmd_obfuscate, "nr-verify": cmd_nr_verify, "nr-disasm": cmd_nr_disasm,
    "nr-inspect": cmd_nr_inspect, "license": cmd_license, "stacktrace": cmd_stacktrace,
}


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    if argv is None:
        argv = sys.argv[1:]
    argv = list(argv)
    if "--version" in argv:
        print("wizdnet %s" % __version__)
        return EXIT_SUCCESS
    if "--selftest" in argv:
        return selftest()
    # 兼容 crack-tool-py 风格: <文件> <子命令>
    if (len(argv) >= 2 and argv[0] not in ("--help", "-h")
            and os.path.exists(argv[0]) and argv[1] in _HANDLERS):
        argv = [argv[1], argv[0]] + argv[2:]
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return EXIT_USAGE
    handler = _HANDLERS.get(args.command)
    if handler is None:
        print("unknown command: %s" % args.command, file=sys.stderr)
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
