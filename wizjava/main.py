#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizjava — 统一 CLI Java/Android 字节码工具箱 (pure stdlib)
==================================================

把 crack-tool-py 里分散的 7 个 Java/字节码工具 (BytecodeViewer / JDGUI / JEB /
JADX / baksmali / smali / dex2jar) 汇总为单一 CLI, 按子命令组织. 纯标准库,
无第三方依赖, 无 GUI。

用法:
  python -m wizjava <子命令> <目标> [选项]
  python -m wizjava --version | --selftest | --help
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import zipfile
from typing import Callable, Dict, List, Optional, Tuple

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

_HERE = os.path.dirname(os.path.abspath(__file__))
_PARENT = os.path.dirname(_HERE)
if _PARENT not in sys.path:
    sys.path.insert(0, _PARENT)

from wizjava import EXIT_FAILURE, EXIT_SUCCESS, EXIT_USAGE, __version__  # noqa: E402
from wizjava import assembler, dalvik, dex2jar, elf, jvm  # noqa: E402


# --------------------------------------------------------------------------- #
# 输入辅助
# --------------------------------------------------------------------------- #
def _fail(msg: str) -> int:
    print("[!] %s" % msg, file=sys.stderr)
    return EXIT_FAILURE


def _out(text: str, as_json: bool = False, obj=None) -> None:
    if as_json and obj is not None:
        print(json.dumps(obj, ensure_ascii=False, indent=2))
    else:
        print(text)


def _iter_classes(path: str) -> List[Tuple[str, bytes]]:
    """从 .class / .jar / .zip 取全部 (名称, 字节)。"""
    low = path.lower()
    if low.endswith((".jar", ".zip", ".apk")):
        out: List[Tuple[str, bytes]] = []
        with zipfile.ZipFile(path) as z:
            for n in z.namelist():
                if n.endswith(".class"):
                    out.append((n, z.read(n)))
        return out
    with open(path, "rb") as f:
        return [(os.path.basename(path), f.read())]


def _read_dex(path: str) -> bytes:
    return dalvik.load_dex_from_input(path)


def _kind(path: str) -> str:
    d = open(path, "rb").read(8)
    if d[:4] == b"\xca\xfe\xba\xbe":
        return "class"
    if d[:4] == b"dex\n":
        return "dex"
    if d[:4] == b"\x7fELF":
        return "elf"
    low = path.lower()
    if low.endswith((".jar", ".zip", ".apk")):
        return "zip"
    return "unknown"


# --------------------------------------------------------------------------- #
# 子命令实现
# --------------------------------------------------------------------------- #
def cmd_class(args) -> int:
    _label, data = _iter_classes(args.file)[0]
    try:
        s = jvm.class_summary(data)
    except Exception as e:
        return _fail("解析 .class 失败: %s" % e)
    if args.json:
        _out("", as_json=True, obj=s)
        return EXIT_SUCCESS
    print("== 类概要 ==")
    print("类名:   %s" % s["name"])
    print("父类:   %s" % (s["super"] or "-"))
    print("字段 (%d):" % len(s["fields"]))
    for name, desc in s["fields"]:
        print("  %s %s" % (jvm.desc_to_java(desc), name))
    print("方法 (%d):" % len(s["methods"]))
    for name, desc in s["methods"]:
        print("  %s %s" % (name, desc))
    return EXIT_SUCCESS


def cmd_disasm(args) -> int:
    classes = _iter_classes(args.file)
    if not classes:
        return _fail("未找到 .class (jar/zip 内无类或文件错误)")
    for label, blob in classes:
        try:
            text = jvm.class_to_text(blob)
        except Exception as e:
            print("[!] %s: %s" % (label, e), file=sys.stderr)
            continue
        if len(classes) > 1:
            print("===== %s =====" % label)
        print(text)
    return EXIT_SUCCESS


def cmd_decompile(args) -> int:
    classes = _iter_classes(args.file)
    if not classes:
        return _fail("未找到 .class (jar/zip 内无类或文件错误)")
    for label, blob in classes:
        try:
            java = jvm.class_to_java(blob)
        except Exception as e:
            print("[!] %s: %s" % (label, e), file=sys.stderr)
            continue
        if len(classes) > 1:
            print("===== %s =====" % label)
        print(java)
    return EXIT_SUCCESS


def cmd_jar_list(args) -> int:
    try:
        cls = jvm.jar_class_names(args.file)
        dexes = jvm.jar_dex_names(args.file)
    except Exception as e:
        return _fail("读取 zip 失败: %s" % e)
    if args.json:
        _out("", as_json=True, obj={"classes": cls, "dex": dexes})
        return EXIT_SUCCESS
    print("== %s 内 .class (%d) ==", os.path.basename(args.file), len(cls))
    for n in cls:
        print("  %s" % n)
    if dexes:
        print("\n== 内 .dex (%d) ==" % len(dexes))
        for n in dexes:
            print("  %s" % n)
    if not cls and not dexes:
        print("(无 .class / .dex)")
    return EXIT_SUCCESS


def cmd_dex(args) -> int:
    try:
        data = _read_dex(args.file)
        s = dalvik.dex_summary(data)
    except Exception as e:
        return _fail("解析 DEX 失败: %s" % e)
    if args.json:
        _out("", as_json=True, obj={k: v for k, v in s.items() if k != "class_names"} |
             {"classes": s["class_names"]})
        return EXIT_SUCCESS
    print("== DEX 概要 (%s) ==" % os.path.basename(args.file))
    print("strings=%d  types=%d  methods=%d  classes=%d" % (
        s["strings"], s["types"], s["methods"], s["classes"]))
    print("类列表:")
    for n in s["class_names"]:
        print("  %s" % n)
    return EXIT_SUCCESS


def cmd_dex_strings(args) -> int:
    try:
        data = _read_dex(args.file)
        dex = dalvik.DEX(data)
    except Exception as e:
        return _fail("解析 DEX 失败: %s" % e)
    for s in dex.strings:
        print(s)
    return EXIT_SUCCESS


def cmd_dex_smali(args) -> int:
    outdir = args.output or "smali_out"
    try:
        data = _read_dex(args.file)
        _dex, classes = dalvik.disasm_dex(data)
        os.makedirs(outdir, exist_ok=True)
        for cls_name, text in classes:
            name = cls_name[1:-1] + ".smali" if cls_name.startswith("L") \
                else cls_name + ".smali"
            p = os.path.join(outdir, name)
            os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write(text + "\n")
    except Exception as e:
        return _fail("dex -> smali 失败: %s" % e)
    print("已反汇编 %d 个类到 %s" % (len(classes), outdir))
    return EXIT_SUCCESS


def cmd_dex_java(args) -> int:
    outdir = args.output or "java_out"
    try:
        data = _read_dex(args.file)
        n = dalvik.decompile_dex_to_dir(data, outdir)
    except Exception as e:
        return _fail("dex -> java 失败: %s" % e)
    print("已反编译 %d 个类 -> %s" % (n, outdir))
    return EXIT_SUCCESS


def cmd_dex2jar(args) -> int:
    out = args.output or "out.jar"
    try:
        data = _read_dex(args.file)
        n = dex2jar.dex_to_jar(data, out)
    except Exception as e:
        return _fail("dex -> jar 失败: %s" % e)
    print("已转换 %d 个类 -> %s" % (n, out))
    return EXIT_SUCCESS


def cmd_assemble(args) -> int:
    out = args.output or "classes.dex"
    try:
        n, sz = assembler.assemble_smali(args.file, out)
    except Exception as e:
        return _fail("smali 汇编失败: %s" % e)
    print("已汇编 %d 个类 -> %s (%d 字节)" % (n, out, sz))
    return EXIT_SUCCESS


def cmd_roundtrip(args) -> int:
    import tempfile
    try:
        data = _read_dex(args.file)
        _dex, classes = dalvik.disasm_dex(data)
        d = tempfile.mkdtemp(prefix="wizjava_rt_")
        for cls_name, text in classes:
            name = cls_name[1:-1] + ".smali" if cls_name.startswith("L") \
                else cls_name + ".smali"
            p = os.path.join(d, name)
            os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write(text + "\n")
        outdex = os.path.join(d, "rebuilt.dex")
        n, sz = assembler.assemble_smali(d, outdex)
        rebuilt = open(outdex, "rb").read()
        rdex = dalvik.DEX(rebuilt)
        same_classes = len(rdex.classes) == len(dalvik.DEX(data).classes)
        same_cls_names = [c["class"] for c in rdex.classes] == \
                         [c["class"] for c in dalvik.DEX(data).classes]
        print("== roundtrip dex -> smali -> dex ==")
        print("类数: 原 %d, 重建 %d  (%s)" % (
            len(dalvik.DEX(data).classes), len(rdex.classes),
            "一致" if same_classes else "不一致"))
        print("类名一致: %s" % ("是" if same_cls_names else "否"))
        print("重建 dex: %d 字节" % sz)
        return EXIT_SUCCESS
    except Exception as e:
        return _fail("roundtrip 失败: %s" % e)


def cmd_elf(args) -> int:
    with open(args.file, "rb") as f:
        data = f.read()
    try:
        el = elf.elf_analyze(data)
    except Exception as e:
        return _fail("解析 ELF 失败: %s" % e)
    if args.json:
        _out("", as_json=True, obj={
            "is64": el["is64"], "endian": el["endian"], "machine": el["machine"],
            "sections": [{"name": n, "size": sz} for n, sz in el["sections"]],
            "exports": el["exports"], "imports": el["imports"]})
        return EXIT_SUCCESS
    print("== ELF 概要 (%s) ==" % os.path.basename(args.file))
    print("架构: %s  %s 位 %s 端" % (el["machine"], "64" if el["is64"] else "32", el["endian"]))
    print("节区 (%d):" % len(el["sections"]))
    for nm, sz in el["sections"]:
        print("  %-16s %d 字节" % (nm or "(null)", sz))
    print("导出符号 (%d): %s" % (len(el["exports"]), ", ".join(el["exports"][:50]) or "-"))
    print("导入符号 (%d): %s" % (len(el["imports"]), ", ".join(el["imports"][:50]) or "-"))
    return EXIT_SUCCESS


def cmd_analyze(args) -> int:
    """JEB 式统一识别 + 摘要。"""
    try:
        k = _kind(args.file)
    except OSError as e:
        return _fail("无法读取: %s" % e)
    print("== 文件识别: %s (%s) ==" % (os.path.basename(args.file), k))
    if k == "zip":
        cls = jvm.jar_class_names(args.file)
        dexes = jvm.jar_dex_names(args.file)
        print("内 .class %d 个, .dex %d 个" % (len(cls), len(dexes)))
        if dexes:
            try:
                s = dalvik.dex_summary(dalvik.load_dex_from_input(args.file))
                print("首个 dex: classes=%d methods=%d strings=%d" % (
                    s["classes"], s["methods"], s["strings"]))
            except Exception as e:
                print("dex 解析: %s" % e)
        return EXIT_SUCCESS
    if k == "class":
        try:
            s = jvm.class_summary(open(args.file, "rb").read())
            print("类 %s, 父 %s, 方法 %d, 字段 %d" % (
                s["name"], s["super"] or "-", len(s["methods"]), len(s["fields"])))
        except Exception as e:
            print("解析: %s" % e)
        return EXIT_SUCCESS
    if k == "dex":
        try:
            s = dalvik.dex_summary(open(args.file, "rb").read())
            print("classes=%d methods=%d strings=%d" % (
                s["classes"], s["methods"], s["strings"]))
        except Exception as e:
            print("解析: %s" % e)
        return EXIT_SUCCESS
    if k == "elf":
        try:
            el = elf.elf_analyze(open(args.file, "rb").read())
            print("machine=%s %d位, 节区 %d, 导出 %d, 导入 %d" % (
                el["machine"], 64 if el["is64"] else 32, len(el["sections"]),
                len(el["exports"]), len(el["imports"])))
        except Exception as e:
            print("解析: %s" % e)
        return EXIT_SUCCESS
    print("(未知类型)")
    return EXIT_SUCCESS


# --------------------------------------------------------------------------- #
# 参数构建
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wizjava",
        description="Unified Python CLI Java/Android bytecode toolkit (pure stdlib): "
                    "JVM class disasm/decompile, DEX smali/Java/dex2jar, smali "
                    "assemble/roundtrip, ELF symbols.")
    p.add_argument("--version", action="store_true", help="show version")
    p.add_argument("--selftest", action="store_true", help="run pure-logic selftest")
    sub = p.add_subparsers(dest="command")

    def add_std(ap, target_help="target file"):
        ap.add_argument("file", help=target_help)
        ap.add_argument("--json", action="store_true", help="JSON 输出")

    # JVM 侧
    ap = sub.add_parser("class", help=".class 概要 (JEB/BytecodeViewer)")
    add_std(ap, "target .class / .jar / .zip")
    ap = sub.add_parser("disasm", help="JVM 字节码反汇编 (BytecodeViewer)")
    add_std(ap, "target .class / .jar / .zip")
    ap = sub.add_parser("decompile", help=".class -> Java 源码 (JD-GUI)")
    add_std(ap, "target .class / .jar / .zip")
    ap = sub.add_parser("jar-list", help="列出 jar/zip/apk 内 .class / .dex (JD-GUI)")
    add_std(ap, "target .jar / .zip / .apk")

    # DEX 侧
    ap = sub.add_parser("dex", help="DEX 概要 (类/方法/字符串计数 + 类列表)")
    add_std(ap, "target .dex / .apk / .zip")
    ap = sub.add_parser("dex-strings", help="DEX 字符串表 (baksmali)")
    add_std(ap, "target .dex / .apk")
    ap = sub.add_parser("dex-smali", help="dex -> smali 反汇编 (baksmali)")
    ap.add_argument("file")
    ap.add_argument("-o", "--output", default=None, help="输出目录 (默认 smali_out)")
    ap = sub.add_parser("dex-java", help="dex -> Java 反编译 (JADX)")
    ap.add_argument("file")
    ap.add_argument("-o", "--output", default=None, help="输出目录 (默认 java_out)")
    ap = sub.add_parser("dex2jar", help="dex -> JVM .class -> jar (dex2jar)")
    ap.add_argument("file")
    ap.add_argument("-o", "--output", default=None, help="输出 jar (默认 out.jar)")

    # smali 侧
    ap = sub.add_parser("assemble", help="smali 目录/文件 -> classes.dex (smali)")
    ap.add_argument("file", help="smali 目录或 .smali 文件")
    ap.add_argument("-o", "--output", default=None, help="输出 dex (默认 classes.dex)")
    ap = sub.add_parser("roundtrip", help="dex -> smali -> dex 一致性 (smali)")
    ap.add_argument("file", help="target .dex / .apk")

    # 原生
    ap = sub.add_parser("elf", help="ELF .so 节区 + 导出/导入符号 (JEB)")
    add_std(ap, "target .so / ELF 文件")

    # 统一识别
    ap = sub.add_parser("analyze", help="统一识别 (apk/jar/dex/class/so) + 摘要 (JEB)")
    ap.add_argument("file")

    return p


_HANDLERS: Dict[str, Callable] = {
    "class": cmd_class, "disasm": cmd_disasm, "decompile": cmd_decompile,
    "jar-list": cmd_jar_list, "dex": cmd_dex, "dex-strings": cmd_dex_strings,
    "dex-smali": cmd_dex_smali, "dex-java": cmd_dex_java, "dex2jar": cmd_dex2jar,
    "assemble": cmd_assemble, "roundtrip": cmd_roundtrip, "elf": cmd_elf,
    "analyze": cmd_analyze,
}


def selftest() -> int:
    """纯逻辑自检 (jvm/dalvik/assembler/dex2jar/elf), 无需任何目标文件。"""
    rc = 0
    for mod, name in ((jvm, "jvm"), (dalvik, "dalvik"), (assembler, "assembler"),
                      (dex2jar, "dex2jar"), (elf, "elf")):
        print("[selftest] %s:" % name)
        rc |= mod.selftest()
    print("[selftest] wizjava OK" if rc == 0 else "[selftest] wizjava FAILED")
    return rc


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("--help", "-h"):
        parser.print_help()
        return EXIT_SUCCESS
    if argv[0] == "--version":
        print("wizjava %s" % __version__)
        return EXIT_SUCCESS
    if argv[0] == "--selftest":
        return selftest()
    # 兼容 crack-tool-py 风格: python -m wizjava <目标> <子命令> [..]
    if (len(argv) >= 2 and argv[1] in _HANDLERS and os.path.exists(argv[0])
            and argv[0] not in ("--version", "--selftest")):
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
    except Exception as e:
        print("error: %s" % e, file=sys.stderr)
        return EXIT_FAILURE


if __name__ == "__main__":
    sys.exit(main())
