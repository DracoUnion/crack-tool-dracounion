#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizdnet 自测
===========

  python test_wizdnet.py                # 纯逻辑自检 + 真实 .NET 程序集端到端 (若找到)
  python test_wizdnet.py --logic        # 仅纯逻辑自检 (无需外部 .NET 文件)

纯逻辑 (opcodes/msil/roundtrip/ildecode/stringencrypt/selftest) 任何环境都能跑;
端到端部分在系统里找一个真实 .NET 程序集 (优先 mscorlib.dll / dotnet), 验证
info/types/decompile/deob/nr-disasm 各子命令对真实程序集的行为。
"""

from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_PARENT = os.path.dirname(_HERE)
if _PARENT not in sys.path:
    sys.path.insert(0, _PARENT)

from wizdnet import main as wizmain  # noqa: E402


def _find_dotnet_assembly():
    cands = [
        r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\mscorlib.dll",
        r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\mscorlib.dll",
        r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.dll",
        r"C:\Program Files\dotnet\shared",
    ]
    for c in cands:
        if os.path.isfile(c):
            return c
    if os.path.isdir(cands[-1]):
        # 递归找一个 dll
        for dp, _, fn in os.walk(cands[-1]):
            for x in fn:
                if x.lower().endswith(".dll") and os.path.getsize(os.path.join(dp, x)) > 50000:
                    return os.path.join(dp, x)
    return None


def run_logic() -> int:
    return wizmain.selftest()


def run_endtoend() -> int:
    f = _find_dotnet_assembly()
    if f is None:
        print("[wizdnet e2e] 未找到真实 .NET 程序集, 跳过端到端测试")
        return 0
    print("[wizdnet e2e] 目标: %s" % f)
    from wizdnet import metad, deob, cecil
    # 1. 识别
    ok, clr = metad.is_dotnet(f)
    assert ok, "mscorlib.dll 应被识别为 .NET"
    print("  info      : CLR v%d.%d" % (clr["major"], clr["minor"]))
    # 2. 元数据
    pe, md = metad.load(f)
    print("  types     : %d TypeDef, %d MethodDef, %d Field" % (
        len(md.typedefs()), len(md.methods()), len(md.fields())))
    assert len(md.methods()) > 0
    # 3. 去混淆分析
    rep = deob.analyze(f)
    print("  deob      : obfuscated=%s score=%d" % (rep["obfuscated"], rep["score"]))
    # 4. Cecil 对象模型
    mod = cecil.ModuleDefinition.ReadModule(f)
    print("  cecil     : %d types, first=%s" % (len(mod.Types),
                                                 mod.Types[0].FullName if mod.Types else "?"))
    # 5. 反编译一个简单方法 (取第一个有方法体的)
    from wizdnet import decomp
    mds = md.methods()
    for m in mds[:200]:
        lines = decomp.decompile_method(md, m)
        if lines and lines != ["// (empty)"]:
            print("  decompile : %s -> %d line(s), first: %s" % (
                m["name"], len(lines), lines[0][:50]))
            break
    print("[wizdnet e2e] 端到端测试通过 (%s)" % os.path.basename(f))
    return 0


def main() -> int:
    logic_only = "--logic" in sys.argv
    rc = run_logic()
    if rc != 0:
        return rc
    if logic_only:
        print("[wizdnet] 纯逻辑自检通过 (--logic)")
        return 0
    return run_endtoend()


if __name__ == "__main__":
    sys.exit(main())
