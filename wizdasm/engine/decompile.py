"""engine 顶层编排: 反汇编文本 -> 结构化 C 源码.

按 snowman MasterAnalyzer 的管线顺序驱动各阶段:
  解析(阶段1) -> CFG(2) -> cflow(3) -> dflow(4) -> liveness(5)
  -> vars(6) -> types(7) -> signature(8) -> cgen(9)
"""

from __future__ import annotations

from typing import Optional

from . import asm, cflow, cgen, cfg, dflow, liveness, signature, types, vars as vars_mod
from .ir import Program


def decompile_text(text: str, arch: str = "x64", bits: int = 64,
                   name: Optional[str] = None) -> str:
    prog = asm.build_program(text, arch=arch, bits=bits,
                             name=name or "func")
    if not prog.functions:
        return f"/* 空反汇编 (arch={arch}, bits={bits}) */\n"
    out: list = []
    for fn in prog.functions:
        fn_cfg = cfg.build(fn)
        region = cflow.build_structure(fn, fn_cfg)
        df = dflow.analyze(fn, fn_cfg)
        lv = liveness.analyze(fn, fn_cfg)
        vs = vars_mod.analyze(fn, fn_cfg, lv.used)
        ty = types.analyze(fn, fn_cfg, bits=bits)
        sig = signature.analyze(fn, fn_cfg, bits=bits)
        c = cgen.generate_function(fn, fn_cfg, region, df, lv, vs, ty, sig, bits)
        hdr = (f"// 由 wizdasm snowman 引擎生成 (12 段管线 Python 复刻)\n"
               f"// 输入 {arch}/{bits}-bit, {prog.instruction_count} 条指令\n")
        out.append(hdr + c)
    return "\n\n".join(out)
