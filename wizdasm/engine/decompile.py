"""engine 顶层编排: 反汇编文本 -> 结构化 C 源码.

按 snowman MasterAnalyzer 的管线顺序驱动各阶段, 并对每个阶段回调
``on_stage(idx, total, name, detail, ms)`` 供调用方打日志/进度条:

  parse -> cfg -> cflow -> dflow -> liveness -> vars -> types -> signature -> cgen

阶段为主 (stage-major): 每一阶段跨所有函数执行, 便于按阶段报告进度与耗时。
"""

from __future__ import annotations

import time
from typing import Callable, Optional

from . import asm, cflow, cgen, cfg, dflow, liveness, signature, types, vars as vars_mod

# 阶段顺序 (parse 为第 0 段)
_STAGES = ["parse", "cfg", "cflow", "dflow", "liveness", "vars", "types",
           "signature", "cgen"]


def decompile_text(text: str, arch: str = "x64", bits: int = 64,
                   name: Optional[str] = None,
                   on_stage: Optional[Callable] = None) -> str:
    def report(idx: int, stg: str, detail: dict, t0: float):
        if on_stage:
            on_stage(idx, len(_STAGES), stg, detail, (time.time() - t0) * 1000.0)

    t0 = time.time()
    prog = asm.build_program(text, arch=arch, bits=bits, name=name or "func")
    report(0, "parse", {"funcs": len(prog.functions),
                        "instr": prog.instruction_count,
                        "blocks": sum(len(f.blocks) for f in prog.functions)}, t0)
    if not prog.functions:
        return "/* 空反汇编 (arch={}) */\n".format(arch)

    fns = prog.functions
    R: list = [{} for _ in fns]
    nblocks = lambda: sum(len(f.blocks) for f in fns)

    t0 = time.time()
    for i, f in enumerate(fns):
        R[i]["cfg"] = cfg.build(f)
    report(1, "cfg", {"funcs": len(fns), "blocks": nblocks()}, t0)

    t0 = time.time()
    for i, f in enumerate(fns):
        R[i]["cflow"] = cflow.build_structure(f, R[i]["cfg"])
    report(2, "cflow", {"funcs": len(fns), "blocks": nblocks()}, t0)

    t0 = time.time()
    for i, f in enumerate(fns):
        R[i]["dflow"] = dflow.analyze(f, R[i]["cfg"])
    report(3, "dflow", {"funcs": len(fns)}, t0)

    t0 = time.time()
    for i, f in enumerate(fns):
        R[i]["live"] = liveness.analyze(f, R[i]["cfg"])
    report(4, "liveness", {"funcs": len(fns),
                           "used": len(set().union(*[R[i]["live"].used for i in range(len(fns))]))}, t0)

    t0 = time.time()
    for i, f in enumerate(fns):
        R[i]["vars"] = vars_mod.analyze(f, R[i]["cfg"], R[i]["live"].used)
    report(5, "vars", {"funcs": len(fns),
                       "locals": sum(len(R[i]["vars"].locals) for i in range(len(fns)))}, t0)

    t0 = time.time()
    for i, f in enumerate(fns):
        R[i]["types"] = types.analyze(f, R[i]["cfg"], bits=bits)
    report(6, "types", {"funcs": len(fns)}, t0)

    t0 = time.time()
    for i, f in enumerate(fns):
        R[i]["sig"] = signature.analyze(f, R[i]["cfg"], bits=bits)
    report(7, "signature", {"funcs": len(fns),
                            "params": sum(len(R[i]["sig"].params) for i in range(len(fns)))}, t0)

    t0 = time.time()
    out: list = []
    for i, f in enumerate(fns):
        c = cgen.generate_function(f, R[i]["cfg"], R[i]["cflow"], R[i]["dflow"],
                                   R[i]["live"], R[i]["vars"], R[i]["types"],
                                   R[i]["sig"], bits)
        hdr = ("// 由 wizdasm snowman 引擎生成 (12 段管线 Python 复刻)\n"
               f"// 输入 {arch}/{bits}-bit, 函数 {f.name} ({len(f.blocks)} 块)\n")
        out.append(hdr + c)
    ctext = "\n\n".join(out)
    report(8, "cgen", {"funcs": len(fns), "lines": ctext.count(chr(10))}, t0)
    return ctext
