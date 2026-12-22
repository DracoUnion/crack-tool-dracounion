"""wizdasm 的 snowman 反编译引擎 (Python 复刻, 按阶段实现).

阶段 1..9 已可用; 顶层入口:
    from wizdasm.engine import decompile
    c_source = decompile.decompile_text(asm_text, arch="x64", bits=64, name="func")
  反汇编文本 -> 结构化 C (对齐 snowman nc/core 的 12 段管线)。

CLI:  wizdasm <asm> decomp [--arch x86/x64] [--bits 32/64] [--name F]
                [--output F.c] [--linear] [--json]
       默认走本引擎; 引擎异常时自动回退到旧的线性反编译器 (--linear 强制旧版)。
"""

from .ir import BasicBlock, CFG, Function, Program, Statement, Term  # noqa: F401
from .cflow import Region  # noqa: F401
from .asm import build_program, decompile_text_to_program, parse_lines, program_summary  # noqa: F401
from .decompile import decompile_text  # noqa: F401

__all__ = [
    "BasicBlock", "CFG", "Function", "Program", "Statement", "Term", "Region",
    "build_program", "decompile_text_to_program", "parse_lines", "program_summary",
    "decompile_text",
]
