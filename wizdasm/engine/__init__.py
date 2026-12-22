"""wizdasm 的 snowman 反编译引擎 (Python 复刻, 按阶段实现).

阶段 1 起可用: 文本 -> Program (IR)。后续阶段在此追加 (cfg/cflow/dflow/.../cgen)。
"""

from .ir import BasicBlock, CFG, Function, Program, Statement, Term  # noqa: F401
from .asm import build_program, decompile_text_to_program, parse_lines, program_summary

__all__ = [
    "BasicBlock", "CFG", "Function", "Program", "Statement", "Term",
    "build_program", "decompile_text_to_program", "parse_lines", "program_summary",
]
