"""阶段 7: 类型推断 (对齐 snowman ir/types 的 TypeAnalyzer, 简化版).

按语句上下文推断每个变量的 C 类型:
  - lea 目标寄存器 -> 指针 (void *)
  - 内存解引用 / 算术量 -> 整数 (long / int, 依架构)
  - 其余默认整数
产出 Types (变量名 -> C 类型串), 供 cgen 声明与标注。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict

from .ir import CFG, Function, Statement, Term


def _is_lea(s: Statement) -> bool:
    return s.mnem == "lea"


def _word(bits: int) -> str:
    return "long long" if bits == 64 else "int"


@dataclass
class Types:
    var_type: Dict[str, str] = field(default_factory=dict)

    def type_of(self, name: str, default: str) -> str:
        return self.var_type.get(name, default)


def analyze(fn: Function, cfg: CFG, bits: int = 64) -> Types:
    word = _word(bits)
    t = Types()
    for b in cfg.blocks:
        for s in b.statements:
            if s.kind != "assign" or s.target is None:
                continue
            tgt = s.target.text if s.target.kind == "var" else None
            if tgt is None:
                continue
            if _is_lea(s):
                t.var_type[tgt] = "void *"
            else:
                t.var_type.setdefault(tgt, word)
    return t
