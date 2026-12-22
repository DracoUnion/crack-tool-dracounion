"""阶段 6: 变量恢复 (对齐 snowman ir/vars 的 VariableAnalyzer).

把寄存器/内存临时量映射为 C 局部变量名 (供 cgen 声明与使用):
  - 被 liveness 判为 used 的寄存器 -> 同名局部变量 (eax -> eax)
  - 内存槽 -> local_<i> (栈系基址) 或 mem_<i> (其它), 按首现顺序编号
  - 入参寄存器按调用约定标记 is_param (阶段 8 细化, 这里留空)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Set

from .ir import CFG, Function, Statement, Term

_STACK_BASES = {"rsp", "esp", "rbp", "ebp"}


def _iter_terms(s: Statement) -> Iterator[Term]:
    if s.target is not None:
        yield s.target
    for a in s.args:
        yield a


def _collect_regs(t: Term, out: Set[str]):
    if t is None:
        return
    if t.kind == "var" and t.text != "flags":
        out.add(t.text)
    for c in t.children:
        _collect_regs(c, out)


def _mem_key(t: Term) -> str:
    base = t.children[0].text if t.children else ""
    return f"{base}|{t.value}"


@dataclass
class Variables:
    reg_name: Dict[str, str] = field(default_factory=dict)
    mem_name: Dict[str, str] = field(default_factory=dict)   # key -> c 名
    locals: List[str] = field(default_factory=list)
    is_param: Set[str] = field(default_factory=set)

    def name_term(self, t: Term) -> str:
        """把 Term 渲染成 C 变量名 (供 cgen 用)。"""
        if t is None:
            return "?"
        if t.kind == "var":
            return self.reg_name.get(t.text, t.text)
        if t.kind == "mem":
            return self.mem_name.get(_mem_key(t), t.text or "mem")
        if t.kind == "const":
            return str(t.value)
        return t.text


def analyze(fn: Function, cfg: CFG, used: Set[str]) -> Variables:
    # 声明需要的寄存器 = liveness.used ∪ 所有语句里出现 (目标/操作数) 的寄存器
    regs: Set[str] = set(used)
    for b in cfg.blocks:
        for s in b.statements:
            if s.target is not None and s.target.kind == "var":
                regs.add(s.target.text)
            for a in s.args:
                _collect_regs(a, regs)
    regs.discard("flags")
    reg_name: Dict[str, str] = {r: r for r in sorted(regs)}
    mem_name: Dict[str, str] = {}
    local_idx = 0
    mem_idx = 0
    for b in cfg.blocks:
        for s in b.statements:
            for t in _iter_terms(s):
                if t.kind == "mem" and t.text:
                    key = _mem_key(t)
                    if key in mem_name:
                        continue
                    base = t.children[0].text if t.children else ""
                    if base in _STACK_BASES:
                        mem_name[key] = f"local_{local_idx}"
                        local_idx += 1
                    else:
                        mem_name[key] = f"mem_{mem_idx}"
                        mem_idx += 1
    locals_list: List[str] = []
    for r in reg_name.values():
        locals_list.append(r)
    for m in mem_name.values():
        locals_list.append(m)
    return Variables(reg_name=reg_name, mem_name=mem_name,
                     locals=locals_list)
