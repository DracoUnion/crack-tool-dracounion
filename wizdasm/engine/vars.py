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

_FAMILIES = {
    "rax": ["rax", "eax", "ax", "al", "ah"], "rcx": ["rcx", "ecx", "cx", "cl", "ch"],
    "rdx": ["rdx", "edx", "dx", "dl", "dh"], "rbx": ["rbx", "ebx", "bx", "bl", "bh"],
    "rsp": ["rsp", "esp", "sp", "spl"], "rbp": ["rbp", "ebp", "bp", "bpl"],
    "rsi": ["rsi", "esi", "si", "sil"], "rdi": ["rdi", "edi", "di", "dil"],
    **{f"r{n}": [f"r{n}", f"r{n}d", f"r{n}w", f"r{n}b"] for n in range(8, 16)},
    **{b32: [b32, b32[1:], b32[1] + "l", b32[1] + "h"]
       for b32 in ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")},
}


def _alias_all(reg_name: Dict[str, str]):
    """为已用基址寄存器补全其大小变体 (eax/ax/al -> 基址), 使 cgen 命名一致。"""
    for base, variants in _FAMILIES.items():
        if base in reg_name:
            for v in variants:
                reg_name.setdefault(v, base)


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


def _walk_stmt_terms(s: Statement) -> Iterator[Term]:
    """遍历语句的所有 (递归) 操作数 Term。"""
    for t in ([s.target] if s.target is not None else []) + list(s.args):
        yield t
        stack = list(t.children) if t is not None else []
        while stack:
            c = stack.pop()
            yield c
            stack.extend(c.children)


def analyze(fn: Function, cfg: CFG, used: Set[str]) -> Variables:
    # 声明需要的寄存器 = liveness.used ∪ 所有语句里出现 (目标/操作数, 递归) 的寄存器
    regs: Set[str] = set(used)
    for b in cfg.blocks:
        for s in b.statements:
            for t in _walk_stmt_terms(s):
                if t.kind == "var" and t.text != "flags":
                    regs.add(t.text)
    regs.discard("flags")
    reg_name: Dict[str, str] = {r: r for r in sorted(regs)}
    _alias_all(reg_name)
    mem_name: Dict[str, str] = {}
    local_idx = 0
    mem_idx = 0
    for b in cfg.blocks:
        for s in b.statements:
            for t in _walk_stmt_terms(s):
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
    # 去重 (别名变体都映射到同一基址), 保持顺序
    locals_list = list(dict.fromkeys(locals_list))
    return Variables(reg_name=reg_name, mem_name=mem_name,
                     locals=locals_list)
