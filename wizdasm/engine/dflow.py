"""阶段 4: 数据流分析 (对齐 snowman ir/dflow/DataflowAnalyzer).

对每个基本块做工作列表迭代:
  - 到达定义: 每个块边界 (in/out) 处 "寄存器 -> 值" 的映射
  - 常量/复制传播: 若某寄存器在程序点上是确定的常量或被某寄存器别名, 记录之
  - 汇聚点 (join): 各前驱对该寄存器取值一致则保留, 否则置 undef

产出 Dataflow, 供 vars (阶段 6) 命名局部变量、cgen (阶段 9) 内联常量/化简。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from .ir import BasicBlock, CFG, Function, Term


@dataclass(frozen=True)
class DfValue:
    kind: str            # const | reg | mem | expr | undef
    value: int = 0
    src: str = ""


UNDEF = DfValue("undef")

_BINOP = {
    "+": lambda a, b: a + b, "-": lambda a, b: a - b, "*": lambda a, b: a * b,
    "/": lambda a, b: (a // b if b else 0), "&": lambda a, b: a & b,
    "|": lambda a, b: a | b, "^": lambda a, b: a ^ b,
    ">>": lambda a, b: a >> b, "<<": lambda a, b: a << b,
}


def _term_value(t: Optional[Term], state: Dict[str, DfValue]) -> DfValue:
    if t is None:
        return UNDEF
    if t.kind == "const":
        return DfValue("const", t.value)
    if t.kind == "var":
        v = state.get(t.text, UNDEF)
        return v if v.kind == "const" else DfValue("reg", src=t.text)
    if t.kind == "mem":
        return DfValue("mem", src=t.text)
    if t.kind == "binary" and len(t.children) == 2:
        a = _term_value(t.children[0], state)
        b = _term_value(t.children[1], state)
        op = _BINOP.get(t.op)
        if a.kind == "const" and b.kind == "const" and op:
            try:
                return DfValue("const", op(a.value, b.value))
            except ZeroDivisionError:
                return DfValue("expr")
        return DfValue("expr")
    return DfValue("expr")


def _merge(states: List[Dict[str, DfValue]]) -> Dict[str, DfValue]:
    regs: Set[str] = set()
    for s in states:
        regs |= set(s)
    out: Dict[str, DfValue] = {}
    for r in regs:
        vals = [s.get(r, UNDEF) for s in states]
        if all(v == vals[0] for v in vals):
            out[r] = vals[0]
    return out


@dataclass
class Dataflow:
    block_in: Dict[int, Dict[str, DfValue]] = field(default_factory=dict)
    block_out: Dict[int, Dict[str, DfValue]] = field(default_factory=dict)
    stmt_state: Dict[int, Dict[str, DfValue]] = field(default_factory=dict)  # id(stmt) -> 该语句后

    def after(self, stmt) -> Dict[str, DfValue]:
        return self.stmt_state.get(id(stmt), {})


def _transfer(b: BasicBlock, in_state: Dict[str, DfValue]):
    state = dict(in_state)
    snap: List[Dict[str, DfValue]] = []
    for s in b.statements:
        if s.kind == "assign" and s.target is not None and s.target.kind == "var":
            src = s.args[0] if s.args else None
            state[s.target.text] = _term_value(src, state)
        snap.append(dict(state))
    return state, snap


def analyze(fn: Function, cfg: CFG) -> Dataflow:
    blocks = cfg.blocks
    df = Dataflow()
    in_st: Dict[int, Dict[str, DfValue]] = {b.address: {} for b in blocks}
    out_st: Dict[int, Dict[str, DfValue]] = {b.address: {} for b in blocks}

    from .cfg import _rpo
    order = _rpo(blocks, cfg.entry, cfg.successors)
    bmap = {b.address: b for b in blocks}
    changed = True
    guard = 0
    while changed:
        guard += 1
        if guard > 40:
            break
        changed = False
        for addr in order:
            preds = cfg.predecessors.get(addr, [])
            ins = [_out_of(p, out_st, in_st) for p in preds]
            new_in = _merge(ins) if ins else {}
            blk = bmap[addr]
            new_out, snap = _transfer(blk, new_in)
            if new_in != in_st[addr] or new_out != out_st[addr]:
                in_st[addr] = new_in
                out_st[addr] = new_out
                for i, s in enumerate(blk.statements):
                    df.stmt_state[id(s)] = snap[i]
                changed = True
    for addr in in_st:
        df.block_in[addr] = in_st[addr]
        df.block_out[addr] = out_st[addr]
    return df


# --- 辅助 ------------------------------------------------------------------ #
def _block_by_addr(cfg: CFG, addr: int) -> BasicBlock:
    for b in cfg.blocks:
        if b.address == addr:
            return b
    raise KeyError(addr)


def _out_of(pred: int, out_st, in_st) -> Dict[str, DfValue]:
    """前驱块的出状态 (未初始化则退化为入状态)。"""
    return out_st.get(pred, in_st.get(pred, {}))
