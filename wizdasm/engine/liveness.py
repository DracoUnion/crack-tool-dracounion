"""阶段 5: 活跃变量分析 (对齐 snowman ir/liveness 的 LivenessAnalyzer).

经典寄存器级活跃分析: 计算每块 live-in / live-out, 以及全局 "被使用" 的寄存器
集合。cgen 据此决定声明哪些局部变量 (只声明真正被用的)。

注: snowman 的 liveness 比经典更严格 (只把"参与生成代码"的量算活跃);
这里用经典定义作为简化替身, 对 C 变量声明已足够。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Set

from .cfg import _rpo
from .ir import BasicBlock, CFG, Function, Statement, Term


def _reg_names(term: Term, out: Set[str]):
    if term is None:
        return
    if term.kind == "var":
        out.add(term.text)
    for c in term.children:
        _reg_names(c, out)


def _stmt_uses_defs(s: Statement) -> (Set[str], Set[str]):
    uses: Set[str] = set()
    defs: Set[str] = set()
    if s.kind == "assign":
        if s.target is not None and s.target.kind == "var":
            defs.add(s.target.text)
        if s.args:
            _reg_names(s.args[0], uses)
    return uses, defs


@dataclass
class Liveness:
    live_in: Dict[int, Set[str]] = field(default_factory=dict)
    live_out: Dict[int, Set[str]] = field(default_factory=dict)
    used: Set[str] = field(default_factory=set)


def analyze(fn: Function, cfg: CFG) -> Liveness:
    blocks = cfg.blocks
    use: Dict[int, Set[str]] = {}
    kill: Dict[int, Set[str]] = {}
    for b in blocks:
        u: Set[str] = set()
        k: Set[str] = set()
        for s in b.statements:
            su, sd = _stmt_uses_defs(s)
            k |= su
            u |= su - sd
            k -= sd
        use[b.address] = u
        kill[b.address] = k

    live_in: Dict[int, Set[str]] = {b.address: set() for b in blocks}
    live_out: Dict[int, Set[str]] = {b.address: set() for b in blocks}
    order = _rpo(blocks, cfg.entry, cfg.successors)
    changed = True
    guard = 0
    while changed:
        guard += 1
        if guard > 1000:
            break
        changed = False
        for addr in order:
            new_out: Set[str] = set()
            for s in cfg.successors.get(addr, []):
                if s in live_in:
                    new_out |= live_in[s]
            new_in = use[addr] | (new_out - kill[addr])
            if new_in != live_in[addr] or new_out != live_out[addr]:
                live_in[addr] = new_in
                live_out[addr] = new_out
                changed = True

    used = set()
    for b in blocks:
        used |= use[b.address]
        used |= live_in[b.address]

    return Liveness(live_in=live_in, live_out=live_out, used=used)
