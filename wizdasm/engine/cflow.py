"""阶段 3: 结构化控制流 (对齐 snowman ir/cflow 的 StructureAnalyzer/Region).

把 CFG 归约为嵌套 Region 树 (seq / while / do / if / block), 供 cgen 生成
带 if/while 的 C, 而非 goto 平铺。采用"可行约简 + 自然循环"的实用策略:
  - 自然循环 -> while/do 区域 (体递归结构)
  - 汇合的 2-way 条件分支 -> if 区域
  - 其余 -> block 区域 (保留语句, 交给 cgen 处理标签)

对不可约/复杂控制流, 优雅退化为 block 序列, 保证不崩溃。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .cfg import natural_loops
from .ir import CFG, Function, Statement, Term


@dataclass
class Region:
    kind: str                                   # seq | while | do | if | block
    cond: Optional[Term] = None
    then: Optional["Region"] = None
    else_: Optional["Region"] = None
    body: Optional["Region"] = None
    children: List["Region"] = field(default_factory=list)   # seq
    statements: List[Statement] = field(default_factory=list)  # block
    address: int = 0
    loop_header: int = -1
    branch: Optional[Statement] = None           # 产生该区域的条件/分支语句
    merge: int = -1                              # if/loop 的汇合/落点 (供 cgen 抑制残留跳)

    def __str__(self) -> str:
        if self.kind == "while" or self.kind == "do":
            return f"{self.kind}({self.cond}) {self.body}"
        if self.kind == "if":
            return f"if({self.cond}) then={self.then} else={self.else_}"
        if self.kind == "seq":
            return "seq[" + " ; ".join(str(c) for c in self.children) + "]"
        n = len(self.statements)
        return f"block@0x{self.address:X}({n} stmts)"


END = -1  # 显式出口哨兵


def _block_ends_in_ret(b: "CFG", addr: int, fn: Function) -> bool:
    blk = fn.by_addr.get(addr)
    return bool(blk) and bool(blk.statements) and blk.statements[-1].kind == "ret"


class _Cflow:
    def __init__(self, fn: Function, cfg: CFG):
        self.fn = fn
        self.cfg = cfg
        self.loops = {h: body for h, body in natural_loops(cfg)}
        self.loop_interior: Set[int] = set()
        for body in self.loops.values():
            self.loop_interior.update(body)
        from .cfg import _rpo
        self._rpo_index = {a: i for i, a in enumerate(
            _rpo(cfg.blocks, cfg.entry, cfg.successors))}
        self._MAX_DEPTH = 4   # 结构化归约的嵌套上限, 超过则退化为 block
        self._reach_cache: Dict[int, Set[int]] = {}

    def _fwd_reach(self, start: int, cap: int = 48) -> Set[int]:
        hit = self._reach_cache.get(start)
        if hit is not None:
            return hit
        reach: Set[int] = {start}
        stack = [start]
        step = 0
        while stack and step < cap:
            n = stack.pop()
            step += 1
            for s in self.successors(n):
                if s not in reach and s != start and s in self.cfg.successors:
                    reach.add(s)
                    stack.append(s)
        self._reach_cache[start] = reach
        return reach

    def _merge_point(self, a: int, b: int, exit: int) -> Optional[int]:
        """a、b 的流汇合点 (正向可达集交集里 RPO 最早者)。"""
        if a == b:
            return a
        common = self._fwd_reach(a) & self._fwd_reach(b)
        if common:
            return min(common, key=lambda x: self._rpo_index.get(x, 10 ** 9))
        return exit

    def successors(self, addr: int) -> List[int]:
        out = self.cfg.successors.get(addr, [])
        out = [x for x in out if x is not None]
        return out if out else ([END] if _block_ends_in_ret(self.cfg, addr, self.fn) else [END])

    def loop_branch(self, header: int) -> Optional[Statement]:
        """跳回 header 的后跳 cond 语句。"""
        for b in self.cfg.blocks:
            for s in b.statements:
                if s.kind == "cond" and s.target and s.target.value == header:
                    return s
        return None

    def loop_condition(self, header: int) -> Optional[Term]:
        s = self.loop_branch(header)
        return s.target if s else None

    def build(self) -> Region:
        """整个函数的结构化 Region (顶层 seq)。"""
        exit_addr = END
        return self._range(self.fn.entry, exit_addr, set(self.cfg.successors.keys()), 0)

    def _range(self, entry: int, exit: int, avail: Set[int], depth: int = 0) -> Region:
        top = Region("seq")
        cur = entry
        seen: Set[int] = set()
        guard = 0
        while cur != exit and cur in self.cfg.successors and cur not in seen:
            guard += 1
            if guard > 10 * (len(self.cfg.successors) + 1):
                break
            seen.add(cur)
            blk = self.fn.by_addr.get(cur)
            if blk is None:
                cur = END
                continue

            if cur in self.loops:
                body = self.loops[cur]
                saved = self.loops.pop(cur)          # 防止体内再把自己当循环 (递归死循环)
                try:
                    inner = self._range(cur, exit, set(body), depth + 1)
                finally:
                    self.loops[cur] = saved
                cond = self.loop_condition(cur) or Term.const(1, "true")
                br = self.loop_branch(cur)
                loop_exit = self._loop_exit(cur, body, exit)
                top.children.append(Region("while", cond=cond, body=inner,
                                           address=cur, loop_header=cur,
                                           branch=br, merge=loop_exit))
                cur = self._loop_exit(cur, body, exit)
                for x in body:
                    avail.discard(x)
            else:
                got = self._maybe_if(cur, exit, avail, depth)
                if got is not None:
                    r, merge = got
                    top.children.append(r)
                    cur = merge
                    continue
                r = Region("block", statements=list(blk.statements), address=cur)
                top.children.append(r)
                cur = self._after(cur, exit)
        return top

    def _after(self, addr: int, exit: int) -> int:
        """非终止块的后继 (fall-through 或唯一后继)。"""
        s = [x for x in self.successors(addr) if x in self.cfg.successors]
        if not s:
            return exit
        return s[0]

    def _loop_exit(self, header: int, body: List[int], exit: int) -> int:
        """循环结束后的落点 (header 的、不在循环体里的后继)。"""
        for x in self.successors(header):
            if x in body:
                continue
            return x if x in self.cfg.successors else exit
        return exit

    def _maybe_if(self, cur: int, exit: int, avail: Set[int],
                  depth: int = 0) -> Optional[tuple]:
        """简单 if: cond 分支的取/不取后继 (taken target + fall-through) 汇合, 且非后跳。

        返回 (Region, merge_addr) 或 None。超过嵌套深度上限则退化 (返回 None)。
        """
        if depth >= self._MAX_DEPTH:
            return None
        blk = self.fn.by_addr.get(cur)
        if blk is None:
            return None
        cond_stmt = next((s for s in blk.statements if s.kind == "cond"), None)
        if cond_stmt is None or not cond_stmt.target:
            return None
        target = cond_stmt.target.value
        if target in self.cfg.dom_sets.get(cur, set()):     # 后跳边 -> 循环, 非 if
            return None
        succ = [x for x in self.successors(cur) if x in self.cfg.successors]
        if len(set(succ)) < 2:
            return None
        a, b = succ[0], succ[1]
        merge = self._merge_point(a, b, exit)
        if merge is None:
            merge = exit
        then_r = self._range(a, merge, set(avail), depth + 1)
        else_r = self._range(b, merge, set(avail), depth + 1)
        return Region("if", cond=cond_stmt.target, then=then_r, else_=else_r,
                      branch=cond_stmt, merge=merge), merge


def build_structure(fn: Function, cfg: CFG) -> Region:
    return _Cflow(fn, cfg).build()
