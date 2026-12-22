"""阶段 2: 控制流图 + 支配树 (Cooper-Harvey 风格的迭代支配计算).

对齐 snowman ir/CFG + ir/Dominators: 由 BasicBlock 的出口
(后继 / 跳 / 条件跳) 构造有向边, 计算每块的支配集合与立即支配者。
支配信息供 cflow (阶段 3) 求自然循环、cgen (阶段 9) 放置变量定义。
"""

from __future__ import annotations

from typing import Dict, List, Set

from .ir import BasicBlock, CFG, Function


def _block_edges(b: BasicBlock, by_addr: dict) -> List[int]:
    """一个块的出边 (后继块地址)。"""
    last = b.statements[-1] if b.statements else None
    if last is None or last.kind == "ret":
        return []
    if last.kind == "jump":
        t = last.target.value if last.target else None
        return [t] if (t is not None and t in by_addr) else []
    if last.kind == "cond":
        edges = [t for t in b.branch_targets if t in by_addr]
        if b.successor is not None and b.successor in by_addr:
            edges.append(b.successor)
        return edges
    # 非终止: fall-through
    if b.successor is not None and b.successor in by_addr:
        return [b.successor]
    return []


def _rpo(blocks: List[BasicBlock], entry: int, succ: Dict[int, List[int]]) -> List[int]:
    """入口可达块的逆后序 (迭代, 循环安全)。"""
    post: List[int] = []
    seen: Set[int] = set()
    stack = [(entry, 0)]
    while stack:
        node, i = stack[-1]
        if i == 0 and node not in seen:
            seen.add(node)
        nbrs = succ.get(node, [])
        while i < len(nbrs):
            nbr = nbrs[i]
            stack[-1] = (node, i + 1)
            if nbr not in seen:
                stack.append((nbr, 0))
            break
        else:
            post.append(node)
            stack.pop()
    return list(reversed(post))


def _dominators(blocks, entry, succ, pred) -> Dict[int, Set[int]]:
    addrs = [b.address for b in blocks]
    dom: Dict[int, set] = {a: set(addrs) for a in addrs}
    if entry in dom:
        dom[entry] = {entry}
    rpo = [a for a in _rpo(blocks, entry, succ) if a in dom]
    changed = True
    while changed:
        changed = False
        for b in rpo:
            if b == entry:
                continue
            preds = pred.get(b, [])
            if not preds:
                dom[b] = {b}
                continue
            inter: Set[int] = set(addrs)
            for p in preds:
                inter &= dom.get(p, {p})
            new = inter | {b}
            if new != dom[b]:
                dom[b] = new
                changed = True
    return dom


def _immediate_dominators(dom: Dict[int, Set[int]], entry: int) -> Dict[int, int]:
    idom: Dict[int, int] = {}
    for b, ds in dom.items():
        if b == entry:
            continue
        proper = [x for x in ds if x != b]
        if not proper:
            idom[b] = -1
            continue
        # 立即支配 = 支配其余所有 proper 支配者的那个 (最深的)
        idom[b] = -1
        for cand in proper:
            if all(cand in dom.get(x, set()) for x in proper if x != cand):
                idom[b] = cand
                break
    return idom


def build(fn: Function) -> CFG:
    by_addr = fn.by_addr
    succ: Dict[int, List[int]] = {}
    pred: Dict[int, List[int]] = {b.address: [] for b in fn.blocks}
    for b in fn.blocks:
        edges = _block_edges(b, by_addr)
        succ[b.address] = edges
        for e in edges:
            pred.setdefault(e, []).append(b.address)

    dom = _dominators(fn.blocks, fn.entry, succ, pred)
    idom = _immediate_dominators(dom, fn.entry)
    dom_children: Dict[int, List[int]] = {b.address: [] for b in fn.blocks}
    for b, p in idom.items():
        if p is not None and p in dom_children:
            dom_children[p].append(b)

    return CFG(blocks=fn.blocks, entry=fn.entry, successors=succ,
               predecessors=pred, dominators=idom, dom_children=dom_children,
               dom_sets=dom)


def _dominates(cfg: CFG, a: int, b: int) -> bool:
    """块 a 是否支配块 b (每条到 b 的路径都经过 a)。b 的支配集合含 a。"""
    return a in cfg.dom_sets.get(b, set())


def natural_loops(cfg: CFG):
    """自然循环: 每条后跳边 (tail -> header, header 支配 tail) 定义一个循环。

    返回 [(header, sorted(body_addrs)), ...]。
    """
    back_edges: List[tuple] = []
    for b in cfg.blocks:
        for t in cfg.successors.get(b.address, []):
            if t in cfg.predecessors and _dominates(cfg, t, b.address):
                back_edges.append((b.address, t))
    seen: Set[int] = set()
    out: List[tuple] = []
    for tail, header in back_edges:
        if header in seen:
            continue
        seen.add(header)
        body = {header, tail}
        stack = [tail]
        while stack:
            n = stack.pop()
            for p in cfg.predecessors.get(n, []):
                if p not in body:
                    body.add(p)
                    stack.append(p)
        out.append((header, sorted(body)))
    return out
