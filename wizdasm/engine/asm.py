"""阶段 1: 反汇编文本 -> Program (BasicBlock + Statement IR).

契约: 每行形如 "地址: [机器码] 助记符 操作数", 地址必为十六进制 (对齐
wizdasm disasm/listing 输出)。缺地址的行沿用上一行地址 +1。无法解析的行
退化为 noop Statement (保留原文), 保证不丢指令。

跳转目标按十六进制地址解析到某一行; 解析不到的目标视为外部边 (successor=None)。
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional

from ._regs import canon_register, is_register
from .ir import BasicBlock, Function, Program, Statement, Term

_ADDR_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]{1,16})\s*:")
_BYTE_RE = re.compile(r"^[0-9a-fA-F]{1,2}(?=\s|$)")
_HEXIMM_RE = re.compile(r"^(?:0x\$?)?([0-9a-fA-F]+)$")
_DECIMM_RE = re.compile(r"^\$?([+-]?\d+)$")
_TYPE_PREFIXES = ("qword ptr", "oword ptr", "dword ptr", "word ptr",
                  "byte ptr", "mword ptr", "fword ptr", "tbyte ptr")
_BRANCH = {"jmp": "jmp", "jz": "cond", "je": "cond", "jnz": "cond", "jne": "cond",
           "jb": "cond", "jc": "cond", "jbe": "cond", "ja": "cond", "jnc": "cond",
           "jae": "cond", "jl": "cond", "jnge": "cond", "jle": "cond", "jng": "cond",
           "jg": "cond", "jnle": "cond", "jge": "cond", "jnlt": "cond",
           "js": "cond", "jns": "cond", "jo": "cond", "jno": "cond",
           "jp": "cond", "jpe": "cond", "jnp": "cond", "jm": "cond",
           "loop": "jmp", "loopne": "cond", "loope": "cond"}
_ALU = {"add": "+", "sub": "-", "mul": "*", "imul": "*", "div": "/", "idiv": "/",
        "and": "&", "or": "|", "xor": "^", "not": "~", "neg": "-", "shr": ">>",
        "shl": "<<", "sar": ">>"}


def _clean(op: str) -> str:
    o = op.strip()
    low = o.lower()
    for p in _TYPE_PREFIXES:
        if low.startswith(p + " "):
            return o[len(p) + 1:].strip()
    return o


def _parse_imm(tok: str) -> Optional[int]:
    t = tok.strip()
    m = _HEXIMM_RE.match(t.lower())
    if m:
        return int(m.group(1), 16)
    m = _DECIMM_RE.match(t)
    if m:
        return int(m.group(1))
    return None


def _to_term(op: str, bits: int) -> Term:
    """操作数文本 -> Term (寄存器/立即数/内存/外部标签)。"""
    o = _clean(op)
    r = o.strip().lower()
    if is_register(r, bits):
        return Term.reg(canon_register(r, bits))
    imm = _parse_imm(o)
    if imm is not None and "[" not in o:
        return Term.const(imm, o)
    m = re.search(r"\[([^\]]*)\]", o)
    if m:
        core = m.group(1).strip().lower()
        regs = [x for x in re.findall(r"[a-z]+", core) if is_register(x, bits)]
        has_scale = "*" in core
        if len(regs) == 1 and not has_scale and regs[0] != "rip":
            base = canon_register(regs[0], bits)
            rest = core.replace(regs[0], "", 1)
            mi = re.search(r"([+-])\s*(0x[0-9a-f]+|\d+)", rest)
            disp = 0
            if mi:
                d = _parse_imm(mi.group(2)) or 0
                disp = d if mi.group(1) == "+" else -d
            return Term.mem(base, disp, o)
        # 复杂/索引/比例/绝对/rip -> 不透明内存槽 (base 空, 不注入寄存器名)
        disp = _parse_imm(core.strip()) if re.search(r"[0-9a-f]", core) and not regs else 0
        return Term.mem("", disp, o)
    if re.match(r"^[A-Za-z_]\w*$", o):
        return Term("var", o)          # 外部命名符号
    return Term("intrinsic", o)


class _Raw:
    __slots__ = ("addr", "mnem", "ops", "text")

    def __init__(self, addr: int, mnem: str, ops: List[str], text: str):
        self.addr = addr
        self.mnem = mnem
        self.ops = ops
        self.text = text


def parse_lines(text: str) -> List[_Raw]:
    """把反汇编文本解析为 (addr, mnem, ops, text) 列表。"""
    out: List[_Raw] = []
    last = 0
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s[0] in ";#" or s.startswith("//"):
            continue
        m = _ADDR_RE.match(s)
        if m:
            addr = int(m.group(1), 16)
            s = s[m.end():]
        else:
            addr = last + 1
        last = addr
        prev = None
        while prev != s:                     # 去掉行首机器码
            prev = s
            b = _BYTE_RE.match(s.lstrip())
            if b:
                s = s.lstrip()[b.end():]
        s = s.lstrip()
        if not s:
            continue
        parts = s.split(None, 1)
        mnem = parts[0].lower()
        rest = parts[1] if len(parts) > 1 else ""
        ops = [_clean(t) for t in rest.split(",") if t.strip()]
        out.append(_Raw(addr, mnem, ops, raw.strip()))
    return out


def build_program(text: str, arch: str = "x64", bits: int = 64,
                  name: str = "func") -> Program:
    """反汇编文本 -> Program (阶段 1: 按 ret 边界切分为多个函数 + 块划分 + 语句 IR)。

    每个 "函数" 是一段以 ret 结束、且下一段不被任何跳/分支目标指向的代码;
    按函数逐个分析 (而非把整段 .text 当一个巨型函数), 既更快也更贴近
    snowman 的按函数反编译。
    """
    raws = parse_lines(text)
    if not raws:
        return Program(arch=arch, bits=bits)

    # 收集所有跳/分支目标地址, 用于识别函数边界
    targets: set = set()
    for r in raws:
        if r.mnem in _BRANCH and r.ops:
            v = _parse_imm(r.ops[0])
            if v is not None:
                targets.add(v)

    # 切分: index 0 或 (上一行是 ret 且本行地址非跳转目标) 为新函数起点
    groups: List[List[_Raw]] = []
    start = 0
    for i in range(1, len(raws)):
        if raws[i - 1].mnem == "ret" and raws[i].addr not in targets:
            groups.append(raws[start:i])
            start = i
    groups.append(raws[start:])

    prog = Program(arch=arch, bits=bits, instruction_count=len(raws))
    multi = len(groups) > 1
    for i, g in enumerate(groups):
        fn_name = name if (not multi or i == 0) else f"{name}_{i}"
        prog.add_function(_build_function(g, fn_name, bits))
    return prog


def _build_function(group: List[_Raw], name: str, bits: int) -> Function:
    """一段指令 (一个函数) -> Function: 块划分 + 语句 IR + 后继/分支目标。"""
    addr_of = {r.addr: r for r in group}
    entry = group[0].addr
    addrs_in_order = [r.addr for r in group]

    def resolve(target_token: str) -> Optional[int]:
        v = _parse_imm(target_token)
        if v is None:
            return None
        return v if v in addr_of else None

    # 块起点 = 入口 + 跳/分支目标 + 每条分支后的 fall-through 指令
    starts = {entry}
    for i, r in enumerate(group):
        if r.mnem in _BRANCH:
            if r.ops:
                t = resolve(r.ops[0])
                if t is not None:
                    starts.add(t)
            if i + 1 < len(group):
                starts.add(group[i + 1].addr)

    blocks: List[BasicBlock] = []
    cur: Optional[BasicBlock] = None
    for r in group:
        if r.addr in starts or cur is None:
            cur = BasicBlock(address=r.addr)
            blocks.append(cur)
        stmt = _make_statement(r, bits, cur, resolve)
        cur.statements.append(stmt)

    # 后继 (fall-through) 与分支目标
    pos = {a: i for i, a in enumerate(addrs_in_order)}
    for b in blocks:
        last_stmt = b.statements[-1]
        b.branch_targets = [s.target.value for s in b.statements
                            if s.kind == "cond" and s.target and s.target.value]
        if last_stmt.kind == "ret":
            b.successor = None
            continue
        i = pos.get(last_stmt.addr)
        b.successor = addrs_in_order[i + 1] if (i is not None and i + 1 < len(addrs_in_order)) else None

    fn = Function(name=name, entry=entry, blocks=blocks)
    for b in blocks:
        for s in b.statements:
            s.block = b
    return fn


def _make_statement(r: _Raw, bits: int, blk: BasicBlock, resolve) -> Statement:
    mn = r.mnem
    ops = r.ops
    st = Statement(kind="noop", addr=r.addr, mnem=mn, text=" ".join(ops))
    a = lambda i: _to_term(ops[i], bits) if i < len(ops) else None

    if mn == "mov":
        if ops and _clean(ops[0]).startswith("["):
            dst = _to_term(ops[0], bits)
            st.kind = "assign"
            st.target = dst
            st.args = [a(1)] if len(ops) > 1 else [Term.const(0)]
        elif len(ops) >= 2:
            st.kind = "assign"
            st.target = a(0)
            st.args = [a(1)]
    elif mn in _ALU:
        if len(ops) >= 2:
            st.kind = "assign"
            st.target = a(0)
            rhs = _to_term(ops[0], bits)
            if _ALU[mn] == "~":
                st.args = [Term("unary", ops[1], op="~", children=[a(1)])]
            elif _ALU[mn] == "-":
                st.args = [Term.bin("-", rhs, a(1))]
            else:
                st.args = [Term.bin(_ALU[mn], rhs, a(1))]
        elif len(ops) == 1 and mn in ("neg", "not"):
            st.kind = "assign"
            st.target = a(0)
            st.args = [Term("unary", ops[0], op=_ALU[mn], children=[a(0)])]
    elif mn == "inc":
        st.kind = "assign"; st.target = a(0)
        st.args = [Term.bin("+", a(0), Term.const(1))]
    elif mn == "dec":
        st.kind = "assign"; st.target = a(0)
        st.args = [Term.bin("-", a(0), Term.const(1))]
    elif mn in ("push", "pop"):
        st.kind = "assign"; st.target = Term.const(0, "stack[--sp]" if mn == "pop" else "stack[sp++]")
        st.args = [a(0)] if ops else []
    elif mn == "call":
        tgt = _to_term(ops[0], bits) if ops else Term("var", "ext")
        st.kind = "call"; st.args = [Term.call(tgt.text if tgt.kind in ("var", "const") else tgt.text, [])]
        st.target = tgt
    elif mn == "ret":
        st.kind = "ret"
    elif mn == "lea":
        st.kind = "assign"; st.target = a(0)
        st.args = [_to_term(ops[1], bits)] if len(ops) > 1 else [Term.const(0)]
    elif mn == "cmp":
        st.kind = "assign"
        st.target = Term.reg("flags")
        st.args = [_to_term(ops[0], bits), _to_term(ops[1], bits)] if len(ops) >= 2 else []
    elif mn == "test":
        st.kind = "assign"
        st.target = Term.reg("flags")
        st.args = [_to_term(ops[0], bits), _to_term(ops[1], bits)] if len(ops) >= 2 else []
    elif mn in _BRANCH:
        tgt = resolve(ops[0]) if ops else None
        st.kind = "cond" if _BRANCH[mn] == "cond" else "jump"
        st.text = f"{mn} {ops[0]}" if ops else mn
        st.target = Term.const(tgt, ops[0]) if tgt is not None else None
        if tgt is None:
            st.text += "  (external)"
    elif mn == "loop" and not ops:
        st.kind = "noop"
    else:
        st.kind = "noop"
    return st


def decompile_text_to_program(text: str, arch: str = "x64", bits: int = 64,
                             name: str = "func") -> Program:
    """便捷入口 (阶段 1): 文本 -> Program。"""
    return build_program(text, arch=arch, bits=bits, name=name)


# --------------------------------------------------------------------------- #
# 调试 / 测试用汇总
# --------------------------------------------------------------------------- #
def program_summary(prog: Program) -> str:
    lines: List[str] = [f"# {prog.arch}/{prog.bits}-bit  指令 {prog.instruction_count}"]
    for fn in prog.functions:
        lines.append(f"function {fn.name} @ 0x{fn.entry:X}  ({len(fn.blocks)} blocks)")
        for b in fn.blocks:
            term = {s.kind for s in b.statements}
            edge = []
            if b.successor is not None:
                edge.append(f"->0x{b.successor:X}")
            for t in b.branch_targets:
                edge.append(f"?->0x{t:X}")
            first = b.statements[0] if b.statements else None
            label = f" ({first.mnem} {first.text})" if first else ""
            lines.append(f"  0x{b.address:08X}  {len(b.statements):3d} stmts  "
                         f"{' '.join(edge)}{label}")
    return "\n".join(lines)
