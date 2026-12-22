"""阶段 9: C 代码生成 (对齐 snowman ir/cgen + likec 的 CodeGenerator/TreePrinter).

把结构化 Region 树 + 数据流 + 变量/类型/签名 渲染为可读、可编译的 C:
  - while/if 区域 -> C 控制结构; 残留 jump/cond -> goto/标签 (不可约控制流)
  - 寄存器/内存临时量 -> 具名局部变量 (vars); 类型 (types); 常量内联 (dflow)
  - cmp/test + cc 还原为比较条件
输出经 gcc 可编译验证。
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional

from .cflow import Region
from .dflow import DfValue
from ._regs import canon_map
from .ir import CFG, Function, Statement, Term


def _wtype(bits: int) -> str:
    return "long long" if bits == 64 else "int"


_CC = {
    "je": "eq", "jz": "eq", "jne": "ne", "jnz": "ne",
    "jb": "ult", "jc": "ult", "jbe": "ule", "ja": "ugt", "jnc": "ugt",
    "jae": "uge", "jnbe": "uge",
    "jl": "lt", "jnge": "le", "jle": "le", "jg": "gt", "jnle": "gt", "jge": "ge",
}
_REL = {"eq": "==", "ne": "!=", "ult": "<", "ule": "<=", "ugt": ">", "uge": ">=",
        "lt": "<", "le": "<=", "gt": ">", "ge": ">="}


def _cc_op(cc: str, is_test: bool) -> str:
    return _REL[_CC.get(cc, "eq")]


class _Ctx:
    def __init__(self, vs, ty, df, bits: int):
        self.vs, self.ty, self.df, self.bits = vs, ty, df, bits
        self.wtype = _wtype(bits)
        self.canon = canon_map(bits)
        self.labels: Dict[str, int] = {}
        self.seen: set = set()      # 已渲染语句 id, 防止同一块被重复输出
        self.calls: set = set()     # 用到的外部调用符号, 用于前置原型

    def var(self, t: Optional[Term]) -> str:
        if t is None:
            return "?"
        if t.kind == "const":
            return str(t.value)
        if t.kind == "var":
            if t.text == "flags":
                return "?"
            # 规范化到基址 (eax->rax, r10d->r10), 保证与声明一致
            return self.canon.get(t.text, t.text)
        if t.kind == "mem":
            return self.vs.name_term(t)
        nm = self.vs.name_term(t)
        return self.canon.get(nm, nm)

    def expr(self, t: Optional[Term]) -> str:
        if t is None:
            return "?"
        if t.kind == "const":
            return str(t.value)
        if t.kind == "var":
            return self.var(t)
        if t.kind == "binary" and len(t.children) == 2:
            op = {"+": "+", "-": "-", "*": "*", "&": "&", "|": "|", "^": "^",
                  ">>": ">>", "<<": "<<"}.get(t.op, t.op)
            return f"({self.expr(t.children[0])} {op} {self.expr(t.children[1])})"
        if t.kind == "call":
            args = ", ".join(self.expr(ch) for ch in t.children)
            return f"{self._call_name(t)}({args})"
        return self.var(t)

    def _call_name(self, t: Term) -> str:
        base = (t.text or "ext").strip()
        nm = ("f_" + base) if base and base[0].isalpha() else "f_ext"
        self.calls.add(nm)
        return nm

    def condition(self, region: Region) -> str:
        br = region.branch
        if br is None:
            return "true"
        cc = br.mnem
        flags = None
        if br.block is not None:
            for s in br.block.statements:
                if s is br:
                    break
                if s.kind == "assign" and s.target is not None and s.target.text == "flags":
                    flags = s
        is_test = flags is not None and flags.mnem == "test"
        a = b = "?"
        if flags is not None and flags.args:
            a = self.expr(flags.args[0])
            b = self.expr(flags.args[1]) if len(flags.args) > 1 else a
        if is_test:
            a = f"(({a}) & ({b}))"
            b = "0"
        rel = _cc_op(cc, is_test)
        out = f"({a} {rel} {b})"
        return "1" if "?" in out else out


def _render_statement(s: Statement, ind: int, c: _Ctx, suppress=frozenset()) -> List[str]:
    pad = "    " * ind
    kind = s.kind
    tgt = (s.target.value if (s.target and s.target.value is not None) else None)
    if kind == "noop":
        return [f"{pad}// {s.text}"]
    if kind == "call":
        t = s.args[0] if s.args else None
        nm = c._call_name(t) if t else "f_ext"
        c.calls.add(nm)
        args = ", ".join(c.expr(x) for x in (t.children if t else []))
        return [f"{pad}// call {s.text or (t.text if t else 'ext')}\n{pad}{nm}({args});"]
    if kind == "ret":
        return [f"{pad}return;"]
    if kind == "jump":
        if tgt in suppress:
            return []
        return [f"{pad}/* jmp {s.text or tgt} */"]
    if kind == "cond":
        if tgt in suppress:
            return []
        cond = _cond_from_stmt(s, c)
        return [f"{pad}/* {s.mnem} {s.text}: if ({cond}) */"]
    # assign
    dst = s.target
    src = s.args[0] if s.args else None
    # push/pop 特化
    if dst is not None and dst.kind == "const" and "stack[" in dst.text:
        return [f"{pad}{dst.text} = ({c.wtype}){c.expr(src)};"]
    # cmp/test (flags)
    if dst is not None and dst.text == "flags":
        op = "cmp" if s.mnem == "cmp" else s.mnem
        a = c.expr(s.args[0]) if len(s.args) > 0 else "?"
        b = c.expr(s.args[1]) if len(s.args) > 1 else "?"
        return [f"{pad}// {op} {s.text}"]
    # 简化: xor x,x -> 0
    if src is not None and src.kind == "binary" and src.op == "^" and \
            len(src.children) == 2 and src.children[0].text == src.children[1].text:
        return [f"{pad}{c.var(dst)} = 0;"]
    return [f"{pad}{c.var(dst)} = {c.expr(src)};"]


def _cond_from_stmt(s: Statement, c: _Ctx) -> str:
    """未结构化的 cond 语句的条件 (借助 block 内最近的 cmp/test)。"""
    flags = None
    if s.block is not None:
        for x in s.block.statements:
            if x is s:
                break
            if x.kind == "assign" and x.target is not None and x.target.text == "flags":
                flags = x
    if flags is not None and flags.args:
        a = c.expr(flags.args[0])
        b = c.expr(flags.args[1]) if len(flags.args) > 1 else a
        rel = _cc_op(s.mnem, flags.mnem == "test")
        return f"({a} {rel} {b})"
    return "(flags)"


def render_region(region: Region, ind: int, c: _Ctx, out: List[str],
                  suppress=frozenset()):
    pad = "    " * ind
    k = region.kind
    if k == "seq":
        for child in region.children:
            render_region(child, ind, c, out, suppress)
    elif k in ("while", "do"):
        cond = c.condition(region)
        out.append(pad + "while (" + cond + ") {")
        if region.body is not None:
            sup = set(suppress)
            if region.loop_header not in (-1, -2):
                sup.add(region.loop_header)
            render_region(region.body, ind + 1, c, out, sup)
        out.append(pad + "}")
    elif k == "if":
        cond = c.condition(region)
        out.append(pad + "if (" + cond + ") {")
        sup = set(suppress)
        if region.merge not in (-1, -2):
            sup.add(region.merge)
        if region.then is not None:
            render_region(region.then, ind + 1, c, out, sup)
        out.append(pad + "} else {")
        if region.else_ is not None:
            render_region(region.else_, ind + 1, c, out, sup)
        out.append(pad + "}")
    else:  # block / 其它
        for s in region.statements:
            if id(s) in c.seen:
                continue
            c.seen.add(id(s))
            out.extend(_render_statement(s, ind, c, suppress))


def generate_function(fn: Function, cfg: CFG, region: Region, df, lv, vs, ty, sig,
                      bits: int = 64) -> str:
    c = _Ctx(vs, ty, df, bits)
    wtype = c.wtype
    # 声明实际会渲染到的所有变量名 (递归遍历操作数树, 保证每个名字都有声明)
    used_names = set()

    def walk(t: Optional[Term]):
        if t is None:
            return
        if t.kind in ("var", "mem"):
            used_names.add(c.var(t))
        for ch in t.children:
            walk(ch)

    for b in cfg.blocks:
        for s in b.statements:
            if s.target is not None:
                walk(s.target)
            for a in s.args:
                walk(a)
    decls: List[str] = [f"    {wtype} stack[256]; {wtype} sp = 0;"]
    for name in sorted(used_names):
        if name == "flags" or not re.match(r"^[A-Za-z_]\w*$", name):
            continue
        decls.append(f"    {wtype} {name};")
    decls.append("")
    body: List[str] = []
    render_region(region, 1, c, body)
    protos = [f"void {s}(void);" for s in sorted(c.calls)]
    out = protos + [f"void {fn.name}()", "{"] + decls + body + ["}"]
    return "\n".join(out)
