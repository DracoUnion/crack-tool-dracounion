#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizdnet / decomp — IL -> C# 表达式反编译器 (纯标准库)
====================================================

汇总 crack-tool-py 的 ILSpy_7.2.1.6856_py (ICSharpCode.Decompiler 表达式反编译
核心, 基于 dnlib 引擎)。基于 wizdnet.metad 引擎:

  - 基于 IL 求值栈的表达式树重建 (ldc.i4/ldstr/ldarg/ldfld/ldsfld/call/
    callvirt/newobj/castclass/box/unbox/算术/比较/分支...)
  - 运算符优先级与括号最小化
  - 记号解析 (成员/类型/字符串) 复用 metad.token_info
  - 简单方法体 -> C# 表达式 / return / 赋值语句

诚实说明: 完整 ICSharpCode.Decompiler (数十万行, 完整类型系统/泛型/LINQ/
async/控制流结构化) 无法逐行移植; 本模块是其**表达式反编译核心**的忠实子集,
对简单方法产出真实可读 C#。
"""

from __future__ import annotations

from typing import List, Optional

from wizdnet import metad

# 运算符优先级 (C#): 数字越大越 "紧"
PREC = {
    "or": 1, "||": 1,
    "and": 2, "&&": 2,
    "bitor": 3, "|": 3,
    "bitxor": 4, "^": 4,
    "bitand": 5, "&": 5,
    "eq": 6, "==": 6, "ne": 6, "!=": 6,
    "lt": 7, "<": 7, "le": 7, "<=": 7, "gt": 7, ">": 7, "ge": 7, ">=": 7,
    "shl": 8, "<<": 8, "shr": 8, ">>": 8,
    "add": 9, "+": 9, "sub": 9, "-": 9,
    "mul": 10, "*": 10, "div": 10, "/": 10, "rem": 10, "%": 10,
}
# IL 算术/比较助记符 -> (C# 运算符, 优先级名)
BINOPS = {
    "add": ("+", "add"), "sub": ("-", "sub"), "mul": ("*", "mul"),
    "div": ("/", "div"), "div.un": ("/", "div"), "rem": ("%", "rem"),
    "rem.un": ("%", "rem"),
    "and": ("&", "bitand"), "or": ("|", "bitor"), "xor": ("^", "bitxor"),
    "shl": ("<<", "shl"), "shr": (">>", "shr"), "shr.un": (">>", "shr"),
    "ceq": ("==", "eq"), "cgt": (">", "gt"), "clt": ("<", "lt"),
    "cgt.un": (">", "gt"), "clt.un": ("<", "lt"),
    "beq": ("==", "eq"), "bne.un": ("!=", "ne"),
    "bge": (">=", "ge"), "bgt": (">", "gt"), "ble": ("<=", "le"), "blt": ("<", "lt"),
    "bge.un": (">=", "ge"), "bgt.un": (">", "gt"), "ble.un": ("<=", "le"), "blt.un": ("<", "lt"),
}


class Expr:
    """C# 表达式节点: 持有源码串与优先级。"""
    __slots__ = ("src", "prec", "ty")

    def __init__(self, src, prec=100, ty="object"):
        self.src = src
        self.prec = prec
        self.ty = ty

    def paren(self, need_prec: int) -> str:
        if self.prec < need_prec:
            return "(" + self.src + ")"
        return self.src


class Decompiler:
    def __init__(self, md):
        self.md = md
        self._tds = md.typedefs()
        self._mds = md.methods()
        self._fds = md.fields()

    def member(self, tok: int):
        return self.md.token_info(tok)

    def decompile_method(self, m) -> Optional[List[str]]:
        body = self.md.method_body(m["rva"])
        if body is None or body[1] == 0:
            return None
        _, _, _, code = body
        return self._eval(code)

    def _eval(self, code) -> List[str]:
        md = self.md
        ins = list(metad.read_il(code))
        stack: List[Expr] = []
        lines: List[str] = []
        i = 0
        n = len(ins)
        while i < n:
            off, mnem, operand = ins[i]
            if mnem.startswith("ldc.i4"):
                v = 0
                if mnem == "ldc.i4.m1":
                    v = -1
                elif mnem.startswith("ldc.i4."):
                    try:
                        v = int(mnem.split(".")[-1])
                    except ValueError:
                        v = 0
                elif operand:
                    v = int(operand)
                stack.append(Expr(str(v), 100, "int"))
            elif mnem == "ldc.i8":
                stack.append(Expr(operand + "L", 100, "long"))
            elif mnem in ("ldc.r4", "ldc.r8"):
                stack.append(Expr(operand, 100, "double"))
            elif mnem == "ldstr":
                kind, s = self.member(int(operand, 16))
                stack.append(Expr(s, 100, "string"))
            elif mnem == "ldnull":
                stack.append(Expr("null", 100, "object"))
            elif mnem.startswith("ldarg"):
                idx = self._arg_index(mnem, operand)
                stack.append(Expr(self._arg_name(idx), 100, "object"))
            elif mnem.startswith("ldloc"):
                idx = self._loc_index(mnem, operand)
                stack.append(Expr("loc%d" % idx, 100, "object"))
            elif mnem in ("ldfld", "ldsfld", "ldflda", "ldsflda"):
                kind, name = self.member(int(operand, 16))
                if mnem in ("ldsfld", "ldsflda"):
                    stack.append(Expr(name, 100, "object"))
                else:
                    recv = stack.pop() if stack else Expr("this", 100)
                    stack.append(Expr(recv.paren(11) + "." + name, 11, "object"))
            elif mnem in ("stfld", "stsfld"):
                kind, name = self.member(int(operand, 16))
                val = stack.pop() if stack else Expr("0")
                if mnem == "stsfld":
                    lines.append("%s = %s;" % (name, val.src))
                else:
                    recv = stack.pop() if stack else Expr("this")
                    lines.append("%s.%s = %s;" % (recv.src, name, val.src))
            elif mnem in ("call", "callvirt", "newobj", "jmp"):
                kind, name = self.member(int(operand, 16))
                hasthis, argc = self._sig_info(int(operand, 16))
                args = [stack.pop() for _ in range(argc)][::-1] if argc else []
                arg_src = ", ".join(a.src for a in args)
                if name.startswith("get_") and argc == 0:
                    prop = name[4:]
                    if hasthis:
                        recv = stack.pop() if stack else Expr("this")
                        stack.append(Expr(recv.paren(11) + "." + prop, 11, "object"))
                    else:
                        stack.append(Expr(prop, 100, "object"))
                elif mnem == "newobj":
                    stack.append(Expr("new " + name + "(" + arg_src + ")", 100, name))
                elif hasthis:
                    recv = stack.pop() if stack else Expr("this")
                    sep = "" if name.startswith(".") else "."
                    if name in (".ctor", ".cctor"):
                        recv = Expr("base", 100)
                    stack.append(Expr(recv.paren(11) + sep + name + "(" + arg_src + ")",
                                      11, "object"))
                else:
                    stack.append(Expr(name + "(" + arg_src + ")", 100, "object"))
            elif mnem in ("castclass", "isinst", "box", "unbox", "unbox.any"):
                kind, name = self.member(int(operand, 16))
                e = stack.pop() if stack else Expr("null")
                if mnem in ("box", "unbox", "unbox.any"):
                    stack.append(Expr(e.src, e.prec, "object"))
                else:
                    stack.append(Expr("(" + name + ")" + e.paren(11), 11, name))
            elif mnem == "neg":
                e = stack.pop() if stack else Expr("0")
                stack.append(Expr("-" + e.paren(11), 11, e.ty))
            elif mnem == "not":
                e = stack.pop() if stack else Expr("0")
                stack.append(Expr("~" + e.paren(11), 11, e.ty))
            elif mnem.startswith("conv."):
                e = stack.pop() if stack else Expr("0")
                ty = {"conv.i1": "sbyte", "conv.i2": "short", "conv.i4": "int",
                      "conv.i8": "long", "conv.r4": "float", "conv.r8": "double",
                      "conv.u1": "byte", "conv.u2": "ushort", "conv.u4": "uint",
                      "conv.u8": "ulong"}.get(mnem, "object")
                stack.append(Expr("(" + ty + ")" + e.paren(11), 11, ty))
            elif mnem in BINOPS:
                op, p = BINOPS[mnem]
                b = stack.pop() if stack else Expr("0")
                a = stack.pop() if stack else Expr("0")
                stack.append(Expr(a.paren(PREC[p]) + " " + op + " " + b.paren(PREC[p] + 1),
                                  PREC[p], a.ty))
            elif mnem == "dup":
                if stack:
                    stack.append(stack[-1])
            elif mnem == "pop":
                if stack:
                    stack.pop()
            elif mnem == "ret":
                if stack:
                    lines.append("return " + stack.pop().src + ";")
                else:
                    lines.append("return;")
            elif mnem in ("br", "br.s"):
                pass  # 无条件跳转: 核心版忽略 (直线化)
            elif mnem in ("brfalse", "brtrue", "brfalse.s", "brtrue.s"):
                e = stack.pop() if stack else Expr("false")
                cond = ("!" + e.paren(11)) if mnem.startswith("brfalse") else e.src
                lines.append("if (%s) goto %s;" % (cond, operand))
            elif mnem == "switch":
                e = stack.pop() if stack else Expr("0")
                lines.append("switch (%s) { /* %s */ }" % (e.src, operand))
            elif mnem in ("leave", "leave.s", "endfinally", "endfilter"):
                pass
            else:
                pass  # 未覆盖: 保持栈平衡 (保守: 不弹)
            i += 1
        if not lines and stack:
            lines.append(stack.pop().src + ";")
        return lines or ["// (empty)"]

    # ---- helpers ----
    def _arg_index(self, mnem, operand):
        for k in (0, 1, 2, 3):
            if mnem == "ldarg.%d" % k:
                return k
        if operand:
            try:
                return int(operand)
            except ValueError:
                return 0
        return 0

    def _arg_name(self, idx: int) -> str:
        return "arg%d" % idx if idx else "this"

    def _loc_index(self, mnem, operand):
        if mnem.startswith("ldloc."):
            s = mnem.split(".")[-1]
            try:
                return int(s)
            except ValueError:
                return 0
        if operand:
            try:
                return int(operand)
            except ValueError:
                return 0
        return 0

    def _compressed(self, b, o: int):
        b0 = b[o]
        if b0 & 0x80 == 0:
            return b0, o + 1
        if b0 & 0xC0 == 0x80:
            return ((b0 & 0x3F) << 8) | b[o + 1], o + 2
        return ((b0 & 0x1F) << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3], o + 4

    def _sig_info(self, tok: int):
        """解析方法签名头: 返回 (hasthis, 参数个数)。"""
        t = tok >> 24
        ridx = tok & 0xFFFFFF
        blobidx = None
        if t == 0x06 and ridx <= len(self._mds):
            blobidx = self._mds[ridx - 1]["sig"]
        elif t == 0x0A:
            mrs = self.md.memberrefs()
            if ridx <= len(mrs):
                blobidx = mrs[ridx - 1]["sig"]
        if blobidx is None:
            return (False, 0)
        b = self.md.blob(blobidx)
        if len(b) < 2:
            return (False, 0)
        hasthis = bool(b[0] & 0x20)
        pc, _ = self._compressed(b, 1)
        return (hasthis, pc)


def decompile_all(md, methods) -> List[str]:
    """反编译全部有方法体的方法, 返回拼接的 C# 文本块。"""
    dec = Decompiler(md)
    chunks = []
    for m in methods:
        lines = dec.decompile_method(m)
        if lines is None:
            continue
        out = ["// " + m["name"]]
        out += ["    " + ln for ln in lines]
        chunks.append("\n".join(out))
    return "\n\n".join(chunks)


def decompile_method(md, m) -> Optional[List[str]]:
    return Decompiler(md).decompile_method(m)
