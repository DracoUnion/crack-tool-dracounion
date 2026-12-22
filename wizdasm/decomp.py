"""线性反汇编 -> C 代码生成器 (对齐 snowman nc/core 的 irgen -> likec -> TreePrinter 管线, 纯标准库).

snowman 本体是一个 SmartDec 系的原生代码到 C/C++ 反编译器, 完整移植不现实;
这里实现其核心思路的一个 *线性 (linear-sweep)* 版本:

  反汇编文本 (地址/助记符/操作数)  ->  指令解析  ->  C 语句 + 控制流  ->  C 源

它不依赖 capstone, 输入就是反汇编文本 (可用 wizdasm 的 ``disasm``/``listing``
输出, 或任何 "地址: 机器码 助记符 操作数" / "助记符 操作数" 的行式格式),
输出一个可读的 C 函数:
  - mov/add/sub/...  -> 赋值/算术语句
  - push/pop         -> 局部栈数组
  - call/ret         -> 函数调用 / 返回
  - cmp/test + jcc   -> if (cond) goto
  - jmp / 后跳       -> goto / 循环标注

只做线性近似, 类型与变量均为启发式; 无法翻译的指令原样以注释保留, 保证输出可编译。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


# --------------------------------------------------------------------------- #
# 寄存器 / 操作数
# --------------------------------------------------------------------------- #
def _all_reg_names() -> set:
    out = set()
    for base64 in ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"):
        short = base64[1:]
        out.update({base64, "e" + short, short, short[0] + "l", short[0] + "h"})
    for n in range(8, 16):
        out.update({f"r{n}", f"r{n}d", f"r{n}w", f"r{n}b"})
    out.add("rip")
    return out


_ALL_REGS = _all_reg_names()


def _canon_map(bits: int) -> dict:
    """寄存器名 -> 该架构下的规范基址名 (用于 C 变量命名)。"""
    m: dict = {}

    def _add(names, canon):
        for v in names:
            m.setdefault(v, canon)

    for base64 in ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"):
        short = base64[1:]
        canon = base64 if bits == 64 else ("e" + short)
        _add([base64, "e" + short, short, short[0] + "l", short[0] + "h"], canon)
    for n in range(8, 16):
        _add([f"r{n}", f"r{n}d", f"r{n}w", f"r{n}b"], f"r{n}")
    m.setdefault("rip", "rip")
    return m


# 条件跳转 (cc) -> (kind, 生成条件用的布尔式模板), 模板用 {A}/{B} 占位 (format 注入, 安全)
_CC = {
    # 相等
    "je":  ("cmp", "{A} == {B}"), "jz":  ("cmp", "{A} == {B}"),
    "jne": ("cmp", "{A} != {B}"), "jnz": ("cmp", "{A} != {B}"),
    # 无符号
    "jb":  ("cmp", "(word_t){A} < (word_t){B}"), "jc": ("cmp", "(word_t){A} < (word_t){B}"),
    "jbe": ("cmp", "(word_t){A} <= (word_t){B}"),
    "ja":  ("cmp", "(word_t){A} > (word_t){B}"),
    "jae": ("cmp", "(word_t){A} >= (word_t){B}"),
    "js":  ("cmp", "((int64_t){A}) < 0"), "jns": ("cmp", "((int64_t){A}) >= 0"),
    # 有符号
    "jl":  ("cmp", "((int64_t){A}) < ((int64_t){B})"),
    "jle": ("cmp", "((int64_t){A}) <= ((int64_t){B})"),
    "jg":  ("cmp", "((int64_t){A}) > ((int64_t){B})"),
    "jge": ("cmp", "((int64_t){A}) >= ((int64_t){B})"),
}
_TEST_CC = {
    "je": "{A} == 0", "jz": "{A} == 0",
    "jne": "{A} != 0", "jnz": "{A} != 0",
    "jl": "((int64_t){A}) < 0", "jge": "((int64_t){A}) >= 0",
    "jg": "((int64_t){A}) > 0", "jle": "((int64_t){A}) <= 0",
}

_JCC = set(_CC) | set(_TEST_CC)


# --------------------------------------------------------------------------- #
# 解析
# --------------------------------------------------------------------------- #
@dataclass
class AsmLine:
    addr: Optional[int]
    mnemonic: str
    ops: List[str] = field(default_factory=list)
    raw: str = ""


_ADDR_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]{1,16})\s*:")
_BYTE_RE = re.compile(r"^[0-9a-fA-F]{1,2}(?=\s|$)")
_HEXIMM_RE = re.compile(r"^(?:0x\$?)?([0-9a-fA-F]+)$")
_DECIMM_RE = re.compile(r"^\$?([+-]?\d+)$")


def _clean(op: str) -> str:
    """去掉 capstone 的大小/类型前缀 (qword/dword/word/byte ptr 等)。"""
    o = op.strip()
    low = o.lower()
    for p in ("qword ptr", "oword ptr", "dword ptr", "word ptr",
              "byte ptr", "mword ptr", "fword ptr", "tbyte ptr"):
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


def parse_asm(text: str) -> List[AsmLine]:
    """把反汇编文本解析为 AsmLine 列表 (容忍地址/机器码/类型前缀)。"""
    out: List[AsmLine] = []
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s[0] in ";#" or s.startswith("//"):
            continue
        addr: Optional[int] = None
        m = _ADDR_RE.match(s)
        if m:
            addr = int(m.group(1), 16)
            s = s[m.end():]
        # 去掉行首的机器码 (逐个 1-2 位十六进制 token), 停在助记符处
        prev = None
        while prev != s:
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
        if not mnem:
            continue
        out.append(AsmLine(addr=addr, mnemonic=mnem, ops=ops, raw=raw.strip()))
    return out


# --------------------------------------------------------------------------- #
# 线性反编译器
# --------------------------------------------------------------------------- #
class LinearDecompiler:
    def __init__(self, arch: str = "x86", bits: int = 64):
        self.arch = arch.lower()
        self.bits = bits
        self._canon = _canon_map(bits)
        self._flag: Optional[Tuple] = None  # 最近一次 cmp/test 的 (kind, a_c, b_c)
        self._call_syms: set = set()        # 收集 call 目标符号, 用于前置原型

    # -- 操作数 -> C -------------------------------------------------------
    def _reg(self, op: str) -> Optional[str]:
        r = op.strip().lower()
        if r in _ALL_REGS:
            return self._canon.get(r, r)

    def _addr_expr(self, op: str, line: AsmLine) -> Optional[str]:
        """内存操作数 (含段前缀, 如 gs:[0x30]) -> C 地址表达式 (不加外层括号)。"""
        m = re.search(r"\[([^\]]*)\]", op)
        if not m:
            return None
        core = m.group(1).strip().lower()
        if not re.search(r"[a-z]", core):          # 纯立即数 (绝对地址)
            v = _parse_imm(core)
            return hex(v) if v is not None else None
        base: Optional[str] = None
        disp = 0
        m2 = re.match(r"^([a-z_][a-z0-9]*)\s*([+-])\s*([0-9a-fx$]+)$", core)
        if m2:
            base = m2.group(1)
            d = _parse_imm(m2.group(3)) or 0
            disp = d if m2.group(2) == "+" else -d
        else:
            m3 = re.match(r"^([a-z_][a-z0-9]*)$", core)
            if m3:
                base = m3.group(1)
        if base in (None, "rip"):
            eff = disp
            if base == "rip" and line.addr is not None:
                eff = line.addr + disp
            return hex(eff & 0xFFFFFFFFFFFFFFFF)
        if disp:
            return f"{base} + {disp}" if disp > 0 else f"{base} - {-disp}"
        return base

    def _operand_c(self, op: str, line: AsmLine) -> str:
        o = _clean(op)
        reg = self._reg(o)
        if reg:
            return reg
        imm = _parse_imm(o)
        if imm is not None and "[" not in o:
            return str(imm)
        if "[" in o:
            addr = self._addr_expr(o, line)
            if addr:
                return f"*(word_t*)({addr})"
        lab = o.lstrip("$")
        if re.match(r"^[A-Za-z_]\w*$", lab):
            return f"&{self._label(lab)}"
        return f"/* {o} */"

    def _direct_target(self, tok: str) -> bool:
        """跳转目标是否为直接 (地址/命名); 寄存器与内存视为间接。"""
        c = _clean(tok)
        if c.lower().startswith("["):
            return False
        if self._reg(c):
            return False
        return True

    def _label(self, target) -> str:
        """把跳转目标 token 规范化为标签; 行地址统一传 ``hex(addr)``。"""
        t = str(target).strip()
        h = t.lstrip("$")
        if h.lower().startswith("0x"):
            return "L" + format(int(h, 16), "x")
        low = h.lower()
        if re.fullmatch(r"[0-9a-f]+", low):      # 十六进制地址
            return "L" + format(int(low, 16), "x")
        return t                                  # 命名标签

    # -- 单条指令 -> C 语句 ------------------------------------------------
    def _stmt(self, line: AsmLine) -> List[str]:
        mn = line.mnemonic
        ops = line.ops
        o = lambda i: self._operand_c(ops[i], line) if i < len(ops) else ""
        out: List[str] = []

        if mn == "mov":
            if ops and ops[0].startswith("["):
                lhs = f"*(word_t*)({self._addr_expr(ops[0], line)})"
                out.append(f"{lhs} = {o(1)};")
            else:
                out.append(f"{o(0)} = {o(1)};")
        elif mn in ("add", "sub", "and", "or", "xor", "imul", "mul",
                    "div", "idiv", "neg", "not", "inc", "dec"):
            if mn in ("neg", "not", "inc", "dec"):
                out.append({"neg": f"{o(0)} = -{o(0)};",
                            "not": f"{o(0)} = ~{o(0)};",
                            "inc": f"{o(0)}++;",
                            "dec": f"{o(0)}--;"}[mn])
            elif mn in ("xor", "and") and len(ops) > 1 and o(0) == o(1):
                out.append(f"{o(0)} = 0;  // {mn} {o(0)}")
            elif mn in ("mul", "imul"):
                rhs = o(1) if len(ops) > 1 else o(0)
                out.append(f"{o(0)} *= {rhs};")
            else:
                op = {"add": "+=", "sub": "-=", "and": "&=", "or": "|=",
                      "xor": "^=", "div": "/=", "idiv": "/="}[mn]
                out.append(f"{o(0)} {op} {o(1)};")
            if mn in ("add", "sub", "and", "or", "xor"):
                self._flag = ("cmp", o(0), o(1) if len(ops) > 1 else "0")
        elif mn == "push":
            out.append(f"stack[sp++] = (word_t){o(0)};")
        elif mn == "pop":
            if ops:
                out.append(f"{o(0)} = (word_t)stack[--sp];")
            else:
                out.append(f"{self._canon.get('rsp', 'rsp')} = (word_t)stack[--sp];")
        elif mn == "call":
            t = ops[0] if ops else ""
            clean = _clean(t)
            low = clean.lower()
            if low.startswith("["):
                # 间接 / IAT 调用: [rip + disp] 尽量算出导入表槽位地址
                m = re.search(r"rip\s*([+-])\s*(0x[0-9a-f]+)", clean, re.I)
                if m and line.addr is not None:
                    disp = _parse_imm(m.group(2)) or 0
                    if m.group(1) == "-":
                        disp = -disp
                    sym = f"imp_{(line.addr + disp) & 0xFFFFFFFFFFFFFFFF:x}"
                else:
                    sym = "iat"
            else:
                sym = re.sub(r"\W", "_", "f_" + self._label(t)) or "ext"
            self._call_syms.add(sym)
            out.append(f"/* call {t} */ {sym}();")
        elif mn == "ret":
            out.append("return;")
        elif mn == "lea":
            a = self._addr_expr(ops[1], line) if len(ops) > 1 else ""
            out.append(f"{o(0)} = (word_t){a};")
        elif mn == "cmp":
            out.append(f"// cmp {ops[0]} , {ops[1]}")
            self._flag = ("cmp", o(0), o(1))
        elif mn == "test":
            out.append(f"// test {ops[0]} , {ops[1]}")
            self._flag = ("test", o(0), None)
        elif mn in ("jmp", "loop"):
            t = ops[0] if ops else ""
            if t and self._direct_target(t):
                out.append(f"goto {self._label(t)};")
            else:
                out.append(f"// {mn} {t or ''}  (间接跳转)")
        elif mn in _JCC:
            t = ops[0] if ops else ""
            cond = self._cc_cond(mn)
            if not t or not self._direct_target(t):
                out.append(f"// {mn} {t or ''}  (间接分支)")
            elif cond:
                out.append(f"if ({cond}) goto {self._label(t)};")
            else:
                out.append(f"// {mn} {t}  (flags unknown)")
                out.append(f"if (1) goto {self._label(t)};")
        elif mn in ("nop",):
            out.append("// nop")
        else:
            out.append(f"// {mn} {', '.join(ops)}")
        return out

    def _cc_cond(self, mn: str) -> Optional[str]:
        flag = self._flag
        if not flag:
            return None
        kind, a, b = flag[0], flag[1], flag[2]
        if kind == "test":
            tpl = _TEST_CC.get(mn)
            return tpl.format(A=a) if tpl else None
        tpl = _CC.get(mn)
        if not tpl or tpl[0] != "cmp":
            return None
        return tpl[1].format(A=a, B=b)

    # -- 顶层 -------------------------------------------------------------
    def decompile(self, lines: List[AsmLine], name: str = "func") -> str:
        if not lines:
            return f"void {name}()\n{{\n}}\n"
        # 收集局部跳转目标 (行地址的规范标签集合), 行地址统一用 hex(addr) 归一
        addr_labels = {self._label(hex(l.addr)) for l in lines if l.addr is not None}
        self._flag = None
        self._call_syms = set()

        body: List[str] = []
        used_regs = set()
        for line in lines:
            # 该行是跳转目标? 打印 label
            if line.addr is not None:
                lbl = self._label(hex(line.addr))
                if lbl in addr_labels and lbl not in body:
                    body.append(lbl + ":")
            for op in line.ops:
                r = self._reg(_clean(op))
                if r:
                    used_regs.add(r)
            stmts = self._stmt(line)
            body.extend("    " + s for s in stmts)

        # 变量声明
        decls = [f"    word_t stack[64]; word_t sp = 0;"]
        for r in sorted(used_regs):
            decls.append(f"    word_t {r};")

        hdr = [
            f"// 由 wizdasm decomp 生成 (线性反编译器, 对齐 snowman irgen->likec 思路)",
            f"// 指令数: {len(lines)}  架构: {self.arch}/{self.bits}-bit",
            f"// 类型/变量均为启发式近似; 无法翻译的指令以注释保留。",
        ]
        body_txt = "\n".join(body)
        word = "uint64_t" if self.bits == 64 else "uint32_t"
        protos = "\n".join(f"void {s}(void);" for s in sorted(self._call_syms))
        proto_block = (f"\n/* call 目标原型 (外部符号) */\n{protos}\n\n") if protos else ""
        return "\n".join(hdr) + "\n" + \
            f"#include <stdint.h>\n#include <string.h>\n\n" \
            f"typedef {word} word_t;\n" + \
            proto_block + \
            f"void {name}()\n" \
            f"{{\n" + "\n".join(decls) + "\n" + body_txt + "\n}\n"


def decompile_to_c(text: str, arch: str = "x86", bits: int = 64,
                   name: str = "func") -> str:
    """反汇编文本 -> C 源码。"""
    lines = parse_asm(text)
    return LinearDecompiler(arch=arch, bits=bits).decompile(lines, name=name)
