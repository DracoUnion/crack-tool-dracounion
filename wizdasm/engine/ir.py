"""snowman 反编译引擎 (Python 复刻, 对齐 nc/core 的 12 段管线).

模块布局 (随阶段逐步实现):
  ir.py       IR 数据模型: Term / Statement / BasicBlock / Function / CFG / Program
  asm.py      反汇编文本 -> Program (阶段 1)
  cfg.py      后继边 + 支配树 (阶段 2)
  cflow.py    自然循环 + 结构化区域 if/while/for/switch (阶段 3)
  dflow.py    到达定义 + 复制传播 (阶段 4)
  liveness.py 活跃变量 (阶段 5)
  vars.py     寄存器/内存临时量 -> 具名局部变量 (阶段 6)
  types.py    类型推断 (阶段 7)
  signature.py 调用约定 / 形参重建 (阶段 8)
  cgen.py     IR -> C 源码 (阶段 9)

设计对齐 snowman (SmartDec 系): 每个分析段都是"输入若干 map, 产出按
Function/Term 键控的 map"的纯变换, 由 engine/decompile 按 MasterAnalyzer 顺序驱动。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


# --------------------------------------------------------------------------- #
# Term (表达式)
# --------------------------------------------------------------------------- #
# kind:
#   const      立即数 (value)
#   var        寄存器/变量 (text = 规范名)
#   mem        内存 (base, disp, text)
#   unary      一元 (op, children=[x])
#   binary     二元 (op, children=[a, b])
#   call       调用 (text = 目标, children = 实参)
#   intrinsic  架构固有用语 (如 函数序言, text = 说明)
@dataclass
class Term:
    kind: str
    text: str = ""
    value: int = 0
    op: str = ""
    children: List["Term"] = field(default_factory=list)

    @classmethod
    def const(cls, v: int, text: Optional[str] = None) -> "Term":
        return cls("const", text if text is not None else str(v), value=v)

    @classmethod
    def reg(cls, name: str) -> "Term":
        return cls("var", name)

    @classmethod
    def mem(cls, base: str, disp: int, text: str) -> "Term":
        return cls("mem", text, value=disp, children=[cls.reg(base)] if base else [])

    @classmethod
    def bin(cls, op: str, a: "Term", b: "Term") -> "Term":
        return cls("binary", a.text + " " + op + " " + b.text, op=op, children=[a, b])

    @classmethod
    def call(cls, target: str, args: Optional[List["Term"]] = None) -> "Term":
        return cls("call", target, children=list(args or []))

    def __str__(self) -> str:
        if self.kind == "const":
            return self.text
        if self.kind == "var":
            return self.text
        if self.kind == "mem":
            base = self.children[0].text if self.children else ""
            return f"[{base} + {self.value}]" if (base and self.value) else \
                   (f"[{self.value}]" if base == "" and self.value else f"[{base}]")
        if self.kind == "binary":
            return f"({self.children[0]} {self.op} {self.children[1]})"
        if self.kind == "call":
            return f"{self.text}({', '.join(str(c) for c in self.children)})"
        return self.text


# --------------------------------------------------------------------------- #
# Statement (语句)
# --------------------------------------------------------------------------- #
# kind:
#   assign   target = <args[0]>   (或 target = 表达式)
#   call     args[0] 为目标 Term.call, target=被调
#   jump     target = Term.const/const-addr (无条件)
#   cond     条件跳 (op = 条件式, target = 目标)
#   ret      返回
#   noop     空操作 / 无法翻译 (保留 mnem/text)
STATEMENT_KINDS = ("assign", "call", "jump", "cond", "ret", "noop")


@dataclass
class Statement:
    kind: str
    target: Optional[Term] = None
    args: List[Term] = field(default_factory=list)
    addr: int = 0
    mnem: str = ""
    text: str = ""            # 原文 (供注释/未知指令)
    block: Optional["BasicBlock"] = None

    def __str__(self) -> str:
        if self.kind == "assign":
            return f"{self.target} = {self.args[0]}"
        if self.kind == "call":
            return f"{self.args[0]}"
        if self.kind == "jump":
            return f"goto {self.target}"
        if self.kind == "cond":
            return f"if ({self.op}) goto {self.target}" if hasattr(self, "op") else f"if (?) goto {self.target}"
        if self.kind == "ret":
            return "return"
        return f"// {self.mnem} {self.text}"


# --------------------------------------------------------------------------- #
# BasicBlock / Function / CFG / Program
# --------------------------------------------------------------------------- #
@dataclass
class BasicBlock:
    address: int                                  # 起始地址 (rva 或输入给出的绝对值)
    statements: List[Statement] = field(default_factory=list)
    successor: Optional[int] = None               # 后继块起始地址 (单一出口, 阶段 2 计算)
    branch_targets: List[int] = field(default_factory=list)  # 条件跳目标
    pred: List["BasicBlock"] = field(default_factory=list)
    succ: List["BasicBlock"] = field(default_factory=list)

    @property
    def is_terminator(self) -> bool:
        return bool(self.statements) and \
            self.statements[-1].kind in ("jump", "cond", "ret")


@dataclass
class Function:
    name: str
    entry: int
    blocks: List[BasicBlock] = field(default_factory=list)
    by_addr: Dict[int, BasicBlock] = field(default_factory=dict)

    def __post_init__(self):
        if not self.by_addr:
            self.by_addr = {b.address: b for b in self.blocks}

    def add_block(self, block: BasicBlock):
        self.blocks.append(block)
        self.by_addr[block.address] = block

    @property
    def entry_block(self) -> Optional[BasicBlock]:
        return self.by_addr.get(self.entry)


@dataclass
class Program:
    functions: List[Function] = field(default_factory=list)
    arch: str = "x64"
    bits: int = 64
    instruction_count: int = 0

    def add_function(self, fn: Function):
        self.functions.append(fn)
        return fn


@dataclass
class CFG:
    """控制流图 (阶段 2 计算后继/支配)。键为块地址。"""
    blocks: List[BasicBlock] = field(default_factory=list)
    entry: int = 0
    successors: Dict[int, List[int]] = field(default_factory=dict)
    predecessors: Dict[int, List[int]] = field(default_factory=dict)
    dominators: Dict[int, int] = field(default_factory=dict)      # 块 -> 立即支配块 (idom)
    dom_children: Dict[int, List[int]] = field(default_factory=dict)  # 支配树
    dom_sets: Dict[int, set] = field(default_factory=dict)         # 完整支配集合

    @classmethod
    def build(cls, fn: "Function") -> "CFG":
        from . import cfg as _cfg   # 延迟导入, 阶段 2
        return _cfg.build(fn)

