"""
MSIL (CIL) opcode definitions — ECMA-335 完整操作码表 (单字节 + 0xFE 双字节).

每个条目是 OpCode:
    name    助记符 ("ldstr", "call", "ldc.i4.5", ...)
    value   (prefix << 8) | code — 单字节 prefix 为 0
    operand OperandType 描述操作数编码
    flow    FlowControl
    kind    OpCodeType (primitive / macro / internal)
    size    指令总字节长度
"""

from __future__ import annotations

from enum import IntEnum
from typing import Dict, Optional


class OperandType(IntEnum):
    InlineNone = 0x00
    ShortInlineVar = 0x01
    InlineVar = 0x02
    ShortInlineI = 0x03
    InlineI = 0x04
    InlineI8 = 0x05
    ShortInlineR = 0x06
    InlineR = 0x07
    ShortInlineBrTarget = 0x08
    InlineBrTarget = 0x09
    InlineSwitch = 0x0A
    InlineString = 0x0B
    InlineSig = 0x0C
    InlineMethod = 0x0D
    InlineField = 0x0E
    InlineType = 0x0F
    InlineTok = 0x10
    InlineStringTok = 0x11
    InlineMethodTok = 0x12
    InlineFieldTok = 0x13
    InlineTypeTok = 0x14
    ShortInlineI1 = 0x15


class FlowControl(IntEnum):
    Branch = 0
    Break = 1
    Call = 2
    Cond_Branch = 3
    Meta = 4
    Next = 5
    Phi = 6
    Return = 7
    Throw = 8


class OpCodeType(IntEnum):
    Primitive = 0
    Macro = 1
    Internal = 2


class StackBehaviour(IntEnum):
    Pop0 = 0
    Pop1 = 1
    Push0 = 18
    Push1 = 19


class OpCode:
    __slots__ = ("name", "value", "operand", "flow", "kind", "size")

    def __init__(self, name, value, operand=OperandType.InlineNone,
                 flow=FlowControl.Next, kind=OpCodeType.Primitive, size=None):
        self.name = name
        self.value = value
        self.operand = operand
        self.flow = flow
        self.kind = kind
        self.size = size if size is not None else (2 if value > 0xFF else 1)

    def __repr__(self):
        return f"<OpCode {self.name} 0x{self.value:04X}>"

    @property
    def single_byte(self) -> bool:
        return self.value <= 0xFF


_OPERAND_SIZES = {
    OperandType.InlineNone: 0,
    OperandType.ShortInlineVar: 1,
    OperandType.InlineVar: 2,
    OperandType.ShortInlineI: 1,
    OperandType.InlineI: 4,
    OperandType.InlineI8: 8,
    OperandType.ShortInlineR: 4,
    OperandType.InlineR: 8,
    OperandType.ShortInlineBrTarget: 1,
    OperandType.InlineBrTarget: 4,
    OperandType.InlineSwitch: -1,
    OperandType.InlineString: 4,
    OperandType.InlineSig: 4,
    OperandType.InlineMethod: 4,
    OperandType.InlineField: 4,
    OperandType.InlineType: 4,
    OperandType.InlineTok: 4,
    OperandType.InlineStringTok: 4,
    OperandType.InlineMethodTok: 4,
    OperandType.InlineFieldTok: 4,
    OperandType.InlineTypeTok: 4,
    OperandType.ShortInlineI1: 1,
}


def operand_size(operand: OperandType) -> int:
    return _OPERAND_SIZES[operand]


_OPCODES: Dict[int, OpCode] = {}


def _add(name, value, operand=OperandType.InlineNone,
         flow=FlowControl.Next, kind=OpCodeType.Primitive):
    op = OpCode(name, value, operand, flow, kind)
    _OPCODES[value] = op


# --- single-byte 0x00..0xEF ---
_add("nop", 0x00)
_add("break", 0x01, flow=FlowControl.Break)
_add("ldarg.0", 0x02); _add("ldarg.1", 0x03); _add("ldarg.2", 0x04); _add("ldarg.3", 0x05)
_add("ldloc.0", 0x06); _add("ldloc.1", 0x07); _add("ldloc.2", 0x08); _add("ldloc.3", 0x09)
_add("stloc.0", 0x0A); _add("stloc.1", 0x0B); _add("stloc.2", 0x0C); _add("stloc.3", 0x0D)
_add("ldarg.s", 0x0E, OperandType.ShortInlineVar)
_add("ldarga.s", 0x0F, OperandType.ShortInlineVar)
_add("starg.s", 0x10, OperandType.ShortInlineVar)
_add("ldloc.s", 0x11, OperandType.ShortInlineVar)
_add("ldloca.s", 0x12, OperandType.ShortInlineVar)
_add("stloc.s", 0x13, OperandType.ShortInlineVar)
_add("ldnull", 0x14)
_add("ldc.i4.m1", 0x15)
_add("ldc.i4.0", 0x16); _add("ldc.i4.1", 0x17); _add("ldc.i4.2", 0x18); _add("ldc.i4.3", 0x19)
_add("ldc.i4.4", 0x1A); _add("ldc.i4.5", 0x1B); _add("ldc.i4.6", 0x1C)
_add("ldc.i4.7", 0x1D); _add("ldc.i4.8", 0x1E)
_add("ldc.i4.s", 0x1F, OperandType.ShortInlineI)
_add("ldc.i4", 0x20, OperandType.InlineI)
_add("ldc.i8", 0x21, OperandType.InlineI8)
_add("ldc.r4", 0x22, OperandType.ShortInlineR)
_add("ldc.r8", 0x23, OperandType.InlineR)
_add("dup", 0x25)
_add("pop", 0x26)
_add("jmp", 0x27, OperandType.InlineMethod, FlowControl.Call)
_add("call", 0x28, OperandType.InlineMethod, FlowControl.Call)
_add("calli", 0x29, OperandType.InlineSig, FlowControl.Call)
_add("ret", 0x2A, flow=FlowControl.Return)
_add("br.s", 0x2B, OperandType.ShortInlineBrTarget, FlowControl.Branch)
_add("brfalse.s", 0x2C, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("brtrue.s", 0x2D, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("beq.s", 0x2E, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("bge.s", 0x2F, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("bgt.s", 0x30, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("ble.s", 0x31, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("blt.s", 0x32, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("bne.un.s", 0x33, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("bge.un.s", 0x34, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("bgt.un.s", 0x35, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("ble.un.s", 0x36, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("blt.un.s", 0x37, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("br", 0x38, OperandType.InlineBrTarget, FlowControl.Branch)
_add("brfalse", 0x39, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("brtrue", 0x3A, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("beq", 0x3B, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("bge", 0x3C, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("bgt", 0x3D, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("ble", 0x3E, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("blt", 0x3F, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("bne.un", 0x40, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("bge.un", 0x41, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("bgt.un", 0x42, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("ble.un", 0x43, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("blt.un", 0x44, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("switch", 0x45, OperandType.InlineSwitch, FlowControl.Cond_Branch)
for _n, _v in (("ldind.i1", 0x46), ("ldind.u1", 0x47), ("ldind.i2", 0x48), ("ldind.u2", 0x49),
               ("ldind.i4", 0x4A), ("ldind.u4", 0x4B), ("ldind.i8", 0x4C), ("ldind.i", 0x4D),
               ("ldind.r4", 0x4E), ("ldind.r8", 0x4F), ("ldind.ref", 0x50)):
    _add(_n, _v)
for _n, _v in (("stind.ref", 0x51), ("stind.i1", 0x52), ("stind.i2", 0x53), ("stind.i4", 0x54),
               ("stind.i8", 0x55), ("stind.r4", 0x56), ("stind.r8", 0x57)):
    _add(_n, _v)
for _n, _v in (("add", 0x58), ("sub", 0x59), ("mul", 0x5A), ("div", 0x5B), ("div.un", 0x5C),
               ("rem", 0x5D), ("rem.un", 0x5E), ("and", 0x5F), ("or", 0x60), ("xor", 0x61),
               ("shl", 0x62), ("shr", 0x63), ("shr.un", 0x64), ("neg", 0x65), ("not", 0x66),
               ("conv.i1", 0x67), ("conv.i2", 0x68), ("conv.i4", 0x69), ("conv.i8", 0x6A),
               ("conv.r4", 0x6B), ("conv.r8", 0x6C), ("conv.u4", 0x6D), ("conv.u8", 0x6E)):
    _add(_n, _v)
_add("callvirt", 0x6F, OperandType.InlineMethod, FlowControl.Call)
_add("cpobj", 0x70, OperandType.InlineType)
_add("ldobj", 0x71, OperandType.InlineType)
_add("ldstr", 0x72, OperandType.InlineString)
_add("newobj", 0x73, OperandType.InlineMethod, FlowControl.Call)
_add("castclass", 0x74, OperandType.InlineType)
_add("isinst", 0x75, OperandType.InlineType)
_add("conv.r.un", 0x76)
_add("unbox", 0x79, OperandType.InlineType)
_add("throw", 0x7A, flow=FlowControl.Throw)
_add("ldfld", 0x7B, OperandType.InlineField)
_add("ldflda", 0x7C, OperandType.InlineField)
_add("stfld", 0x7D, OperandType.InlineField)
_add("ldsfld", 0x7E, OperandType.InlineField)
_add("ldsflda", 0x7F, OperandType.InlineField)
_add("stsfld", 0x80, OperandType.InlineField)
_add("stobj", 0x81, OperandType.InlineType)
for _n, _v in (("conv.ovf.i1.un", 0x82), ("conv.ovf.i2.un", 0x83), ("conv.ovf.i4.un", 0x84),
               ("conv.ovf.i8.un", 0x85), ("conv.ovf.u1.un", 0x86), ("conv.ovf.u2.un", 0x87),
               ("conv.ovf.u4.un", 0x88), ("conv.ovf.u8.un", 0x89), ("conv.ovf.i.un", 0x8A),
               ("conv.ovf.u.un", 0x8B)):
    _add(_n, _v)
_add("box", 0x8C, OperandType.InlineType)
_add("newarr", 0x8D, OperandType.InlineType)
_add("ldlen", 0x8E)
_add("ldelema", 0x8F, OperandType.InlineType)
for _n, _v in (("ldelem.i1", 0x90), ("ldelem.u1", 0x91), ("ldelem.i2", 0x92), ("ldelem.u2", 0x93),
               ("ldelem.i4", 0x94), ("ldelem.u4", 0x95), ("ldelem.i8", 0x96), ("ldelem.i", 0x97),
               ("ldelem.r4", 0x98), ("ldelem.r8", 0x99), ("ldelem.ref", 0x9A),
               ("stelem.i", 0x9B), ("stelem.i1", 0x9C), ("stelem.i2", 0x9D), ("stelem.i4", 0x9E),
               ("stelem.i8", 0x9F), ("stelem.r4", 0xA0), ("stelem.r8", 0xA1), ("stelem.ref", 0xA2)):
    _add(_n, _v)
_add("ldelem", 0xA3, OperandType.InlineType)
_add("stelem", 0xA4, OperandType.InlineType)
_add("unbox.any", 0xA5, OperandType.InlineType)
for _n, _v in (("conv.ovf.i1", 0xB3), ("conv.ovf.u1", 0xB4), ("conv.ovf.i2", 0xB5),
               ("conv.ovf.u2", 0xB6), ("conv.ovf.i4", 0xB7), ("conv.ovf.u4", 0xB8),
               ("conv.ovf.i8", 0xB9), ("conv.ovf.u8", 0xBA)):
    _add(_n, _v)
_add("refanyval", 0xC2, OperandType.InlineType)
_add("ckfinite", 0xC3)
_add("mkrefany", 0xC6, OperandType.InlineType)
_add("ldtoken", 0xD0, OperandType.InlineTok)
_add("conv.u2", 0xD1)
_add("conv.u1", 0xD2)
_add("conv.i", 0xD3)
_add("conv.ovf.i", 0xD4)
_add("conv.ovf.u", 0xD5)
for _n, _v in (("add.ovf", 0xD6), ("add.ovf.un", 0xD7), ("mul.ovf", 0xD8), ("mul.ovf.un", 0xD9),
               ("sub.ovf", 0xDA), ("sub.ovf.un", 0xDB)):
    _add(_n, _v)
_add("endfinally", 0xDC)
_add("leave", 0xDD, OperandType.InlineBrTarget, FlowControl.Branch)
_add("leave.s", 0xDE, OperandType.ShortInlineBrTarget, FlowControl.Branch)
_add("stind.i", 0xDF)
_add("conv.u", 0xE0)

# --- two-byte (prefix 0xFE) ---
P = 0xFE
_add("arglist", (P << 8) | 0x00)
_add("ceq", (P << 8) | 0x01); _add("cgt", (P << 8) | 0x02); _add("cgt.un", (P << 8) | 0x03)
_add("clt", (P << 8) | 0x04); _add("clt.un", (P << 8) | 0x05)
_add("ldftn", (P << 8) | 0x06, OperandType.InlineMethod)
_add("ldvirtftn", (P << 8) | 0x07, OperandType.InlineMethod)
_add("ldarg", (P << 8) | 0x09, OperandType.InlineVar)
_add("ldarga", (P << 8) | 0x0A, OperandType.InlineVar)
_add("starg", (P << 8) | 0x0B, OperandType.InlineVar)
_add("ldloc", (P << 8) | 0x0C, OperandType.InlineVar)
_add("ldloca", (P << 8) | 0x0D, OperandType.InlineVar)
_add("stloc", (P << 8) | 0x0E, OperandType.InlineVar)
_add("localloc", (P << 8) | 0x0F)
_add("endfilter", (P << 8) | 0x11, flow=FlowControl.Return)
_add("unaligned.", (P << 8) | 0x12, OperandType.ShortInlineI)
_add("volatile.", (P << 8) | 0x13)
_add("tail.", (P << 8) | 0x14)
_add("initobj", (P << 8) | 0x15, OperandType.InlineType)
_add("constrained.", (P << 8) | 0x16, OperandType.InlineType)
_add("cpblk", (P << 8) | 0x17)
_add("initblk", (P << 8) | 0x18)
_add("no.", (P << 8) | 0x19)
_add("rethrow", (P << 8) | 0x1A, flow=FlowControl.Throw)
_add("sizeof", (P << 8) | 0x1C, OperandType.InlineType)
_add("refanytype", (P << 8) | 0x1D)
_add("readonly.", (P << 8) | 0x1E)


def get_opcode(code: int) -> Optional[OpCode]:
    return _OPCODES.get(code)


def all_opcodes():
    return dict(_OPCODES)


BY_NAME: Dict[str, OpCode] = {op.name: op for op in _OPCODES.values()}


def opcode_length(prefix: int, code: int) -> int:
    """给定 opcode 字节, 返回指令总长度 (switch 为可变, 返回基础长度)。"""
    if prefix == 0xFE:
        key = (0xFE << 8) | code
    else:
        key = code
    op = _OPCODES.get(key)
    if op is None:
        return 0
    base = 2 if prefix == 0xFE else 1
    osz = operand_size(op.operand)
    if osz < 0:
        return base
    return base + osz
