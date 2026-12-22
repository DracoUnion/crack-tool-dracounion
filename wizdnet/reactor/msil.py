"""
MSIL disassembly + assembly engine (the .NET Reactor MSIL reader/writer).

Walks a CIL instruction stream, resolves operand encodings from the
ECMA-335 opcode table (opcodes.py), and emits fully resolved instructions
(branch targets, literals, local/var indexes, metadata tokens). Also
provides the assembler counterpart used by the obfuscation transforms.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Sequence, Tuple, Union

from .opcodes import (
    FlowControl,
    OperandType,
    OpCode,
    get_opcode,
    operand_size,
    BY_NAME,
)


@dataclass
class Instruction:
    offset: int
    code: int
    op: Optional[OpCode]
    operand_bytes: bytes = b""
    operand_int: Optional[int] = None
    branch_offset: Optional[int] = None

    @property
    def name(self) -> str:
        if self.op is not None:
            return self.op.name
        return f"db {self.code:02x}"

    @property
    def is_branch(self) -> bool:
        return self.op is not None and self.op.flow in (FlowControl.Branch,
                                                        FlowControl.Cond_Branch)

    @property
    def is_call(self) -> bool:
        return self.op is not None and self.op.flow == FlowControl.Call

    def __str__(self) -> str:
        out = self.name
        if self.operand_int is not None:
            out += f" {self.operand_int:#x}" if self.operand_bytes else f" {self.operand_int}"
        if self.branch_offset is not None:
            out += f" -> 0x{self.branch_offset:x}"
        return out


@dataclass
class MethodBody:
    code_size: int
    local_var_signature: bytes
    max_stack: int
    instructions: List[Instruction] = field(default_factory=list)
    exception_handlers: List[dict] = field(default_factory=list)
    locals_raw: List[int] = field(default_factory=list)

    def instruction_at(self, offset: int) -> Optional[Instruction]:
        for ins in self.instructions:
            if ins.offset == offset:
                return ins
        return None

    def disassemble(self) -> str:
        lines = []
        for ins in self.instructions:
            target = ""
            if ins.branch_offset is not None:
                target = f"    ; -> 0x{ins.branch_offset:04x}"
            lines.append(f"    {ins.offset:04x}:  {ins.name:<24} "
                         f"{ins.operand_int if ins.operand_int is not None else ''}{target}")
        return "\n".join(lines)


class MsilParser:
    """Minimal-but-complete MSIL disassembly engine."""

    def __init__(self, code_bytes: bytes, max_stack: int = 8,
                 local_var_signature: bytes = b"", exception_handlers=None):
        self.code = code_bytes
        self.max_stack = max_stack
        self.local_var_signature = local_var_signature
        self.exception_handlers = exception_handlers or []
        self.instructions: List[Instruction] = []

    def parse_locals(self) -> List[int]:
        sig = self.local_var_signature
        if not sig:
            return [0]
        try:
            count, _ = struct.unpack_from(">H", sig, 1)
            return [0] * (count + 1)
        except struct.error:
            return [0]

    def _read_operand(self, pos: int, op: OpCode) -> int:
        ot = op.operand
        n = 0
        if ot in (OperandType.ShortInlineVar, OperandType.ShortInlineI,
                  OperandType.ShortInlineBrTarget, OperandType.ShortInlineI1):
            if pos >= len(self.code):
                return 1
            self.instructions[-1].operand_bytes = self.code[pos:pos + 1]
            if ot == OperandType.ShortInlineBrTarget:
                val = struct.unpack_from("<b", self.code, pos)[0]
                self.instructions[-1].operand_int = val
                self.instructions[-1].branch_offset = self.instructions[-1].offset + 2 + val
            else:
                self.instructions[-1].operand_int = self.code[pos]
            return 1
        if ot == OperandType.InlineVar:
            if pos + 2 > len(self.code):
                self.instructions[-1].operand_bytes = self.code[pos:]
                return len(self.code) - pos
            self.instructions[-1].operand_bytes = self.code[pos:pos + 2]
            val, = struct.unpack_from("<H", self.code, pos)
            self.instructions[-1].operand_int = val
            return 2
        if ot in (OperandType.InlineI, OperandType.ShortInlineR,
                  OperandType.InlineBrTarget, OperandType.InlineString,
                  OperandType.InlineSig, OperandType.InlineMethod,
                  OperandType.InlineField, OperandType.InlineType, OperandType.InlineTok):
            if pos + 4 > len(self.code):
                self.instructions[-1].operand_bytes = self.code[pos:]
                return len(self.code) - pos
            self.instructions[-1].operand_bytes = self.code[pos:pos + 4]
            val, = struct.unpack_from("<i", self.code, pos)
            self.instructions[-1].operand_int = val
            n = 4
            if ot == OperandType.InlineBrTarget:
                self.instructions[-1].branch_offset = self.instructions[-1].offset + 5 + val
            return n
        if ot in (OperandType.InlineI8, OperandType.InlineR):
            if pos + 8 > len(self.code):
                self.instructions[-1].operand_bytes = self.code[pos:]
                return len(self.code) - pos
            self.instructions[-1].operand_bytes = self.code[pos:pos + 8]
            val, = struct.unpack_from("<q", self.code, pos)
            self.instructions[-1].operand_int = val
            n = 8
            return n
        if ot == OperandType.InlineSwitch:
            if pos + 4 > len(self.code):
                self.instructions[-1].operand_bytes = self.code[pos:]
                return len(self.code) - pos
            cnt, = struct.unpack_from("<I", self.code, pos)
            n = 4 + cnt * 4
            self.instructions[-1].operand_bytes = self.code[pos:pos + n]
            base = self.instructions[-1].offset + 4 + 4 * cnt
            for i in range(cnt):
                if pos + 4 + i * 4 + 4 > len(self.code):
                    break
                off, = struct.unpack_from("<i", self.code, pos + 4 + i * 4)
                self.instructions[-1].branch_offset = base + off
            return n
        return 0

    def parse(self) -> "MsilParser":
        self.instructions = []
        self.locals_raw = self.parse_locals()
        pos = 0
        code = self.code
        n = len(code)
        while pos < n:
            start = pos
            first = code[pos]
            if first == 0xFE:
                if pos + 1 >= n:
                    break
                second = code[pos + 1]
                key = 0xFE00 | second
                op = get_opcode(key)
                if op is None:
                    break
                self.instructions.append(Instruction(offset=start, code=key, op=op))
                pos += 2
            else:
                op = get_opcode(first)
                if op is None:
                    break
                self.instructions.append(Instruction(offset=start, code=first, op=op))
                pos += 1
            consumed = self._read_operand(pos, op)
            pos += consumed
        return self


def disassemble(code_bytes: bytes, max_stack: int = 8,
                local_var_signature: bytes = b"") -> MethodBody:
    parser = MsilParser(code_bytes, max_stack, local_var_signature)
    parser.parse()
    return MethodBody(
        code_size=len(code_bytes),
        local_var_signature=local_var_signature,
        max_stack=max_stack,
        instructions=parser.instructions,
        locals_raw=parser.locals_raw,
    )


# ---------------------------------------------------------------------------
# Assembler (the .NET Reactor MSIL writer stage)
# ---------------------------------------------------------------------------
class MsilAssembler:
    """Assemble MSIL instructions into a byte stream."""

    def __init__(self):
        self._buf = bytearray()

    @staticmethod
    def _encode_operand(op: OpCode, value) -> bytes:
        ot = op.operand
        if ot == OperandType.InlineNone:
            return b""
        if ot in (OperandType.ShortInlineVar, OperandType.ShortInlineI,
                  OperandType.ShortInlineI1):
            return struct.pack("<b", value if isinstance(value, int) else 0)
        if ot == OperandType.InlineVar:
            return struct.pack("<H", value or 0)
        if ot == OperandType.InlineI:
            return struct.pack("<i", value or 0)
        if ot == OperandType.InlineI8:
            return struct.pack("<q", value or 0)
        if ot == OperandType.ShortInlineR:
            return struct.pack("<f", float(value or 0))
        if ot == OperandType.InlineR:
            return struct.pack("<d", float(value or 0))
        if ot == OperandType.InlineBrTarget:
            return struct.pack("<i", value or 0)
        if ot == OperandType.ShortInlineBrTarget:
            return struct.pack("<b", value or 0)
        if ot in (OperandType.InlineString, OperandType.InlineSig,
                  OperandType.InlineMethod, OperandType.InlineField,
                  OperandType.InlineType, OperandType.InlineTok):
            return struct.pack("<I", value or 0)
        return b""

    def emit(self, name: str, operand=None) -> "MsilAssembler":
        op = BY_NAME.get(name)
        if op is None:
            raise ValueError(f"unknown opcode mnemonic: {name!r}")
        if op.value > 0xFF:
            self._buf += bytes([0xFE, op.value & 0xFF])
        else:
            self._buf += bytes([op.value])
        self._buf += self._encode_operand(op, operand)
        return self

    def emit_instruction(self, ins: Instruction) -> "MsilAssembler":
        if ins.op is None:
            self._buf += bytes([ins.code & 0xFF])
            self._buf += ins.operand_bytes
            return self
        if ins.op.value > 0xFF:
            self._buf += bytes([0xFE, ins.op.value & 0xFF])
        else:
            self._buf += bytes([ins.op.value])
        self._buf += ins.operand_bytes
        return self

    def switch(self, targets: Sequence[int]) -> "MsilAssembler":
        self._buf += bytes([0x45])
        self._buf += struct.pack("<I", len(targets))
        for t in targets:
            self._buf += struct.pack("<i", t)
        return self

    def raw(self, data: bytes) -> "MsilAssembler":
        self._buf += data
        return self

    @property
    def bytes(self) -> bytes:
        return bytes(self._buf)

    def __len__(self) -> int:
        return len(self._buf)


def assemble(instructions: Iterable[Union[Tuple[str, object], str, Instruction]]) -> bytes:
    asm = MsilAssembler()
    for item in instructions:
        if isinstance(item, Instruction):
            asm.emit_instruction(item)
        elif isinstance(item, str):
            asm.emit(item)
        else:
            name, operand = item
            asm.emit(name, operand)
    return asm.bytes


def roundtrip(code_bytes: bytes) -> Tuple[bytes, List[Instruction]]:
    """Disassemble then re-assemble; verify reader/writer byte-exactness."""
    parser = MsilParser(code_bytes).parse()
    asm = MsilAssembler()
    for ins in parser.instructions:
        asm.emit_instruction(ins)
    return asm.bytes, parser.instructions
