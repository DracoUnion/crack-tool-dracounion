"""x86 指令查询 / 汇编<->机器码 (对齐 crack-tool-py AsmToMachineCode/AsmFun/Arm汇编转换器).

纯标准库 + 可选 capstone. 提供:
  - X86_TABLE: 常用 x86 指令 (助记符 -> 机器码字节/模板)
  - asm_query(mnemonic): 查询指令编码
  - bytes_to_asm(data, va): 用 capstone 反汇编机器码为助记符
  - asm_to_bytes(mnemonic): 极简助记符->字节 (子集, 演示用)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Tuple

# 常用 x86 指令: 助记符 -> (机器码前缀/模板, 说明, 操作数示例)
# 模板中 "xx" 表示需填入的操作数字节.
X86_TABLE = {
    "nop": (b"\x90", "No operation", "nop"),
    "int3": (b"\xCC", "Breakpoint", "int3"),
    "hlt": (b"\xF4", "Halt", "hlt"),
    "clc": (b"\xF8", "Clear carry flag", "clc"),
    "stc": (b"\xF9", "Set carry flag", "stc"),
    "cli": (b"\xFA", "Clear interrupt flag", "cli"),
    "sti": (b"\xFB", "Set interrupt flag", "sti"),
    "cld": (b"\xFC", "Clear direction flag", "cld"),
    "std": (b"\xFD", "Set direction flag", "std"),
    "push eax": (b"\x50", "Push register", "push eax"),
    "pop eax": (b"\x58", "Pop register", "pop eax"),
    "push ebp": (b"\x55", "Push ebp", "push ebp"),
    "pop ebp": (b"\x5D", "Pop ebp", "pop ebp"),
    "ret": (b"\xC3", "Near return", "ret"),
    "retn": (b"\xC2", "Near return with imm16", "retn 0"),
    "call rel32": (b"\xE8", "Near call relative", "call 0x12345678"),
    "jmp rel32": (b"\xE9", "Near jump relative", "jmp 0x12345678"),
    "je rel8": (b"\x74", "Jump if equal (8-bit)", "je +0"),
    "jne rel8": (b"\x75", "Jump if not equal (8-bit)", "jne +0"),
    "jmp rel8": (b"\xEB", "Short jump", "jmp +0"),
    "mov eax, imm32": (b"\xB8", "Move imm32 to eax", "mov eax, 0x12345678"),
    "add eax, imm32": (b"\x05", "Add imm32 to eax", "add eax, 0x12345678"),
    "sub eax, imm32": (b"\x2D", "Subtract imm32 from eax", "sub eax, 0x12345678"),
    "xor eax, eax": (b"\x33\xC0", "XOR eax with itself (eax=0)", "xor eax, eax"),
    "xor ecx, ecx": (b"\x33\xC9", "XOR ecx with itself", "xor ecx, ecx"),
    "pushfd": (b"\x9C", "Push EFLAGS", "pushfd"),
    "popfd": (b"\x9D", "Pop EFLAGS", "popfd"),
    "cpuid": (b"\x0F\xA2", "CPU identification", "cpuid"),
    "rdtsc": (b"\x0F\x31", "Read time-stamp counter", "rdtsc"),
    "leave": (b"\xC9", "High level procedure exit", "leave"),
}


def asm_query(mnemonic: str) -> Optional[Tuple[bytes, str, str]]:
    """查询指令编码. 返回 (bytes, 说明, 示例) 或 None."""
    key = mnemonic.strip().lower()
    if key in X86_TABLE:
        b, desc, example = X86_TABLE[key]
        return b, desc, example
    # 模糊匹配
    for k, v in X86_TABLE.items():
        if k.startswith(key):
            return v
    return None


def list_instructions() -> List[str]:
    return sorted(X86_TABLE.keys())


def asm_to_bytes(mnemonic: str) -> Tuple[bool, str, bytes]:
    """把助记符转为机器码 (子集). 返回 (ok, 说明, 字节)."""
    q = asm_query(mnemonic)
    if q is None:
        return False, f"instruction not in table: {mnemonic}", b""
    return True, q[1], q[0]


def bytes_to_asm(data: bytes, va: int = 0x1000,
                 count: int = 64, arch: str = "x86", bits: int = 32):
    """用 capstone 把机器码反汇编为助记符. 返回 (rows, error)."""
    try:
        from .disasm import Disassembler
    except Exception as e:
        return [], f"disasm module unavailable: {e}"
    dis = Disassembler(arch=arch, bits=bits)
    if not Disassembler.available():
        return [], "capstone not installed"
    insns = dis.disasm(data, va=va, count=count)
    rows = [(ins.address, ins.bytes, ins.mnemonic, ins.op_str) for ins in insns]
    return rows, None
