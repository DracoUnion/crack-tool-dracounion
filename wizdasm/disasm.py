"""反汇编引擎封装 (对齐 crack-tool-py W32Dasm/CmpDisasm).

纯标准库 + 可选 capstone. 提供 ``Disassembler`` 类:
  - 架构: x86(32), x64, ARM(32), ARM64, Thumb
  - disasm(data, va, count) -> 指令列表 (地址/机器码/助记符/操作数)
  - available() 判断 capstone 是否可用
缺 capstone 时, 其余命令仍可用, 仅反汇编相关子命令不可用.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional

try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64, \
        CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, CS_ARCH_ARM64
    _HAS_CAP = True
except Exception:  # capstone 未安装
    _HAS_CAP = False
    Cs = None  # type: ignore


@dataclass
class Instruction:
    address: int
    size: int
    bytes: str
    mnemonic: str
    op_str: str

    def __str__(self):
        return (f"{self.address:08X}:  "
                f"{self.bytes:<24}  {self.mnemonic:<10} {self.op_str}")


class Disassembler:
    """capstone 封装. 实例化后可复用。"""

    def __init__(self, arch: str = "x86", bits: int = 32):
        self.arch = arch.lower()
        self.bits = bits
        self._cs: Optional[object] = None
        if not _HAS_CAP:
            return
        try:
            if self.arch in ("x86", "x64"):
                arch = CS_ARCH_X86
                mode = CS_MODE_64 if self.bits == 64 else CS_MODE_32
            elif self.arch == "arm":
                arch = CS_ARCH_ARM
                mode = CS_MODE_THUMB if self.bits == -1 else CS_MODE_ARM
                if self.bits == -1:
                    mode = CS_MODE_THUMB
            elif self.arch == "arm64":
                arch = CS_ARCH_ARM64
                mode = CS_MODE_ARM  # ARM64 只有一个模式
            else:
                arch = CS_ARCH_X86
                mode = CS_MODE_32
            self._cs = Cs(arch, mode)
            self._cs.detail = True
        except Exception:
            self._cs = None

    @classmethod
    def available(cls) -> bool:
        return _HAS_CAP

    def disasm(self, data: bytes, va: int = 0x1000,
               count: int = 64, max_bytes: Optional[int] = None) -> List[Instruction]:
        """从地址 va 反汇编最多 count 条指令。"""
        out: List[Instruction] = []
        if self._cs is None:
            return out
        if max_bytes is None:
            max_bytes = len(data)
        offset = 0
        cur_va = va
        tried = 0
        while tried < count and offset < max_bytes:
            tried += 1
            try:
                insns = list(self._cs.disasm(data[offset:offset + max_bytes], cur_va, 1))
            except Exception:
                break
            if not insns:
                # 无法解码当前字节, 跳过一个字节
                offset += 1
                cur_va += 1
                continue
            ins = insns[0]
            out.append(Instruction(
                address=ins.address,
                size=ins.size,
                bytes=ins.bytes.hex(" ").upper(),
                mnemonic=ins.mnemonic,
                op_str=ins.op_str,
            ))
            offset += ins.size
            cur_va = ins.address + ins.size
        return out

    def disasm_range(self, data: bytes, start_va: int, end_va: int) -> List[Instruction]:
        """反汇编 [start_va, end_va) 范围内的指令 (按字节流, 假设 start_va 对应 data[0])。"""
        out: List[Instruction] = []
        if self._cs is None:
            return out
        size = end_va - start_va
        if size <= 0:
            return out
        try:
            for ins in self._cs.disasm(data[:size], start_va):
                out.append(Instruction(
                    address=ins.address,
                    size=ins.size,
                    bytes=ins.bytes.hex(" ").upper(),
                    mnemonic=ins.mnemonic,
                    op_str=ins.op_str,
                ))
        except Exception:
            pass
        return out
