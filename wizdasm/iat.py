"""IAT / 导入表重建 (对齐 crack-tool-py Scylla/ImportREConstructor/ImportsFixer/IATRebulid/CHimpREC).

静态等效: 查看/列出导入表与 IAT 槽位, ``rebuild-imports`` 把 IAT 每项置 0
并保存为新文件 (模拟去绑定/重建框架). 真正的函数地址填充需程序运行期
内存状态, 此处仅作结构性重建.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional

from .pe import PEImage, ImportEntry


def list_imports(path: str) -> List[ImportEntry]:
    pe = PEImage(path)
    if not pe.valid:
        raise ValueError(pe.error or "invalid PE")
    return pe.parse_imports()


def list_iat_slots(path: str):
    """返回每个 IAT 槽: (module, name/ordinal, rva, va, current_value)."""
    pe = PEImage(path)
    if not pe.valid:
        raise ValueError(pe.error or "invalid PE")
    imports = pe.parse_imports()
    slots = []
    for imp in imports:
        iat_off = pe.rva_to_off(imp.iat_rva)
        if iat_off is None:
            continue
        buf = pe._buf
        size = 8 if pe._is_pe32plus else 4
        val = int.from_bytes(buf[iat_off:iat_off + size], "little")
        va = pe.base + imp.iat_rva
        label = imp.name if imp.name else f"ordinal:{imp.ordinal}"
        slots.append((imp.module, label, imp.iat_rva, va, val, size))
    return slots


def rebuild_imports(path: str, out: str) -> str:
    """把 IAT 每项置 0 (去绑定), 保存为 out. 返回消息."""
    pe = PEImage(path)
    if not pe.valid:
        raise ValueError(pe.error or "invalid PE")
    buf = bytearray(pe._buf)
    touched = 0
    for imp in pe.parse_imports():
        iat_off = pe.rva_to_off(imp.iat_rva)
        if iat_off is None:
            continue
        size = 8 if pe._is_pe32plus else 4
        buf[iat_off:iat_off + size] = b"\x00" * size
        touched += 1
    with open(out, "wb") as f:
        f.write(buf)
    return f"zeroed {touched} IAT slot(s) -> {out}"
