"""寄存器识别与规范化 (engine 内部共享)."""

from __future__ import annotations

import re

_A_B_C_D_E_F_G_64 = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi")


def all_reg_names(bits: int = 64) -> set:
    out = set()
    for base64 in _A_B_C_D_E_F_G_64:
        short = base64[1:]
        out.update({base64, "e" + short, short, short[0] + "l", short[0] + "h"})
    for n in range(8, 16):
        out.update({f"r{n}", f"r{n}d", f"r{n}w", f"r{n}b"})
    out.add("rip")
    return out


def canon_map(bits: int) -> dict:
    """寄存器名 -> 规范基址 (64 位 -> rXX, 32 位 -> eXX)。"""
    m: dict = {}

    def add(names, canon):
        for v in names:
            m.setdefault(v, canon)

    for base64 in _A_B_C_D_E_F_G_64:
        short = base64[1:]
        canon = base64 if bits == 64 else ("e" + short)
        add([base64, "e" + short, short, short[0] + "l", short[0] + "h"], canon)
    for n in range(8, 16):
        add([f"r{n}", f"r{n}d", f"r{n}w", f"r{n}b"], f"r{n}")
    m.setdefault("rip", "rip")
    return m


def is_register(tok: str, bits: int = 64) -> bool:
    return tok.strip().lower() in all_reg_names(bits)


def canon_register(tok: str, bits: int = 64) -> str:
    c = canon_map(bits)
    return c.get(tok.strip().lower(), tok.strip().lower())
