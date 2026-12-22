"""
Obfuscation transforms for the .NET Reactor port.

Identifier-renaming and string-protection transforms the Reactor's
"Rename identifiers" / "Encrypt strings" options apply. Each transform is a
pure function over an :class:`AssemblyModel` so it can be unit-tested
without touching a real PE file.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Set


@dataclass
class Identifier:
    name: str
    original: str
    kind: str  # "class" | "method" | "field" | "local" | "param" | "property" | "event"
    public: bool = False
    has_attribute: bool = False


@dataclass
class MethodBodyInfo:
    offset: int
    raw: bytes
    locals: List[str] = field(default_factory=list)
    params: List[str] = field(default_factory=list)


@dataclass
class AssemblyModel:
    assembly_name: str = ""
    classes: List[Identifier] = field(default_factory=list)
    methods: List[Identifier] = field(default_factory=list)
    fields: List[Identifier] = field(default_factory=list)
    locals: List[Identifier] = field(default_factory=list)
    params: List[Identifier] = field(default_factory=list)
    properties: List[Identifier] = field(default_factory=list)
    events: List[Identifier] = field(default_factory=list)
    method_bodies: Dict[int, MethodBodyInfo] = field(default_factory=dict)
    strings: List = field(default_factory=list)
    resources: List[bytes] = field(default_factory=list)
    debug_symbols: bool = True
    local_var_names: bool = True

    def all_renamable(self) -> List[Identifier]:
        out: List[Identifier] = []
        for coll in ("classes", "methods", "fields", "locals", "params",
                     "properties", "events"):
            for ident in getattr(self, coll):
                if not ident.public and not ident.has_attribute:
                    out.append(ident)
        return out


class RenameTransform:
    """.NET Reactor 风格标识符重命名 (确定性伪随机名, 可复现)。"""

    def __init__(self, project_seed: int = 0):
        self.seeded = hashlib.md5(str(project_seed).encode("utf-8")).digest()

    def apply(self, model: AssemblyModel) -> AssemblyModel:
        used: Set[str] = set(i.original for i in model.all_renamable())
        rng_state = list(self.seeded[:16])
        for ident in model.all_renamable():
            ident.name = self._gen(rng_state)
            used.add(ident.name)
        return model

    def _gen(self, rng_state: List[int]) -> str:
        rng_state[0] = (1103515245 * rng_state[0] + 12345) % (2 ** 32)
        rng_state[1] = (1103515245 * rng_state[1] + 2021) % (2 ** 32)
        h = struct.pack("<II", rng_state[0], rng_state[1])
        return "_h%#x" % int.from_bytes(h, "little")


class StringEncryptTransform:
    """把字符串字面量替换为 XOR 加密 blob + 内联解密序列 (隐藏常量)。"""

    XOR_KEY = 0x5A
    PREFIX = b"\x11\x22\x33"

    def encrypt(self, literal: str) -> bytes:
        data = literal.encode("utf-8")
        enc = bytes(b ^ self.XOR_KEY for b in data)
        return self.PREFIX + struct.pack("<I", len(enc)) + enc

    def decrypt(self, blob: bytes) -> str:
        if not blob.startswith(self.PREFIX):
            raise ValueError("not an encrypted string blob")
        payload = blob[len(self.PREFIX):]
        (length,) = struct.unpack_from("<I", payload, 0)
        data = payload[4:4 + length]
        return bytes(b ^ self.XOR_KEY for b in data).decode("utf-8")

    def apply(self, model: AssemblyModel) -> AssemblyModel:
        model.strings = [self.encrypt(s) for s in model.strings]
        return model


class ControlFlowObfuscator:
    """控制流平坦化 (占位结构变换; 真实 Reactor 用 MSIL 生成器)。"""

    def apply(self, body: MethodBodyInfo) -> MethodBodyInfo:
        body.locals.append("_cf")
        return body


class DeadCodeInjector:
    """插入不可达但语法有效的指令序列。"""

    def apply(self, model: AssemblyModel) -> AssemblyModel:
        for _off, body in model.method_bodies.items():
            body.raw = bytes([0x16, 0x39, 0x01]) + body.raw  # ldc.i4.0; brfalse; pop
        return model
