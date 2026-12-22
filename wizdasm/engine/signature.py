"""阶段 8: 形参重建 (对齐 snowman ir/calling 的 SignatureAnalyzer, 简化版).

按调用约定从函数序言推断形参:
  - 32 位: 栈参数 [ebp + 8 + 4i] -> a0,a1,...; 寄存器参数 eax/edx/ecx/ebx
  - 64 位: 栈参数 [rsp + 0x20 + 8i] -> a0,a1,...; 寄存器参数 rcx/rdx/r8/r9
识别 "被读入的栈槽" 作为参数; 返回类型暂固定 void (可后续细化)。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterator, List, Tuple

from .ir import CFG, Function, Statement, Term

_STACK_REG = {"ebp": 32, "rsp": 64}
_STACK_PARAMS = {
    32: {"base": "ebp", "off0": 8, "step": 4},
    64: {"base": "rsp", "off0": 0x20, "step": 8},
}
_REG_PARAMS = {32: {"ecx", "edx"}, 64: {"rcx", "rdx", "r8", "r9"}}
_RET_REG = {32: "eax", 64: "rax"}


def _terms(s: Statement) -> Iterator[Term]:
    if s.target is not None:
        yield s.target
    for a in s.args:
        yield a


@dataclass
class Signature:
    params: List[Tuple[str, str]] = field(default_factory=list)   # (name, type)
    returns: str = "void"

    def c_decl(self, name: str) -> str:
        if not self.params:
            return f"void {name}(void)"
        ps = ", ".join(f"{ty} {nm}" for nm, ty in self.params)
        return f"{self.returns} {name}({ps})"


def analyze(fn: Function, cfg: CFG, bits: int = 64) -> Signature:
    cfg_info = _STACK_PARAMS.get(bits, _STACK_PARAMS[64])
    base, off0, step = cfg_info["base"], cfg_info["off0"], cfg_info["step"]
    found = {}
    reg_seen = set()
    for b in cfg.blocks:
        for s in b.statements:
            if s.kind in ("ret",):
                continue
            for t in _terms(s):
                if t.kind == "mem" and t.children and t.children[0].text == base:
                    off = t.value
                    if off >= off0 and (off - off0) % step == 0:
                        found[(off - off0) // step] = t
                elif t.kind == "var" and t.text in _REG_PARAMS.get(bits, set()):
                    reg_seen.add(t.text)

    params: List[Tuple[str, str]] = [(f"a{i}", "int") for i in sorted(found)]
    for r in sorted(reg_seen):
        if r in _REG_PARAMS.get(bits, set()) and r not in {p[0] for p in params}:
            params.append((r, "int"))
    return Signature(params=params, returns="void")
