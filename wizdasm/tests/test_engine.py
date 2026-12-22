"""engine 阶段测试 (可 python 直接运行, 也可 pytest 收集)."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from wizdasm import engine  # noqa: E402
from wizdasm.engine import cfg as engine_cfg  # noqa: E402


_ASM_LOOP = """\
00401000:  31 c0      xor   eax, eax
00401002:  31 db      xor   ebx, ebx
00401004:  83 c3 01   add   ebx, 1
00401007:  83 fb 05   cmp   ebx, 5
0040100a:  7c f0      jl    00401004
0040100c:  03 c3      add   eax, ebx
0040100e:  c3         ret
"""


def test_stage1_program():
    p = engine.decompile_text_to_program(_ASM_LOOP, name="sum_loop")
    assert p.instruction_count == 7
    fn = p.functions[0]
    assert fn.entry == 0x401000
    # 块起点: 入口 + jl 目标 (0x401004)
    block_addrs = [b.address for b in fn.blocks]
    assert 0x401000 in block_addrs
    assert 0x401004 in block_addrs
    # 每个块都有语句
    for b in fn.blocks:
        assert b.statements
    print(engine.program_summary(p))
    assert True


def test_stage2_cfg_dominators():
    p = engine.decompile_text_to_program(_ASM_LOOP, name="sum_loop")
    fn = p.functions[0]
    g = engine_cfg.build(fn)
    B0, B1 = 0x401000, 0x401004
    # 出边: B0 fall-through -> B1; B1 条件跳回自身
    assert B1 in g.successors[B0]
    assert B1 in g.successors[B1]
    # 支配: B0 (入口) 支配 B1; idom(B1) == B0
    assert B0 in g.dom_sets[B1]
    assert g.dominators[B1] == B0
    # 自然循环: 只有 0x401004 的自后跳是一条后跳边 (0x40100c 结束于 ret, 无出边)
    loops = engine_cfg.natural_loops(g)
    headers = {h for h, _ in loops}
    assert B1 in headers
    assert 0x40100C not in headers
    print("stage2 loops:", [(hex(h), [hex(x) for x in b]) for h, b in loops])
    assert True


def _run_all():
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print(f"PASS {fn.__name__}")


if __name__ == "__main__":
    _run_all()
