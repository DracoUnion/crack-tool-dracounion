"""engine 阶段测试 (可 python 直接运行, 也可 pytest 收集)."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from wizdasm import engine  # noqa: E402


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


def _run_all():
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print(f"PASS {fn.__name__}")


if __name__ == "__main__":
    _run_all()
