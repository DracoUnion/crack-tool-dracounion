"""engine 阶段测试 (可 python 直接运行, 也可 pytest 收集)."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from wizdasm import engine  # noqa: E402
from wizdasm.engine import cfg as engine_cfg  # noqa: E402
from wizdasm.engine import cflow as engine_cflow  # noqa: E402
from wizdasm.engine import dflow as engine_dflow  # noqa: E402
from wizdasm.engine import liveness as engine_liveness  # noqa: E402
from wizdasm.engine import vars as engine_vars  # noqa: E402
from wizdasm.engine import types as engine_types  # noqa: E402
from wizdasm.engine import signature as engine_sig  # noqa: E402
from wizdasm.engine import decompile as engine_decompile  # noqa: E402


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


def test_stage1_function_split():
    # 中段 ret 且其后不被跳转目标指向 -> 切分为两个函数 (而非一个巨型函数)
    asm = "00401000: b8 01 00 00 00 mov eax, 1\n00401003: c3 ret\n00401004: bb 02 00 00 00 mov ebx, 2\n00401007: c3 ret\n"
    p = engine.decompile_text_to_program(asm, name="f")
    assert len(p.functions) == 2, [len(f.blocks) for f in p.functions]
    print("stage1 split: %d funcs, blocks=%s" % (len(p.functions), [len(f.blocks) for f in p.functions]))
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


_ASM_IFELSE = """\
00401000:  8b 45 08  mov eax, [ebp+8]
00401003:  83 f8 00  cmp eax, 0
00401006:  74 05     je 0040100b
00401008:  b0 01     mov al, 1
0040100a:  eb 01     jmp 0040100e
0040100b:  b0 00     mov al, 0
0040100e:  c3        ret
"""


def test_stage3_structure():
    # 循环 -> while 区域
    p = engine.decompile_text_to_program(_ASM_LOOP, name="f")
    fn = p.functions[0]
    g = engine_cfg.build(fn)
    top = engine_cflow.build_structure(fn, g)
    kinds = [c.kind for c in top.children]
    assert "while" in kinds
    w = next(c for c in top.children if c.kind == "while")
    assert w.loop_header == 0x401004 and w.body is not None

    # if/else -> if 区域 (then/else 非空, 且序列在汇合点继续)
    p2 = engine.decompile_text_to_program(_ASM_IFELSE, name="f")
    fn2 = p2.functions[0]
    g2 = engine_cfg.build(fn2)
    top2 = engine_cflow.build_structure(fn2, g2)
    ifs = [c for c in top2.children if c.kind == "if"]
    assert ifs, "should find an if region"
    assert ifs[0].then is not None and ifs[0].else_ is not None
    print("stage3 ok:", top, "/", top2)
    assert True


def test_stage4_dataflow():
    # 常量/复制传播: mov eax,5; add eax,1  =>  块出口 rax(=eax 规范化) == const 6
    asm = "00401000: b8 05 00 00 00 mov eax, 5\n00401001: 83 c0 01 add eax, 1\n00401004: c3 ret\n"
    p = engine.decompile_text_to_program(asm, name="f")
    fn = p.functions[0]
    g = engine_cfg.build(fn)
    df = engine_dflow.analyze(fn, g)
    out = df.block_out[0x401000]
    assert out["rax"].kind == "const" and out["rax"].value == 6, out
    print("stage4 rax out:", out.get("rax"))
    assert True


def test_stage5_liveness():
    p = engine.decompile_text_to_program(_ASM_LOOP, name="f")
    fn = p.functions[0]
    g = engine_cfg.build(fn)
    lv = engine_liveness.analyze(fn, g)
    # 循环计数寄存器 rbx (=ebx 的 64 位规范名) 被读, 且跨回跳边界活跃
    assert "rbx" in lv.used, lv.used
    assert "rbx" in lv.live_out[0x401004], lv.live_out
    print("stage5 used:", sorted(lv.used))
    assert True


def test_stage6_variables():
    asm = "00401000: 8b 45 08 mov eax, [ebp+8]\n00401003: 83 f8 00 cmp eax, 0\n00401006: c3 ret\n"
    p = engine.decompile_text_to_program(asm, name="f")
    fn = p.functions[0]
    g = engine_cfg.build(fn)
    lv = engine_liveness.analyze(fn, g)
    vs = engine_vars.analyze(fn, g, lv.used)
    # 寄存器局部变量 + 栈内存槽 -> local_0
    assert "rax" in vs.reg_name.values()
    assert any(v.startswith("local_") for v in vs.mem_name.values()), vs.mem_name
    print("stage6 locals:", vs.locals, "mem:", vs.mem_name)
    assert True


def test_stage7_types():
    asm = "00401000: 48 8d 1d 00 00 00 00 lea rbx, [rip]\n00401007: b8 05 00 00 00 mov eax, 5\n0040100c: c3 ret\n"
    p = engine.decompile_text_to_program(asm, name="f")
    fn = p.functions[0]
    g = engine_cfg.build(fn)
    ty = engine_types.analyze(fn, g, bits=64)
    assert ty.var_type.get("rbx") == "void *", ty.var_type
    assert ty.type_of("rax", "long long") in ("long long", "long")
    print("stage7 types:", ty.var_type)
    assert True


def test_stage8_signature():
    # 32 位: [ebp+8] 是第一个栈参数
    asm = "00401000: 8b 45 08 mov eax, [ebp+8]\n00401003: c3 ret\n"
    p = engine.decompile_text_to_program(asm, name="f", bits=32)
    fn = p.functions[0]
    g = engine_cfg.build(fn)
    sig = engine_sig.analyze(fn, g, bits=32)
    assert ("a0", "int") in sig.params, sig.params
    print("stage8 params:", sig.params, sig.c_decl("f"))
    assert True


def test_stage9_cgen():
    # 循环 -> 结构化 C (while, 无 goto)
    c = engine_decompile.decompile_text(_ASM_LOOP, bits=64, name="sum")
    assert "while" in c and "return;" in c, c
    assert "goto" not in c, c
    # if/else -> 结构化 C (if, 无 goto)
    c2 = engine_decompile.decompile_text(_ASM_IFELSE, bits=32, name="chk")
    assert "if (" in c2 and "else" in c2, c2
    assert "goto" not in c2, c2
    print("stage9 ok: structured C generated (no leftover gotos)")
    assert True


def test_stage10_engine_call():
    # call -> 前置原型 + 无 goto
    asm = "00401000: e8 05 00 00 00 call 00401006\n00401005: 90 nop\n00401006: c3 ret\n"
    c = engine_decompile.decompile_text(asm, bits=64, name="f")
    assert "goto" not in c, c
    assert "f_401006" in c or "call" in c.lower(), c
    print("stage10 ok: call rendered with prototype, no gotos")
    assert True


def _run_all():
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print(f"PASS {fn.__name__}")


if __name__ == "__main__":
    _run_all()
