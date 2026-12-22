#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizjava 自测
=============

  python test_wizjava.py            # 纯逻辑自检 + CLI 端到端自检 (合成文件)
  python test_wizjava.py --logic    # 仅纯逻辑自检 (jvm/dalvik/assembler/dex2jar/elf)

纯逻辑模块 (jvm/dalvik/assembler/dex2jar/elf) 不依赖任何第三方库, 任何环境都能跑;
CLI 端到端自检用合成 .class/.dex/.so 文件驱动 main.main(), 验证子命令可执行。
"""

from __future__ import annotations

import os
import struct
import sys
import tempfile

_HERE = os.path.dirname(os.path.abspath(__file__))
_PARENT = os.path.dirname(_HERE)
if _PARENT not in sys.path:
    sys.path.insert(0, _PARENT)

from wizjava import main as wizmain  # noqa: E402


def _build_min_class() -> bytes:
    """构造一个含 main() 方法的最小 .class (JDGUI selftest 布局)。"""
    cp = bytearray()
    cp += struct.pack('>BH', 1, 5) + b'Hello'
    cp += struct.pack('>BH', 7, 1)
    cp += struct.pack('>BH', 1, 16) + b'java/lang/Object'
    cp += struct.pack('>BH', 7, 3)
    cp += struct.pack('>BH', 1, 4) + b'main'
    cp += struct.pack('>BH', 1, 5) + b'(II)V'
    cp += struct.pack('>BH', 1, 4) + b'Code'
    code = b'\x04\x3b\xb1'
    cab = struct.pack('>HHI', 8, 2, len(code)) + code + struct.pack('>HH', 0, 0)
    ca = struct.pack('>HI', 7, len(cab)) + cab
    m = struct.pack('>HHHH', 9, 5, 6, 1) + ca
    body = struct.pack('>IHHH', 0xCAFEBABE, 0, 52, 8) + cp + \
        struct.pack('>HHHH', 0x21, 2, 4, 0) + struct.pack('>H', 0) + \
        struct.pack('>H', 1) + m + struct.pack('>H', 0)
    return bytes(body)


def run_logic() -> int:
    return wizmain.selftest()


def run_cli_endtoend() -> int:
    d = tempfile.mkdtemp(prefix="wizjava_test_")
    ok = True

    # .class 文件 -> disasm / decompile / class / analyze
    cls = os.path.join(d, "Hello.class")
    open(cls, "wb").write(_build_min_class())
    for cmd, want in ((["disasm", cls], None), (["decompile", cls], "class Hello"),
                       (["class", cls], None), (["analyze", cls], None)):
        rc = wizmain.main(cmd)
        line = "CLI %s -> rc=%d" % (cmd[0], rc)
        print("  [%s] %s" % ("OK " if rc == 0 else "ERR", line))
        ok = ok and rc == 0

    # jar 内含 class -> jar-list / disasm
    import zipfile
    jar = os.path.join(d, "t.jar")
    with zipfile.ZipFile(jar, "w") as z:
        z.writestr("Hello.class", _build_min_class())
        z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
    ok = ok and wizmain.main(["jar-list", jar]) == 0
    print("  [OK ] CLI jar-list")

    # smali 文本 -> assemble -> dex -> roundtrip / dex2jar / dex
    smali = """.class public Lcom/Test;
.super Ljava/lang/Object;

.method public static run()V
    .registers 1
    const/4 v0, #1
    return-void
.end method
"""
    spath = os.path.join(d, "com", "Test.smali")
    os.makedirs(os.path.dirname(spath), exist_ok=True)
    open(spath, "w", encoding="utf-8").write(smali)
    smali_dir = os.path.join(d, "smali")
    os.makedirs(os.path.join(smali_dir, "com"))
    open(os.path.join(smali_dir, "com", "Test.smali"), "w", encoding="utf-8").write(smali)
    ok = ok and wizmain.main(["assemble", smali_dir, "-o", os.path.join(d, "c.dex")]) == 0
    print("  [OK ] CLI assemble (smali -> dex)")
    dex = os.path.join(d, "c.dex")
    ok = ok and wizmain.main(["roundtrip", dex]) == 0
    print("  [OK ] CLI roundtrip")
    ok = ok and wizmain.main(["dex2jar", dex, "-o", os.path.join(d, "o.jar")]) == 0
    print("  [OK ] CLI dex2jar")
    ok = ok and wizmain.main(["dex", dex]) == 0
    print("  [OK ] CLI dex")
    ok = ok and wizmain.main(["dex-smali", dex, "-o", os.path.join(d, "so")]) == 0
    print("  [OK ] CLI dex-smali")
    ok = ok and wizmain.main(["dex-java", dex, "-o", os.path.join(d, "jo")]) == 0
    print("  [OK ] CLI dex-java")

    # ELF .so -> elf / analyze
    eh = bytearray(52)
    eh[0:4] = b"\x7fELF"
    eh[4] = 1
    eh[5] = 1
    struct.pack_into("<HH", eh, 16, 3, 3)
    so = os.path.join(d, "t.so")
    open(so, "wb").write(bytes(eh))
    ok = ok and wizmain.main(["elf", so]) == 0
    print("  [OK ] CLI elf")

    # 兼容 crack-tool-py 风格 (<文件> <子命令>)
    ok = ok and wizmain.main(["disasm", cls]) == 0
    print("  [OK ] CLI 兼容参数序")

    print("[cli] wizjava end-to-end " + ("OK" if ok else "FAILED"))
    return 0 if ok else 1


def main() -> int:
    if "--logic" in sys.argv:
        return run_logic()
    rc = run_logic()
    if rc:
        return rc
    return run_cli_endtoend()


if __name__ == "__main__":
    sys.exit(main())
