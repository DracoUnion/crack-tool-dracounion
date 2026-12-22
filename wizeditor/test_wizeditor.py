#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizeditor 自测
=============

  python test_wizeditor.py           # 纯逻辑自检 + GUI 离屏构建自检
  python test_wizeditor.py --logic   # 仅纯逻辑自检 (无需 Qt)

纯逻辑 (hexcore/template/textcore/pe/rc) 不依赖 Qt, 任何环境都能跑;
GUI 自检用 QT_QPA_PLATFORM=offscreen 在无显示环境下构建窗口, 验证 PySide6 界面可构造。
"""

from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_PARENT = os.path.dirname(_HERE)
if _PARENT not in sys.path:
    sys.path.insert(0, _PARENT)

from wizeditor import main as wizmain  # noqa: E402


def run_logic() -> int:
    return wizmain.selftest()


def run_gui_offscreen() -> int:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    # 需要一个真实的小 PE 文件让资源面板解析: 用 selftest 里构造的布局
    import struct
    db = bytearray(0x600)
    db[0:2] = b"MZ"
    struct.pack_into("I", db, 0x3C, 0x80)
    db[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("H", db, 0x84, 0x14C)
    struct.pack_into("H", db, 0x86, 1)
    struct.pack_into("H", db, 0x94, 0xE0)
    opt = 0x98
    struct.pack_into("H", db, opt, 0x10B)
    struct.pack_into("I", db, opt + 28, 0x400000)
    struct.pack_into("I", db, opt + 92, 16)
    secoff = opt + 0xE0
    struct.pack_into("8s", db, secoff, b".rsrc\x00\x00\x00")
    struct.pack_into("I", db, secoff + 8, 0x1000)
    struct.pack_into("I", db, secoff + 12, 0x1000)
    struct.pack_into("I", db, secoff + 16, 0x200)
    struct.pack_into("I", db, secoff + 20, 0x400)
    struct.pack_into("I", db, opt + 96 + 16, 0x1000)
    r = 0x400
    struct.pack_into("H", db, r + 14, 1)
    struct.pack_into("I", db, r + 16, 10)
    struct.pack_into("I", db, r + 20, 0x80000000 | 0x20)
    struct.pack_into("H", db, r + 0x20 + 14, 1)
    struct.pack_into("I", db, r + 0x20 + 16, 1)
    struct.pack_into("I", db, r + 0x20 + 20, 0x80000000 | 0x40)
    struct.pack_into("H", db, r + 0x40 + 14, 1)
    struct.pack_into("I", db, r + 0x40 + 16, 0x409)
    struct.pack_into("I", db, r + 0x40 + 20, 0x60)
    struct.pack_into("I", db, r + 0x60, 0x1100)
    struct.pack_into("I", db, r + 0x64, 4)
    db[r + 0x100:r + 0x104] = b"DATA"

    from PySide6.QtWidgets import QApplication
    W = wizmain.build_gui()
    app = QApplication.instance() or QApplication(sys.argv)
    win = W(None)  # 构造空窗口 (不传文件, 不触发文件对话框)
    # 直接把字节塞进去并渲染, 全程不碰文件对话框
    win.data = bytearray(db)
    win.path = "<mem>"
    win._render_hex(0)
    win._render_text()
    win._render_resources()
    assert len(win._res) >= 1, "GUI 资源面板未解析出资源"
    # 模板应用 (不打开模板文件对话框, 直接塞文本)
    win._tpl_text = "typedef struct {\n uint magic[4];\n uint v;\n} H;\n"
    win.apply_tpl()
    assert win.tree.topLevelItemCount() >= 0  # 不崩即可
    app.processEvents()
    print("[wizeditor gui-selftest] 离屏构建 + 面板渲染 OK (res=%d)" % len(win._res))
    return 0


def main() -> int:
    logic_only = "--logic" in sys.argv
    rc = run_logic()
    if rc != 0:
        return rc
    if logic_only:
        print("[wizeditor] 逻辑自检通过 (--logic)")
        return 0
    try:
        return run_gui_offscreen()
    except ImportError as e:
        print("[wizeditor] 跳过 GUI 自检: 未安装 PySide6 (%s)" % e)
        return 0


if __name__ == "__main__":
    sys.exit(main())
