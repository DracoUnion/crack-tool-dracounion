#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizpacket 自测
=============

  python test_wizpacket.py           # 纯逻辑自检 + GUI 离屏构建自检
  python test_wizpacket.py --logic   # 仅纯逻辑自检 (无需 Qt)

纯逻辑 (capture/proxy) 不依赖 Qt, 任何环境都能跑;
GUI 自检用 QT_QPA_PLATFORM=offscreen 在无显示环境下构建窗口, 验证 PySide6 界面可构造。
"""

from __future__ import annotations

import os
import sys
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
_PARENT = os.path.dirname(_HERE)
if _PARENT not in sys.path:
    sys.path.insert(0, _PARENT)

from wizpacket import capture, proxy  # noqa: E402


def run_logic() -> int:
    rc = 0
    rc |= capture.selftest()
    rc |= proxy.selftest()
    return rc


def run_gui_offscreen() -> int:
    from wizpacket import main as wizmain

    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    W = wizmain.build_gui()
    app = QApplication.instance() or QApplication(sys.argv)
    win = W()
    assert win.sniffer.records == [] and win.prox.sessions == []
    # 模拟一条嗅探行 (TCP/HTTP 流), 验证表格/统计渲染
    win.sniffer._addrow(
        time.time(), "->", "send",
        "192.168.0.1", 54321, "93.184.216.34", 80,
        "TCP", "HTTP stream (12 bytes)", b"GET / HTTP/1.0\r\n\r\n")
    assert win.sniffer.table.rowCount() == 1
    assert win.sniffer.stat.topLevelItemCount() >= 1
    # 模拟一个代理会话, 验证会话表 + 聚合统计树
    s = proxy.Session("GET", "h.com", 80, "/p?a=1", 200, "text/html", 5,
                      time.time(), 0.01,
                      b"GET /p?a=1 HTTP/1.1\r\nHost: h.com\r\n\r\n",
                      b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nhello")
    win.prox.on_session(s)
    assert win.prox.table.rowCount() == 1
    assert win.prox.stat.topLevelItemCount() >= 5
    print("[gui] wizpacket GUI offscreen build OK")
    return 0


def main() -> int:
    if "--logic" in sys.argv:
        return run_logic()
    rc = run_logic()
    if rc:
        return rc
    try:
        rc |= run_gui_offscreen()
    except ImportError as e:
        print("[gui] 跳过 (缺依赖: %s)" % e)
    return rc


if __name__ == "__main__":
    sys.exit(main())
