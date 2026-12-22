#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizpacket — 统一网络封包 Python GUI 工具 (PySide6)
==================================================

把 crack-tool-py 里分散的 7 个网络封包工具汇总为单一 GUI, 三个功能面板:

  Sniffer  嗅探面板  (MiniSniffer + SmartSniff + WSockExpert +
                      Microsoft Network Monitor 3.4)
                    raw socket SIO_RCVALL 混杂抓包 / IP+TCP/UDP/ICMP 解析 /
                    TCP 流重组 / HTTP 自动解压 / 方向显示 / 连接表枚举 /
                    Winsock 函数分色 / 帧分层协议解码 / NPL 显示过滤器 /
                    协议分布统计 / .sfd 与文本存取
  HttpSpy  HTTP 请求面板  (HttpSpy)
                    方法/头/体/版本 → 原始请求与响应报文视图 + 语法高亮 +
                    代理 + 重定向跟随
  Proxy    调试代理面板  (HTTP Debugger Professional + IEInspector HTTP Analyzer)
                    本地 MITM 抓取代理 (CONNECT 隧道) / 会话结构化分析 /
                    聚合统计 / 多维过滤 / 重发 / 导出 txt+json

纯逻辑模块 (可脱离 Qt 单独测试):
  capture.py  抓包内核: IP 解析 / TCP 流重组 / HTTP 解压 / 帧分层解码 /
              过滤器 / .sfd 存取 / 连接表枚举 / 方向判定
  proxy.py    HTTP 内核: 报文解析 / 会话分析 / 聚合统计 / 上游转发 / 重发

GUI:
  main.py     唯一 GUI 入口 (python -m wizpacket)

依赖: 纯标准库 + PySide6。抓包需管理员权限 (SIO_RCVALL)。
"""

from __future__ import annotations

__version__ = "1.0.0"

__all__ = ["__version__"]
