#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizeditor — 统一 Python GUI 编辑器工具箱 (PySide6)
==================================================

把 crack-tool-py 里分散的「编辑器」工具汇总为单一 GUI, 一套共享文件缓冲区,
四个面板各自呈现/编辑 (纯逻辑模块 + PySide6 界面):

  Hex 面板      HexWorkshop + WinHex      打开/跳转/搜索/编辑字节/填充/复制/
                    Data Inspector + 文件信息 (大小/熵)
  Template 面板  010 Editor              Binary Template (.bt) 引擎 + 字段树
  Text 面板      UltraEdit + EverEdit    文本/Hex 双模式 / 语法高亮 / 查找替换 /
                    编码 / 统计 / .uep 偏好
  Resource 面板  ResEdit / ResourceHacker / ResScope / ResHacker
                    PE 资源树 / 图标位图预览 / RC 反编译 / 导出 / 替换

纯逻辑模块 (可脱离 Qt 单独测试):
  hexcore.py    十六进制引擎 (转储/搜索/熵/填充/解析)
  template.py   010 .bt 模板解析 + Data Inspector
  textcore.py   文本编码/Hex视图/偏好文件/高亮规则
  pe.py         PE 资源目录解析 (32/64 位)
  rc.py         资源反编译 / 图标组提取

GUI:
  main.py       唯一 GUI 入口 (python -m wizeditor)

依赖: 纯标准库 + PySide6。
"""

from __future__ import annotations

__version__ = "1.0.0"

__all__ = ["__version__"]
