#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizpacker — 统一 Python CLI 加壳/保护器工具箱 (pure stdlib)
==================================================

把 crack-tool-py 里分散的加壳工具汇总到单一 CLI, 按子命令组织.

涵盖功能域 (对应 crack-tool-py 工具):
  PE 加壳:        UPX / ASPack / FSG / PECompact / nSpack
                  -> pack / unpack / info / test / codecs
  保护器识别:     Themida / VMProtect / Enigma / Obsidium / ASProtect
                  -> identify / analyze / license / version
  PE 分析:        info / sections / imports / exports / report
  实用工具:       strings / hexdump / search

用法:
  python -m wizpacker <子命令> <目标> [选项]
  python -m wizpacker --help
  python -m wizpacker <子命令> --help

示例:
  python -m wizpacker info notepad.exe
  python -m wizpacker sections notepad.exe --json
  python -m wizpacker identify notepad.exe
  python -m wizpacker analyze notepad.exe
  python -m wizpacker pack notepad.exe --packer upx -o packed.exe
  python -m wizpacker unpack packed.exe -o unpacked.exe
  python -m wizpacker codecs
  python -m wizpacker license license.dat
  python -m wizpacker report notepad.exe out.txt
  python -m wizpacker strings notepad.exe
  python -m wizpacker hexdump notepad.exe 0x1000
  python -m wizpacker search notepad.exe "MZ"

兼容 crack-tool-py 风格: python -m wizpacker <目标文件> <子命令> [..]
(若首参数是存在的文件且次参数是已知子命令, 自动交换为 <子命令> <文件>).
"""

from __future__ import annotations

__version__ = "1.0.0"

EXIT_SUCCESS = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2

__all__ = ["__version__", "EXIT_SUCCESS", "EXIT_FAILURE", "EXIT_USAGE"]
