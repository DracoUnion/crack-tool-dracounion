#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizunpacker — 统一 Python CLI 脱壳工具 (pure stdlib)
==================================================

把 crack-tool-py 里分散的脱壳工具汇总到单一 CLI, 按子命令组织, 纯标准库.

涵盖壳/保护器 (检测 + 脱壳/抽取):
  ASPack, UPX, FSG, PECompact, ASProtect, ExeCryptor,
  Mpress(.NET), Enigma Virtual Box, Molebox, Obsidium/VMProtect,
  RLPack, Themida/WinLicense, .NET (CLR 识别)

脱壳方式:
  - 静态解压 (UPX NRV / FSG aPPack / Mpress LZMAT / EnigmaVB aPLib / Molebox LZSS)
  - Windows run-and-dump (CreateProcess + ReadProcessMemory, ctypes)
  - 节区清零/导入表重建 (ASPack kill-loader-section, UIF IAT 重建)

用法:
  python -m wizunpacker <子命令> <目标> [选项]
  python -m wizunpacker --help

示例:
  python -m wizunpacker scan suspicious.exe --json
  python -m wizunpacker unpack packed.exe out.exe
  python -m wizunpacker extract enigma_vbs.exe out_dir
"""

from __future__ import annotations

__version__ = "1.0.0"

EXIT_SUCCESS = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2

__all__ = ["__version__", "EXIT_SUCCESS", "EXIT_FAILURE", "EXIT_USAGE"]
