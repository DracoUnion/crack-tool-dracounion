#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizpefix — 统一 Python CLI PE 分析/修复工具箱 (pure stdlib)
==================================================

把 crack-tool-py 里分散的 PE 工具 (不含查壳工具) 汇总到单一 CLI, 按子命令组织.

涵盖功能域 (对应 crack-tool-py 工具):
  PE 结构:        StudPE / LordPE / PETools / PEExplorer / CmpPE / ViewApi
                  -> info, headers, sections, imports, exports, resources,
                     reloc, tls, debug, bound, strings, hexdump, search, report
  导入/IAT 修复:  ImportREConstructor / ImportsFixer / IATRebulid /
                  CHimpREC / UniversalImportFixer
                  -> iat, rebuild-imports
  PE 比对/视图:   CmpPE+ (PySide6 GUI 原版, 此处保留 CLI 比对与轻量反汇编视图)
                  -> compare, disasm

用法:
  python -m wizpefix <子命令> <目标> [选项]
  python -m wizpefix --help
  python -m wizpefix <子命令> --help

示例:
  python -m wizpefix info notepad.exe
  python -m wizpefix sections notepad.exe --json
  python -m wizpefix imports notepad.exe
  python -m wizpefix iat notepad.exe
  python -m wizpefix exports notepad.exe
  python -m wizpefix bound notepad.exe
  python -m wizpefix resources notepad.exe
  python -m wizpefix reloc notepad.exe
  python -m wizpefix tls notepad.exe
  python -m wizpefix debug notepad.exe
  python -m wizpefix rebuild-imports notepad.exe fixed.exe
  python -m wizpefix strings notepad.exe
  python -m wizpefix hexdump notepad.exe 0x1000
  python -m wizpefix search notepad.exe "MZ"
  python -m wizpefix compare a.exe b.exe
  python -m wizpefix disasm notepad.exe 0x1000
  python -m wizpefix report notepad.exe out.txt
"""

from __future__ import annotations

__version__ = "1.0.0"

EXIT_SUCCESS = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2

__all__ = ["__version__", "EXIT_SUCCESS", "EXIT_FAILURE", "EXIT_USAGE"]
