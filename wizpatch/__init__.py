#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizpatch — 统一 Python CLI 补丁工具箱 (pure stdlib)
==================================================

把 crack-tool-py 里分散的补丁工具汇总到单一 CLI, 按子命令组织.

涵盖功能域 (对应 crack-tool-py 工具):
  字节级差分:        sakura_patch (樱花补丁)
                   -> diff (公共前缀/后缀 + 连续字节段) / make / apply / verify
  项目式补丁:        AT4RE Patcher / dUP2
                   -> apply (offset/VA/RVA/searchreplace/text/registry/verify)
                     / verify / makeproject
  静态/加载器补丁:   Advanced Loader Generator / LAG Loader Generater
                   -> generate (自包含 loader) / applyfile (静态文件补丁)
  内联挂钩:          XH补丁制作工具 / HzorInline
                   -> hook / checkhook / build / free / script
  PE 比对/视图:      dUP2 / Baymax Patch Tools
                   -> compare / plugins / info / sections / imports / exports / iat
  实用工具:          strings / hexdump / search / sniff (串行号嗅探)

用法:
  python -m wizpatch <子命令> <目标> [选项]
  python -m wizpatch --help
  python -m wizpatch <子命令> --help

示例:
  python -m wizpatch info notepad.exe
  python -m wizpatch diff a.exe b.exe -o patch.py
  python -m wizpatch apply target.exe patch.json
  python -m wizpatch verify target.exe patch.json
  python -m wizpatch compare a.exe b.exe
  python -m wizpatch hook user32.dll MessageBoxA
  python -m wizpatch generate target.exe --patch spec.json -o loader.py
  python -m wizpatch applyfile target.exe spec.json
  python -m wizpatch build target.exe module.script -o out.exe
  python -m wizpatch report target.exe out.txt
  python -m wizpatch strings target.exe
  python -m wizpatch hexdump target.exe 0x1000
  python -m wizpatch search target.exe "MZ"
  python -m wizpatch sniff target.exe
"""

from __future__ import annotations

__version__ = "1.0.0"

EXIT_SUCCESS = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2

__all__ = ["__version__", "EXIT_SUCCESS", "EXIT_FAILURE", "EXIT_USAGE"]
