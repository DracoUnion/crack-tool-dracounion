#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizdnet — 统一 Python .NET CLI 工具箱 (纯标准库)
================================================

把 crack-tool-py 里分散的 .NET 工具汇总为单一 CLI, 按功能域组织子命令:

  识别/元数据 (dnlib 引擎):
    info / types / methods / fields / disasm
  独立 IL 解码 (ILByteDecoder/ILHelper):
    ildecode
  反编译 (ILSpy):
    decompile
  对象模型 (Mono.Cecil):
    cecil
  去混淆分析 (de4dot):
    deob
  MPress 解包 (Mpress.NetUnpacker):
    unpack
  Code Virtualizer 检测 (CodeVirtualizer/Virtualizer):
    vfind / vanalyze / vlic
  CLR 注入 (CLRInjection):
    inject / priv
  .NET Reactor 保护引擎 (.NET_Reactor):
    obfuscate / nr-verify / nr-disasm / nr-inspect / license / stacktrace

模块结构 (纯逻辑可单独测试, CLI 在 main.py):
  metad.py      .NET 元数据 / IL 解析引擎 (dnlib 核心 + is_dotnet 识别)
  ildecode.py   独立 IL 字节解码器
  decomp.py     IL -> C# 表达式反编译器 (ILSpy)
  cecil.py      Mono.Cecil 读取侧对象模型
  deob.py       去混淆 / 混淆检测分析 (de4dot)
  mpress.py     MPress .NET 解包器 (LZMAT)
  vizer.py      Code Virtualizer 识别 / 结构分析 / 许可信封
  inject.py     CLR DLL 注入 (CreateRemoteThread + LoadLibrary)
  reactor/      .NET Reactor 引擎子包 (opcodes/msil/metadata/obfuscator/
                protector/licensing/stacktrace/project)

依赖: 纯标准库 (注入子命令在 Windows 用 ctypes)。

用法:
  python -m wizdnet <子命令> [选项]
  python -m wizdnet --help
  python -m wizdnet <子命令> --help
  python -m wizdnet --selftest    # 无外部文件自检
"""

from __future__ import annotations

__version__ = "1.0.0"

EXIT_SUCCESS = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2

__all__ = ["__version__", "EXIT_SUCCESS", "EXIT_FAILURE", "EXIT_USAGE"]
