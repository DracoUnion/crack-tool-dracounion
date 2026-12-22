#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizjava — 统一 Python CLI Java/Android 字节码工具箱 (pure stdlib)
==================================================

把 crack-tool-py 里分散的 7 个 Java/字节码工具汇总到单一 CLI, 按子命令组织.

涵盖功能域 (对应 crack-tool-py 工具):
  JVM 字节码 (.class/.jar):
    BytecodeViewer_2.11.2_py   -> disasm      (JVM 字节码反汇编)
    JDGUI_1.6.6_py             -> decompile / jar-list / class  (Java 反编译/清单)
    JEB_4.26.0_demo_by_CXV_py  -> analyze / elf  (多格式识别 / ELF 符号)
  Dalvik/DEX 字节码 (.dex/.apk):
    baksmali_2.5.2_py          -> dex-smali / dex-strings / dex
    JADX_1.4.5_py              -> dex-java
    smali_2.5.2_py            -> assemble / roundtrip  (smali 汇编 / 往返)
    dex2jar_2.1_py            -> dex2jar
  原生 (.so):
    JEB_4.26.0_demo_by_CXV_py  -> elf (节区 + 导出/导入符号)

纯逻辑模块 (可脱离 CLI 单独测试):
  jvm.py        JVM .class 解析 / 反汇编 / Java 反编译 / 常量池构造
  dalvik.py     DEX 解析 / Dalvik 操作码表 / smali 反汇编 / Java 反编译
  assembler.py  smali 文本 -> classes.dex 汇编
  dex2jar.py    dex -> JVM .class -> .jar
  elf.py        ELF .so 节区 / 动态符号解析

用法:
  python -m wizjava <子命令> <目标> [选项]
  python -m wizjava --help
  python -m wizjava <子命令> --help

示例:
  python -m wizjava analyze app.apk
  python -m wizjava disasm app.jar
  python -m wizjava decompile Foo.class
  python -m wizjava jar-list app.jar
  python -m wizjava class Foo.class
  python -m wizjava dex app.apk
  python -m wizjava dex-strings classes.dex
  python -m wizjava dex-smali app.apk -o smali_out
  python -m wizjava dex-java app.apk -o java_out
  python -m wizjava dex2jar classes.dex -o out.jar
  python -m wizjava assemble smali_out -o rebuilt.dex
  python -m wizjava roundtrip classes.dex
  python -m wizjava elf libfoo.so
"""

from __future__ import annotations

__version__ = "1.0.0"

EXIT_SUCCESS = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2

__all__ = ["__version__", "EXIT_SUCCESS", "EXIT_FAILURE", "EXIT_USAGE"]
