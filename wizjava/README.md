# wizjava

统一 Python CLI Java/Android 字节码工具箱（纯标准库），把 `crack-tool-py` 里分散的 7 个「Java/字节码」工具汇总为**单一 CLI**，按子命令组织，无 GUI、无第三方依赖。

## 目录

```
wizjava/
  main.py            唯一 CLI 入口 (python -m wizjava) + 纯逻辑 selftest
  __init__.py        版本/退出码与文档
  __main__.py        python -m wizjava 入口
  jvm.py             JVM .class 侧: 完整操作码表 / 常量池解析 / 字节码反汇编 /
                    Java 近似反编译 / 常量池构造器 (BytecodeViewer + JDGUI + JEB)
  dalvik.py          DEX 侧: DEX 解析 / Dalvik 操作码表 / dex->smali 反汇编
                    (baksmali) / dex->Java 反编译 (JADX) / 摘要
  assembler.py       smali 文本 -> classes.dex 汇编 (smali, 与 baksmali 互逆)
  dex2jar.py         dex -> JVM .class -> .jar (dex2jar)
  elf.py             ELF .so 节区 + 导出/导入动态符号 (JEB)
  test_wizjava.py    自检 (纯逻辑 + CLI 端到端合成文件)
```

## 功能域（对应 crack-tool-py 工具）

| 子命令 | 功能 | 对应原工具 |
|--------|------|-----------|
| `disasm` | .class/.jar -> JVM 字节码反汇编（常量池解析 + 逐指令） | Bytecode Viewer 2.11 |
| `decompile` | .class/.jar -> 近似 Java 源码（包/类/父类/字段/方法签名 + 方法体） | JD-GUI 1.6.6 |
| `class` | .class 概要（类名/父类/字段/方法） | JEB 4.26 |
| `jar-list` | 列出 jar/zip/apk 内 .class / .dex | JD-GUI list |
| `analyze` | 统一识别 apk/jar/dex/class/so + 摘要 | JEB analyze |
| `dex` | DEX 概要（strings/types/methods/classes 计数 + 类列表） | baksmali / JEB |
| `dex-strings` | DEX 字符串表 | baksmali |
| `dex-smali` | dex/apk -> smali 反汇编（写 .smali 目录） | baksmali 2.5.2 |
| `dex-java` | dex/apk -> Java 反编译（写 .java 目录） | JADX 1.4.5 |
| `dex2jar` | dex/apk -> JVM .class 打包 .jar | dex2jar 2.1 |
| `assemble` | smali 目录/文件 -> classes.dex | smali 2.5.2 |
| `roundtrip` | dex -> smali -> dex 一致性校验 | smali + baksmali |
| `elf` | ELF .so 节区 + 导出/导入动态符号 | JEB 4.26 |

## 设计

- **纯逻辑与 CLI 分离**：`jvm/dalvik/assembler/dex2jar/elf` 五个模块无 CLI/参数依赖，可单独导入测试；`main.py` 用 argparse 组织 13 个子命令。
- **共享核心**：Dalvik 操作码表（`dalvik.OPCODES/FORMAT_WIDTH`）被 baksmali 反汇编、smali 汇编、JADX 反编译三处复用；JVM 常量池构造（`jvm.ClassWriter`）供 dex2jar 复用；DEX 解析（`dalvik.DEX`）供 smali/dex-java/dex2jar/摘要复用。
- **近似子集**：Java 反编译与 dex->JVM 字节码翻译覆盖常用指令子集，无法翻译的指令回退为注释/安全桩，保证产物结构合法（与原版行为一致）。

## 依赖

纯 Python 标准库（`struct/zipfile/hashlib/zlib/...`），无需安装任何第三方包。

## 用法

```bash
# 无界面自检 (纯逻辑 + CLI 端到端, 合成文件)
python -m wizjava --selftest

# 统一识别
python -m wizjava analyze app.apk

# JVM
python -m wizjava disasm app.jar
python -m wizjava decompile Foo.class
python -m wizjava class Foo.class
python -m wizjava jar-list app.jar

# Dalvik / Android
python -m wizjava dex app.apk
python -m wizjava dex-strings classes.dex
python -m wizjava dex-smali app.apk -o smali_out
python -m wizjava dex-java app.apk -o java_out
python -m wizjava dex2jar classes.dex -o out.jar

# smali
python -m wizjava assemble smali_out -o rebuilt.dex
python -m wizjava roundtrip classes.dex

# 原生
python -m wizjava elf libfoo.so

# 兼容 crack-tool-py 参数序: <目标> <子命令>
python -m wizjava app.apk dex
```

## 自检

```bash
python wizjava/test_wizjava.py           # 纯逻辑 + CLI 端到端
python wizjava/test_wizjava.py --logic   # 仅纯逻辑
```
