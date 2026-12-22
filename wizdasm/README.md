# wizdasm

统一 Python CLI 反汇编/二进制分析工具，把 `crack-tool-py` 里分散的反汇编/解包/PE 分析工具汇总到单一 CLI，按子命令组织，纯标准库 + 可选 `capstone` 实现。

## 目录

```
wizdasm/
  main.py         唯一 CLI 入口 (argparse 子命令)
  __init__.py     版本与统一退出码
  utils.py        字节序读取/字符串提取/十六进制转储/搜索/格式化
  pe.py           PE 解析核心 (DOS/COFF/可选头/节区/数据目录/导入导出/资源/重定位/TLS/调试/CLR/RVA 偏移/熵)
  disasm.py       capstone 封装 (x86/x64/ARM/ARM64)
  shell.py        壳/保护器检测 (PEiD/DIE/ExeinfoPE/ProtectionID 风格签名) + 尽量脱壳
  iat.py          导入表/IAT 槽位/重建 (Scylla/ImportREConstructor 风格)
  resources.py    PE 资源枚举/导出/替换 (ResourceHacker 风格)
  dotnet.py       .NET/CLR 识别与元数据摘要 (de4dot/dnSpy/ILSpy/Mono.Cecil 风格)
  android.py      DEX 解析 (dex2jar/baksmali/smali/JADX 风格)
  diff.py         二进制/PE 比对 (ZynamicsBinDiff/CmpPE 风格)
  asmutil.py      x86 指令查询/汇编<->机器码 (AsmToMachineCode/AsmFun 风格)
```

## 功能域（对应 crack-tool-py 工具）

| 领域 | 子命令 | 对应原工具 |
|------|--------|-----------|
| PE 分析 | `info headers sections imports exports resources reloc tls debug entropy strings hexdump search report` | StudPE / LordPE / PETools / PEExplorer / CmpPE / ViewApi |
| 壳检测 | `scan` | PEiD / DIE / ExeinfoPE / ProtectionID / ScanId / DNiD |
| 脱壳/IAT | `unpack pack iat rebuild-imports` | UPX / ASPack / PECompact / Nspack / Scylla / ImportREConstructor / CHimpREC |
| 反汇编 | `disasm entry listing xrefs` | W32Dasm / CmpDisasm (capstone) |
| 反编译 | `decomp` | snowman 引擎 (Python 复刻 nc/core 的 12 段管线: IR/CFG/支配/循环/数据流/活跃/变量/类型/形参/C 生成) + 旧线性反编译器 `--linear` |
| .NET | `dotnet net-info net-strings` | de4dot / dnSpy / ILSpy / Mono.Cecil |
| Android/DEX | `dex-header dex-classes dex-strings dex-disasm dex2jar` | dex2jar / baksmali / smali / JADX |
| 资源 | `res-list res-export res-replace` | ResourceHacker / ResHacker / PEExplorer |
| 比对 | `diff pe-diff` | ZynamicsBinDiff / CmpPE |
| 指令 | `asm-query asm-list asm-to-bytes bytes-to-asm` | AsmToMachineCode / AsmFun / Arm汇编转换器 |

退出码与 crack-tool-py 各工具一致：`0` 成功、`1` 失败、`2` 用法错误。

## 安装依赖

纯标准库即可运行。反汇编子命令 (`disasm`/`entry`/`listing`/`xrefs`/`bytes-to-asm`) 需 `capstone`：

```bash
pip install capstone
```

## 用法

```bash
python wizdasm/main.py <子命令> <文件> [选项]
python wizdasm/main.py --help
python wizdasm/main.py <子命令> --help
```

示例：

```bash
# PE 概要
python wizdasm/main.py C:\Windows\System32\notepad.exe info

# 节区表 (JSON)
python wizdasm/main.py C:\Windows\System32\notepad.exe sections --json

# 导入表
python wizdasm/main.py C:\Windows\System32\notepad.exe imports

# 壳/保护器检测
python wizdasm/main.py C:\Windows\System32\notepad.exe scan

# 字符串提取
python wizdasm/main.py C:\Windows\System32\notepad.exe strings --minlen 6

# 十六进制转储 (按 RVA)
python wizdasm/main.py C:\Windows\System32\notepad.exe hexdump 0x1000 --len 64

# 反汇编入口点 (需 capstone)
python wizdasm/main.py C:\Windows\System32\notepad.exe entry --count 10

# 从任意地址反汇编
python wizdasm/main.py C:\Windows\System32\notepad.exe disasm 0x1000 --count 10

# 反汇编整个 .text 段 (不提供基址和数量)
python wizdasm/main.py C:\Windows\System32\notepad.exe disasm

# 生成 W32Dasm 风格清单
python wizdasm/main.py C:\Windows\System32\notepad.exe listing out.txt

# 反汇编文本 -> C 代码 (snowman 引擎, 纯标准库)
python wizdasm/main.py mylist.asm decomp --name main
python wizdasm/main.py - decomp < mylist.asm       # 从标准输入读反汇编
python wizdasm/main.py mylist.asm decomp --linear   # 用旧的线性反编译器 (引擎异常时的回退)

# 端到端: 用 listing 生成反汇编再反编译
python wizdasm/main.py a.exe listing > a.lst
python wizdasm/main.py a.lst decomp --bits 64 --name a

# IAT 槽位
python wizdasm/main.py C:\Windows\System32\notepad.exe iat

# DEX 摘要
python wizdasm/main.py classes.dex dex-header
python wizdasm/main.py classes.dex dex-classes

# 二进制比对
python wizdasm/main.py a.exe b.exe diff
python wizdasm/main.py a.exe b.exe pe-diff

# x86 指令查询
python wizdasm/main.py asm-query "xor eax, eax"
```

## snowman 反编译引擎 (`wizdasm/engine/`)

`decomp` 子命令默认驱动一个纯标准库的 **snowman 反编译引擎** (Python 复刻
`../snowman` 的 `nc/core` 12 段管线)。输入反汇编文本, 输出结构化、可编译的 C:

```
反汇编文本 -> IR(阶段1) -> CFG+支配(2) -> 结构化控制流 cflow(3)
           -> 数据流 dflow(4) -> 活跃变量 liveness(5) -> 变量 vars(6)
           -> 类型 types(7) -> 形参 signature(8) -> C 生成 cgen(9) -> CLI(10)
```

- 结构化控制流: 自然循环归约成 `while`/`do`, 汇合的 2-way 分支归约成 `if/else`,
  残留不可约跳转抑制为注释, 不产生 goto 平铺。
- 寄存器/内存临时量映射为具名局部变量; `cmp`/`test` + 条件跳转还原为比较; 常量可内联。
- 引擎异常时自动回退到旧的**线性**反编译器 (`engine/decomp.py`, 用 `--linear` 强制)。
- 已验证: 真实 PE 的整段 `.text` 反编译结果经 `gcc` 编译 0 错误。
- 测试: `python wizdasm/tests/test_engine.py` (逐阶段断言)。

## 注意

- 本 CLI 为**静态**等效重写: PE 结构只读查看、壳检测基于签名、IAT 重建不填充运行期函数地址、复杂商业保护 (VMProtect/Themida/CodeVirtualizer/Enigma/Obsidium) 只做检测不脱壳、完整 C#/IL 反编译由原 dnSpy/ILSpy 引擎完成。
- `unpack`/`pack` 对 UPX/ASPack/PECompact/Nspack 做尽量 still 原样/简易容器还原，其余壳建议使用原厂脱壳工具。
