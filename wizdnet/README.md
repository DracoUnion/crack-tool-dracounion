# wizdnet

统一 Python .NET CLI 工具箱（纯标准库），把 `crack-tool-py` 里分散的 .NET 工具汇总为**单一 CLI**，按功能域组织子命令。

## 目录

```
wizdnet/
  main.py            唯一 CLI 入口 (argparse 子命令) + --selftest
  __init__.py        版本与统一退出码
  __main__.py        python -m wizdnet 入口
  metad.py           .NET 元数据 / IL 解析引擎 (dnlib 核心 + is_dotnet 识别)
  ildecode.py        独立 IL 字节解码器 (ILByteDecoder/ILHelper)
  decomp.py          IL -> C# 表达式反编译器 (ILSpy)
  cecil.py           Mono.Cecil 读取侧对象模型
  deob.py            去混淆 / 混淆检测分析 (de4dot)
  mpress.py          MPress .NET 解包器 (LZMAT)
  vizer.py           Code Virtualizer 识别 / 结构分析 / 许可信封
  inject.py          CLR DLL 注入 (CreateRemoteThread + LoadLibrary, ctypes)
  reactor/           .NET Reactor 引擎子包
    opcodes.py       ECMA-335 完整操作码表 (单字节 + 0xFE 双字节)
    msil.py          MSIL 反汇编器 + 汇编器 (disassemble/assemble/roundtrip)
    metadata.py      PEFile (PE/CLI 头 -> 元数据流/表/#Strings/#Blob/方法体)
    obfuscator.py    混淆变换 (rename / string-encrypt / dead-code / control-flow)
    protector.py     保护管线 + 完整性页脚 (verify_integrity)
    licensing.py     许可证 (NRLC 信封 + zlib + HMAC-SHA256, 生成/校验/硬件 ID)
    stacktrace.py    堆栈去混淆器
    project.py       项目选项 (.nrcfg JSON)
  test_wizdnet.py    自检 (纯逻辑 + 真实 .NET 程序集端到端)
```

## 功能域（对应 crack-tool-py 工具）

| 功能域 | 子命令 | 对应原工具 |
|--------|--------|-----------|
| 识别 / 元数据 | `info` `types` `methods` `fields` `disasm` | dnlib · NETUnpack · dnSpy/NETDeob/ReactorSlayer/DotNetUnpackers/RedGate/Reflector/Reflexil/ILSpy_bin (`.NET` 识别 + CLR 版本) |
| 独立 IL 解码 | `ildecode` | ILByteDecoder · ILHelper |
| 反编译 (IL→C#) | `decompile` | ILSpy 7.2 (ICSharpCode.Decompiler 表达式核心) |
| 对象模型 | `cecil` | Mono.Cecil (读取侧) |
| 去混淆分析 | `deob` | de4dot 2.0.3 (字符串解密器/代理方法/控制流平坦化/重命名/PInvoke + 评分) |
| MPress 解包 | `unpack` | Mpress.NetUnpacker (LZMAT + 资源回填 + RVA 修正) |
| 虚拟化检测 | `vfind` `vanalyze` `vlic` | CodeVirtualizer · Virtualizer (随机节/高熵/水印 + 许可信封) |
| CLR 注入 | `inject` `priv` | CLRInjection (CreateRemoteThread + LoadLibrary + SeDebugPrivilege) |
| Reactor 保护 | `obfuscate` `nr-verify` `nr-disasm` `nr-inspect` `license` `stacktrace` | .NET_Reactor (混淆变换/保护管线/完整性/许可证/堆栈去混淆) |

退出码与其它 wiz* 工具一致：`0` 成功、`1` 失败、`2` 用法错误。

## 设计

- **纯逻辑模块 + CLI 分离**：`metad/ildecode/decomp/cecil/deob/mpress/vizer/inject` 与 `reactor/*` 均为无副作用的纯函数/类，可单独导入与测试；`main.py` 只做子命令分发。
- **双引擎**：`metad.py`（dnlib 风格，带 token 符号化）驱动 `info/types/methods/fields/disasm/decompile/cecil/deob`；`reactor/`（.NET_Reactor 风格，带分支目标解析 + 汇编器）驱动 `nr-disasm/nr-inspect/obfuscate/license`。二者各自忠实复刻原引擎。
- **注入延迟加载**：`inject.py` 的 `ctypes.WinDLL` 延迟到调用时载入，非 Windows 平台 import 安全（`available()` 报告支持性）。
- **许可证**：`NRLC` 魔数 + u32 版本 + u32 长度 + zlib(JSON) + HMAC-SHA256，密钥由 project_id 派生，与 Reactor 的按项目许可生成一致；`license check` 重新校验签名与到期/用量/硬件锁。

## 安装依赖

纯标准库即可运行。`inject`/`priv` 子命令仅 Windows 可用（用 ctypes 调 Win32）。

## 用法

```bash
python -m wizdnet --selftest                      # 无外部文件自检
python -m wizdnet <文件> info                     # 兼容 crack-tool-py 风格 (文件在前)
python -m wizdnet info <asm> [--raw]              # .NET 识别 + 表统计
python -m wizdnet disasm <asm> --method <name>    # 反汇编方法 IL (符号化)
python -m wizdnet ildecode "02 17 58 2A"          # 独立 IL 解码
python -m wizdnet decompile <asm> --all -o out.cs # 反编译全部方法
python -m wizdnet cecil <asm> --type <T>          # 对象模型
python -m wizdnet deob <asm> [--json]             # 混淆分析
python -m wizdnet unpack <mpress_file...>         # MPress 解包
python -m wizdnet vfind <PE> [--json]             # Code Virtualizer 检测
python -m wizdnet inject <pid> <dll> [--no-priv]  # CLR 注入 (Windows)
python -m wizdnet obfuscate <asm> --encrypt-strings -o out [--license L]
python -m wizdnet nr-verify <protected>           # 完整性页脚校验
python -m wizdnet nr-disasm <asm> [-o dump]      # Reactor 引擎 MSIL 反汇编
python -m wizdnet license generate -o L [--hardware-id ... --uses N ...]
python -m wizdnet license check L [--project P]
python -m wizdnet stacktrace <trace> --map <map> # 堆栈去混淆
```

## 自检

```bash
python wizdnet/test_wizdnet.py            # 纯逻辑 + 真实 .NET 程序集端到端
python wizdnet/test_wizdnet.py --logic    # 仅纯逻辑
```

端到端部分会寻找系统里的真实 .NET 程序集（优先 `mscorlib.dll` / `dotnet`）验证 `info/types/decompile/deob/cecil`；找不到则跳过。
