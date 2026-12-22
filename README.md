# crack-tool-dracounion

Draco Union 逆向/破解工具集：把分散在各处（`crack-tool-py` 等）的逆向工程小工具，按功能域重写、合并为一系列**统一 Python 工具箱**（`wiz*` 前缀）。每个子项目都是独立可运行的 CLI 或 GUI，纯标准库为主，可选少量第三方依赖。

## 子项目一览

| 子项目 | 类型 | 简介 | 详情 |
|--------|------|------|------|
| [wizcrypto](wizcrypto/) | CLI | 密码学工具箱：哈希/校验、Base64/Hex 编码、DES/AES 对称加密、RSA 模幂、keygen 制作器、PE 加密特征扫描 | 见 [wizcrypto 用法](#wizcrypto) |
| [wizdasm](wizdasm/) | CLI | 反汇编/二进制分析：PE 结构、壳检测、IAT 重建、capstone 反汇编、DEX、资源编辑、二进制比对 | [README](wizdasm/README.md) |
| [wizdnet](wizdnet/) | CLI | .NET 工具箱：元数据/IL 解析、IL 反编译为 C#、Mono.Cecil 对象模型、去混淆分析、MPress 解包、Code Virtualizer、CLR 注入、.NET Reactor 引擎 | [README](wizdnet/README.md) |
| [wizeditor](wizeditor/) | GUI | 二进制编辑器：十六进制编辑 + Data Inspector、010 模板解析、文本编辑器、PE 资源编辑（PySide6） | [README](wizeditor/README.md) |
| [wizjava](wizjava/) | CLI | Java/Android 字节码：JVM 反汇编/反编译、DEX→smali/Java/dex2jar、smali 汇编、ELF 分析 | [README](wizjava/README.md) |
| [wizpacker](wizpacker/) | CLI | 加壳/保护器：UPX/ASPack/FSG/PECompact/Nspack 加壳脱壳、Themida/VMProtect/Enigma 识别、PE 分析 | 见 [wizpacker 用法](#wizpacker) |
| [wizpacket](wizpacket/) | GUI | 网络封包：混杂抓包 + TCP 流重组 + 帧分层解码、HTTP 请求器、MITM 调试代理（PySide6） | [README](wizpacket/README.md) |
| [wizpatch](wizpatch/) | CLI | 补丁工具：字节级差分、项目式补丁、Loader 生成、内联挂钩、PE 比对、序号嗅探 | 见 [wizpatch 用法](#wizpatch) |
| [wizpefix](wizpefix/) | CLI | PE 分析/修复：完整 PE 结构查看、导入表/IAT 重建（5 种修导入风格）、PE 比对与反汇编视图 | 见 [wizpefix 用法](#wizpefix) |
| [wizpeid](wizpeid/) | CLI | 查壳/检测：PEiD userdb 签名匹配 + ExeinfoPE/ProtectionID/DIE 区段特征 + .NET 识别 | [README](wizpeid/README.md) |
| [wizunpacker](wizunpacker/) | CLI | 脱壳：UPX/FSG/Mpress/EnigmaVB/Molebox 静态解压、Windows run-and-dump、导入表重建 | 见 [wizunpacker 用法](#wizunpacker) |

## 通用约定

- **运行环境**：Python 3（纯标准库；GUI 工具需 `pip install PySide6`；wizdasm 反汇编子命令可选 `pip install capstone`；wizcrypto AES 子命令可选 `pip install cryptography`）。
- **调用方式**：`python -m <项目> <子命令> [参数]`，或 `python <项目>/main.py ...`。
  例外：`wizdasm` 与 `wizpeid` 无 `__main__` 入口，使用 `python wizdasm/main.py ...`、`python wizpeid/main.py ...`。
- **参数序兼容**：`wizpacker` / `wizpefix` / `wizunpacker` 同时支持 `crack-tool-py` 风格 `<文件> <子命令>`（首参为已存在文件且次参为已知子命令时自动交换）。
- **退出码**：`0` 成功、`1` 失败、`2` 用法错误（各工具一致）。
- **自检**：多数工具带 `--selftest` 或独立 `test_*.py`，无需外部文件即可验证。

## 快速开始

```bash
# 查壳
python wizpeid/main.py suspicious.exe

# PE 分析 / 查导入
python -m wizpefix imports notepad.exe

# 反汇编 (需 capstone)
python wizdasm/main.py notepad.exe entry --count 10

# 哈希 / 编码
python -m wizcrypto md5 "hello"

# 无界面自检
python -m wizjava --selftest
python -m wizpacket --selftest
```

各子项目详细说明与完整示例见上文表格链接及对应目录中的 README。

## 子项目用法速查

### wizcrypto

哈希/编码/加解密/keygen 的单一 CLI。

```bash
python -m wizcrypto md5 "hello"
python -m wizcrypto hash sha256 @setup.exe        # "@" 前缀 = 从文件读字节
python -m wizcrypto filehash md5 a.exe b.exe
python -m wizcrypto base64 enc "Man"
python -m wizcrypto hex dec 4d616e
python -m wizcrypto des enc "HelloPYG" PYG
python -m wizcrypto aes enc 0123456789abcdef0123456789abcdef "Hello" --key-format hex
python -m wizcrypto rsa modpow 5 13 23
python -m wizcrypto keygen tpl.ini --name Alice    # keygen 模板
python -m wizcrypto scan suspicious.exe --deep --json
python -m wizcrypto selftest
```

### wizpacker

加壳/保护器识别与 PE 分析。

```bash
python -m wizpacker identify notepad.exe          # 保护器识别
python -m wizpacker analyze notepad.exe
python -m wizpacker pack notepad.exe --packer upx -o packed.exe
python -m wizpacker unpack packed.exe --packer upx -o unpacked.exe
python -m wizpacker codecs                         # 支持的加壳器一览
python -m wizpacker report notepad.exe out.txt
```

### wizpatch

补丁制作与套用。

```bash
python -m wizpatch diff a.exe b.exe -o patch.py   # 字节级差分
python -m wizpatch apply target.exe patch.json
python -m wizpatch verify target.exe patch.json
python -m wizpatch compare a.exe b.exe
python -m wizpatch hook user32.dll MessageBoxA     # 内联挂钩
python -m wizpatch generate target.exe --patch spec.json -o loader.py
python -m wizpatch sniff target.exe                 # 串行号嗅探
```

### wizpefix

PE 结构查看与导入表修复。

```bash
python -m wizpefix info notepad.exe
python -m wizpefix sections notepad.exe --json
python -m wizpefix rebuild-imports notepad.exe fixed.exe
python -m wizpefix compare a.exe b.exe
python -m wizpefix disasm notepad.exe 0x1000
```

### wizunpacker

壳检测与脱壳。

```bash
python -m wizunpacker scan suspicious.exe --json
python -m wizunpacker unpack packed.exe out.exe
python -m wizunpacker extract enigma.exe out_dir
python -m wizunpacker rebuild-imports packed.exe fixed.exe
```

## 许可

见 [LICENSE](LICENSE)。

## 免责声明

本仓库工具仅供安全研究、教学与授权测试用途。使用者应仅对自己拥有授权的目标进行分析，遵守所在地法律法规。
