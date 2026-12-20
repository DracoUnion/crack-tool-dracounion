# wizpeid

合并型 PE 查壳/检测工具 (Python CLI)，整合自 `crack-tool-py` 中五个查壳工具的工作流：

| 工具 | 核心能力 |
|------|---------|
| ScanId | .NET 程序集 / CLR 版本识别 |
| Exeinfo PE | PE 结构完整分析 + 壳签名扫描 |
| ProtectionID (PiD) | 壳/保护器签名扫描 |
| DIE (Detect It Easy) | 壳签名扫描 |
| PEiD | userdb.txt 通配签名匹配，支持 ep_only / --all / --json |

## 快速开始

```bash
# 基础壳扫描 (默认命令)
python wizpeid/main.py suspicious.exe

# 列出所有匹配签名
python wizpeid/main.py suspicious.exe scan --all

# PE 头概要
python wizpeid/main.py suspicious.exe info

# 节区表
python wizpeid/main.py suspicious.exe sections

# .NET 程序集检测 (CLR 版本)
python wizpeid/main.py suspicious.exe dotnet

# 生成检测报告
python wizpeid/main.py suspicious.exe report out.txt

# 指定外部 PEiD 签名数据库 + JSON 输出
python wizpeid/main.py suspicious.exe --db custom_userdb.txt --json

# 递归扫描目录并输出报告
python wizpeid/main.py -r -o outdir ./samples
```

## 签名库

- `wizpeid/userdb.txt`：来自 PEiD 0.96 的社区签名数据库 (约 2.8 万行，1.9 MB)
- 代码中还内置了从 Exeinfo PE / ProtectionID / DIE 合并的区段名与字符串特征签名
- 支持 `--db` 指定外部 `userdb.txt` 格式的签名文件

## 依赖

纯 Python 标准库，无第三方依赖。支持 Python 3。
