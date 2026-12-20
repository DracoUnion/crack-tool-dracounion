"""wizdasm — 统一 Python CLI 反汇编/二进制分析工具.

把 crack-tool-py 里分散的反汇编/解包/PE 分析工具 (W32Dasm、StudPE、LordPE、
PETools、PEiD、DIE、ExeinfoPE、ProtectionID、Scylla、de4dot、dnSpy、ILSpy、
dex2jar、baksmali、smali、ResourceHacker、ASPack/UPX/PECompact/Nspack 等) 汇总
到单一 CLI, 按子命令组织, 纯标准库 + 可选 capstone 实现.
"""

__version__ = "0.1.0"

# 统一退出码 (与 crack-tool-py 各工具保持一致)
EXIT_SUCCESS = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2
