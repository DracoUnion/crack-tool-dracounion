""".NET / CLR 识别与元数据摘要 (对齐 crack-tool-py de4dot/dnSpy/ILSpy/Mono.Cecil).

纯标准库. 提供:
  - is_dotnet(path):  PE 数据目录[14] (CLRRuntimeHeader) 是否存在
  - parse_clr(path):  CLR 头字段 (运行时版本、元数据 RVA/大小、标志、入口 Token)
  - dotnet_summary:   供 CLI 打印的摘要
  - net_strings:      尽量读取 #Strings 流中的字符串 (子集)
完整的 C#/IL 反编译由原 dnSpy/ILSpy 引擎完成, 本 CLI 做识别与轻量摘要.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional

from .pe import PEImage


@dataclass
class DotNetInfo:
    is_dotnet: bool
    clr_version: str
    metadata_rva: Optional[int]
    metadata_size: Optional[int]
    flags: Optional[int]
    entry_point_token: Optional[str]
    resources_rva: Optional[int]
    strong_name: bool


def is_dotnet(path: str) -> bool:
    pe = PEImage(path)
    return pe.is_dotnet()


def parse_clr(path: str) -> Optional[DotNetInfo]:
    pe = PEImage(path)
    if not pe.valid or not pe.is_dotnet():
        return None
    clr = pe.parse_clr()
    if clr is None:
        return None
    version = f"{clr.major_runtime_version}.{clr.minor_runtime_version}"
    return DotNetInfo(
        is_dotnet=True,
        clr_version=version,
        metadata_rva=clr.metadata_rva,
        metadata_size=clr.metadata_size,
        flags=clr.flags,
        entry_point_token=f"0x{clr.entry_point_token:08X}",
        resources_rva=clr.resources_rva,
        strong_name=bool(clr.strong_name_signature_rva),
    )


def dotnet_summary(path: str) -> dict:
    info = parse_clr(path)
    pe = PEImage(path)
    if info is None:
        return {"dotnet": False, "pe_valid": pe.valid, "error": pe.error}
    return {
        "dotnet": True,
        "clr_version": info.clr_version,
        "metadata_rva": f"0x{info.metadata_rva:X}" if info.metadata_rva else None,
        "metadata_size": info.metadata_size,
        "flags": f"0x{info.flags:X}" if info.flags is not None else None,
        "entry_point_token": info.entry_point_token,
        "resources_rva": f"0x{info.resources_rva:X}" if info.resources_rva else None,
        "strong_name": info.strong_name,
        "pe_bits": pe.bits,
        "pe_machine": pe.machine_name,
    }


def net_strings(path: str, max_strings: int = 50) -> List[str]:
    """尽量从 #Strings 流读取字符串 (子集, 供 --net-list 用)."""
    pe = PEImage(path)
    if not pe.valid or not pe.is_dotnet():
        return []
    clr = pe.parse_clr()
    if clr is None:
        return []
    off = pe.rva_to_off(clr.metadata_rva)
    if off is None:
        return []
    buf = pe._buf
    # 简单扫描元数据区内的 ASCII 字符串 (minlen 4)
    from .utils import extract_strings
    end = min(off + clr.metadata_size, len(buf))
    region = buf[off:end]
    strings = extract_strings(region, minlen=4, ascii_=True, unicode_=False)
    out = [s for _, _, s in strings][:max_strings]
    return out
