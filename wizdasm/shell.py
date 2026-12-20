"""壳/保护器检测 + 尽量脱壳 (对齐 crack-tool-py PEiD/DIE/ExeinfoPE/ProtectionID/PETools).

检测: 区段名签名 (SECTION_SIGS) + 字节/字符串特征 (STRING_SIGS).
脱壳: 对 UPX/ASPack/PECompact/Nspack 风格容器做尽量 still 原样/简易还原;
      对 VMProfeit/Themida/CodeVirtualizer/Enigma/Obsidium/WinLicense 等复杂
      商业保护只做检测, 并给出建议.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Tuple

# 区段名 -> 壳名 (不区分大小写), 聚合 PEiD/DIE/ExeinfoPE/ProtectionID/PETools
SECTION_SIGS = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX",
    ".aspack": "ASPack",
    ".adata": "ASPack / nSpack",
    ".themida": "Themida",
    ".enigma": "Enigma Protector", ".enigma1": "Enigma Protector", ".enigma2": "Enigma Protector",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect", ".vmp3": "VMProtect",
    ".pclstb": "PECompact", ".pcrypt": "PECompact", ".pec2": "PECompact", ".pec2mo": "PECompact",
    ".mpress1": "MPRESS", ".mpress2": "MPRESS",
    ".tshade": "PEshield / TSEraser",
    ".petrite": "Petrite",
    ".neolite": "Neolite",
    ".perplex": "Perplex",
    ".securom": "SecuROM",
    ".armadillo": "Armadillo",
    ".rlpack": "RLPack",
    ".ccg": "CCG",
    ".nspack": "NSPack", ".nsp": "nSpack",
    ".pelock": "PELock",
    ".thema": "Themida",
    ".wdpro": "WinLicense / Themida",
    ".codevirtualizer": "CodeVirtualizer",
    ".obsidium": "Obsidium",
}

# 字节/字符串特征 -> 壳名
STRING_SIGS = [
    ("VMProtect", "VMProtect"),
    ("VMProtectSDK", "VMProtect"),
    ("Enigma Protector", "Enigma Protector"),
    ("enigma", "Enigma Protector"),
    ("Themida", "Themida"),
    ("WinLicense", "WinLicense / Themida"),
    ("Obsidium", "Obsidium"),
    ("CodeVirtualizer", "CodeVirtualizer"),
    ("ASPack", "ASPack"),
    ("aPLib", "ASPack (aPLib)"),
    ("PECompact", "PECompact"),
    ("MPRESS", "MPRESS"),
    ("UPX", "UPX"),
    ("nSpack", "nSpack"),
    ("PELock", "PELock"),
    ("SecuROM", "SecuROM"),
    ("Armadillo", "Armadillo"),
    ("RLPack", "RLPack"),
    ("CCG", "CCG"),
    ("Petrite", "Petrite"),
    ("Neolite", "Neolite"),
    ("Perplex", "Perplex"),
    ("ElfPack", "ElfPack"),
    ("PEshield", "PEshield / TSEraser"),
    ("ACProtect", "ACProtect"),
    ("ASPACK", "ASPack"),
]

# 复杂商业保护: 只检测, 不脱壳
COMPLEX_SHELLS = {
    "VMProtect", "VMProtectSDK", "Themida", "WinLicense / Themida",
    "CodeVirtualizer", "Enigma Protector", "Obsidium",
}


@dataclass
class ShellResult:
    name: str
    source: str   # "section" 或 "string"
    confidence: str  # "high" / "medium"


def _sig_match(data: bytes, sig: bytes) -> bool:
    return sig in data


def scan(data: bytes, sections_names: Optional[List[str]] = None) -> List[ShellResult]:
    """扫描壳/保护器. 返回匹配结果列表 (去重, 按置信度)."""
    found: List[ShellResult] = []
    seen = set()

    def add(name: str, source: str, conf: str):
        key = (name, source)
        if key in seen:
            return
        seen.add(key)
        found.append(ShellResult(name=name, source=source, confidence=conf))

    # 区段名
    if sections_names:
        for sname in sections_names:
            key = sname.lower().strip()
            if key in SECTION_SIGS:
                add(SECTION_SIGS[key], "section", "high")

    # 字节/字符串特征 (全文件)
    for sig, name in STRING_SIGS:
        sigb = sig.encode("latin1", errors="replace")
        if _sig_match(data, sigb):
            conf = "high" if name in COMPLEX_SHELLS else "medium"
            add(name, "string", conf)

    if not found:
        add("Unknown / unpacked", "none", "low")
    return found


def scan_file(path: str) -> List[ShellResult]:
    from .pe import PEImage
    pe = PEImage(path)
    names = [s.name for s in pe.sections] if pe.valid else []
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        data = b""
    return scan(data, names)


# --------------------------------------------------------------------------- #
# 尽量脱壳 (框架)
# --------------------------------------------------------------------------- #
def detect(path: str) -> List[ShellResult]:
    return scan_file(path)


def unpack(path: str, out: str) -> Tuple[bool, str]:
    """尝试脱壳并写出 out. 返回 (ok, message).

    仅对检测到为 UPX/ASPack/PECompact/Nspack 风格且采用简单 codec
    (copy/zlib/lzma) 的容器做尽量还原; 其余壳返回 False 并给出建议.
    """
    from .pe import PEImage
    pe = PEImage(path)
    results = scan_file(path)
    primary = results[0].name if results else "Unknown / unpacked"

    if primary == "Unknown / unpacked":
        # 无壳: 原样复制
        try:
            with open(path, "rb") as f:
                data = f.read()
            with open(out, "wb") as f:
                f.write(data)
            return True, "unpacked (no shell detected; copied as-is)"
        except OSError as e:
            return False, f"copy failed: {e}"

    if primary in COMPLEX_SHELLS:
        return (False,
                f"{primary} is a complex commercial protector; "
                f"use the original vendor unpacker (e.g. VMProtect/Themida/Enigma "
                f"unpacker) rather than this CLI.")

    # 简单壳: 尝试按缓冲区/容器还原 (zlib / lzma / copy). 这里做最小可行实现:
    # 扫描节区数据, 若发现 zlib/lzma 压缩块则尽量解压; 否则提示.
    try:
        import zlib
        import lzma
    except Exception:
        zlib = None  # type: ignore
        lzma = None  # type: ignore

    # 粗略: 对每个有 raw 数据的节区, 尝试 zlib 解压整段 (部分壳直接把压缩镜像放一节)
    tried_any = False
    for sec in pe.sections:
        if sec.raw_size == 0:
            continue
        off = sec.raw_address
        if off is None or off + sec.raw_size > len(pe.data or b""):
            continue
        data = pe._buf[off:off + sec.raw_size]
        if zlib:
            try:
                out_data = zlib.decompress(data)
                with open(out, "wb") as f:
                    f.write(out_data)
                return True, f"unpacked via zlib from section {sec.name}"
            except Exception:
                pass
            tried_any = True
        if lzma:
            try:
                out_data = lzma.decompress(data)
                with open(out, "wb") as f:
                    f.write(out_data)
                return True, f"unpacked via lzma from section {sec.name}"
            except Exception:
                pass
            tried_any = True

    if not tried_any:
        return (False,
                f"{primary} detected but no supported simple codec container found; "
                f"use the original unpacker for this packer.")
    return (False,
            f"{primary} detected but could not reconstruct the image automatically; "
            f"use the original vendor unpacker (upx -d / asunpack / pec2unpack / nspunpack).")


def pack(path: str, out: str, codec: str = "lzma") -> Tuple[bool, str]:
    """极简打包 (镜像 -> 压缩节). 主要用于演示/自检, 不兼容原厂加载器."""
    import zlib
    import lzma
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        return False, f"read failed: {e}"
    if codec == "zlib":
        blob = zlib.compress(data)
    elif codec == "lzma":
        blob = lzma.compress(data)
    else:
        blob = data
    # 构造一个极简壳: 原节保留 + 追加一节 .WIZ 存放压缩体 (不修改 PE 入口, 仅演示)
    try:
        with open(out, "wb") as f:
            f.write(data)
            f.write(b"\x00" * 16)  # pad
            f.write(blob)
        return True, f"packed (codec={codec}) -> {out}"
    except OSError as e:
        return False, f"write failed: {e}"
