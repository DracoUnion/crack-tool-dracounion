#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizpeid.signatures - 合并的壳/保护器签名库

整合自 crack-tool-py 五个查壳工具的签名特征：
  - Exeinfo PE  (SECTION_SIGS + STRING_SIGS)
  - ProtectionID / PiD (SECTION_SIGS + STRING_SIGS)
  - DIE (Detect It Easy) (SECTION_SIGS + STRING_SIGS)
  - PEiD 0.96 (userdb.txt INI 格式签名数据库 + BUILTIN_SIGNATURES)
  - ScanId (.NET CLR 头检测，不基于签名)

纯 Python 标准库。
"""

import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# 区段名 -> 壳名 (三个 PE 扫描工具的并集，不区分大小写)
# ---------------------------------------------------------------------------
SECTION_SIGS: Dict[str, str] = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX",
    ".aspack": "ASPack",
    ".themida": "Themida",
    ".enigma": "Enigma Protector",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect",
    ".pclstb": "PECompact", ".pcrypt": "PECompact", ".pec2": "PECompact",
    ".pec2mo": "PECompact",
    ".mpress1": "MPRESS", ".mpress2": "MPRESS",
    ".tshade": "PEshield / TSEraser",
    ".petrite": "Petrite",
    ".neolite": "Neolite",
    ".perplex": "Perplex",
    ".securom": "SecuROM",
    ".armadillo": "Armadillo",
    ".rlpack": "RLPack",
    ".ccg": "CCG",
    ".nspack": "NSPack",
    ".pelock": "PELock",
}

# ---------------------------------------------------------------------------
# 字节/字符串特征 -> 壳名 (三个 PE 扫描工具的并集)
# ---------------------------------------------------------------------------
STRING_SIGS: List[Tuple[str, str]] = [
    ("VMProtect", "VMProtect"),
    ("Enigma Protector", "Enigma Protector"),
    ("Themida", "Themida"),
    ("WinLicense", "WinLicense / Themida"),
    ("Obsidium", "Obsidium"),
    ("CodeVirtualizer", "CodeVirtualizer"),
    ("ASPack", "ASPack"),
    ("PECompact", "PECompact"),
    ("MPRESS", "MPRESS"),
    ("SecuROM", "SecuROM"),
    ("Armadillo", "Armadillo"),
    ("RLPack", "RLPack"),
    ("Petrite", "Petrite"),
    ("Neolite", "Neolite"),
    ("CCG", "CCG"),
    ("NSPack", "NSPack"),
    ("PELock", "PELock"),
    ("Yoda's Protector", "Yoda's Protector"),
    ("PE-PROTECT", "PE-PROTECT"),
    ("SafeEngine", "SafeEngine"),
    ("UPXu", "UPX"),
]


# ---------------------------------------------------------------------------
# PEiD 风格签名数据模型
# ---------------------------------------------------------------------------
@dataclass
class Signature:
    name: str
    pattern: List[Optional[int]]      # None 表示 '??' 通配任意字节
    ep_only: bool = False


def _parse_hex_token(tok: str) -> Optional[int]:
    """把一个十六进制字节符号解析为 int；'??' / '?' 返回 None 表示通配。"""
    tok = tok.strip()
    if not tok:
        return None
    if tok in ("??", "?"):
        return None
    try:
        return int(tok, 16) & 0xFF
    except ValueError:
        return None


def parse_signature_pattern(sig_str: str) -> List[Optional[int]]:
    """把 PEiD signature 字符串解析为字节列表 ('??' 为通配符)。"""
    pattern: List[Optional[int]] = []
    for tok in sig_str.split():
        val = _parse_hex_token(tok)
        if val is None and tok not in ("??", "?"):
            continue
        pattern.append(val)
    return pattern


@dataclass
class UserDb:
    signatures: List[Signature] = field(default_factory=list)

    def add(self, sig: Signature) -> None:
        self.signatures.append(sig)


def load_userdb(path: str) -> UserDb:
    """加载 PEiD 风格的签名数据库文件。

    格式:
        ; 注释行
        [签名名称]          -> 新建签名条目
        signature = AA BB ?? CC  -> 十六进制匹配模式
        ep_only = 1         -> 1: 仅扫描入口点区段; 0: 扫描全文件
    """
    db = UserDb()
    current_name: Optional[str] = None
    current_pattern: List[Optional[int]] = []
    current_ep_only = False

    def flush() -> None:
        nonlocal current_name, current_pattern, current_ep_only
        if current_name is not None and current_pattern:
            db.add(Signature(
                name=current_name,
                pattern=list(current_pattern),
                ep_only=current_ep_only,
            ))
        current_name = None
        current_pattern = []
        current_ep_only = False

    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith(";"):
                    continue
                if line.startswith("[") and "]" in line:
                    flush()
                    current_name = line[1:line.index("]")].strip()
                    continue
                if "=" not in line:
                    continue
                key, _, value = line.partition("=")
                key = key.strip().lower()
                value = value.strip()
                if key == "signature":
                    current_pattern = parse_signature_pattern(value)
                elif key == "ep_only":
                    current_ep_only = value in ("1", "true", "yes", "on")
    except OSError as exc:
        raise RuntimeError(f"无法打开签名数据库 {path}: {exc}") from exc
    finally:
        flush()

    return db


# ---------------------------------------------------------------------------
# PEiD 内置 "Special" 签名 (对应原程序 off_401C88 链表)
# ---------------------------------------------------------------------------
BUILTIN_SIGNATURES: List[Signature] = [
    Signature(
        name="Microsoft Visual C++ 6.0",
        ep_only=True,
        pattern=parse_signature_pattern("60 E8 03 00 00 00 EB 58 90 90"),
    ),
    Signature(
        name="Borland Delphi",
        ep_only=True,
        pattern=parse_signature_pattern("E8 ?? ?? ?? ?? 59 83 C2 04 8B FA"),
    ),
    Signature(
        name="UPX",
        ep_only=True,
        pattern=parse_signature_pattern(
            "60 BE ?? ?? ?? ?? 81 EE ?? ?? ?? ?? 83 C6 03"),
    ),
    Signature(
        name="ASPack 1.07b -> Alexey Solodovnikov",
        ep_only=True,
        pattern=parse_signature_pattern(
            "60 E8 ?? ?? ?? ?? 59 81 C1 ?? ?? ?? ?? 8B F1"),
    ),
    Signature(
        name="FSG 1.1 -> bart/xt",
        ep_only=True,
        pattern=parse_signature_pattern(
            "EB 03 59 53 56 51 6A 00 68 ?? ?? ?? ?? FF 35"),
    ),
    Signature(
        name="PEiD",
        ep_only=False,
        pattern=parse_signature_pattern(
            "50 68 ?? ?? ?? ?? 64 FF 35 00 00 00 00 64 89 25 00 00 00 00"),
    ),
]


def default_signatures() -> UserDb:
    """返回默认签名数据库。

    优先加载与本模块同目录的 userdb.txt (随程序一起分发)；
    若不存在则退回内置的少量 Special 签名。
    """
    bundled = os.path.join(os.path.dirname(os.path.abspath(__file__)), "userdb.txt")
    db = UserDb()
    if os.path.isfile(bundled):
        try:
            return load_userdb(bundled)
        except RuntimeError:
            pass
    for sig in BUILTIN_SIGNATURES:
        db.add(sig)
    return db


# ---------------------------------------------------------------------------
# 扫描辅助：模式匹配
# ---------------------------------------------------------------------------
def _match_at(data: bytes, offset: int, pattern: List[Optional[int]],
              end: int) -> bool:
    if offset < 0 or offset + len(pattern) > end:
        return False
    for i, byte in enumerate(pattern):
        if byte is None:
            continue
        if data[offset + i] != byte:
            return False
    return True


def _compile_anchor(pattern: List[Optional[int]]) -> Tuple[int, bytes]:
    """提取模式中第一段连续固定字节作为锚点，用于 bytes.find 快速跳转。"""
    first = next((i for i, b in enumerate(pattern) if b is not None), None)
    if first is None:
        return 0, b""
    j = first
    while j < len(pattern) and pattern[j] is not None:
        j += 1
    return first, bytes(pattern[first:j])


def _find_pattern(data: bytes, pattern: List[Optional[int]],
                  start: int, end: int) -> Optional[int]:
    plen = len(pattern)
    if plen == 0 or start >= end or plen > end - start:
        return None
    anchor_idx, anchor = _compile_anchor(pattern)
    if not anchor:
        for cand in range(start, end - plen + 1):
            if _match_at(data, cand, pattern, end):
                return cand
        return None
    search_from = start
    while True:
        pos = data.find(anchor, search_from, end)
        if pos < 0:
            return None
        cand = pos - anchor_idx
        if cand >= start and _match_at(data, cand, pattern, end):
            return cand
        search_from = pos + 1


# ---------------------------------------------------------------------------
# 统一扫描入口
# ---------------------------------------------------------------------------
@dataclass
class ScanMatch:
    name: str
    offset: int
    scope: str


def scan_signatures(data: bytes, db: UserDb,
                    ep_start: int, ep_end: int,
                    report_all: bool = False) -> List[ScanMatch]:
    """对数据扫描 PEiD 风格签名，返回匹配列表。

    对每条签名:
      - ep_only=True: 仅在 [ep_start, ep_end) 内扫描
      - ep_only=False: 扫描整个文件
    """
    results: List[ScanMatch] = []
    for sig in db.signatures:
        if not sig.pattern:
            continue
        if sig.ep_only:
            start, end = ep_start, min(ep_end, len(data))
            scope = f"entry-point section ({sig.name})"
        else:
            start, end = 0, len(data)
            scope = "whole file"
        found_at = _find_pattern(data, sig.pattern, start, end)
        if found_at is not None:
            results.append(ScanMatch(name=sig.name, offset=found_at, scope=scope))
            if not report_all:
                break
    return results


def scan_section_and_strings(pe_data: bytes, sections,
                             ep_start: int, ep_end: int) -> List[str]:
    """基于区段名 + 字符串特征的壳检测 (Exeinfo PE / ProtectionID / DIE 风格)。"""
    found: List[str] = []

    # 1) 区段名匹配
    for s in sections:
        low = s.name.lower().strip(".")
        for key, pname in SECTION_SIGS.items():
            if key.strip(".") == low and pname not in found:
                found.append(pname)

    # 2) 字符串特征匹配 (全文件)
    for sig, pname in STRING_SIGS:
        if pe_data.find(sig.encode("latin1", "replace")) >= 0 and pname not in found:
            found.append(pname)

    return found
