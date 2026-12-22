#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizpacker.protectors — 保护器识别与结构分析 (pure stdlib)

整合 crack-tool-py 的保护器工具识别/分析逻辑:
  Themida 3.0.4 / WinLicense, VMProtect 3.6,
  The Enigma Protector 6.80, Obsidium 1.6.9, ASProtect 2.51

注意: VM/反调试引擎为机器码, 本模块不重写保护算法, 聚焦可逆向的
识别与文件格式 (节名/水印/入口熵/数据目录/许可信封封装).
每个保护器暴露:
  detect(pe, data) -> PackerResult
  analyze(pe) -> dict
  parse_license(path) -> dict   # 仅解析信封, 不伪造/解密许可
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import struct
import zlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .pe import PeImage
from .packers import PackerResult


# =====================================================================
# 通用
# =====================================================================
def _ent(b: bytes) -> float:
    if not b:
        return 0.0
    c = __import__("collections").Counter(b)
    n = len(b)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def _section_entropy(pe: PeImage, s) -> float:
    return _ent(pe.data[s.raw_address:s.raw_address + s.raw_size])


def _watermark(data: bytes, marks) -> Optional[str]:
    for m in marks:
        if m in data:
            return m.decode("latin1", "replace")
    return None


from typing import Optional  # noqa: E402


# =====================================================================
# Themida / WinLicense
# =====================================================================
class ThemidaProtector:
    name = "Themida/WinLicense"
    watermarks = (b"Themida", b".winlice", b".boot", b".taggant", b"WinLicense")

    def detect(self, pe: PeImage, data: bytes) -> PackerResult:
        wm = _watermark(data, self.watermarks)
        names = [s.name.lower() for s in pe.sections]
        has_sec = any(n in names for n in (".winlice", ".boot", ".taggant"))
        ep_sec = pe.section_containing_rva(pe.entry_rva)
        ep_high = bool(ep_sec and ep_sec.raw_size
                       and _section_entropy(pe, ep_sec) > 7.2)
        high = [s.name for s in pe.sections
                if s.raw_size and _section_entropy(pe, s) > 7.2]
        inds: List[str] = []
        conf = 0.0
        if has_sec:
            conf = 0.9
            inds.append("Themida sections (.winlice/.boot/.taggant)")
        if wm:
            conf = max(conf, 0.95)
            inds.append("watermark: %s" % wm)
        if ep_high:
            conf = max(conf, 0.6)
            inds.append("entry section high entropy")
        detected = has_sec or bool(wm) or ep_high
        return PackerResult(
            packer="Themida/WinLicense", confidence=conf if detected else 0.0,
            indicators=inds, version=wm,
            unpackable=detected,
            detail={"watermark": wm,
                    "themida_sections": [s.name for s in pe.sections
                                         if s.name.lower()
                                         in (".winlice", ".boot", ".taggant")],
                    "entry_section": ep_sec.name if ep_sec else None,
                    "num_sections": pe.num_sections},
        )

    def analyze(self, pe: PeImage) -> dict:
        ep_sec = pe.section_containing_rva(pe.entry_rva)
        return {
            "file": pe.path,
            "is64": pe.is64,
            "subsystem": pe.subsystem,
            "image_base": hex(pe.image_base),
            "entry_rva": hex(pe.entry_rva),
            "size_of_image": hex(pe.size_of_image),
            "timestamp": pe.timestamp,
            "data_directories": {k: {"rva": hex(v[0]), "size": v[1]}
                                 for k, v in pe.data_dirs.items()},
            "sections": [
                {
                    "name": s.name,
                    "va": hex(s.virtual_address),
                    "vsize": hex(s.virtual_size),
                    "rawsize": hex(s.raw_size),
                    "entropy": round(s.entropy, 3),
                    "flags": ("R" if s.is_readable else "-") +
                             ("W" if s.is_writable else "-") +
                             ("X" if s.is_executable else "-"),
                    "is_entry": (ep_sec is s),
                } for s in pe.sections],
        }

    def parse_license(self, path: str) -> dict:
        data = open(path, "rb").read()
        return {
            "file": path,
            "size": len(data),
            "entropy": round(_ent(data), 3),
            "header_hex": data[:16].hex(),
            "note": "TMLicenseA1.dat 是 Themida 加密许可; 仅解析信封, 不伪造/解密许可。",
        }


# =====================================================================
# VMProtect 3.6
# =====================================================================
class VMProtectProtector:
    name = "VMProtect"
    watermarks = (b"VMProtect", b"VMProtect Software",
                  b".vmp0", b".vmp1", b".mfz")

    def detect(self, pe: PeImage, data: bytes) -> PackerResult:
        wm = _watermark(data, self.watermarks)
        names = [s.name.lower() for s in pe.sections]
        has_sec = (any(n in names for n in (".vmp0", ".vmp1", ".mfz"))
                   or any(n.startswith(".vmp") for n in names))
        ep_sec = pe.section_containing_rva(pe.entry_rva)
        ep_high = bool(ep_sec and ep_sec.raw_size
                       and _section_entropy(pe, ep_sec) > 7.2)
        high = [s.name for s in pe.sections
                if s.raw_size and _section_entropy(pe, s) > 7.2]
        inds: List[str] = []
        conf = 0.0
        if has_sec:
            conf = 0.9
            inds.append("VMProtect sections (.vmp0/.vmp1/.mfz)")
        if wm:
            conf = max(conf, 0.95)
            inds.append("watermark: %s" % wm)
        if ep_high:
            conf = max(conf, 0.6)
            inds.append("entry section high entropy")
        detected = has_sec or bool(wm) or (ep_high and high)
        return PackerResult(
            packer="VMProtect", confidence=conf if detected else 0.0,
            indicators=inds, version=wm,
            unpackable=detected,
            detail={"watermark": wm,
                    "has_vmp_section": has_sec,
                    "entry_section": ep_sec.name if ep_sec else None,
                    "ep_high_entropy": ep_high,
                    "high_entropy_sections": high,
                    "num_sections": pe.num_sections,
                    "sections": [s.name for s in pe.sections],
                    "image_base": hex(pe.image_base),
                    "entry_rva": hex(pe.entry_rva)},
        )

    def analyze(self, pe: PeImage) -> dict:
        ep_sec = pe.section_containing_rva(pe.entry_rva)
        return {
            "file": pe.path,
            "is64": pe.is64,
            "subsystem": pe.subsystem,
            "image_base": hex(pe.image_base),
            "entry_rva": hex(pe.entry_rva),
            "size_of_image": hex(pe.size_of_image),
            "timestamp": pe.timestamp,
            "data_directories": {k: {"rva": hex(v[0]), "size": v[1]}
                                 for k, v in pe.data_dirs.items()},
            "sections": [
                {
                    "name": s.name,
                    "va": hex(s.virtual_address),
                    "vsize": hex(s.virtual_size),
                    "rawsize": hex(s.raw_size),
                    "entropy": round(s.entropy, 3),
                    "flags": ("R" if s.is_readable else "-") +
                             ("W" if s.is_writable else "-") +
                             ("X" if s.is_executable else "-"),
                    "is_entry": (ep_sec is s),
                } for s in pe.sections],
        }

    def parse_license(self, path: str) -> dict:
        data = open(path, "rb").read()
        return {
            "file": path,
            "size": len(data),
            "entropy": round(_ent(data), 3),
            "header_hex": data[:16].hex(),
            "note": "VMProtect 许可/项目为加密信封; 仅解析信封, 不伪造/解密许可。",
        }


# =====================================================================
# The Enigma Protector 6.80
# =====================================================================
class EnigmaProtector:
    name = "Enigma Protector"
    watermarks = (b"The Enigma Protector", b".enigma", b"Enigma Protector")
    INNO_MAGIC = b"rDlPtS"

    def detect(self, pe: PeImage, data: bytes) -> PackerResult:
        wm = _watermark(data, self.watermarks)
        inno = (b"Inno Setup" in data) or (self.INNO_MAGIC in data)
        ep_sec = pe.section_containing_rva(pe.entry_rva)
        inds: List[str] = []
        conf = 0.0
        if wm:
            conf = 0.95
            inds.append("watermark: %s" % wm)
        if inno:
            conf = max(conf, 0.8)
            inds.append("Inno Setup installer (Enigma main EXE inside)")
        detected = bool(wm) or inno
        return PackerResult(
            packer="Enigma Protector", confidence=conf if detected else 0.0,
            indicators=inds,
            version=_enigma_inno_version(data) if inno else wm,
            unpackable=detected,
            detail={"watermark": wm,
                    "is_inno_installer": inno,
                    "inno_version": _enigma_inno_version(data) if inno else None,
                    "entry_section": ep_sec.name if ep_sec else None,
                    "num_sections": pe.num_sections,
                    "sections": [s.name for s in pe.sections],
                    "note": ("Inno 安装包: 真正的 Enigma 主程序在包内,"
                             " 需 innoextract 取出" if inno else "")},
        )

    def analyze(self, pe: PeImage) -> dict:
        ep_sec = pe.section_containing_rva(pe.entry_rva)
        return {
            "file": pe.path,
            "is64": pe.is64,
            "subsystem": pe.subsystem,
            "image_base": hex(pe.image_base),
            "entry_rva": hex(pe.entry_rva),
            "sections": [
                {
                    "name": s.name or "(unnamed)",
                    "va": hex(s.virtual_address),
                    "vsize": hex(s.virtual_size),
                    "rawsize": hex(s.raw_size),
                    "entropy": round(s.entropy, 3),
                    "is_entry": (ep_sec is s),
                } for s in pe.sections],
        }

    def parse_license(self, path: str) -> dict:
        return _enigma_parse_license(path)


def _enigma_inno_version(data: bytes) -> Optional[str]:
    m = re.search(rb"Inno Setup Setup Data \(([0-9.]+)\)", data)
    if m:
        return m.group(1).decode()
    m = re.search(rb"Inno Setup[^\x00]{0,40}", data)
    return m.group(0).decode("latin1", "replace") if m else None


def _enigma_parse_license(path: str) -> dict:
    b = open(path, "rb").read()
    try:
        raw = base64.b64decode(b + b"===")
    except Exception as e:
        return {"file": path, "error": "base64 decode failed: %s" % e}
    text = raw.decode("latin1", "replace")
    user = re.search(r"LCX tab \(([^)]+)\)", text)
    key = re.search(r"LCX tab \([^)]+\)\s*\n\s*([A-Z0-9]{20,})", text)
    cert = "-----BEGIN CERTIFICATE-----" in text
    cn = re.search(r"CN=([^\r\n]+)", text)
    return {
        "file": path,
        "encoded_size": len(b),
        "decoded_size": len(raw),
        "entropy": round(_ent(raw), 3),
        "user": user.group(1) if user else None,
        "license_key": key.group(1)[:64] if key else None,
        "has_certificate": cert,
        "cert_subject_cn": cn.group(1) if cn else None,
        "note": "license5_x64.dat = base64(用户 + 授权密钥 + X.509 证书链)",
    }


# =====================================================================
# Obsidium 1.6.9
# =====================================================================
class ObsidiumProtector:
    name = "Obsidium"
    watermarks = (b"Obsidium", b"Obsidium Software", b"NetLicensing")

    def detect(self, pe: PeImage, data: bytes) -> PackerResult:
        wm = _watermark(data, self.watermarks)
        names = [s.name.lower() for s in pe.sections]
        has_adata = ".adata" in names
        ep_sec = pe.section_containing_rva(pe.entry_rva)
        ep_high = bool(ep_sec and ep_sec.raw_size
                       and _section_entropy(pe, ep_sec) > 7.2)
        high = [s.name for s in pe.sections
                if s.raw_size and _section_entropy(pe, s) > 7.2]
        inds: List[str] = []
        conf = 0.0
        if has_adata:
            conf = 0.9
            inds.append(".adata section present")
        if wm:
            conf = max(conf, 0.95)
            inds.append("watermark: %s" % wm)
        if ep_high:
            conf = max(conf, 0.6)
            inds.append("entry section high entropy")
        detected = has_adata or bool(wm) or (ep_high and high)
        return PackerResult(
            packer="Obsidium", confidence=conf if detected else 0.0,
            indicators=inds, version=wm,
            unpackable=detected,
            detail={"watermark": wm,
                    "has_.adata": has_adata,
                    "entry_section": ep_sec.name if ep_sec else None,
                    "ep_high_entropy": ep_high,
                    "high_entropy_sections": high,
                    "num_sections": pe.num_sections,
                    "sections": [s.name for s in pe.sections],
                    "image_base": hex(pe.image_base),
                    "entry_rva": hex(pe.entry_rva)},
        )

    def analyze(self, pe: PeImage) -> dict:
        ep_sec = pe.section_containing_rva(pe.entry_rva)
        return {
            "file": pe.path,
            "is64": pe.is64,
            "subsystem": pe.subsystem,
            "image_base": hex(pe.image_base),
            "entry_rva": hex(pe.entry_rva),
            "size_of_image": hex(pe.size_of_image),
            "timestamp": pe.timestamp,
            "data_directories": {k: {"rva": hex(v[0]), "size": v[1]}
                                 for k, v in pe.data_dirs.items()},
            "sections": [
                {
                    "name": s.name,
                    "va": hex(s.virtual_address),
                    "vsize": hex(s.virtual_size),
                    "rawsize": hex(s.raw_size),
                    "entropy": round(s.entropy, 3),
                    "flags": ("R" if s.is_readable else "-") +
                             ("W" if s.is_writable else "-") +
                             ("X" if s.is_executable else "-"),
                    "is_entry": (ep_sec is s),
                } for s in pe.sections],
        }

    def parse_license(self, path: str) -> dict:
        data = open(path, "rb").read()
        return {
            "file": path,
            "size": len(data),
            "entropy": round(_ent(data), 3),
            "header_hex": data[:16].hex(),
            "note": "Obsidium 许可/配置为加密信封; 仅解析信封, 不伪造/解密许可。",
        }


# =====================================================================
# ASProtect 2.51
# =====================================================================
class ASProtectProtector:
    name = "ASProtect"
    watermarks = (b"ASProtect", b"ASPack", b"ASPR")
    section_names = (".aspack", ".adata", ".aspr", ".asprotect")

    def detect(self, pe: PeImage, data: bytes) -> PackerResult:
        wm = _watermark(data, self.watermarks)
        targets = [s for s in pe.sections
                   if s.name.lower() in self.section_names]
        if not targets:
            targets = [s for s in pe.sections
                       if s.is_writable and s.is_executable
                       and _section_entropy(pe, s) > 7.2 and s.raw_size > 0]
        ep_sec = pe.section_containing_rva(pe.entry_rva)
        ep_writable = bool(ep_sec and ep_sec.is_writable)
        inds: List[str] = []
        conf = 0.0
        if wm:
            conf = 0.9
            inds.append("watermark: %s" % wm)
        if targets:
            conf = max(conf, 0.8)
            inds.append("ASProtect sections: %s" %
                        ", ".join(s.name for s in targets))
        if ep_writable:
            conf = max(conf, 0.6)
            inds.append("entry in writable section")
        detected = bool(wm) or bool(targets) or ep_writable
        return PackerResult(
            packer="ASProtect", confidence=conf if detected else 0.0,
            indicators=inds,
            unpackable=detected,
            detail={"watermark": wm,
                    "entry_section": ep_sec.name if ep_sec else None,
                    "entry_writable": ep_writable,
                    "aspr_sections": [s.name for s in targets]},
        )

    def analyze(self, pe: PeImage) -> dict:
        ep_sec = pe.section_containing_rva(pe.entry_rva)
        return {
            "file": pe.path,
            "is64": pe.is64,
            "subsystem": pe.subsystem,
            "image_base": hex(pe.image_base),
            "entry_rva": hex(pe.entry_rva),
            "size_of_image": hex(pe.size_of_image),
            "timestamp": pe.timestamp,
            "data_directories": {k: {"rva": hex(v[0]), "size": v[1]}
                                 for k, v in pe.data_dirs.items()},
            "sections": [
                {
                    "name": s.name,
                    "va": hex(s.virtual_address),
                    "vsize": hex(s.virtual_size),
                    "rawsize": hex(s.raw_size),
                    "entropy": round(s.entropy, 3),
                    "flags": ("R" if s.is_readable else "-") +
                             ("W" if s.is_writable else "-") +
                             ("X" if s.is_executable else "-"),
                    "is_entry": (ep_sec is s),
                } for s in pe.sections],
        }

    def parse_license(self, path: str) -> dict:
        data = open(path, "rb").read()
        return {
            "file": path,
            "size": len(data),
            "entropy": round(_ent(data), 3),
            "header_hex": data[:16].hex(),
            "note": "ASProtect 许可为加密信封; 仅解析信封, 不伪造/解密许可。",
        }


# =====================================================================
# 注册表
# =====================================================================
PROTECTORS: Dict[str, Any] = {
    "themida": ThemidaProtector(),
    "vmprotect": VMProtectProtector(),
    "enigma": EnigmaProtector(),
    "obsidium": ObsidiumProtector(),
    "asprotect": ASProtectProtector(),
}

PROTECTOR_ALIASES = {
    "themida": "themida",
    "winlicense": "themida",
    "vmprotect": "vmprotect",
    "enigma": "enigma",
    "obsidium": "obsidium",
    "asprotect": "asprotect",
}


def get_protector(name: str) -> Any:
    key = name.lower()
    if key in PROTECTORS:
        return PROTECTORS[key]
    if key in PROTECTOR_ALIASES:
        return PROTECTORS[PROTECTOR_ALIASES[key]]
    raise PackerError("unknown protector %s (valid: %s)" % (
        name, ", ".join(sorted(PROTECTORS.keys()))))


def list_protectors() -> List[str]:
    return sorted(PROTECTORS.keys())
