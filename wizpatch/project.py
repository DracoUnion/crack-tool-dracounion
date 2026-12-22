#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizpatch.project — 项目式补丁 (AT4RE Patcher / dUP2 项目 JSON)

支持的补丁条目 kind:
  offset   文件原始偏移
  va       虚拟地址 (VA = RVA + ImageBase)
  rva      相对虚拟地址
  searchreplace  搜索替换 (支持 ?? 通配符)
  text     正则文本替换 (latin-1 编码)
  registry 注册表补丁 (仅生成 .reg 行, 可选写真实注册表)
  verify   CRC32/MD5/filesize 校验

纯标准库, 参考 at4repatcher_py + dup_py.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import sys
import zlib
from typing import Any, Dict, List, Optional, Tuple

from .pe import PeImage, parse_pe, RELOC_TYPES, DEBUG_TYPES


# --------------------------------------------------------------------------- #
# 错误
# --------------------------------------------------------------------------- #
class PatchError(Exception):
    pass


# --------------------------------------------------------------------------- #
# 数值 / 字节解析
# --------------------------------------------------------------------------- #
def parse_int(value: Any) -> int:
    """Accept int, or a string like '0x1000' / '4096' / '1_000'."""
    if isinstance(value, bool):
        raise ValueError("boolean is not a valid integer")
    if isinstance(value, int):
        return value
    s = str(value).strip()
    if not s:
        raise ValueError("empty integer")
    return int(s, 0)


def parse_hex_bytes(text: str, what: str = "bytes") -> bytes:
    """Parse a hex string ('DEADBEEF', 'DE AD BE EF') into bytes."""
    s = str(text).strip()
    for ch in (" ", "-", ":", "\t", "\n", "\r"):
        s = s.replace(ch, "")
    if not s:
        return b""
    if len(s) % 2 != 0:
        raise ValueError("%s: odd number of hex digits (%d)" % (what, len(s)))
    try:
        return bytes.fromhex(s)
    except ValueError as exc:
        raise ValueError("%s: invalid hex string: %s" % (what, exc))


def parse_pattern(text: str) -> List[Optional[int]]:
    """Parse a search pattern into a list of ints or None (wildcard byte).

    Tokens are whitespace/hyphen separated hex byte pairs; '??', '?' or '*'
    is a single wildcard byte.
    """
    s = str(text).replace("-", " ").replace(",", " ")
    toks = s.split()
    if not toks:
        raise ValueError("empty search pattern")
    pat: List[Optional[int]] = []
    for t in toks:
        if t in ("??", "?", "*"):
            pat.append(None)
        else:
            if len(t) != 2:
                raise ValueError("pattern token %r is not a byte / wildcard" % t)
            pat.append(int(t, 16))
    return pat


def find_pattern(data: bytes, pat: List[Optional[int]], start: int = 0):
    """Yield offsets where `pat` (list of int|None) matches `data`."""
    n = len(pat)
    if n == 0 or n > len(data):
        return
    first = pat[0]
    i = start
    end = len(data) - n
    while i <= end:
        if first is None or data[i] == first:
            ok = True
            for j in range(1, n):
                b = pat[j]
                if b is not None and data[i + j] != b:
                    ok = False
                    break
            if ok:
                yield i
        i += 1


# --------------------------------------------------------------------------- #
# 文件校验
# --------------------------------------------------------------------------- #
def compute_checks(data: bytes) -> dict:
    return {
        "size": len(data),
        "crc32": "%08X" % (zlib.crc32(data) & 0xFFFFFFFF),
        "md5": hashlib.md5(data).hexdigest(),
    }


def check_against(data: bytes, filecheck: dict) -> List[Tuple[str, str, str, bool]]:
    """Return list of (name, expected, actual, ok)."""
    actual = compute_checks(data)
    results: List[Tuple[str, str, str, bool]] = []
    if not filecheck:
        return results
    for key in ("size", "crc32", "md5"):
        if key in filecheck and filecheck[key] is not None:
            exp = filecheck[key]
            if key == "size":
                exp_s = str(exp)
                act_s = str(actual["size"])
                ok = int(exp) == actual["size"]
            else:
                exp_s = str(exp).upper()
                act_s = actual[key]
                ok = (exp_s == act_s)
            results.append((key, exp_s, act_s, ok))
    return results


# --------------------------------------------------------------------------- #
# 注册表占位符解析 (报告用)
# --------------------------------------------------------------------------- #
REG_ROOTS = {
    "HKLM": "HKEY_LOCAL_MACHINE",
    "HKEY_LOCAL_MACHINE": "HKEY_LOCAL_MACHINE",
    "HKCU": "HKEY_CURRENT_USER",
    "HKEY_CURRENT_USER": "HKEY_CURRENT_USER",
    "HKCR": "HKEY_CLASSES_ROOT",
    "HKEY_CLASSES_ROOT": "HKEY_CLASSES_ROOT",
    "HKU": "HKEY_USERS",
    "HKEY_USERS": "HKEY_USERS",
    "HKCC": "HKEY_CURRENT_CONFIG",
    "HKEY_CURRENT_CONFIG": "HKEY_CURRENT_CONFIG",
}


def resolve_registry(registry: List[dict], metadata: dict) -> List[dict]:
    """Resolve %macros% / placeholders in registry entries (report only)."""
    out: List[dict] = []
    for item in registry or []:
        entry = dict(item)
        data = entry.get("data", "")
        if isinstance(data, str):
            for key, val in (metadata or {}).items():
                data = data.replace("%%%s%%" % key, str(val))
            data = data.replace("%s", str(metadata.get("name", "")) if metadata else "")
            entry["data"] = data
        out.append(entry)
    return out


# --------------------------------------------------------------------------- #
# 补丁条目应用
# --------------------------------------------------------------------------- #
def apply_offset(buf: bytearray, pe: PeImage, entry: dict) -> Tuple[int, bytes]:
    offset = parse_int(entry["offset"])
    data = parse_hex_bytes(entry.get("data", ""))
    check = entry.get("check")
    check_bytes = parse_hex_bytes(check) if check else None
    if check_bytes is not None:
        actual = bytes(buf[offset:offset + len(check_bytes)])
        if actual != check_bytes:
            raise PatchError(
                "offset verify failed at 0x%X: expected %s, got %s"
                % (offset, check_bytes.hex(), actual.hex()))
    buf[offset:offset + len(data)] = data
    return offset, data


def apply_va(buf: bytearray, pe: PeImage, entry: dict) -> Tuple[int, bytes]:
    va = parse_int(entry["va"])
    off = pe.va_to_off(va)
    if off is None:
        raise PatchError("VA 0x%08X not mappable to a raw offset" % va)
    entry_apply = {"offset": off, "data": entry.get("data", ""),
                   "check": entry.get("check")}
    return apply_offset(buf, pe, entry_apply)


def apply_rva(buf: bytearray, pe: PeImage, entry: dict) -> Tuple[int, bytes]:
    rva = parse_int(entry["rva"])
    off = pe.rva_to_off(rva)
    if off is None:
        raise PatchError("RVA 0x%08X not mappable to a raw offset" % rva)
    entry_apply = {"offset": off, "data": entry.get("data", ""),
                   "check": entry.get("check")}
    return apply_offset(buf, pe, entry_apply)


def apply_searchreplace(buf: bytearray, pe: PeImage, entry: dict) -> Tuple[int, List[int]]:
    find = parse_pattern(entry["find"])
    replace = parse_hex_bytes(entry.get("replace", ""))
    if len(find) == 0:
        raise PatchError("searchreplace: empty find pattern")
    if len(replace) != len(find):
        raise PatchError(
            "searchreplace: replace length (%d) != find length (%d)"
            % (len(replace), len(find)))
    count_spec = entry.get("count", 1)
    occurrence = entry.get("occurrence", 1)
    matches: List[int] = []
    idx = 0
    while True:
        idx = next(find_pattern(buf, find, idx), None)
        if idx is None:
            break
        matches.append(idx)
        idx += 1
    if not matches:
        raise PatchError("searchreplace: pattern not found")
    if count_spec == "all" or count_spec == 0:
        targets = matches
    else:
        try:
            n = int(count_spec)
        except ValueError:
            n = 1
        if occurrence and 1 <= occurrence <= len(matches):
            targets = [matches[occurrence - 1]]
        else:
            targets = matches[:n]
    applied = 0
    for m in targets:
        buf[m:m + len(replace)] = replace
        applied += 1
    return applied, matches


def apply_text(buf: bytearray, pe: PeImage, entry: dict) -> int:
    """Regex text patch on raw bytes (latin-1 encoding, byte-safe)."""
    pattern = entry["pattern"]
    replacement = entry.get("replacement", "")
    encoding = entry.get("encoding", "latin-1")
    count = entry.get("count", 0)  # 0 = all
    flags = 0
    if entry.get("case_insensitive"):
        flags |= re.IGNORECASE
    try:
        pat_b = pattern.encode(encoding)
        rep_b = replacement.encode(encoding)
    except (UnicodeEncodeError, LookupError) as e:
        raise PatchError("text: cannot encode pattern/replacement as %s: %s"
                         % (encoding, e))
    try:
        rx = re.compile(pat_b, flags)
    except re.error as e:
        raise PatchError("text: invalid regex %r: %s" % (pattern, e))
    new_buf, n = rx.subn(rep_b, bytes(buf), count=count)
    if n == 0:
        raise PatchError("text: pattern did not match: %r" % pattern)
    buf[:] = new_buf
    return n


def apply_registry(entry: dict, apply_write: bool = False) -> Tuple[List[str], bool]:
    """Registry patch. Emits .reg-style lines; optionally writes to real registry."""
    root = entry.get("root", "HKLM")
    key = entry.get("key", "")
    name = entry.get("name", "")
    rtype = entry.get("type", "REG_SZ")
    data = entry.get("data", "")
    emit = entry.get("emit", True)
    lines: List[str] = []
    root_full = REG_ROOTS.get(root, root)
    lines.append("Windows Registry Editor Version 5.00")
    lines.append("")
    lines.append("[%s\\%s]" % (root_full, key))
    if rtype == "REG_DWORD":
        try:
            dw = int(data, 0) & 0xFFFFFFFF
        except ValueError:
            raise PatchError("registry REG_DWORD data must be a number: %r" % data)
        lines.append("\"%s\"=dword:%08X" % (name, dw))
    elif rtype == "REG_BINARY":
        b = parse_hex_bytes(data)
        lines.append("\"%s\"=hex:%s" % (name, b.hex()))
    elif rtype == "REG_EXPAND_SZ":
        lines.append("\"%s\"=hex(2):%s" % (name, data))
    elif rtype == "REG_MULTI_SZ":
        lines.append("\"%s\"=hex(7):%s" % (name, data))
    else:
        lines.append("\"%s\"=\"%s\"" % (name, data))
    wrote = False
    if apply_write:
        try:
            import winreg  # stdlib on Windows
        except ImportError:
            raise PatchError("registry write requested but winreg unavailable "
                             "(not on Windows)")
        hkey_map = {
            "HKEY_LOCAL_MACHINE": winreg.HKEY_LOCAL_MACHINE,
            "HKEY_CURRENT_USER": winreg.HKEY_CURRENT_USER,
            "HKEY_CLASSES_ROOT": winreg.HKEY_CLASSES_ROOT,
            "HKEY_USERS": winreg.HKEY_USERS,
            "HKEY_CURRENT_CONFIG": winreg.HKEY_CURRENT_CONFIG,
        }
        hk = hkey_map.get(root_full)
        if hk is None:
            raise PatchError("unsupported registry root: %s" % root_full)
        try:
            keyh = winreg.CreateKeyEx(hk, key, 0, winreg.KEY_ALL_ACCESS)
            if rtype == "REG_DWORD":
                winreg.SetValueEx(keyh, name, 0, winreg.REG_DWORD, int(data, 0) & 0xFFFFFFFF)
            elif rtype == "REG_BINARY":
                winreg.SetValueEx(keyh, name, 0, winreg.REG_BINARY, parse_hex_bytes(data))
            elif rtype == "REG_MULTI_SZ":
                winreg.SetValueEx(keyh, name, 0, winreg.REG_MULTI_SZ, data.split("\x00"))
            else:
                winreg.SetValueEx(keyh, name, 0, winreg.REG_SZ, data)
            winreg.CloseKey(keyh)
            wrote = True
        except OSError as e:
            raise PatchError("registry write failed: %s" % e)
    return lines, wrote


PATCH_KINDS = ("offset", "va", "rva", "searchreplace", "text",
               "registry", "verify")


def do_verify(buf: bytes, entry: dict) -> bool:
    """Verify CRC32/MD5/filesize of the current buffer. Prints result, returns ok."""
    vtype = entry.get("type", "crc32").lower()
    expected = entry.get("expected")
    if expected is None:
        raise PatchError("verify entry missing 'expected'")
    if vtype == "crc32":
        actual = zlib.crc32(buf) & 0xFFFFFFFF
        ok = (actual == parse_int(expected))
        label = "CRC32"
        aval = "0x%08X" % actual
    elif vtype == "md5":
        actual = hashlib.md5(buf).hexdigest()
        ok = (actual.lower() == str(expected).lower())
        label = "MD5"
        aval = actual
    elif vtype == "filesize":
        actual = len(buf)
        ok = (actual == parse_int(expected))
        label = "filesize"
        aval = str(actual)
    else:
        raise PatchError("unknown verify type: %r" % vtype)
    desc = entry.get("description", "")
    status = "OK" if ok else "FAIL"
    print("[verify] %s %s: expected=%s actual=%s [%s] %s"
          % (label, status, expected, aval, desc,
             "" if ok else "<<< MISMATCH"))
    return ok


def apply_entry(buf: bytearray, pe: PeImage, entry: dict,
                apply_registry_write: bool = False) -> Any:
    kind = entry.get("kind")
    if kind not in PATCH_KINDS:
        raise PatchError("unknown patch kind: %r" % kind)
    if kind == "offset":
        return apply_offset(buf, pe, entry)
    if kind == "va":
        return apply_va(buf, pe, entry)
    if kind == "rva":
        return apply_rva(buf, pe, entry)
    if kind == "searchreplace":
        return apply_searchreplace(buf, pe, entry)
    if kind == "text":
        return apply_text(buf, pe, entry)
    if kind == "registry":
        return apply_registry(entry, apply_write=apply_registry_write)
    if kind == "verify":
        return do_verify(bytes(buf), entry)
    raise PatchError("unsupported kind: %r" % kind)


# --------------------------------------------------------------------------- #
# 项目加载
# --------------------------------------------------------------------------- #
def load_project(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        proj = json.load(f)
    if not isinstance(proj, dict):
        raise PatchError("project JSON must be an object")
    return proj


# --------------------------------------------------------------------------- #
# 子命令实现
# --------------------------------------------------------------------------- #
def cmd_apply(args) -> int:
    with open(args.target, "rb") as fh:
        original = fh.read()

    proj = load_project(args.project)

    # Pre-patch file checks (against original target)
    results = check_against(original, proj.get("filecheck"))
    if results:
        print("File checks (against original target):")
        all_ok = True
        for name, exp, act, ok in results:
            print("  [%s] %-5s expected=%s actual=%s" % (
                "OK" if ok else "FAIL", name, exp, act))
            all_ok = all_ok and ok
        if not all_ok:
            print("ERROR: target failed file check; aborting before any write.",
                  file=sys.stderr)
            return 1

    # Parse PE (needed for VA/RVA modes)
    entries = proj.get("entries") or []
    need_pe = any(e.get("kind") in ("va", "rva") for e in entries)
    pe = None
    if need_pe:
        try:
            pe = parse_pe(original, args.target)
        except Exception as exc:
            print("ERROR: PE parse failed: %s" % exc, file=sys.stderr)
            return 2
        if not pe.is_pe:
            print("ERROR: not a valid PE: %s" % (pe.error or "unknown"),
                  file=sys.stderr)
            return 2

    data = bytearray(original)
    applied = 0
    errors = 0
    apply_reg_write = bool(args.apply_registry)

    for idx, entry in enumerate(entries):
        try:
            res = apply_entry(data, pe, entry, apply_registry_write)
            kind = entry.get("kind")
            if kind == "offset":
                off, blob = res
                print("  entry[%d] offset @0x%X <- %s (%d bytes)" % (
                    idx, off, blob.hex().upper(), len(blob)))
            elif kind in ("va", "rva"):
                off, blob = res
                print("  entry[%d] %s @0x%X -> off 0x%X <- %s" % (
                    idx, kind, parse_int(entry.get("va") or entry.get("rva")),
                    off, blob.hex().upper()))
            elif kind == "searchreplace":
                n, matches = res
                print("  entry[%d] searchreplace: %d occurrence(s) replaced" % (
                    idx, n))
            elif kind == "text":
                print("  entry[%d] text: %d replacement(s)" % (idx, res))
            elif kind == "registry":
                lines, wrote = res
                if lines:
                    for ln in lines[2:]:  # skip header + blank
                        print("  reg: %s" % ln)
            elif kind == "verify":
                pass  # already printed by do_verify
            applied += 1
        except PatchError as exc:
            errors += 1
            print("  entry[%d] ERROR: %s" % (idx, exc), file=sys.stderr)

    # Registry (record only unless --apply-registry)
    registry = resolve_registry(proj.get("registry"), proj.get("metadata"))
    if registry:
        print("Registry entries:")
        for item in registry:
            print("  [%s\\%s] %s = %r (type=%s%s)" % (
                item.get("root", "HKLM"), item.get("path", ""),
                item.get("name", ""), item.get("data", ""),
                item.get("type", "REG_SZ"),
                " (written)" if apply_reg_write else ""))

    # Write output, preserving original mtime by default
    out_path = args.output or proj.get("output") or (args.target + ".patched")
    mtime = os.path.getmtime(args.target)
    with open(out_path, "wb") as fh:
        fh.write(data)
    if not args.no_preserve_time:
        os.utime(out_path, (mtime, mtime))

    print("")
    print("Applied %d patch entr%s, %d error(s)." % (
        applied, "y" if applied == 1 else "ies", errors))
    print("Output written : %s (%d bytes)" % (out_path, len(data)))
    print("MD5            : %s" % hashlib.md5(data).hexdigest())
    print("CRC32          : 0x%08X" % (zlib.crc32(data) & 0xFFFFFFFF))
    if not args.no_preserve_time:
        print("Original date/time preserved from target.")
    return 1 if errors else 0


def cmd_verify(args) -> int:
    with open(args.target, "rb") as fh:
        data = fh.read()
    proj = load_project(args.project)
    results = check_against(data, proj.get("filecheck"))
    if not results:
        print("No filecheck section in project; nothing to verify.")
        return 0
    print("File checks:")
    all_ok = True
    for name, exp, act, ok in results:
        print("  [%s] %-5s expected=%s actual=%s" % (
            "OK" if ok else "FAIL", name, exp, act))
        all_ok = all_ok and ok
    print("Result: %s" % ("PASS" if all_ok else "FAIL"))
    return 0 if all_ok else 1


def cmd_makeproject(args) -> int:
    """Generate a starter project JSON for a single offset/VA patch (dup style)."""
    offset = parse_int(args.offset)
    data = parse_hex_bytes(args.data)
    proj = {
        "name": args.name or "makeproject-generated",
        "description": "generated by wizpatch makeproject",
        "backup": True,
        "filecheck": {},
        "patches": [
            {
                "kind": "offset",
                "offset": "0x%X" % offset,
                "data": data.hex(),
                "description": "offset patch 0x%X" % offset,
            }
        ],
        "post_checks": [],
    }
    out = args.output or "project.json"
    with open(out, "w", encoding="utf-8") as f:
        json.dump(proj, f, indent=2)
        f.write("\n")
    print("wrote project -> %s" % out)
    print("edit it, then: wizpatch apply <target.exe> %s" % out)
    return 0
