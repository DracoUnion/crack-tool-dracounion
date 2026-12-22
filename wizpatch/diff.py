#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizpatch.diff — 字节级差分 (sakura_patch 樱花补丁算法)

算法:
  1. 最长公共前缀 (common prefix)
  2. 最长公共后缀 (common suffix, 不与前缀重叠)
  3. 中间区域按「连续不同字节段 (runs)」切分, 每段记录
     {offset, original_bytes, new_bytes}
  未改动区域被前缀/后缀吸收, 差分数据极小. 支持长度变化 (插入/删除),
  应用时按 delta 累加偏移.

纯标准库, 参考 sakura_patch_py.
"""

from __future__ import annotations

import hashlib
import json
import os
import zlib
from typing import Any, Dict, List, Optional, Tuple, Tuple

DIFF_MAGIC = "sakura-patch-diff"
DIFF_VERSION = 1


def read_file(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def crc32_bytes(data: bytes) -> str:
    return "%08X" % (zlib.crc32(data) & 0xFFFFFFFF)


def md5_bytes(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def file_meta(path: str, data: bytes) -> dict:
    return {
        "path": os.path.abspath(path),
        "size": len(data),
        "crc32": crc32_bytes(data),
        "md5": md5_bytes(data),
    }


# --------------------------------------------------------------------------- #
# 差分
# --------------------------------------------------------------------------- #
def compute_diff(orig: bytes, mod: bytes) -> List[dict]:
    """
    计算 orig -> mod 的字节级差分.

    返回 patches 列表, 每项为:
        {"offset": <原始文件中的偏移>, "original": <hex>, "new": <hex>}
    original 段在目标文件该偏移处应逐字节匹配 (用于校验), new 段用于替换.
    支持长度变化 (插入/删除): 应用时按 delta 累加偏移.
    """
    n = min(len(orig), len(mod))

    # 1) 最长公共前缀
    pre = 0
    while pre < n and orig[pre] == mod[pre]:
        pre += 1

    # 2) 最长公共后缀 (不与前缀重叠)
    suf = 0
    while pre + suf < n and orig[len(orig) - 1 - suf] == mod[len(mod) - 1 - suf]:
        suf += 1

    o_start, o_end = pre, len(orig) - suf
    m_start, m_end = pre, len(mod) - suf
    o_len = o_end - o_start
    m_len = m_end - m_start

    patches: List[dict] = []
    i = 0
    while i < o_len or i < m_len:
        ob = orig[o_start + i] if i < o_len else None
        mb = mod[m_start + i] if i < m_len else None
        if ob == mb and ob is not None:
            # 该字节未改动, 跳过
            i += 1
            continue

        # 开始一个连续不同段
        run_off = pre + i
        obuf = bytearray()
        nbuf = bytearray()
        while i < o_len or i < m_len:
            ob = orig[o_start + i] if i < o_len else None
            mb = mod[m_start + i] if i < m_len else None
            if ob == mb and ob is not None:
                break
            if ob is not None:
                obuf.append(ob)
            if mb is not None:
                nbuf.append(mb)
            i += 1

        patches.append({
            "offset": run_off,
            "original": bytes(obuf).hex(),
            "new": bytes(nbuf).hex(),
        })

    return patches


def build_diff_doc(orig_path: str, mod_path: str, orig: bytes, mod: bytes) -> dict:
    """构造完整的差分文档 (dict), 可序列化为 JSON."""
    patches = compute_diff(orig, mod)
    return {
        "magic": DIFF_MAGIC,
        "version": DIFF_VERSION,
        "tool": "sakura_patch",
        "original": file_meta(orig_path, orig),
        "modified": file_meta(mod_path, mod),
        "patch_count": len(patches),
        "patches": patches,
    }


# --------------------------------------------------------------------------- #
# 应用差分
# --------------------------------------------------------------------------- #
def apply_diff_bytes(buf: bytearray, patches: List[dict], verify: bool = True) -> bool:
    """
    在 bytearray buf (原始文件内容) 上就地应用 patches.
    成功返回 True, 校验失败返回 False.
    """
    delta = 0
    for idx, p in enumerate(patches):
        off = p["offset"] + delta
        ob = bytes.fromhex(p["original"]) if p.get("original") else b""
        nb = bytes.fromhex(p["new"]) if p.get("new") else b""

        if ob:
            cur = bytes(buf[off:off + len(ob)])
            if verify and cur != ob:
                return False
        # 替换 (长度可不同)
        buf[off:off + len(ob)] = nb
        delta += len(nb) - len(ob)
    return True


def apply_diff(target: str, diff_path: str, output: Optional[str] = None,
               verify: bool = True) -> Tuple[bool, str]:
    """apply: 读取 diff.json, 应用到 target. 返回 (ok, msg)."""
    try:
        with open(diff_path, "r", encoding="utf-8") as f:
            doc = json.loads(f.read())
    except (OSError, ValueError) as e:
        return False, "无法读取差分文件: %s" % e

    if doc.get("magic") != DIFF_MAGIC:
        return False, "不是有效的樱花差分文件 (magic 不符)"

    try:
        buf = bytearray(read_file(target))
    except OSError as e:
        return False, "无法读取目标文件: %s" % e

    # 整文件 CRC/大小校验 (对应原工具打补丁前的校验)
    if verify:
        exp = doc.get("original", {})
        if "size" in exp and len(buf) != exp["size"]:
            return False, "目标文件大小 %d != 期望原始大小 %d" % (len(buf), exp["size"])
        if "crc32" in exp and crc32_bytes(bytes(buf)) != exp["crc32"]:
            return False, "目标文件 CRC32 与期望原始 CRC32 不符"

    patches = doc.get("patches", [])
    if not apply_diff_bytes(buf, patches, verify=verify):
        return False, "逐段原始字节校验失败 (目标可能已打过补丁或文件错误)"

    out = output if output else target
    try:
        with open(out, "wb") as f:
            f.write(bytes(buf))
    except OSError as e:
        return False, "无法写出: %s" % e

    return True, "已应用 %d 个差分段 -> %s" % (len(patches), out)


# --------------------------------------------------------------------------- #
# 生成自包含补丁脚本 (loader stub)
# --------------------------------------------------------------------------- #
PATCH_SCRIPT_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Self-contained patcher — 由 wizpatch diff 自动生成 (樱花补丁 loader stub 等价物).
把差分应用到目标文件, 还原为修改后的文件. 仅用标准库.

用法:
    python <this>.py <target> [-o out] [--no-verify]
"""
import argparse
import sys
import zlib

META = __META__
PATCHES = __PATCHES__


def _crc32(data):
    return zlib.crc32(data) & 0xFFFFFFFF


def apply(target, output=None, verify=True):
    with open(target, "rb") as f:
        buf = bytearray(f.read())

    if verify:
        exp_size = META["original"]["size"]
        exp_crc = int(META["original"]["crc32"], 16)
        if len(buf) != exp_size:
            sys.stderr.write("Error: size %d != expected %d\n" % (len(buf), exp_size))
            return 1
        if _crc32(bytes(buf)) != exp_crc:
            sys.stderr.write("Error: CRC32 mismatch (target is not the expected original)\n")
            return 1

    delta = 0
    for idx, p in enumerate(PATCHES):
        off = p["offset"] + delta
        ob = bytes.fromhex(p["original"]) if p.get("original") else b""
        nb = bytes.fromhex(p["new"]) if p.get("new") else b""
        if ob:
            cur = bytes(buf[off:off + len(ob)])
            if verify and cur != ob:
                sys.stderr.write("Error: run #%d @0x%X original bytes mismatch\n" % (idx, off))
                return 1
        buf[off:off + len(ob)] = nb
        delta += len(nb) - len(ob)

    out = output if output else target
    with open(out, "wb") as f:
        f.write(bytes(buf))
    print("Patched %d run(s) -> %s" % (len(PATCHES), out))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="patch", description="Apply a wizpatch diff to a target file.")
    ap.add_argument("target", help="要修补的目标文件 (原始文件)")
    ap.add_argument("-o", "--output", default=None, help="输出路径 (默认原地覆盖 target)")
    ap.add_argument("--no-verify", action="store_true", help="跳过 大小/CRC 与逐段原始字节校验")
    args = ap.parse_args(argv)
    return apply(args.target, args.output, verify=not args.no_verify)


if __name__ == "__main__":
    sys.exit(main())
'''


def emit_patch_script(doc: dict) -> str:
    """把差分文档渲染成自包含补丁脚本源码 (字符串)."""
    meta = {
        "original": doc["original"],
        "modified": doc["modified"],
    }
    src = PATCH_SCRIPT_TEMPLATE
    src = src.replace("__META__", repr(meta))
    src = src.replace("__PATCHES__", repr(doc["patches"]))
    return src


# --------------------------------------------------------------------------- #
# verify
# --------------------------------------------------------------------------- #
def verify_diff(target: str, diff_path: str) -> Tuple[bool, str]:
    """verify: 校验目标文件是否匹配差分的原始文件. 返回 (ok, msg)."""
    try:
        with open(diff_path, "r", encoding="utf-8") as f:
            doc = json.loads(f.read())
    except (OSError, ValueError) as e:
        return False, "无法读取差分文件: %s" % e

    if doc.get("magic") != DIFF_MAGIC:
        return False, "不是有效的樱花差分文件"

    try:
        data = read_file(target)
    except OSError as e:
        return False, "无法读取目标文件: %s" % e

    exp = doc.get("original", {})
    ok = True
    parts = []
    if "size" in exp:
        if len(data) == exp["size"]:
            parts.append("size: OK (%d)" % len(data))
        else:
            parts.append("size: FAIL (got %d, expected %d)" % (len(data), exp["size"]))
            ok = False
    if "crc32" in exp:
        got = crc32_bytes(data)
        if got == exp["crc32"]:
            parts.append("crc32: OK (%s)" % got)
        else:
            parts.append("crc32: FAIL (got %s, expected %s)" % (got, exp["crc32"]))
            ok = False
    if "md5" in exp:
        got = md5_bytes(data)
        if got == exp["md5"]:
            parts.append("md5: OK (%s)" % got)
        else:
            parts.append("md5: FAIL (got %s, expected %s)" % (got, exp["md5"]))
            ok = False

    if ok:
        return True, "目标文件与差分原始文件一致, 可以应用补丁. (" + "; ".join(parts) + ")"
    return False, "目标文件与差分原始文件不一致. (" + "; ".join(parts) + ")"
