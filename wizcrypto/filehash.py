#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizcrypto.filehash — 流式多文件多哈希

对应 Hash文件校验器_1.04_py:
  支持 crc32/md5/sha1, 可指定 --algo crc32/md5/sha1/all, 多文件, --output.
"""

from __future__ import annotations

import hashlib
import os
import zlib

CHUNK = 65536

_HASH_ALGO = {
    "md5": hashlib.md5,
    "sha1": hashlib.sha1,
}


def compute_hashes(path: str, algos):
    """返回 {algo: hexdigest} 以及文件大小."""
    size = os.path.getsize(path)
    hashers = {}
    if "crc32" in algos:
        hashers["crc32"] = 0
    if "md5" in algos:
        hashers["md5"] = hashlib.md5()
    if "sha1" in algos:
        hashers["sha1"] = hashlib.sha1()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK)
            if not chunk:
                break
            if "crc32" in hashers:
                hashers["crc32"] = zlib.crc32(chunk, hashers["crc32"])
            if "md5" in hashers:
                hashers["md5"].update(chunk)
            if "sha1" in hashers:
                hashers["sha1"].update(chunk)
    result = {}
    if "crc32" in hashers:
        result["crc32"] = "%08X" % (hashers["crc32"] & 0xFFFFFFFF)
    if "md5" in hashers:
        result["md5"] = hashers["md5"].hexdigest()
    if "sha1" in hashers:
        result["sha1"] = hashers["sha1"].hexdigest()
    return size, result


def fmt_result(path: str, size: int, result: dict, algos) -> str:
    lines = []
    lines.append(os.path.basename(path))
    lines.append("  Size : %d bytes" % size)
    if "crc32" in algos:
        lines.append("  CRC32: %s" % result["crc32"])
    if "md5" in algos:
        lines.append("  MD5  : %s" % result["md5"])
    if "sha1" in algos:
        lines.append("  SHA1 : %s" % result["sha1"])
    return "\n".join(lines)


def resolve_algos(algo_spec: str):
    algos = [a.strip().lower() for a in algo_spec.split(",")]
    valid = {"crc32", "md5", "sha1", "all"}
    for a in algos:
        if a not in valid:
            return None, "unknown algorithm '%s' (valid: crc32, md5, sha1, all)" % a
    if "all" in algos:
        algos = ["crc32", "md5", "sha1"]
    return algos, None
