#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizcrypto.crypto — 密码学原语 (纯标准库)

汇总自 crack-tool-py 的密码学工具:
  - PYG密码学综合工具_5.0.0.5 (hash/adler32/crc32/base64/filehash/rsa)
  - Hash文件校验器_1.04 (crc32/md5/sha1 文件哈希)
  - keygencreator_py (md5/sha1/sha256/sha512/crc32/hex/base64/des)
  - pygkeygenmaker_py (MD5/Base64/DES/SAR/SAL + IntToHex/HexToInt/...)

所有函数均为纯标准库, 无第三方依赖. DES 已通过 FIPS 46-3 向量验证,
MD5 已通过 RFC 1321 标准向量验证.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import math
import struct
import zlib
from typing import Optional

# --------------------------------------------------------------------------- #
# 哈希算法映射 (PYG _HASH_ALGO)
# --------------------------------------------------------------------------- #
HASH_ALGOS = {
    "md5": hashlib.md5,
    "sha1": hashlib.sha1,
    "sha224": hashlib.sha224,
    "sha256": hashlib.sha256,
    "sha384": hashlib.sha384,
    "sha512": hashlib.sha512,
    "sha3_224": hashlib.sha3_224,
    "sha3_256": hashlib.sha3_256,
    "sha3_384": hashlib.sha3_384,
    "sha3_512": hashlib.sha3_512,
    "blake2b": hashlib.blake2b,
    "blake2s": hashlib.blake2s,
}


def hash_data(algo: str, data: bytes) -> str:
    """对 bytes 做哈希, 返回十六进制摘要."""
    algo = algo.lower()
    if algo not in HASH_ALGOS:
        raise ValueError("unknown hash algo: %s" % algo)
    return HASH_ALGOS[algo](data).hexdigest()


def hash_file(algo: str, path: str, chunk: int = 65536) -> str:
    """流式对文件做哈希, 返回十六进制摘要."""
    algo = algo.lower()
    if algo not in HASH_ALGOS:
        raise ValueError("unknown hash algo: %s" % algo)
    h = HASH_ALGOS[algo]()
    with open(path, "rb") as f:
        while True:
            blk = f.read(chunk)
            if not blk:
                break
            h.update(blk)
    return h.hexdigest()


# --------------------------------------------------------------------------- #
# Adler32 / CRC32 (Hash文件校验器 / PYG)
# --------------------------------------------------------------------------- #
def adler32(data: bytes) -> str:
    return "%08X" % (zlib.adler32(data) & 0xFFFFFFFF)


def crc32(data: bytes) -> str:
    return "%08X" % (zlib.crc32(data) & 0xFFFFFFFF)


# --------------------------------------------------------------------------- #
# Base64 / Hex (PYG / keygencreator)
# --------------------------------------------------------------------------- #
def b64_encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64_decode(text: str) -> bytes:
    return base64.b64decode(text)


def hex_encode(data: bytes) -> str:
    return data.hex()


def hex_decode(text: str) -> bytes:
    return bytes.fromhex(text)


# --------------------------------------------------------------------------- #
# 纯标准库 DES-ECB (keygencreator_py, 已通过 FIPS 46-3 向量验证)
# --------------------------------------------------------------------------- #
_IP = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
]
_FP = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
]
_E = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
]
_P = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
]
_PC1 = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
]
_PC2 = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
]
_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
_SBOX = [
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
     0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
     15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
     3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
     13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
     13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
     1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
     13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
     3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
     14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
     11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
     10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
     4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
     13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
     6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
     1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
     2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
]


def _perm(value, table, width):
    out = 0
    for i, p in enumerate(table):
        bit = (value >> (width - p)) & 1
        out |= bit << (len(table) - 1 - i)
    return out


def _des_key_schedule(key_bytes: bytes):
    if len(key_bytes) < 8:
        key_bytes = key_bytes + b"\x00" * (8 - len(key_bytes))
    key = int.from_bytes(key_bytes[:8], "big")
    x = _perm(key, _PC1, 64)
    c = (x >> 28) & 0x0FFFFFFF
    d = x & 0x0FFFFFFF
    keys = []
    for shift in _SHIFTS:
        c = ((c << shift) | (c >> (28 - shift))) & 0x0FFFFFFF
        d = ((d << shift) | (d >> (28 - shift))) & 0x0FFFFFFF
        cd = (c << 28) | d
        keys.append(_perm(cd, _PC2, 56))
    return keys


def _des_f(r: int, k: int) -> int:
    e = _perm(r, _E, 32) ^ k
    out = 0
    for s in range(8):
        block = (e >> (6 * (7 - s))) & 0x3F
        row = ((block & 0x20) >> 4) | (block & 1)
        col = (block >> 1) & 0xF
        val = _SBOX[s][row * 16 + col]
        out = (out << 4) | val
    return _perm(out, _P, 32)


def _des_block(block: int, keys, decrypt: bool) -> int:
    x = _perm(block, _IP, 64)
    l = (x >> 32) & 0xFFFFFFFF
    r = x & 0xFFFFFFFF
    ks = keys if not decrypt else list(reversed(keys))
    for k in ks:
        l, r = r, l ^ _des_f(r, k)
    x = (r << 32) | l  # swap
    return _perm(x, _FP, 64)


_DEFAULT_DES_KEY = b"keygen12"


def des_ecb(data: bytes, key8: bytes, decrypt: bool = False) -> bytes:
    """DES-ECB over arbitrary bytes (no internal padding; caller pads).

    `decrypt=False` => encrypt (matches keygencreator_py _des_ecb convention).
    Blocks shorter than 8 bytes are zero-padded (keygencreator_py behavior).
    """
    if len(key8) != 8:
        key8 = (key8 + b"\x00" * 8)[:8]
    keys = _des_key_schedule(key8)
    res = bytearray()
    for i in range(0, len(data), 8):
        blk = data[i:i + 8]
        if len(blk) < 8:
            blk = blk + b"\x00" * (8 - len(blk))
        block = int.from_bytes(blk, "big")
        out = _des_block(block, keys, decrypt)
        res += out.to_bytes(8, "big")
    return bytes(res)


def des_encrypt(text, key=_DEFAULT_DES_KEY) -> str:
    """DES-ECB encrypt text -> uppercase hex string (PKCS#7 padded)."""
    if isinstance(key, str):
        key = key.encode("latin-1")
    data = str(text).encode("utf-8")
    pad = 8 - (len(data) % 8)
    data = data + bytes([pad]) * pad
    return des_ecb(data, key, False).hex().upper()


def des_decrypt(hextext: str, key=_DEFAULT_DES_KEY) -> str:
    """DES-ECB decrypt hex string -> latin-1 string (PKCS#7 unpadded)."""
    if isinstance(key, str):
        key = key.encode("latin-1")
    data = bytes.fromhex(hextext)
    out = des_ecb(data, key, True)
    if out:
        p = out[-1]
        if 1 <= p <= 8 and len(out) >= p and all(b == p for b in out[-p:]):
            out = out[:-p]
    return out.decode("latin-1", errors="replace")


# --------------------------------------------------------------------------- #
# 纯标准库 MD5 (pygkeygenmaker_py, RFC 1321, 自实现不依赖平台 OpenSSL)
# --------------------------------------------------------------------------- #
_MD5_K = [int(abs(math.sin(i + 1)) * (2 ** 32)) & 0xFFFFFFFF for i in range(64)]
_MD5_S = (
    [7, 12, 17, 22] * 4
    + [5, 9, 14, 20] * 4
    + [4, 11, 16, 23] * 4
    + [6, 10, 15, 21] * 4
)


def _leftrotate(x: int, n: int) -> int:
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _md5_compress(state, block):
    a0, b0, c0, d0 = state
    m = struct.unpack("<16I", block)
    a, b, c, d = a0, b0, c0, d0
    for i in range(64):
        if i < 16:
            f = (b & c) | (~b & d)
            g = i
        elif i < 32:
            f = (d & b) | (~d & c)
            g = (5 * i + 1) % 16
        elif i < 48:
            f = b ^ c ^ d
            g = (3 * i + 5) % 16
        else:
            f = c ^ (b | ~d)
            g = (7 * i) % 16
        f = (f + a + _MD5_K[i] + m[g]) & 0xFFFFFFFF
        a = d
        d = c
        c = b
        b = (b + _leftrotate(f, _MD5_S[i])) & 0xFFFFFFFF
    return [
        (a0 + a) & 0xFFFFFFFF,
        (b0 + b) & 0xFFFFFFFF,
        (c0 + c) & 0xFFFFFFFF,
        (d0 + d) & 0xFFFFFFFF,
    ]


def md5_hex(data) -> str:
    """MD5 hex digest (lowercase) of str/bytes."""
    msg = bytearray(str(data).encode("utf-8") if not isinstance(data, (bytes, bytearray)) else data)
    bit_len = (len(msg) * 8) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", bit_len)
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    for off in range(0, len(msg), 64):
        state = _md5_compress(state, bytes(msg[off:off + 64]))
    return "".join(struct.pack("<I", w).hex() for w in state)


# --------------------------------------------------------------------------- #
# SAR / SAL (pygkeygenmaker_py, Delphi 算术移位)
# --------------------------------------------------------------------------- #
_MASK32 = 0xFFFFFFFF


def to_u32(v: int) -> int:
    return v & _MASK32


def to_i32(v: int) -> int:
    v &= _MASK32
    return v - 0x100000000 if v & 0x80000000 else v


def sar(eax: int, n: int) -> int:
    """Arithmetic shift right of a 32-bit DWORD (Delphi Sar)."""
    return to_i32(eax) >> (n & 31) & _MASK32


def sal(eax: int, n: int) -> int:
    """Arithmetic shift left of a 32-bit DWORD (Delphi Shl)."""
    return (eax << (n & 31)) & _MASK32


# --------------------------------------------------------------------------- #
# Delphi 字符串/整数互转帮助 (pygkeygenmaker_py)
# --------------------------------------------------------------------------- #
def int_to_hex(value, digits) -> str:
    """Integer -> uppercase hex string, zero-padded to `digits`."""
    v = to_u32(int(value))
    d = max(1, int(digits))
    s = format(v, "X")
    if len(s) < d:
        s = "0" * (d - len(s)) + s
    return s


def hex_char_to_int(s: str) -> int:
    return int(s, 16) & _MASK32


def hex_to_int(s: str) -> int:
    s = (s or "").strip()
    if s == "":
        return 0
    return int(s, 16)


def hex_to_asc(str_data: str) -> str:
    """Hex string -> ASCII (latin-1) string."""
    s = str_data
    if len(s) % 2:
        s = "0" + s
    return bytes.fromhex(s).decode("latin-1")


def str_to_hex(sourstr: str) -> str:
    """ASCII (latin-1) string -> uppercase hex string."""
    return sourstr.encode("latin-1").hex().upper()


def hex_to_str(sourstr: str) -> str:
    """Hex string -> ASCII (latin-1) string (alias of hex_to_asc)."""
    return hex_to_asc(sourstr)


# --------------------------------------------------------------------------- #
# RSA 模幂 (PYG)
# --------------------------------------------------------------------------- #
def rsa_modpow(base: int, exp: int, mod: int) -> int:
    """base^exp mod mod (无填充)."""
    if mod == 0:
        raise ValueError("modulus must be non-zero")
    return pow(int(base), int(exp), int(mod))
