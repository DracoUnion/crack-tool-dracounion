#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizcrypto.aes — AES 加解密 (可选 cryptography 库)

对应 PYG密码学综合工具_5.0.0.5 的 aes 子命令.
若未安装 cryptography, 则 aes 子命令会给出明确提示而不崩溃.
"""

from __future__ import annotations

import binascii
import sys

try:
    from cryptography.hazmat.primitives.ciphers import Cipher
    from cryptography.hazmat.primitives.ciphers.algorithms import AES
    from cryptography.hazmat.primitives.ciphers.modes import CBC, CFB, CTR, ECB, OFB
    CRYPTOGRAPHY = True
except Exception:  # pragma: no cover - 依赖环境问题
    CRYPTOGRAPHY = False

_MODES = {
    "ecb": ECB,
    "cbc": CBC,
    "cfb": CFB,
    "ofb": OFB,
    "ctr": CTR,
}


def _parse_key(s: str, fmt: str) -> bytes:
    if fmt == "hex":
        return binascii.unhexlify(s.strip().replace(" ", ""))
    return s.encode("utf-8")


def _pad_pkcs7(data: bytes, block: int = 16) -> bytes:
    n = block - (len(data) % block)
    return data + bytes([n]) * n


def _unpad_pkcs7(data: bytes, block: int = 16) -> bytes:
    if not data:
        raise ValueError("empty data")
    n = data[-1]
    if n < 1 or n > block or data[-n:] != bytes([n]) * n:
        raise ValueError("invalid PKCS7 padding")
    return data[:-n]


def aes_crypt(action: str, key: bytes, mode: str, iv: bytes,
              data: bytes, pad: str) -> bytes:
    """执行 AES 加/解密, 返回原始字节."""
    if not CRYPTOGRAPHY:
        raise RuntimeError(
            "cryptography 库未安装, 请先执行: pip install cryptography")
    ModeCls = _MODES.get(mode.lower())
    if ModeCls is None:
        raise ValueError("unknown mode %s (valid: ecb/cbc/cfb/ofb/ctr)" % mode)
    if mode.lower() == "ecb":
        cipher_mode = ModeCls()
    else:
        if len(iv) != 16:
            raise ValueError("IV must be 16 bytes (%d given)" % len(iv))
        cipher_mode = ModeCls(iv)
    need_pad = mode.lower() in ("ecb", "cbc") and pad == "pkcs7"
    cipher = Cipher(AES(key), cipher_mode)
    if action == "enc":
        if need_pad:
            data = _pad_pkcs7(data)
        enc = cipher.encryptor()
        return enc.update(data) + enc.finalize()
    dec = cipher.decryptor()
    out = dec.update(data) + dec.finalize()
    if need_pad:
        out = _unpad_pkcs7(out)
    return out


def aes_encrypt(key: str, key_format: str, text: str, mode: str,
                iv: str, iv_format: str, pad: str) -> str:
    """AES 加密, 输出十六进制."""
    key_b = _parse_key(key, key_format)
    if len(key_b) not in (16, 24, 32):
        raise ValueError(
            "AES key must be 16/24/32 bytes (%d given)" % len(key_b))
    iv_b = _parse_key(iv, iv_format)
    out = aes_crypt("enc", key_b, mode, iv_b, text.encode("utf-8"), pad)
    return out.hex()


def aes_decrypt(key: str, key_format: str, hextext: str, mode: str,
                iv: str, iv_format: str, pad: str) -> bytes:
    """AES 解密, 输入十六进制密文, 输出原始字节."""
    key_b = _parse_key(key, key_format)
    if len(key_b) not in (16, 24, 32):
        raise ValueError(
            "AES key must be 16/24/32 bytes (%d given)" % len(key_b))
    iv_b = _parse_key(iv, iv_format)
    try:
        data = binascii.unhexlify(hextext.strip().replace(" ", ""))
    except Exception as e:
        raise ValueError("invalid hex ciphertext: %s" % e)
    return aes_crypt("dec", key_b, mode, iv_b, data, pad)
