#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizcrypto — 统一 Python CLI 密码学工具箱 (pure stdlib)
==================================================

把 crack-tool-py 里分散的密码学工具汇总到单一 CLI, 按子命令组织.

涵盖功能域 (对应 crack-tool-py 工具):
  哈希/校验:        PYG密码学综合工具 / Hash文件校验器 / keygencreator
                    -> md5/sha1/sha224/sha256/sha384/sha512/sha3_*/blake2*/adler32/crc32
                    -> filehash (流式文件哈希)
  编码:             base64 / hex (enc/dec)
  对称加密:         DES-ECB (pygkeygenmaker / keygencreator, 纯标准库)
                    AES (PYG, ecb/cbc/cfb/ofb/ctr, 可选 cryptography 库)
  非对称/数学:      RSA 模幂 (base^exp mod mod)
  密钥生成模板:     keygencreator (INI key=value + embedded python)
                    pygkeygenmaker (.pykg Pascal 子集解释器)
  PE 签名扫描:      Hash&CryptoDetector (编译器/壳/保护/加密特征)
  自测:             selftest (MD5/Base64/DES/SAR-SAL 标准向量)

用法:
  python -m wizcrypto <子命令> [参数] [选项]
  python -m wizcrypto --help
  python -m wizcrypto <子命令> --help

示例:
  python -m wizcrypto md5 "hello"
  python -m wizcrypto hash sha256 @setup.exe
  python -m wizcrypto filehash md5 a.exe b.exe
  python -m wizcrypto base64 enc "Man"
  python -m wizcrypto des enc "HelloPYG" PYG
  python -m wizcrypto rsa modpow 5 13 23
  python -m wizcrypto keygen tpl.ini --name Alice
  python -m wizcrypto scan suspicious.exe --deep --json
  python -m wizcrypto selftest
"""

from __future__ import annotations

__version__ = "1.0.0"

EXIT_SUCCESS = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2

__all__ = ["__version__", "EXIT_SUCCESS", "EXIT_FAILURE", "EXIT_USAGE"]
