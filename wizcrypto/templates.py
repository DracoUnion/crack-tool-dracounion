#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizcrypto.templates — 密钥生成模板引擎

对应 keygencreator_py:
  INI key=value 节 + 嵌入 python 代码块 (```python ... ``` / <python>...</python>),
  受限 eval() 表达式引擎 (md5/sha1/sha256/sha512/crc32/hex/unhex/base64/b64/des),
  {name}/{NAME}/%name%/$NAME 占位符替换.
纯标准库, 不访问网络.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import re
import sys
import zlib
from typing import Optional

from wizcrypto import crypto as _crypto

# --------------------------------------------------------------------------- #
# Crypto helpers exposed to templates (keygencreator_py _HELPER_NAMES)
# --------------------------------------------------------------------------- #
DEFAULT_DES_KEY = b"keygen12"


def _as_bytes(text):
    if isinstance(text, (bytes, bytearray)):
        return bytes(text)
    return str(text).encode("utf-8")


def _md5(text):
    return _crypto.md5_hex(text)


def _sha1(text):
    return hashlib.sha1(_as_bytes(text)).hexdigest()


def _sha256(text):
    return hashlib.sha256(_as_bytes(text)).hexdigest()


def _sha512(text):
    return hashlib.sha512(_as_bytes(text)).hexdigest()


def _crc32(text):
    return format(zlib.crc32(_as_bytes(text)) & 0xFFFFFFFF, "08x")


def _hexenc(text):
    return _as_bytes(text).hex()


def _hexdec(text):
    try:
        return bytes.fromhex(text)
    except ValueError:
        return b""


def _b64enc(text):
    return base64.b64encode(_as_bytes(text)).decode("ascii")


def _b64dec(text):
    try:
        return base64.b64decode(text)
    except (binascii.Error, ValueError):
        return b""


def _des(text, key=DEFAULT_DES_KEY, encrypt=True):
    if isinstance(key, str):
        key = key.encode("latin-1", "ignore")
    out = _crypto.des_ecb(_as_bytes(text), key, encrypt)
    if encrypt:
        return out.hex().upper()
    return out.decode("latin-1", errors="replace")


HELPER_NAMES = {
    "md5": _md5, "sha1": _sha1, "sha256": _sha256, "sha512": _sha512,
    "crc32": _crc32, "hex": _hexenc, "unhex": _hexdec,
    "base64": _b64enc, "b64": _b64enc, "unbase64": _b64dec, "b64decode": _b64dec,
    "des": _des,
}

SAFE_BUILTINS = {
    "len": len, "str": str, "int": int, "hex": _hexenc, "bin": bin,
    "upper": lambda s: str(s).upper(), "lower": lambda s: str(s).lower(),
    "abs": abs, "max": max, "min": min, "sum": sum, "round": round,
    "chr": chr, "ord": ord, "range": range, "enumerate": enumerate,
    "True": True, "False": False, "None": None,
}

_PLACEHOLDER_RE = re.compile(r"\{(\w+)\}|\$\{(\w+)\}|\$\w+|%(\w+)%")
_PY_BLOCK_RE = re.compile(r"```(?:python|py)?\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)
_PY_TAG_RE = re.compile(r"<python>(.*?)</python>", re.DOTALL | re.IGNORECASE)
_FUNC_RE = re.compile(r"^\s*def\s+(generate|keygen|make_key|gen_key|serial)\s*\(", re.MULTILINE)


def _bind_name(text: str, name: str) -> str:
    """Substitute {name}/{NAME}/%name%/$NAME style placeholders."""
    def repl(m):
        token = m.group(1) or m.group(2) or m.group(3) or ""
        low = token.lower()
        if low in ("name", "user", "username"):
            return name.upper() if token.isupper() else name
        return m.group(0)
    text = re.sub(r"\$(NAME|NAME uppercase)", lambda m: name, text)
    text = _PLACEHOLDER_RE.sub(repl, text)
    return text


def _looks_like_expr(value: str) -> bool:
    if not value:
        return False
    if re.search(r"\b(md5|sha1|sha256|sha512|crc32|hex|unhex|base64|b64|des)\s*\(", value):
        return True
    if any(ch in value for ch in "{}%$"):
        return False
    if re.search(r"[+\-*/]", value) and "name" in value.lower():
        return True
    return False


def _eval_expr(expr: str, name: str) -> str:
    env = dict(SAFE_BUILTINS)
    env.update(HELPER_NAMES)
    env["name"] = name
    env["NAME"] = name.upper()
    try:
        return str(eval(expr, {"__builtins__": SAFE_BUILTINS}, env))
    except Exception:
        return _bind_name(expr, name)


def _extract_py_blocks(text: str):
    blocks = []
    for m in _PY_BLOCK_RE.finditer(text):
        blocks.append(m.group(1))
    for m in _PY_TAG_RE.finditer(text):
        blocks.append(m.group(1))
    return blocks


def _parse_ini(text: str):
    """Parse INI-ish [section] + key=value, tolerant of stray lines."""
    sections = {}
    current = "root"
    sections[current] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            sections.setdefault(current, {})
            continue
        if "=" in line:
            key, _, val = line.partition("=")
            sections[current][key.strip()] = val.strip()
    return sections


def parse_template(text: str) -> dict:
    """Auto-detect and parse a keygen template into a structure dict."""
    py_blocks = _extract_py_blocks(text)
    has_func = bool(_FUNC_RE.search(text))
    sections = _parse_ini(text)
    return {
        "raw": text,
        "sections": sections,
        "py_blocks": py_blocks,
        "has_function": has_func,
        "is_python": bool(py_blocks) or has_func,
    }


def _serial_from_sections(sections: dict, name: str) -> str:
    priority = ["serial", "key", "code", "password", "passwd", "token", "reg",
                "registration", "license", "result"]
    flat = {}
    for sec in sections.values():
        for k, v in sec.items():
            flat.setdefault(k.lower(), v)
    for want in priority:
        if want in flat:
            val = flat[want]
            if _looks_like_expr(val):
                return _eval_expr(val, name)
            return _bind_name(val, name)
    for k, v in flat.items():
        if "name" in v.lower():
            return _bind_name(v, name)
    return ""


def _run_py_block(code: str, name: str, index: int = 0) -> str:
    """Execute an embedded python block and return the produced key."""
    env = dict(SAFE_BUILTINS)
    env.update(HELPER_NAMES)
    env["name"] = name
    env["NAME"] = name.upper()
    env["index"] = index
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        exec(compile(code, "<template>", "exec"), env)
        result = None
        for fn in ("generate", "keygen", "make_key", "gen_key", "serial"):
            if callable(env.get(fn)):
                func = env[fn]
                try:
                    import inspect
                    nargs = len(inspect.signature(func).parameters)
                except (TypeError, ValueError):
                    nargs = 1
                result = func(name, index) if nargs >= 2 else func(name)
                break
        if result is None:
            for var in ("key", "serial", "result", "output"):
                if var in env and not callable(env[var]):
                    result = env[var]
                    break
    finally:
        sys.stdout = old
    printed = buf.getvalue().strip()
    if result is not None:
        return str(result).strip()
    return printed


def evaluate_template(parsed: dict, name: str) -> str:
    """Produce the serial for `name` from a parsed template."""
    if parsed["is_python"]:
        code = "\n".join(parsed["py_blocks"]) if parsed["py_blocks"] else parsed["raw"]
        key = _run_py_block(code, name)
        if key:
            return key
    return _serial_from_sections(parsed["sections"], name)
