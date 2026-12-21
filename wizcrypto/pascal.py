#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizcrypto.pascal — .pykg Pascal 子集解释器

对应 pygkeygenmaker_py:
  - 提取 .pykg 二进制包装器中的 UTF-16LE Pascal 源码
  - 微型 Pascal (Delphi) 子集解释器 (var/procedure/begin..end/if/for/assign/field/index)
  - crypto helpers: SAR/SAL/IntToHex/HexToInt/HexToAsc/StrToHex/HexToStr/MD5/Base64/DES
纯标准库.
"""

from __future__ import annotations

import base64
import math
import re
import struct
import sys
from typing import List, Optional, Tuple

from wizcrypto import crypto as _crypto

MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF


def to_u32(v: int) -> int:
    return v & MASK32


def to_i32(v: int) -> int:
    v &= MASK32
    return v - 0x100000000 if v & 0x80000000 else v


def sar(eax: int, n: int) -> int:
    """Arithmetic shift right of a 32-bit DWORD (Delphi Sar)."""
    return to_i32(eax) >> (n & 31) & MASK32


def sal(eax: int, n: int) -> int:
    """Arithmetic shift left of a 32-bit DWORD (Delphi Shl)."""
    return (eax << (n & 31)) & MASK32


def int_to_hex(value, digits) -> str:
    """Integer -> uppercase hex string, zero-padded to `digits`."""
    v = to_u32(int(value))
    d = max(1, int(digits))
    s = format(v, "X")
    if len(s) < d:
        s = "0" * (d - len(s)) + s
    return s


def hex_char_to_int(s: str) -> int:
    return int(s, 16) & MASK32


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


# Pure-Python MD5 (RFC 1321) — re-exported from crypto for the Pascal func table.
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
    if isinstance(data, (bytes, bytearray)):
        msg = bytearray(data)
    else:
        msg = bytearray(str(data).encode("utf-8"))
    bit_len = (len(msg) * 8) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", bit_len)
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    for off in range(0, len(msg), 64):
        state = _md5_compress(state, bytes(msg[off:off + 64]))
    return "".join(struct.pack("<I", w).hex() for w in state)


def base64_encrypt(s) -> str:
    return base64.b64encode(str(s).encode("utf-8")).decode("ascii")


def base64_decrypt(s) -> str:
    raw = base64.b64decode(str(s))
    return raw.decode("latin-1")


# DES-ECB (re-exported from crypto)
des_encrypt = _crypto.des_encrypt
des_decrypt = _crypto.des_decrypt


# --------------------------------------------------------------------------- #
# .pykg binary wrapper -> UTF-16LE Pascal source extraction
# --------------------------------------------------------------------------- #
def extract_pykg_source(path: str) -> str:
    """Read a .pykg file and return the embedded Delphi Pascal source.

    The file is a binary wrapper: header junk, UTF-16LE Pascal source text
    interleaved with 8-byte binary records, and a footer path. Extract maximal
    runs of UTF-16LE printable-ASCII text, keep the part starting at the first
    real `var` declaration, trim footer after the final `end.`.
    """
    with open(path, "rb") as f:
        data = f.read()
    runs: List[str] = []
    i = 0
    n = len(data)
    while i + 1 < n:
        b0 = data[i]
        b1 = data[i + 1]
        if b1 == 0 and (0x20 <= b0 <= 0x7e or b0 in (0x0d, 0x0a)):
            j = i
            while j + 1 < n and data[j + 1] == 0 and (
                0x20 <= data[j] <= 0x7e or data[j] in (0x0d, 0x0a)
            ):
                j += 2
            runs.append(data[i:j].decode("utf-16-le"))
            i = j
        else:
            i += 1
    src = "".join(runs)
    m = re.search(r"(?<![A-Za-z])var[ \t]*\r?\n", src)
    if m:
        src = src[m.start():]
    m = re.search(r"end\.\s*", src)
    if m:
        src = src[: m.end()]
    return src


# --------------------------------------------------------------------------- #
# Tiny Pascal (Delphi) subset interpreter for the .pykg algorithm bodies
# --------------------------------------------------------------------------- #
class PascalError(Exception):
    pass


class _FuncTable:
    def __init__(self, env):
        self.env = env

    def call(self, name: str, args):
        n = name.lower()
        if n == "length":
            if len(args) != 1:
                raise PascalError("Length takes 1 arg")
            return len(self._as_str(args[0]))
        if n == "ord":
            if len(args) != 1:
                raise PascalError("ord takes 1 arg")
            v = args[0]
            if isinstance(v, str):
                return ord(v[0]) if v else 0
            return int(v)
        if n == "inttostr":
            if len(args) != 1:
                raise PascalError("IntToStr takes 1 arg")
            return str(int(args[0]))
        if n == "inttohex":
            if len(args) != 2:
                raise PascalError("IntToHex takes 2 args")
            return int_to_hex(args[0], args[1])
        if n == "hextoint":
            if len(args) != 1:
                raise PascalError("HexToInt takes 1 arg")
            return hex_to_int(self._as_str(args[0]))
        if n == "hexchartoint":
            if len(args) != 1:
                raise PascalError("HexCharToInt takes 1 arg")
            return hex_char_to_int(self._as_str(args[0]))
        if n == "hextoasc":
            if len(args) != 1:
                raise PascalError("HexToAsc takes 1 arg")
            return hex_to_asc(self._as_str(args[0]))
        if n == "strtohex":
            if len(args) != 1:
                raise PascalError("StrToHex takes 1 arg")
            return str_to_hex(self._as_str(args[0]))
        if n in ("hexatostr", "hextostr"):
            return hex_to_str(self._as_str(args[0]))
        if n == "md5":
            if len(args) != 1:
                raise PascalError("MD5 takes 1 arg")
            return md5_hex(args[0])
        if n == "base64encrypt":
            if len(args) != 1:
                raise PascalError("Base64Encrypt takes 1 arg")
            return base64_encrypt(args[0])
        if n == "base64decrypt":
            if len(args) != 1:
                raise PascalError("Base64Decrypt takes 1 arg")
            return base64_decrypt(args[0])
        if n == "desencrypt":
            if len(args) != 2:
                raise PascalError("DESEncrypt takes 2 args")
            return des_encrypt(args[0], args[1])
        if n == "desdecrypt":
            if len(args) != 2:
                raise PascalError("DESDecrypt takes 2 args")
            return des_decrypt(args[0], args[1])
        if n == "sar":
            if len(args) != 2:
                raise PascalError("SAR takes 2 args")
            return sar(args[0], args[1])
        if n == "sal":
            if len(args) != 2:
                raise PascalError("SAL takes 2 args")
            return sal(args[0], args[1])
        raise PascalError("unknown function: %s" % name)

    @staticmethod
    def _as_str(v):
        if isinstance(v, str):
            return v
        return str(v)


class _Env:
    def __init__(self, name: str, machine: str):
        self.vars = {}
        self.fields = {
            ("edtname", "text"): name,
            ("edtmachinecode", "text"): machine,
            ("edtsn", "text"): "",
        }

    def field_get(self, obj: str, field: str):
        return self.fields.get((obj.lower(), field.lower()), "")

    def field_set(self, obj: str, field: str, value):
        self.fields[(obj.lower(), field.lower())] = value


# ---------- tokenizer ----------
_TOKEN_RE = re.compile(
    r'''(?P<ws>\s+)
        |(?P<comment>\{[\s\S]*?\})
        |(?P<linecomment>//[^\r\n]*)
        |(?P<str>'(?:[^']|'')*')
        |(?P<hex>\$[0-9A-Fa-f]+)
        |(?P<num>\d+(?:\.\d+)?)
        |(?P<ident>[A-Za-z_][A-Za-z0-9_]*)
        |(?P<op>:=|<=|>=|<>|[=<>+\-*/\(\)\[\],.;:])
    ''', re.VERBOSE)


def _tokenize(text: str):
    tokens = []
    for m in _TOKEN_RE.finditer(text):
        kind = m.lastgroup
        val = m.group()
        if kind in ("ws", "comment", "linecomment"):
            continue
        if kind == "str":
            val = val[1:-1].replace("''", "'")
        elif kind == "hex":
            val = int(val[1:], 16)
        elif kind == "num":
            if "." in val:
                val = float(val)
            else:
                val = int(val)
        tokens.append((kind, val))
    tokens.append(("EOF", None))
    return tokens


_KEYWORDS = {
    "and", "or", "not", "if", "then", "else", "for", "to", "downto", "do",
    "begin", "end", "procedure", "var", "integer", "int64", "string",
    "true", "false",
}


class _Parser:
    def __init__(self, env):
        self.env = env
        self.tokens = []
        self.pos = 0

    def parse_program(self, text: str):
        self.tokens = _tokenize(text)
        self.pos = 0
        self._eat("var")
        var_decls = []
        while self._cur()[0] == "ident" and self._cur()[1].lower() not in (
            "procedure", "begin"
        ):
            names = []
            while True:
                names.append(self._cur()[1].lower())
                self._advance()
                if self._cur()[0] == "op" and self._cur()[1] == ",":
                    self._advance()
                    continue
                break
            self._expect("op", ":")
            tkind, tval = self._cur()
            if tkind != "ident":
                raise PascalError("expected type name, got %r" % ((tkind, tval),))
            self._advance()
            self._expect("op", ";")
            default = 0 if tval.lower() in ("integer", "int64") else ""
            for nm in names:
                self.env.vars[nm] = default
            var_decls.append((names, tval.lower()))
        procs = {}
        while self._cur()[0] == "ident" and self._cur()[1].lower() == "procedure":
            self._advance()
            pname = self._cur()[1].lower()
            self._advance()
            self._expect("op", ";")
            body = self._parse_block()
            procs[pname] = body
        self._expect("ident", "begin")
        main_block = self._parse_stmt_list(terminator="end")
        self._expect("ident", "end")
        self._expect("op", ".")
        return var_decls, procs, main_block

    def _parse_block(self):
        self._expect("ident", "begin")
        stmts = self._parse_stmt_list(terminator="end")
        self._expect("ident", "end")
        self._eat(";")
        return stmts

    def _parse_stmt_list(self, terminator: str):
        stmts = []
        while True:
            kind, val = self._cur()
            if kind == "EOF":
                break
            if kind == "ident" and val.lower() == terminator:
                break
            stmts.append(self._parse_stmt())
        return stmts

    def _parse_stmt(self):
        kind, val = self._cur()
        if kind == "ident" and val.lower() == "if":
            return self._parse_if()
        if kind == "ident" and val.lower() == "for":
            return self._parse_for()
        if kind == "ident" and val.lower() == "begin":
            return self._parse_block()
        name = self._cur()[1]
        self._advance()
        target = ("var", name.lower())
        while True:
            if self._cur()[0] == "op" and self._cur()[1] == ".":
                self._advance()
                fkind, fval = self._cur()
                if fkind != "ident":
                    raise PascalError("expected field name after .")
                self._advance()
                target = ("field", target, fval.lower())
            elif self._cur()[0] == "op" and self._cur()[1] == "[":
                self._advance()
                idx = self._parse_expr()
                self._expect("op", "]")
                target = ("index", target, idx)
            else:
                break
        if self._cur()[0] == "op" and self._cur()[1] == ":=":
            self._advance()
            expr = self._parse_expr()
            self._eat(";")
            return ("assign", target, expr)
        if target[0] != "var":
            raise PascalError("unexpected statement target: %r" % (target,))
        self._eat(";")
        return ("call", name.lower(), [])

    def _parse_if(self):
        self._advance()
        cond = self._parse_expr()
        self._expect_keyword("then")
        then_branch = self._parse_stmt()
        else_branch = None
        if self._cur()[0] == "ident" and self._cur()[1].lower() == "else":
            self._advance()
            else_branch = self._parse_stmt()
        return ("if", cond, then_branch, else_branch)

    def _parse_for(self):
        self._advance()
        var = self._cur()[1].lower()
        self._advance()
        self._expect("op", ":=")
        start = self._parse_expr()
        down = False
        if self._cur()[0] == "ident" and self._cur()[1].lower() == "downto":
            self._advance()
            down = True
        else:
            self._expect_keyword("to")
        end = self._parse_expr()
        self._expect_keyword("do")
        body = self._parse_stmt()
        return ("for", var, start, end, down, body)

    def _parse_expr(self):
        return self._parse_or()

    def _parse_or(self):
        node = self._parse_and()
        while self._cur()[0] == "ident" and self._cur()[1].lower() == "or":
            self._advance()
            rhs = self._parse_and()
            node = ("bin", "or", node, rhs)
        return node

    def _parse_and(self):
        node = self._parse_not()
        while self._cur()[0] == "ident" and self._cur()[1].lower() == "and":
            self._advance()
            rhs = self._parse_not()
            node = ("bin", "and", node, rhs)
        return node

    def _parse_not(self):
        if self._cur()[0] == "ident" and self._cur()[1].lower() == "not":
            self._advance()
            return ("un", "not", self._parse_not())
        return self._parse_rel()

    def _parse_rel(self):
        node = self._parse_add()
        while self._cur()[0] == "op" and self._cur()[1] in ("=", "<>", "<", ">", "<=", ">="):
            op = self._cur()[1]
            self._advance()
            rhs = self._parse_add()
            node = ("bin", op, node, rhs)
        return node

    def _parse_add(self):
        node = self._parse_mul()
        while self._cur()[0] == "op" and self._cur()[1] in ("+", "-"):
            op = self._cur()[1]
            self._advance()
            rhs = self._parse_mul()
            node = ("bin", op, node, rhs)
        return node

    def _parse_mul(self):
        node = self._parse_unary()
        while self._cur()[0] == "op" and self._cur()[1] in ("*", "/", "div", "mod"):
            op = self._cur()[1]
            self._advance()
            rhs = self._parse_unary()
            node = ("bin", op, node, rhs)
        return node

    def _parse_unary(self):
        if self._cur()[0] == "op" and self._cur()[1] in ("+", "-"):
            op = self._cur()[1]
            self._advance()
            return ("un", op, self._parse_unary())
        return self._parse_primary()

    def _parse_primary(self):
        kind, val = self._cur()
        if kind == "str":
            self._advance()
            return ("lit", val)
        if kind == "num" or kind == "hex":
            self._advance()
            return ("lit", val)
        if kind == "ident" and val.lower() in ("true", "false"):
            self._advance()
            return ("lit", val.lower() == "true")
        if kind == "op" and val == "(":
            self._advance()
            node = self._parse_expr()
            self._expect("op", ")")
            return node
        if kind == "ident":
            name = val
            self._advance()
            if self._cur()[0] == "op" and self._cur()[1] == "(":
                self._advance()
                args = []
                if not (self._cur()[0] == "op" and self._cur()[1] == ")"):
                    while True:
                        args.append(self._parse_expr())
                        if self._cur()[0] == "op" and self._cur()[1] == ",":
                            self._advance()
                            continue
                        break
                self._expect("op", ")")
                node = ("call", name, args)
            else:
                node = ("var", name)
            while True:
                if self._cur()[0] == "op" and self._cur()[1] == ".":
                    self._advance()
                    fkind, fval = self._cur()
                    if fkind != "ident":
                        raise PascalError("expected field name after .")
                    self._advance()
                    node = ("field", node, fval.lower())
                elif self._cur()[0] == "op" and self._cur()[1] == "[":
                    self._advance()
                    idx = self._parse_expr()
                    self._expect("op", "]")
                    node = ("index", node, idx)
                else:
                    break
            return node
        raise PascalError("unexpected token in expression: %r" % (self._cur(),))

    def _cur(self):
        return self.tokens[self.pos]

    def _advance(self):
        self.pos += 1

    def _expect(self, kind, val=None):
        k, v = self._cur()
        if k != kind or (val is not None and v.lower() != str(val).lower()):
            raise PascalError("expected %s %r, got %r" % (kind, val, (k, v)))
        self._advance()

    def _expect_keyword(self, word: str):
        k, v = self._cur()
        if k != "ident" or v.lower() != word.lower():
            raise PascalError("expected keyword %s, got %r" % (word, (k, v)))
        self._advance()

    def _eat(self, val):
        k, v = self._cur()
        if k == "ident" and v.lower() == str(val).lower():
            self._advance()
            return True
        if k == "op" and v == val:
            self._advance()
            return True
        return False


# ---------- interpreter ----------
class _Interpreter:
    def __init__(self, env, procs, funcs):
        self.env = env
        self.procs = procs
        self.funcs = funcs

    def run_block(self, stmts):
        for s in stmts:
            self.run_stmt(s)

    def run_stmt(self, s):
        if isinstance(s, list):
            self.run_block(s)
            return
        t = s[0]
        if t == "assign":
            _, target, expr = s
            val = self.eval_expr(expr)
            self.assign(target, val)
        elif t == "call":
            _, name, args = s
            self.run_proc(name, [self.eval_expr(a) for a in args])
        elif t == "if":
            _, cond, then_b, else_b = s
            if self._truthy(self.eval_expr(cond)):
                self.run_stmt(then_b)
            elif else_b is not None:
                self.run_stmt(else_b)
        elif t == "for":
            _, var, start, end, down, body = s
            var = var.lower()
            lo = self._to_int(self.eval_expr(start))
            hi = self._to_int(self.eval_expr(end))
            self.env.vars[var] = lo
            if down:
                while self.env.vars[var] >= hi:
                    self.run_stmt(body)
                    self.env.vars[var] -= 1
            else:
                while self.env.vars[var] <= hi:
                    self.run_stmt(body)
                    self.env.vars[var] += 1
        else:
            raise PascalError("unknown statement: %r" % (t,))

    def assign(self, target, value):
        t = target[0]
        if t == "var":
            self.env.vars[target[1].lower()] = value
        elif t == "field":
            obj_node = target[1]
            if obj_node[0] != "var":
                raise PascalError("bad field object")
            self.env.field_set(obj_node[1], target[2], value)
        elif t == "index":
            arr = self.eval_expr(target[1])
            idx = self._to_int(self.eval_expr(target[2]))
            if isinstance(arr, str):
                return  # strings immutable; writes ignored
            raise PascalError("cannot assign to index of non-string")

    def eval_expr(self, e):
        t = e[0]
        if t == "lit":
            return e[1]
        if t == "var":
            return self.env.vars.get(e[1].lower(), "")
        if t == "field":
            obj_node = e[1]
            if obj_node[0] != "var":
                raise PascalError("bad field object")
            return self.env.field_get(obj_node[1].lower(), e[2].lower())
        if t == "index":
            arr = self.eval_expr(e[1])
            idx = self._to_int(self.eval_expr(e[2]))
            if isinstance(arr, str):
                if 1 <= idx <= len(arr):
                    return ord(arr[idx - 1])
                return 0
            if isinstance(arr, (list, tuple)):
                if 0 <= idx < len(arr):
                    return arr[idx]
                return 0
            return 0
        if t == "un":
            v = self.eval_expr(e[2])
            if e[1] == "not":
                return not self._truthy(v)
            if e[1] == "-":
                return -self._to_int(v)
            return +self._to_int(v)
        if t == "bin":
            return self._binop(e[1], self.eval_expr(e[2]), self.eval_expr(e[3]))
        if t == "call":
            return self.funcs.call(e[1], [self.eval_expr(a) for a in e[2]])
        raise PascalError("unknown expr: %r" % (t,))

    def _binop(self, op, a, b):
        if op == "+":
            if isinstance(a, str) or isinstance(b, str):
                return str(a) + str(b)
            return self._to_int(a) + self._to_int(b)
        if op == "-":
            return self._to_int(a) - self._to_int(b)
        if op == "*":
            return self._to_int(a) * self._to_int(b)
        if op == "/":
            return self._to_int(a) / self._to_int(b)
        if op == "div":
            return self._to_int(a) // self._to_int(b)
        if op == "mod":
            return self._to_int(a) % self._to_int(b)
        if op == "=":
            return a == b
        if op == "<>":
            return a != b
        if op == "<":
            return self._cmp(a, b) < 0
        if op == ">":
            return self._cmp(a, b) > 0
        if op == "<=":
            return self._cmp(a, b) <= 0
        if op == ">=":
            return self._cmp(a, b) >= 0
        if op == "and":
            return self._truthy(a) and self._truthy(b)
        if op == "or":
            return self._truthy(a) or self._truthy(b)
        raise PascalError("bad op %r" % op)

    def _cmp(self, a, b):
        if isinstance(a, str) or isinstance(b, str):
            sa, sb = str(a), str(b)
            return (sa > sb) - (sa < sb)
        return (self._to_int(a) > self._to_int(b)) - (self._to_int(a) < self._to_int(b))

    def _to_int(self, v):
        if isinstance(v, bool):
            return 1 if v else 0
        if isinstance(v, str):
            if v == "":
                return 0
            try:
                return int(v)
            except ValueError:
                return 0
        return int(v)

    def _truthy(self, v):
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            return v != ""
        return v != 0

    def run_proc(self, name: str, args):
        name = name.lower()
        if name not in self.procs:
            raise PascalError("unknown procedure: %s" % name)
        self.run_block(self.procs[name])


def parse_and_run(text: str, name: str, machine: str):
    env = _Env(name, machine)
    funcs = _FuncTable(env)
    parser = _Parser(env)
    var_decls, procs, main_block = parser.parse_program(text)
    interp = _Interpreter(env, procs, funcs)
    if "init" in procs:
        interp.run_block(procs["init"])
    interp.run_block(main_block)
    return env.field_get("edtSn", "Text"), env


def run_pykg(template: str, name: str, machine: str = ""):
    text = extract_pykg_source(template)
    serial, env = parse_and_run(text, name, machine)
    return serial, text, env


# --------------------------------------------------------------------------- #
# Embedded Python template support (for `run`)
# --------------------------------------------------------------------------- #
_PY_FENCE_RE = re.compile(r"```python\s*(.*?)\s*```", re.DOTALL | re.IGNORECASE)


def extract_embedded_python(text: str) -> Optional[str]:
    m = _PY_FENCE_RE.search(text)
    if m:
        return m.group(1)
    return None


# --------------------------------------------------------------------------- #
# Selftest
# --------------------------------------------------------------------------- #
def cmd_selftest() -> int:
    import hashlib
    failures = []
    canon_abc = "900150983cd24fb0d6968f7ac8a317f8"
    platform_abc = hashlib.md5(b"abc").hexdigest()
    md5_abc = md5_hex("abc")
    if platform_abc == canon_abc:
        if md5_abc != canon_abc:
            failures.append(('MD5("abc")', md5_abc, canon_abc))
    else:
        if md5_abc != platform_abc:
            failures.append(('MD5("abc") vs hashlib', md5_abc, platform_abc))
    if md5_hex("") != "d41d8cd98f00b204e9800998ecf8427e":
        failures.append(('MD5("")', md5_hex(""), "d41d8cd98f00b204e9800998ecf8427e"))
    if md5_hex("message digest") != "f96b697d7cb7938d525a2f31aaf161d0":
        failures.append(('MD5("message digest")', md5_hex("message digest"),
                         "f96b697d7cb7938d525a2f31aaf161d0"))

    b64 = base64_encrypt("Man")
    if b64 != "TWFu":
        failures.append(('Base64Encrypt("Man")', b64, "TWFu"))
    if base64_decrypt("TWFu") != "Man":
        failures.append(('Base64Decrypt("TWFu")', base64_decrypt("TWFu"), "Man"))

    key = bytes.fromhex("133457799BBCDFF1")
    pt = bytes.fromhex("0123456789ABCDEF")
    ct = _crypto.des_ecb(pt, key, False)
    if ct.hex().upper() != "85E813540F0AB405":
        failures.append(('DES block', ct.hex().upper(), "85E813540F0AB405"))
    pt2 = _crypto.des_ecb(ct, key, True)
    if pt2 != pt:
        failures.append(('DES decrypt', pt2.hex(), pt.hex()))

    enc = des_encrypt("HelloPYG", "PYG")
    if des_decrypt(enc, "PYG") != "HelloPYG":
        failures.append(('DES wrapper roundtrip', enc, "roundtrip failed"))

    if sar(0x80000000, 1) != 0xC0000000:
        failures.append(('SAR(0x80000000,1)', hex(sar(0x80000000, 1)), "0xc0000000"))
    if sal(0x00000001, 28) != 0x10000000:
        failures.append(('SAL(1,28)', hex(sal(0x00000001, 28)), "0x10000000"))

    print("selftest:")
    if failures:
        print("  FAILED:")
        for name, got, want in failures:
            print("    %s: got %r want %r" % (name, got, want))
        return EXIT_FAILURE
    print("  MD5(" + '"abc"' + ") OK (platform=%s)" % (
        "conformant" if platform_abc == canon_abc else "instrumented/cross-checked"))
    print('  MD5("") + MD5("message digest") canonical vectors OK')
    print('  Base64("Man")<->"TWFu" OK')
    print('  DES FIPS vector 133457799BBCDFF1/0123456789ABCDEF -> 85E813540F0AB405 OK')
    print("  DES wrapper roundtrip + SAR/SAL OK")
    return EXIT_SUCCESS


# EXIT codes imported lazily to avoid circular import; define here too.
EXIT_SUCCESS = 0
EXIT_FAILURE = 1
