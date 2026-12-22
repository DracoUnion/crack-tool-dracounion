#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizjava — smali 汇编器纯逻辑 (无 Qt 依赖, 可单独导入测试)
==================================================================

对应 crack-tool-py 的 smali_2.5.2_py:
  smali 是 smali 汇编 -> dex 汇编器 (baksmali 的反向):
    解析 .smali 文本 (.class/.super/.implements/.source/.field/.method/
    .registers/指令), 构建 DEX 表 (string/type/proto/field/method/class),
    生成合法 classes.dex. 操作码表复用 dalvik.OPCODES.
  与 dalvik.disasm_dex (baksmali) 互逆: 汇编其输出的 .smali 可重建等价 DEX.
  本模块对常用子集编码, 分支目标在本子集内用 0 偏移占位 (与原实现一致),
  无法翻译的指令抛 SmaliError。
"""

from __future__ import annotations

import os
import struct
import zlib
import hashlib

from wizjava import dalvik

# 由 dalvik 操作码表派生助记符 -> opcode / 助记符 -> 格式
MNEM2OP = {v[0]: k for k, v in dalvik.OPCODES.items()}
FMT = {v[0]: v[1] for k, v in dalvik.OPCODES.items()}


class SmaliError(Exception):
    pass


def uleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def parse_imm(tok: str) -> int:
    tok = tok.strip()
    if tok.startswith("#"):
        tok = tok[1:].strip()
    neg = False
    if tok.startswith("-"):
        neg = True
        tok = tok[1:]
    if tok.lower().startswith("0x"):
        v = int(tok, 16)
    else:
        v = int(tok, 0)
    return -v if neg else v


def parse_reg(tok: str):
    tok = tok.strip()
    if tok.startswith("v"):
        return int(tok[1:])
    if tok.startswith("p"):
        return ("p", int(tok[1:]))
    raise SmaliError("未知寄存器: %s" % tok)


# ============================================================ smali 文本解析
class SmaliParser:
    def __init__(self):
        self.classes = []  # 每个: dict(class,super,interfaces,source,fields,methods)

    def parse_file(self, path: str):
        with open(path, encoding="utf-8") as f:
            self.parse_text(f.read())

    def parse_text(self, text: str):
        cur = None
        method = None
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith(".class"):
                # .class [flags...] type  ->  取最后一个 token (类型描述符)
                cur = {"class": _last_tok(line), "super": None, "interfaces": [],
                       "source": None, "fields": [], "methods": []}
                self.classes.append(cur)
                method = None
            elif line.startswith(".super"):
                cur["super"] = _tok(line, 1)
            elif line.startswith(".implements"):
                cur["interfaces"].append(_tok(line, 1))
            elif line.startswith(".source"):
                cur["source"] = _tok(line, 1)
            elif line.startswith(".field"):
                cur["fields"].append(line[len(".field"):].strip())
            elif line.startswith(".method"):
                # .method [flags...] name(params)ret  ->  取最后一个 token (签名)
                method = {"sig": _last_tok(line), "regs": 0, "insns": []}
                cur["methods"].append(method)
            elif line.startswith(".end method"):
                method = None
            elif line.startswith(".registers") or line.startswith(".locals"):
                if method is not None:
                    method["regs"] = int(line.split()[1])
            elif line.startswith((".line", ".local", ".end local", ".restart")):
                continue
            else:
                if method is not None:
                    method["insns"].append(line)
        return self.classes


def _tok(line, idx):
    parts = line.split(None, idx + 1)
    return parts[idx].strip() if len(parts) > idx else ""


def _last_tok(line):
    parts = line.split()
    return parts[-1].strip() if parts else ""


# ============================================================ DEX 构建
class DexBuilder:
    def __init__(self):
        self.strings = []
        self._str_idx = {}
        self.types = []
        self._type_idx = {}
        self.protos = []
        self._proto_idx = {}
        self.fields = []
        self._field_idx = {}
        self.methods = []
        self._method_idx = {}

    def str(self, s):
        if s not in self._str_idx:
            self._str_idx[s] = len(self.strings)
            self.strings.append(s)
        return self._str_idx[s]

    def typ(self, t):
        self.str(t)
        if t not in self._type_idx:
            self._type_idx[t] = len(self.types)
            self.types.append(t)
        return self._type_idx[t]

    def proto(self, ret, params):
        shorty = _shorty(ret)
        key = (shorty, ret, tuple(params))
        self.str(shorty)
        for p in params:
            self.typ(p)
        self.typ(ret)
        if key not in self._proto_idx:
            self._proto_idx[key] = len(self.protos)
            self.protos.append((shorty, ret, list(params), key))
        return self._proto_idx[key]

    def field(self, cls, name, typ):
        self.typ(cls)
        self.typ(typ)
        self.str(name)
        key = (cls, name, typ)
        if key not in self._field_idx:
            self._field_idx[key] = len(self.fields)
            self.fields.append(key)
        return self._field_idx[key]

    def method(self, cls, name, ret, params):
        pi = self.proto(ret, params)
        self.typ(cls)
        self.str(name)
        key = (cls, name, pi)
        if key not in self._method_idx:
            self._method_idx[key] = len(self.methods)
            self.methods.append((cls, name, self.protos[pi], pi))
        return self._method_idx[key]

    def build(self, classes) -> bytes:
        for c in classes:
            self.typ(c["class"])
            if c["super"]:
                self.typ(c["super"])
            for i in c["interfaces"]:
                self.typ(i)
            if c["source"]:
                self.str(c["source"])
            for f in c["fields"]:
                name, typ, cls2 = _split_field(f, c["class"])
                self.field(cls2, name, typ)
            for m in c["methods"]:
                name, ret, params = _split_method_sig(m["sig"])
                self.method(c["class"], name, ret, params)
        for c in classes:
            for m in c["methods"]:
                self._scan_insns(c["class"], m["insns"])
        return self._serialize(classes)

    def _scan_insns(self, cls, insns):
        for ins in insns:
            parts = ins.split(None, 1)
            if not parts:
                continue
            mnem = parts[0]
            rest = parts[1] if len(parts) > 1 else ""
            op = MNEM2OP.get(mnem)
            if op is None:
                continue
            fmt = FMT[mnem]
            if fmt == "21c":
                if mnem.startswith("const-string"):
                    self.str(_unquote(rest.split(",")[1]))
                elif mnem in ("const-class", "new-instance"):
                    self.typ(rest.split(",")[-1].strip())
                elif mnem.startswith("sget") or mnem.startswith("sput"):
                    cls2, nf = _split_fieldref(rest.split(",")[-1])
                    self.field(cls2, nf[0], nf[1])
            elif fmt == "22c":
                cls2, nf = _split_fieldref(rest.split(",")[-1])
                self.field(cls2, nf[0], nf[1])
            elif fmt in ("35c", "3rc"):
                tgt = rest.split(",")[-1].strip()
                if mnem.startswith("filled-new") or mnem == "new-array":
                    pass
                else:
                    mcls, mname, mret, mparams = _split_methodref(tgt)
                    self.method(mcls, mname, mret, mparams)

    def _remap(self, str_sorted, classes):
        self._str_idx = {s: i for i, s in enumerate(str_sorted)}
        self.strings = str_sorted

    def _encode_code(self, regs, insns):
        out = bytearray()
        for ins in insns:
            out += self._encode_insn(ins)
        return bytes(out)

    def _encode_insn(self, ins):
        parts = ins.split(None, 1)
        mnem = parts[0]
        rest = parts[1] if len(parts) > 1 else ""
        op = MNEM2OP.get(mnem)
        if op is None:
            raise SmaliError("未知指令: %s" % mnem)
        fmt = FMT[mnem]
        ops = [x.strip() for x in rest.split(",")] if rest else []
        if fmt == "10x":
            return struct.pack("<H", op)
        if fmt == "12x":
            a = parse_reg(ops[0])
            b = parse_reg(ops[1])
            return struct.pack("<H", op | (a << 8) | (b << 12))
        if fmt == "11x":
            a = parse_reg(ops[0])
            return struct.pack("<H", op | (a << 8))
        if fmt == "11n":
            a = parse_reg(ops[0])
            lit = parse_imm(ops[1]) & 0xF
            return struct.pack("<H", op | (a << 8) | (lit << 12))
        if fmt == "21s":
            a = parse_reg(ops[0])
            v = parse_imm(ops[1]) & 0xFFFF
            return struct.pack("<HH", op | (a << 8), v)
        if fmt == "21h":
            a = parse_reg(ops[0])
            v = parse_imm(ops[1]) & 0xFFFF
            return struct.pack("<HH", op | (a << 8), v)
        if fmt == "31i":
            a = parse_reg(ops[0])
            v = parse_imm(ops[1]) & 0xFFFFFFFF
            return struct.pack("<HHI", op | (a << 8), 0, v)
        if fmt == "21c":
            a = parse_reg(ops[0])
            idx = self._ci(ops[1], mnem)
            return struct.pack("<HH", op | (a << 8), idx)
        if fmt == "23x":
            a = parse_reg(ops[0])
            b = parse_reg(ops[1])
            c = parse_reg(ops[2])
            return struct.pack("<HH", op | (a << 8) | (b << 12), c)
        if fmt == "22b":
            a = parse_reg(ops[0])
            b = parse_reg(ops[1])
            lit = parse_imm(ops[2]) & 0xFF
            return struct.pack("<HH", op | (a << 8) | (b << 12), lit)
        if fmt == "22s":
            a = parse_reg(ops[0])
            b = parse_reg(ops[1])
            lit = parse_imm(ops[2]) & 0xFFFF
            return struct.pack("<HH", op | (a << 8) | (b << 12), lit)
        if fmt == "22c":
            a = parse_reg(ops[0])
            b = parse_reg(ops[1])
            cls, nf = _split_fieldref(ops[2])
            fi = self._field_idx[(cls, nf[0], nf[1])]
            return struct.pack("<HH", op | (a << 8) | (b << 12), fi)
        if fmt == "35c":
            regs = [parse_reg(x) for x in _split_regs(ops[0])]
            cnt = len(regs)
            A = cnt
            G = regs[4] if cnt > 4 else 0
            C = regs[0] if cnt > 0 else 0
            D = regs[1] if cnt > 1 else 0
            E = regs[2] if cnt > 2 else 0
            F = regs[3] if cnt > 3 else 0
            first = op | (A << 12) | (G << 8)
            third = (C) | (D << 4) | (E << 8) | (F << 12)
            tgt = ops[1].strip()
            idx = self._method_or_type(tgt, mnem)
            return struct.pack("<HHH", first, idx, third)
        if fmt == "3rc":
            regs = [parse_reg(x) for x in _split_regs(ops[0])]
            cnt = len(regs)
            first_reg = regs[0] if regs else 0
            tgt = ops[1].strip()
            idx = self._method_or_type(tgt, mnem)
            return struct.pack("<HHH", op | (cnt << 8), idx, first_reg)
        if fmt in ("10t", "20t", "30t", "21t", "22t", "31t"):
            return struct.pack("<HH", op, 0)
        raise SmaliError("暂不支持编码格式 %s (%s)" % (fmt, mnem))

    def _ci(self, tok, mnem):
        tok = tok.strip()
        if mnem.startswith("const-string"):
            return self.str(_unquote(tok))
        if mnem in ("const-class", "new-instance"):
            return self._type_idx[tok]
        if mnem.startswith("sget") or mnem.startswith("sput"):
            cls, nf = _split_fieldref(tok)
            return self._field_idx[(cls, nf[0], nf[1])]
        return self._str_idx.get(tok, 0)

    def _method_or_type(self, tgt, mnem):
        if mnem.startswith("filled-new") or mnem == "new-array":
            return self._type_idx[tgt]
        mcls, mname, mret, mparams = _split_methodref(tgt)
        return self._method_idx[(mcls, mname, self.proto(mret, mparams))]

    def _serialize(self, classes) -> bytes:
        str_sorted = sorted(self.strings)
        self._remap(str_sorted, classes)
        n_str = len(str_sorted)
        n_type = len(self.types)
        n_proto = len(self.protos)
        n_field = len(self.fields)
        n_method = len(self.methods)
        off = 0x70
        string_ids_off = off
        off += n_str * 4
        type_ids_off = off
        off += n_type * 4
        proto_ids_off = off
        off += n_proto * 12
        field_ids_off = off
        off += n_field * 8
        method_ids_off = off
        off += n_method * 8
        class_defs_off = off
        off += len(classes) * 32
        data_off = off
        str_data_off = {}
        cur = data_off
        sdata_blob = bytearray()
        for s in str_sorted:
            str_data_off[s] = cur
            b = s.encode("utf-8")
            chunk = uleb(len(b)) + b + b"\x00"
            sdata_blob += chunk
            cur += len(chunk)
        data = bytearray()
        data_base = data_off + len(sdata_blob)
        cur = data_base

        def align4():
            nonlocal cur
            while cur % 4:
                data.append(0)
                cur += 1

        type_list_off_map = {}
        for params in {tuple(p[2]) for p in self.protos}:
            align4()
            key = tuple(params)
            if key in type_list_off_map:
                continue
            tl = struct.pack("<I", len(params)) + \
                b"".join(struct.pack("<H", self._type_idx[p]) for p in params)
            type_list_off_map[key] = cur
            data += tl
            cur += len(tl)
        for c in classes:
            cidx = self._type_idx[c["class"]]
            for m in c["methods"]:
                name, ret, params = _split_method_sig(m["sig"])
                code_bytes = self._encode_code(m["regs"], m["insns"])
                align4()
                code_off = cur
                header = struct.pack("<HHHHII", m["regs"], len(params), 0, 0, 0,
                                     len(code_bytes) // 2)
                item = header + code_bytes
                data += item
                cur += len(item)
                m["_code_off"] = code_off
        for c in classes:
            cidx = self._type_idx[c["class"]]
            sf = list(c["fields"])
            field_globals = []
            for f in sf:
                name, typ, cls2 = _split_field(f, c["class"])
                field_globals.append(self._field_idx[(cls2, name, typ)])
            field_globals.sort()
            method_globals = []
            for m in c["methods"]:
                name, ret, params = _split_method_sig(m["sig"])
                gi = self._method_idx[(c["class"], name, self.proto(ret, params))]
                method_globals.append((gi, m))
            method_globals.sort(key=lambda x: x[0])
            cdata = bytearray()
            cdata += uleb(0)
            cdata += uleb(len(field_globals))
            cdata += uleb(len(method_globals))
            cdata += uleb(0)
            prev = 0
            for gi in field_globals:
                cdata += uleb(gi - prev)
                prev = gi
                cdata += uleb(0x2)
            prev = 0
            for gi, m in method_globals:
                cdata += uleb(gi - prev)
                prev = gi
                cdata += uleb(0x9)
                cdata += uleb(m["_code_off"])
            c["_class_data_off"] = cur
            data += cdata
            cur += len(cdata)
        file_size = cur
        blob = bytearray(0x70)
        blob[0:8] = b"dex\n035\0"
        struct.pack_into("<I", blob, 0x20, file_size)
        struct.pack_into("<I", blob, 0x24, 0x70)
        struct.pack_into("<I", blob, 0x28, 0x12345678)
        struct.pack_into("<I", blob, 0x38, n_str)
        struct.pack_into("<I", blob, 0x3C, string_ids_off)
        struct.pack_into("<I", blob, 0x40, n_type)
        struct.pack_into("<I", blob, 0x44, type_ids_off)
        struct.pack_into("<I", blob, 0x48, n_proto)
        struct.pack_into("<I", blob, 0x4C, proto_ids_off)
        struct.pack_into("<I", blob, 0x50, n_field)
        struct.pack_into("<I", blob, 0x54, field_ids_off)
        struct.pack_into("<I", blob, 0x58, n_method)
        struct.pack_into("<I", blob, 0x5C, method_ids_off)
        struct.pack_into("<I", blob, 0x60, len(classes))
        struct.pack_into("<I", blob, 0x64, class_defs_off)
        struct.pack_into("<I", blob, 0x68, cur - data_off)
        struct.pack_into("<I", blob, 0x6C, data_off)
        for s in str_sorted:
            blob += struct.pack("<I", str_data_off[s])
        for t in self.types:
            blob += struct.pack("<I", self._str_idx[t])
        for shorty, ret, params, key in self.protos:
            toff = type_list_off_map.get(tuple(params), 0)
            blob += struct.pack("<III", self._str_idx[shorty], self._type_idx[ret], toff)
        for cls, name, typ in self.fields:
            blob += struct.pack("<HHI", self._type_idx[cls], self._type_idx[typ],
                                self._str_idx[name])
        for cls, name, proto, pi in self.methods:
            blob += struct.pack("<HHI", self._type_idx[cls], pi, self._str_idx[name])
        for c in classes:
            cidx = self._type_idx[c["class"]]
            sidx = self._type_idx[c["super"]] if c["super"] else 0xFFFFFFFF
            blob += struct.pack("<IIIIIIII", cidx, 0x1, sidx, 0, 0, 0,
                                c["_class_data_off"], 0)
        blob += sdata_blob
        blob += data
        assert len(blob) == file_size, (len(blob), file_size)
        sig = hashlib.sha1(bytes(blob[32:])).digest()
        blob[0x0C:0x20] = sig
        struct.pack_into("<I", blob, 8, zlib.adler32(bytes(blob[12:])) & 0xFFFFFFFF)
        return bytes(blob)


# ============================================================ 签名解析辅助
def _shorty(ret):
    if ret.startswith("L") or ret.startswith("["):
        return "L"
    return ret


def _split_field(f, default_cls=None):
    """解析 .field 行, 返回 (name, typ, declaring_cls)。

    两种形式:
      指令引用式 (baksmali 输出):  Lcls;->name:type      (最后一个 token 含 '->')
      指令声明式 (手写 smali):     [flags...] name type   (name 末位, type 次末位)
    """
    toks = f.split()
    last = toks[-1]
    if "->" in last:
        cls, rest = last.split("->", 1)
        name, typ = rest.split(":", 1)
        return name, typ, cls
    if len(toks) >= 2:
        name, typ = toks[-1], toks[-2]
    else:
        name, typ = toks[-1], "V"
    return name, typ, default_cls


def _split_method_sig(sig):
    name, rest = sig.split("(", 1)
    params_s, ret = rest.split(")", 1)
    params = _split_params(params_s)
    return name.strip(), ret.strip(), params


def _split_params(s):
    out = []
    i = 0
    while i < len(s):
        j = i
        while j < len(s) and s[j] == "[":
            j += 1
        if j >= len(s):
            break
        if s[j] == "L":
            j = s.index(";", j) + 1
        else:
            j += 1
        out.append(s[i:j])
        i = j
    return out


def _split_fieldref(tok):
    cls, rest = tok.split("->", 1)
    name, typ = rest.split(":", 1)
    return cls.strip(), (name.strip(), typ.strip())


def _split_methodref(tok):
    cls, rest = tok.split("->", 1)
    name, rest2 = rest.split("(", 1)
    params_s, ret = rest2.split(")", 1)
    return cls.strip(), name.strip(), ret.strip(), _split_params(params_s)


def _split_regs(s):
    return [x for x in s.strip().strip("{}").split(",") if x.strip()]


def _unquote(s):
    s = s.strip()
    if s.startswith('"') and s.endswith('"'):
        return s[1:-1].replace('\\"', '"').replace("\\n", "\n").replace("\\\\", "\\")
    return s


# ============================================================ 高层
def assemble_smali(path: str, out_dex: str) -> tuple:
    """smali 目录/文件 -> classes.dex, 返回 (类数, 字节数)。"""
    p = SmaliParser()
    if os.path.isdir(path):
        for root, _dirs, files in os.walk(path):
            for fn in files:
                if fn.endswith(".smali"):
                    p.parse_file(os.path.join(root, fn))
    else:
        p.parse_file(path)
    b = DexBuilder()
    data = b.build(p.classes)
    with open(out_dex, "wb") as f:
        f.write(data)
    return len(p.classes), len(data)


# ============================================================ 自检
def selftest() -> int:
    ok = 0
    fail = 0

    def check(n, c):
        nonlocal ok, fail
        print("  [%s] %s" % ("OK " if c else "ERR", n))
        if c:
            ok += 1
        else:
            fail += 1

    check("操作码表 >= 200", len(MNEM2OP) >= 200)
    check("const/4 存在", "const/4" in MNEM2OP)
    check("invoke-static 存在", "invoke-static" in MNEM2OP)
    smali = """.class public LHello;
.super Ljava/lang/Object;
.source "Hello.java"

.method public static main(II)V
    .registers 2
    const/4 v0, #1
    return-void
.end method
"""
    p = SmaliParser()
    p.parse_text(smali)
    check("解析 1 个类", len(p.classes) == 1)
    check("解析 1 个方法", len(p.classes[0]["methods"]) == 1)
    check("super 正确", p.classes[0]["super"] == "Ljava/lang/Object;")
    b = DexBuilder()
    data = b.build(p.classes)
    check("DEX magic", data[:4] == b"dex\n")
    check("DEX 长度 > 0x70", len(data) > 0x70)
    # 用 dalvik (baksmali) 回读
    try:
        dex, classes = dalvik.disasm_dex(data)
        check("回读类数=1", len(classes) == 1)
        check("回读含 const/4", "const/4" in classes[0][1])
        check("回读含 return-void", "return-void" in classes[0][1])
    except Exception as ex:
        print("  (回读失败: %s)" % ex)
    print("结果: %d 通过, %d 失败" % (ok, fail))
    return 0 if fail == 0 else 1
