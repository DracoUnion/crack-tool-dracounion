#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizjava — Dalvik/DEX 侧纯逻辑 (无 Qt 依赖, 可单独导入测试)
==================================================================

汇总 crack-tool-py 里 DEX/Android 字节码工具的逻辑:

  baksmali_2.5.2_py        完整 Dalvik 操作码表 (opcode->助记符/格式) + 指令宽度 +
                          DEX 解析 (string/type/proto/field/method/class_defs/code)
                          + dex -> smali 反汇编 (SmaliWriter)
  JADX_1.4.5_py            DEX -> Java 源码 (gen_java: 包/类/父类/字段/方法,
                          常用 Dalvik 指令翻译为近似 Java 语句, 复杂方法回退注释)
  JEB_4.26.0_demo_by_CXV_py  DEX 摘要 (strings/types/classes/methods 计数)

共享: OPCODES / FORMAT_WIDTH 也被 assembler.py (smali 汇编) 复用。
类型/访问位 描述符转换复用 jvm.desc_to_java / jvm.access_str。
"""

from __future__ import annotations

import os
import struct
import zipfile

from wizjava import jvm

# ============================================================ DEX 异常 / 整数
class DexError(Exception):
    pass


def uleb128(d: bytes, o: int):
    r = 0
    s = 0
    while True:
        b = d[o]
        o += 1
        r |= (b & 0x7F) << s
        if not (b & 0x80):
            break
        s += 7
    return r, o


def sleb128(d: bytes, o: int):
    r = 0
    s = 0
    while True:
        b = d[o]
        o += 1
        r |= (b & 0x7F) << s
        s += 7
        if (b & 0x80) == 0:
            if b & 0x40:
                r |= -(1 << s)
            break
    return r, o


TYPE_CODES = {0x00: "V", 0x01: "Z", 0x02: "B", 0x03: "S", 0x04: "C", 0x05: "I",
              0x06: "J", 0x07: "F", 0x08: "D", 0x09: "L", 0x0A: "["}

# ============================================================ Dalvik 操作码表 (baksmali 全集)
OPCODES = {
    0x00: ("nop", "10x"), 0x01: ("move", "12x"), 0x02: ("move/from16", "22x"),
    0x03: ("move/16", "32x"), 0x04: ("move-wide", "12x"), 0x05: ("move-wide/from16", "22x"),
    0x06: ("move-wide/16", "32x"), 0x07: ("move-object", "12x"), 0x08: ("move-object/from16", "22x"),
    0x09: ("move-object/16", "32x"), 0x0a: ("move-result", "11x"), 0x0b: ("move-result-wide", "11x"),
    0x0c: ("move-result-object", "11x"), 0x0d: ("move-exception", "11x"),
    0x0e: ("return-void", "10x"), 0x0f: ("return", "11x"), 0x10: ("return-wide", "11x"),
    0x11: ("return-object", "11x"), 0x12: ("const/4", "11n"), 0x13: ("const/16", "21s"),
    0x14: ("const", "31i"), 0x15: ("const/high16", "21h"), 0x16: ("const-wide/16", "21s"),
    0x17: ("const-wide/32", "31i"), 0x18: ("const-wide", "51l"), 0x19: ("const-wide/high16", "21h"),
    0x1a: ("const-string", "21c"), 0x1b: ("const-string/jumbo", "31c"),
    0x1c: ("const-class", "21c"), 0x1d: ("monitor-enter", "11x"), 0x1e: ("monitor-exit", "11x"),
    0x1f: ("check-cast", "21c"), 0x20: ("instance-of", "22c"), 0x21: ("array-length", "12x"),
    0x22: ("new-instance", "21c"), 0x23: ("new-array", "22c"), 0x24: ("filled-new-array", "35c"),
    0x25: ("filled-new-array/range", "3rc"), 0x26: ("fill-array-data", "31t"),
    0x27: ("throw", "11x"), 0x28: ("goto", "10t"), 0x29: ("goto/16", "20t"),
    0x2a: ("goto/32", "30t"), 0x2b: ("packed-switch", "31t"), 0x2c: ("sparse-switch", "31t"),
    0x2d: ("cmpl-float", "23x"), 0x2e: ("cmpg-float", "23x"), 0x2f: ("cmpl-double", "23x"),
    0x30: ("cmpg-double", "23x"), 0x31: ("cmp-long", "23x"),
    0x32: ("if-eq", "22t"), 0x33: ("if-ne", "22t"), 0x34: ("if-lt", "22t"),
    0x35: ("if-ge", "22t"), 0x36: ("if-gt", "22t"), 0x37: ("if-le", "22t"),
    0x38: ("if-eqz", "21t"), 0x39: ("if-nez", "21t"), 0x3a: ("if-ltz", "21t"),
    0x3b: ("if-gez", "21t"), 0x3c: ("if-gtz", "21t"), 0x3d: ("if-lez", "21t"),
    0x44: ("aget", "23x"), 0x45: ("aget-wide", "23x"), 0x46: ("aget-object", "23x"),
    0x47: ("aget-boolean", "23x"), 0x48: ("aget-byte", "23x"), 0x49: ("aget-char", "23x"),
    0x4a: ("aget-short", "23x"), 0x4b: ("aput", "23x"), 0x4c: ("aput-wide", "23x"),
    0x4d: ("aput-object", "23x"), 0x4e: ("aput-boolean", "23x"), 0x4f: ("aput-byte", "23x"),
    0x50: ("aput-char", "23x"), 0x51: ("aput-short", "23x"),
    0x52: ("iget", "22c"), 0x53: ("iget-wide", "22c"), 0x54: ("iget-object", "22c"),
    0x55: ("iget-boolean", "22c"), 0x56: ("iget-byte", "22c"), 0x57: ("iget-char", "22c"),
    0x58: ("iget-short", "22c"), 0x59: ("iput", "22c"), 0x5a: ("iput-wide", "22c"),
    0x5b: ("iput-object", "22c"), 0x5c: ("iput-boolean", "22c"), 0x5d: ("iput-byte", "22c"),
    0x5e: ("iput-char", "22c"), 0x5f: ("iput-short", "22c"),
    0x60: ("sget", "21c"), 0x61: ("sget-wide", "21c"), 0x62: ("sget-object", "21c"),
    0x63: ("sget-boolean", "21c"), 0x64: ("sget-byte", "21c"), 0x65: ("sget-char", "21c"),
    0x66: ("sget-short", "21c"), 0x67: ("sput", "21c"), 0x68: ("sput-wide", "21c"),
    0x69: ("sput-object", "21c"), 0x6a: ("sput-boolean", "21c"), 0x6b: ("sput-byte", "21c"),
    0x6c: ("sput-char", "21c"), 0x6d: ("sput-short", "21c"),
    0x6e: ("invoke-virtual", "35c"), 0x6f: ("invoke-super", "35c"),
    0x70: ("invoke-direct", "35c"), 0x71: ("invoke-static", "35c"),
    0x72: ("invoke-interface", "35c"), 0x74: ("invoke-virtual/range", "3rc"),
    0x75: ("invoke-super/range", "3rc"), 0x76: ("invoke-direct/range", "3rc"),
    0x77: ("invoke-static/range", "3rc"), 0x78: ("invoke-interface/range", "3rc"),
    0x7b: ("neg-int", "12x"), 0x7c: ("not-int", "12x"), 0x7d: ("neg-long", "12x"),
    0x7e: ("not-long", "12x"), 0x7f: ("neg-float", "12x"), 0x80: ("neg-double", "12x"),
    0x81: ("int-to-long", "12x"), 0x82: ("int-to-float", "12x"), 0x83: ("int-to-double", "12x"),
    0x84: ("long-to-int", "12x"), 0x85: ("long-to-float", "12x"), 0x86: ("long-to-double", "12x"),
    0x87: ("float-to-int", "12x"), 0x88: ("float-to-long", "12x"), 0x89: ("float-to-double", "12x"),
    0x8a: ("double-to-int", "12x"), 0x8b: ("double-to-long", "12x"), 0x8c: ("double-to-float", "12x"),
    0x8d: ("int-to-byte", "12x"), 0x8e: ("int-to-char", "12x"), 0x8f: ("int-to-short", "12x"),
    0x90: ("add-int", "23x"), 0x91: ("sub-int", "23x"), 0x92: ("mul-int", "23x"),
    0x93: ("div-int", "23x"), 0x94: ("rem-int", "23x"), 0x95: ("and-int", "23x"),
    0x96: ("or-int", "23x"), 0x97: ("xor-int", "23x"), 0x98: ("shl-int", "23x"),
    0x99: ("shr-int", "23x"), 0x9a: ("ushr-int", "23x"), 0x9b: ("add-long", "23x"),
    0x9c: ("sub-long", "23x"), 0x9d: ("mul-long", "23x"), 0x9e: ("div-long", "23x"),
    0x9f: ("rem-long", "23x"), 0xa0: ("and-long", "23x"), 0xa1: ("or-long", "23x"),
    0xa2: ("xor-long", "23x"), 0xa3: ("shl-long", "23x"), 0xa4: ("shr-long", "23x"),
    0xa5: ("ushr-long", "23x"), 0xa6: ("add-float", "23x"), 0xa7: ("sub-float", "23x"),
    0xa8: ("mul-float", "23x"), 0xa9: ("div-float", "23x"), 0xaa: ("rem-float", "23x"),
    0xab: ("add-double", "23x"), 0xac: ("sub-double", "23x"), 0xad: ("mul-double", "23x"),
    0xae: ("div-double", "23x"), 0xaf: ("rem-double", "23x"),
    0xb0: ("add-int/2addr", "12x"), 0xb1: ("sub-int/2addr", "12x"),
    0xb2: ("mul-int/2addr", "12x"), 0xb3: ("div-int/2addr", "12x"),
    0xb4: ("rem-int/2addr", "12x"), 0xb5: ("and-int/2addr", "12x"),
    0xb6: ("or-int/2addr", "12x"), 0xb7: ("xor-int/2addr", "12x"),
    0xb8: ("shl-int/2addr", "12x"), 0xb9: ("shr-int/2addr", "12x"),
    0xba: ("ushr-int/2addr", "12x"), 0xbb: ("add-long/2addr", "12x"),
    0xbc: ("sub-long/2addr", "12x"), 0xbd: ("mul-long/2addr", "12x"),
    0xbe: ("div-long/2addr", "12x"), 0xbf: ("rem-long/2addr", "12x"),
    0xc0: ("and-long/2addr", "12x"), 0xc1: ("or-long/2addr", "12x"),
    0xc2: ("xor-long/2addr", "12x"), 0xc3: ("shl-long/2addr", "12x"),
    0xc4: ("shr-long/2addr", "12x"), 0xc5: ("ushr-long/2addr", "12x"),
    0xc6: ("add-float/2addr", "12x"), 0xc7: ("sub-float/2addr", "12x"),
    0xc8: ("mul-float/2addr", "12x"), 0xc9: ("div-float/2addr", "12x"),
    0xca: ("rem-float/2addr", "12x"), 0xcb: ("add-double/2addr", "12x"),
    0xcc: ("sub-double/2addr", "12x"), 0xcd: ("mul-double/2addr", "12x"),
    0xce: ("div-double/2addr", "12x"), 0xcf: ("rem-double/2addr", "12x"),
    0xd0: ("add-int/lit16", "22s"), 0xd1: ("rsub-int", "22s"),
    0xd2: ("mul-int/lit16", "22s"), 0xd3: ("div-int/lit16", "22s"),
    0xd4: ("rem-int/lit16", "22s"), 0xd5: ("and-int/lit16", "22s"),
    0xd6: ("or-int/lit16", "22s"), 0xd7: ("xor-int/lit16", "22s"),
    0xd8: ("add-int/lit8", "22b"), 0xd9: ("rsub-int/lit8", "22b"),
    0xda: ("mul-int/lit8", "22b"), 0xdb: ("div-int/lit8", "22b"),
    0xdc: ("rem-int/lit8", "22b"), 0xdd: ("and-int/lit8", "22b"),
    0xde: ("or-int/lit8", "22b"), 0xdf: ("xor-int/lit8", "22b"),
    0xe0: ("shl-int/lit8", "22b"), 0xe1: ("shr-int/lit8", "22b"),
    0xe2: ("ushr-int/lit8", "22b"),
    0xf0: ("invoke-polymorphic", "45cc"), 0xf1: ("invoke-polymorphic/range", "4rcc"),
    0xf2: ("invoke-custom", "35c"), 0xf3: ("invoke-custom/range", "3rc"),
    0xf4: ("const-method-handle", "21c"), 0xf5: ("const-method-type", "21c"),
}

# 指令宽度 (以 16-bit code unit 计), 按 format (baksmali FORMAT_WIDTH)
FORMAT_WIDTH = {
    "10x": 1, "12x": 1, "11n": 1, "11x": 1, "10t": 1,
    "20t": 2, "22x": 2, "21t": 2, "21s": 2, "21h": 2, "21c": 2, "23x": 2, "22b": 2,
    "22t": 2, "22s": 2, "22c": 2, "31i": 3, "31t": 3, "31c": 3, "32x": 3, "30t": 3,
    "35c": 3, "3rc": 3, "45cc": 4, "4rcc": 4, "51l": 5,
}


def insn_width(op: int) -> int:
    """Dalvik 操作码 -> 指令宽度 (code units), 未知按 1。"""
    e = OPCODES.get(op)
    if not e:
        return 1
    return FORMAT_WIDTH.get(e[1], 1)


def op_mnemonic(op: int):
    e = OPCODES.get(op)
    return e[0] if e else None


# ============================================================ DEX 解析
class DEX:
    """DEX 文件解析器 (string/type/proto/field/method/class_defs + code)。"""

    def __init__(self, data: bytes):
        self.d = data
        if data[:4] != b"dex\n":
            raise DexError("不是 DEX 文件 (magic=%r)" % bytes(data[:8]))

        def u4(o):
            return struct.unpack_from("<I", data, o)[0]

        def u2(o):
            return struct.unpack_from("<H", data, o)[0]

        self.string_ids_size = u4(0x38)
        self.string_ids_off = u4(0x3C)
        self.type_ids_size = u4(0x40)
        self.type_ids_off = u4(0x44)
        self.proto_ids_size = u4(0x48)
        self.proto_ids_off = u4(0x4C)
        self.field_ids_size = u4(0x50)
        self.field_ids_off = u4(0x54)
        self.method_ids_size = u4(0x58)
        self.method_ids_off = u4(0x5C)
        self.class_defs_size = u4(0x60)
        self.class_defs_off = u4(0x64)
        self.file_size = u4(0x20)
        self.header_size = u4(0x24)

        self.strings = self._read_strings(u4, u2)
        self.types = self._read_types(u4)
        self.protos = self._read_protos(u4, u2)
        self.fields = self._read_fields(u4, u2)
        self.methods = self._read_methods(u4, u2)
        self.classes = self._read_classes(u4, u2)

    def u4(self, o):
        return struct.unpack_from("<I", self.d, o)[0]

    def u2(self, o):
        return struct.unpack_from("<H", self.d, o)[0]

    def _read_strings(self, u4, u2):
        out = []
        for i in range(self.string_ids_size):
            off = u4(self.string_ids_off + i * 4)
            n, p = uleb128(self.d, off)
            end = self.d.find(b"\0", p)
            out.append(self.d[p:end].decode("utf-8", "replace"))
        return out

    def _read_types(self, u4):
        return [self.strings[u4(self.type_ids_off + i * 4)] for i in range(self.type_ids_size)]

    def _read_protos(self, u4, u2):
        out = []
        for i in range(self.proto_ids_size):
            o = self.proto_ids_off + i * 12
            ret = self.types[u4(o + 4)]
            params_off = u4(o + 8)
            params = []
            if params_off:
                sz = u4(params_off)
                for j in range(sz):
                    params.append(self.types[u2(params_off + 4 + j * 2)])
            out.append((ret, params))
        return out

    def _read_fields(self, u4, u2):
        out = []
        for i in range(self.field_ids_size):
            o = self.field_ids_off + i * 8
            cls = self.types[u2(o)]
            typ = self.types[u2(o + 2)]
            name = self.strings[u4(o + 4)]
            out.append((cls, name, typ))
        return out

    def _read_methods(self, u4, u2):
        out = []
        for i in range(self.method_ids_size):
            o = self.method_ids_off + i * 8
            cls = self.types[u2(o)]
            proto = self.protos[u2(o + 2)]
            name = self.strings[u4(o + 4)]
            out.append((cls, name, proto))
        return out

    def _read_classes(self, u4, u2):
        out = []
        for i in range(self.class_defs_size):
            o = self.class_defs_off + i * 32
            cls_idx = u4(o)
            access = u4(o + 4)
            super_idx = u4(o + 8)
            interfaces_off = u4(o + 12)
            source_idx = u4(o + 16)
            class_data_off = u4(o + 24)
            interfaces = []
            if interfaces_off:
                sz = u4(interfaces_off)
                interfaces = [self.types[u2(interfaces_off + 4 + j * 2)] for j in range(sz)]
            out.append({
                "class": self.types[cls_idx],
                "access": access,
                "super": self.types[super_idx] if super_idx != 0xFFFFFFFF else None,
                "interfaces": interfaces,
                "source": self.strings[source_idx] if source_idx != 0xFFFFFFFF else None,
                "class_data_off": class_data_off,
            })
        return out

    # ---- 类成员 (fields/methods, 带 code offset) ----
    def class_members(self, cdef) -> tuple:
        """解析 class_data, 返回 (fields, methods):
        fields = [(field_global_idx, acc, is_static)],
        methods = [(method_global_idx, acc, code_off)]。"""
        d = self.d
        cdo = cdef["class_data_off"]
        fields = []
        methods = []
        if cdo:
            p = cdo
            sf, p = uleb128(d, p)
            inf, p = uleb128(d, p)
            dm, p = uleb128(d, p)
            vm, p = uleb128(d, p)
            idx = 0
            for _ in range(sf + inf):
                diff, p = uleb128(d, p)
                idx += diff
                acc, p = uleb128(d, p)
                fields.append((idx, acc, False))
            idx = 0
            for _ in range(dm):
                diff, p = uleb128(d, p)
                idx += diff
                acc, p = uleb128(d, p)
                co, p = uleb128(d, p)
                methods.append((idx, acc, co, False))
            idx = 0
            for _ in range(vm):
                diff, p = uleb128(d, p)
                idx += diff
                acc, p = uleb128(d, p)
                co, p = uleb128(d, p)
                methods.append((idx, acc, co, True))
        return fields, methods

    def code_insns(self, code_off: int):
        """返回 (registers, [(cu, insns_offset)]), 用 OPCODES/FORMAT_WIDTH 步进。"""
        d = self.d
        regs = self.u2(code_off)
        isz = self.u4(code_off + 12)
        io = code_off + 16
        out = []
        i = 0
        while i < isz:
            cu = self.u2(io)
            out.append((cu, io))
            w = insn_width(cu & 0xFF)
            io += w * 2
            i += w
        return regs, out


# ============================================================ 签名 / 访问位 / 转义
def method_signature(cls: str, name: str, proto) -> str:
    ret, params = proto
    return "%s->%s(%s)%s" % (cls, name, "".join(params), ret)


def field_signature(cls: str, name: str, typ: str) -> str:
    return "%s->%s:%s" % (cls, name, typ)


def access_flags(a: int) -> str:
    flags = []
    for bit, name in [(0x1, "public"), (0x2, "private"), (0x4, "protected"),
                      (0x8, "static"), (0x10, "final"), (0x20, "synchronized"),
                      (0x40, "volatile"), (0x80, "bridge"), (0x100, "native"),
                      (0x200, "interface"), (0x400, "abstract"), (0x800, "strictfp"),
                      (0x1000, "synthetic"), (0x2000, "annotation"), (0x4000, "enum"),
                      (0x10000, "constructor")]:
        if a & bit:
            flags.append(name)
    return " ".join(flags)


def escape_smali(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


# ============================================================ smali 反汇编 (baksmali SmaliWriter)
class SmaliWriter:
    def __init__(self, dex: DEX):
        self.dex = dex
        self.lines = []

    def emit(self, s=""):
        self.lines.append(s)

    def disasm_class(self, cdef):
        d = self.dex
        cls = cdef["class"]
        self.emit(".class %s %s" % (access_flags(cdef["access"]) or "public", cls))
        if cdef["super"]:
            self.emit(".super %s" % cdef["super"])
        for itf in cdef["interfaces"]:
            self.emit(".implements %s" % itf)
        if cdef["source"]:
            self.emit('.source "%s"' % cdef["source"])
        self.emit("")
        cdo = cdef["class_data_off"]
        fields = []
        methods = []
        if cdo:
            self._parse_class_data(cdo, fields, methods)
        for f in fields:
            self.emit(f)
        if fields:
            self.emit("")
        for m in methods:
            self._disasm_method(m)

    def _parse_class_data(self, off, fields, methods):
        d = self.dex
        sf, o = uleb128(d.d, off)
        inf, o = uleb128(d.d, o)
        dm, o = uleb128(d.d, o)
        vm, o = uleb128(d.d, o)
        idx = 0
        for _ in range(sf):
            diff, o = uleb128(d.d, o)
            idx += diff
            acc, o = uleb128(d.d, o)
            cls, name, typ = d.fields[idx]
            fields.append(".field %s %s" % (access_flags(acc) or "private",
                                            field_signature(cls, name, typ)))
        idx = 0
        for _ in range(inf):
            diff, o = uleb128(d.d, o)
            idx += diff
            acc, o = uleb128(d.d, o)
            cls, name, typ = d.fields[idx]
            fields.append(".field %s %s" % (access_flags(acc) or "private",
                                            field_signature(cls, name, typ)))
        idx = 0
        methods_data = []
        for _ in range(dm):
            diff, o = uleb128(d.d, o)
            idx += diff
            acc, o = uleb128(d.d, o)
            co, o = uleb128(d.d, o)
            methods_data.append((idx, acc, co, False))
        idx = 0
        for _ in range(vm):
            diff, o = uleb128(d.d, o)
            idx += diff
            acc, o = uleb128(d.d, o)
            co, o = uleb128(d.d, o)
            methods_data.append((idx, acc, co, True))
        for midx, acc, code_off, is_virtual in methods_data:
            cls, name, proto = d.methods[midx]
            methods.append((acc, cls, name, proto, code_off))

    def _disasm_method(self, m):
        acc, cls, name, proto, code_off = m
        self.emit("")
        self.emit(".method %s %s" % (access_flags(acc) or "public",
                                     method_signature(cls, name, proto)))
        if code_off:
            self._disasm_code(code_off)
        else:
            self.emit("    # no code (abstract/native)")
        self.emit(".end method")

    def _disasm_code(self, code_off):
        d = self.dex
        registers = d.u2(code_off)
        insns_size = d.u4(code_off + 12)
        insns_off = code_off + 16
        self.emit("    .registers %d" % registers)
        p = insns_off
        i = 0
        while i < insns_size:
            cu = d.u2(p)
            op = cu & 0xFF
            if op not in OPCODES:
                self.emit("    .word 0x%04x" % cu)
                p += 2
                i += 1
                continue
            mnem, fmt = OPCODES[op]
            width = FORMAT_WIDTH.get(fmt, 1)
            w2 = d.u2(p + 2) if width >= 2 else 0
            w3 = d.u4(p + 2) if width >= 3 else 0
            text = self._format_insn(mnem, fmt, cu, w2, w3, i)
            self.emit("    " + text)
            p += width * 2
            i += width

    def _format_insn(self, mnem, fmt, cu, w2, w3, idx):
        d = self.dex
        A = (cu >> 8) & 0xF
        B = (cu >> 12) & 0xF
        C = cu & 0xFF
        if fmt == "10x":
            return mnem
        if fmt == "12x":
            return "%s v%d, v%d" % (mnem, A, B)
        if fmt == "11n":
            lit = B if B < 8 else B - 16
            return "%s v%d, #%d" % (mnem, A, lit)
        if fmt == "11x":
            return "%s v%d" % (mnem, A)
        if fmt == "10t":
            off = A if A < 8 else A - 256
            return "%s :+0x%x" % (mnem, off)
        if fmt == "20t":
            off = w2 if w2 < 0x8000 else w2 - 0x10000
            return "%s :+0x%x" % (mnem, off)
        if fmt == "22x":
            return "%s v%d, v%d" % (mnem, A, w2)
        if fmt == "21t":
            off = w2 if w2 < 0x8000 else w2 - 0x10000
            return "%s v%d, :+0x%x" % (mnem, A, off)
        if fmt == "21s":
            v = w2 if w2 < 0x8000 else w2 - 0x10000
            return "%s v%d, #%d" % (mnem, A, v)
        if fmt == "21h":
            v = w2 if w2 < 0x8000 else w2 - 0x10000
            return "%s v%d, #0x%x" % (mnem, A, v & 0xFFFFFFFF)
        if fmt == "21c":
            if mnem.startswith("const-string"):
                return "%s v%d, \"%s\"" % (mnem, A, escape_smali(d.strings[w2]))
            if mnem == "const-class":
                return "%s v%d, %s" % (mnem, A, d.types[w2])
            if mnem.startswith("sget") or mnem.startswith("sput"):
                cls, name, typ = d.fields[w2]
                return "%s v%d, %s" % (mnem, A, field_signature(cls, name, typ))
            if mnem in ("const-method-handle", "const-method-type"):
                return "%s v%d, %s" % (mnem, A, d.strings[w2])
            return "%s v%d, 0x%x" % (mnem, A, w2)
        if fmt == "22c":
            cls, name, typ = d.fields[w2]
            return "%s v%d, v%d, %s" % (mnem, A, B, field_signature(cls, name, typ))
        if fmt == "23x":
            return "%s v%d, v%d, v%d" % (mnem, A, B, C)
        if fmt == "22b":
            lit = C if C < 0x80 else C - 256
            return "%s v%d, v%d, #%d" % (mnem, A, B, lit)
        if fmt == "22t":
            off = w2 if w2 < 0x8000 else w2 - 0x10000
            return "%s v%d, v%d, :+0x%x" % (mnem, A, B, off)
        if fmt == "22s":
            lit = w2 if w2 < 0x8000 else w2 - 0x10000
            return "%s v%d, v%d, #%d" % (mnem, A, B, lit)
        if fmt in ("31i", "31t", "31c"):
            val = w3
            if fmt == "31i":
                if val >= 0x80000000:
                    val -= 0x100000000
                return "%s v%d, #%d" % (mnem, A, val)
            if fmt == "31t":
                return "%s v%d, :+0x%x" % (mnem, A, val)
            if fmt == "31c":
                return "%s v%d, \"%s\"" % (mnem, A, escape_smali(d.strings[val]))
        if fmt == "32x":
            return "%s v%d, v%d" % (mnem, A, w3 & 0xFFFF)
        if fmt == "30t":
            return "%s :+0x%x" % (mnem, w3)
        if fmt == "35c":
            cnt = B
            third = (w3 >> 16) & 0xFFFF
            regs = [third & 0xF, (third >> 4) & 0xF, (third >> 8) & 0xF,
                    (third >> 12) & 0xF, A]
            regs = regs[:cnt]
            if mnem.startswith("new") or mnem.startswith("filled-new") or mnem == "new-array":
                tgt = d.types[w2]
            else:
                tgt = method_signature(*d.methods[w2])
            return "%s {%s}, %s" % (mnem, ", ".join("v%d" % r for r in regs), tgt)
        if fmt == "3rc":
            cnt = (cu >> 8) & 0xFF
            first = (w3 >> 16) & 0xFFFF
            regs = ["v%d" % (first + k) for k in range(cnt)]
            tgt = method_signature(*d.methods[w2])
            return "%s {%s}, %s" % (mnem, ", ".join(regs), tgt)
        if fmt == "51l":
            return "%s v%d, #%d" % (mnem, A, w3)
        return "%s (0x%02x)" % (mnem, cu & 0xFF)


def disasm_dex(data: bytes):
    """dex -> [(class_type, smali_text)], 等价 baksmali 反汇编。"""
    dex = DEX(data)
    out = []
    for cdef in dex.classes:
        w = SmaliWriter(dex)
        w.disasm_class(cdef)
        out.append((cdef["class"], "\n".join(w.lines)))
    return dex, out


# ============================================================ Java 生成 (JADX)
def gen_java(dex: DEX, cdef) -> str:
    """DEX 类 -> 近似 Java 源码 (JADX 行为)。"""
    L = []
    pkg = ""
    name = cdef["class"][1:-1] if cdef["class"].startswith("L") else cdef["class"]
    if "/" in name:
        pkg, simple = name.rsplit("/", 1)
        L.append("package %s;" % pkg.replace("/", "."))
        L.append("")
    else:
        simple = name
    extends = (" extends " + jvm.desc_to_java(cdef["super"])) if cdef["super"] else ""
    impl = ""
    if cdef["interfaces"]:
        impl = " implements " + ", ".join(jvm.desc_to_java(i) for i in cdef["interfaces"])
    L.append("%s class %s%s%s {" % (jvm.access_str(cdef["access"]) or "public",
                                     simple, extends, impl))
    fields, methods = dex.class_members(cdef)
    for fi, acc, is_static in fields:
        cls, fname, ftype = dex.fields[fi]
        L.append("    %s %s %s;" % (jvm.access_str(acc), jvm.desc_to_java(ftype), fname))
    for mi, acc, coff, is_virtual in methods:
        mcls, mname, proto = dex.methods[mi]
        ret, params = proto
        ps = ", ".join("%s p%d" % (jvm.desc_to_java(pt), i) for i, pt in enumerate(params))
        L.append("    %s %s %s(%s) {" % (jvm.access_str(acc), jvm.desc_to_java(ret), mname, ps))
        if coff:
            regs, insns = dex.code_insns(coff)
            for bl in _translate_body(dex, insns):
                L.append("        " + bl)
        else:
            L.append("        // native / no code")
        L.append("    }")
    L.append("}")
    return "\n".join(L)


def _translate_body(dex: DEX, insns):
    out = []
    for cu, io in insns:
        op = cu & 0xFF
        A = (cu >> 8) & 0xF
        B = (cu >> 12) & 0xF
        C = cu & 0xFF
        mn = op_mnemonic(op)
        if mn is None:
            out.append(".word 0x%04x // 0x%02x" % (cu, op))
            continue
        if op == 0x0e:
            out.append("return;")
        elif op == 0x0f:
            out.append("return v%d;" % A)
        elif op == 0x11:
            out.append("return v%d;" % A)
        elif op == 0x12:
            lit = B if B < 8 else B - 16
            out.append("v%d = %d; // const/4" % (A, lit))
        elif op in (0x01, 0x07):
            out.append("v%d = v%d;" % (A, B))
        elif op == 0x1a:
            sidx = struct.unpack_from("<H", dex.d, io + 2)[0]
            out.append('v%d = "%s";' % (A, dex.strings[sidx]))
        elif op in (0x90, 0x91, 0x92, 0x93, 0x94):
            opc = {0x90: "+", 0x91: "-", 0x92: "*", 0x93: "/", 0x94: "%"}[op]
            out.append("v%d = v%d %s v%d;" % (A, B, opc, C))
        elif op in (0x6e, 0x6f, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78):
            out.append("// %s (invoke)" % mn)
        elif op in (0x28, 0x29, 0x2a):
            out.append("// goto")
        elif 0x32 <= op <= 0x3d:
            out.append("// %s" % mn)
        else:
            out.append("%s v%d" % (mn, A))
    if not out:
        out.append("// (empty)")
    return out


def decompile_dex_to_dir(data: bytes, outdir: str) -> int:
    """dex -> 每个类一个 .java (JADX CLI 行为)。"""
    dex = DEX(data)
    os.makedirs(outdir, exist_ok=True)
    count = 0
    for cdef in dex.classes:
        src = gen_java(dex, cdef)
        name = cdef["class"][1:-1] if cdef["class"].startswith("L") else cdef["class"]
        path = os.path.join(outdir, name + ".java")
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(src)
        count += 1
    return count


# ============================================================ 摘要 / 输入 (JEB + JADX)
def dex_summary(data: bytes) -> dict:
    """JEB dex_analyze: strings/types/classes/methods 计数 + 类名表。"""
    dex = DEX(data)
    cls_names = []
    for cdef in dex.classes:
        cls_names.append(cdef["class"])
    return {"strings": len(dex.strings), "types": len(dex.types),
            "methods": len(dex.methods), "classes": len(dex.classes),
            "class_names": cls_names}


def load_dex_from_input(path: str) -> bytes:
    """从 dex / apk / zip 提取 classes.dex (JADX load_dex_from_input)。"""
    if path.lower().endswith((".apk", ".zip")):
        with zipfile.ZipFile(path) as z:
            for n in z.namelist():
                if n.lower().endswith(".dex"):
                    return z.read(n)
        raise DexError("APK/ZIP 内无 .dex")
    with open(path, "rb") as f:
        return f.read()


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

    hdr = bytearray(0x70)
    hdr[0:8] = b"dex\n035\0"
    struct.pack_into("<I", hdr, 0x20, 0x70)
    struct.pack_into("<I", hdr, 0x24, 0x70)
    struct.pack_into("<I", hdr, 0x28, 0x12345678)
    check("操作码表 >= 200", len(OPCODES) >= 200)
    check("含 move-result", 0x0a in OPCODES)
    check("含 invoke-virtual", 0x6e in OPCODES)
    check("含 const-string", 0x1a in OPCODES)
    check("const-string 宽度=2", FORMAT_WIDTH["21c"] == 2)
    check("invoke-virtual 宽度=3", FORMAT_WIDTH["35c"] == 3)
    check("const-wide 宽度=5", FORMAT_WIDTH["51l"] == 5)
    try:
        dex = DEX(bytes(hdr))
        check("解析空 DEX (classes=0)", dex.class_defs_size == 0)
        s = dex_summary(bytes(hdr))
        check("dex_summary classes=0", s["classes"] == 0)
    except Exception as ex:
        check("解析空 DEX (%s)" % ex, False)
    check("method_signature",
          method_signature("Lcom/A;", "m", ("V", [])) == "Lcom/A;->m()V")
    check("field_signature",
          field_signature("Lcom/A;", "f", "I") == "Lcom/A;->f:I")
    print("结果: %d 通过, %d 失败" % (ok, fail))
    return 0 if fail == 0 else 1
