#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizjava — JVM .class 侧纯逻辑 (无 Qt 依赖, 可单独导入测试)
==================================================================

汇总 crack-tool-py 里 JVM 字节码工具的逻辑:

  BytecodeViewer_2.11.2_py   完整 JVM 操作码表 + .class 解析 (常量池/this/super/
                             interfaces/fields/methods/Code) + JVM 字节码反汇编
  JDGUI_1.6.6_py             .class -> Java 源码 (近似反编译: 字段/方法签名/方法体)
  JEB_4.26.0_demo_by_CXV_py   class_analyze (类名/父类/方法/字段摘要)
  dex2jar_2.1_py             ClassWriter (JVM 常量池构造器, 供 dex->class/jar 用)

本模块全部为纯标准库函数与类, 不 import 任何 Qt 符号。
"""

from __future__ import annotations

import struct
import zipfile

# ============================================================ JVM 操作码表 (BytecodeViewer 全集)
JVM_OP = {
    0x00: ("nop", 0), 0x01: ("aconst_null", 0), 0x02: ("iconst_m1", 0), 0x03: ("iconst_0", 0),
    0x04: ("iconst_1", 0), 0x05: ("iconst_2", 0), 0x06: ("iconst_3", 0), 0x07: ("iconst_4", 0),
    0x08: ("iconst_5", 0), 0x09: ("lconst_0", 0), 0x0a: ("lconst_1", 0), 0x0b: ("fconst_0", 0),
    0x0c: ("fconst_1", 0), 0x0d: ("fconst_2", 0), 0x0e: ("dconst_0", 0), 0x0f: ("dconst_1", 0),
    0x10: ("bipush", 1), 0x11: ("sipush", 2), 0x12: ("ldc", 1), 0x13: ("ldc_w", 2), 0x14: ("ldc2_w", 2),
    0x15: ("iload", 1), 0x16: ("lload", 1), 0x17: ("fload", 1), 0x18: ("dload", 1), 0x19: ("aload", 1),
    0x1a: ("iload_0", 0), 0x1b: ("iload_1", 0), 0x1c: ("iload_2", 0), 0x1d: ("iload_3", 0),
    0x1e: ("lload_0", 0), 0x1f: ("lload_1", 0), 0x20: ("lload_2", 0), 0x21: ("lload_3", 0),
    0x22: ("fload_0", 0), 0x23: ("fload_1", 0), 0x24: ("fload_2", 0), 0x25: ("fload_3", 0),
    0x26: ("dload_0", 0), 0x27: ("dload_1", 0), 0x28: ("dload_2", 0), 0x29: ("dload_3", 0),
    0x2a: ("aload_0", 0), 0x2b: ("aload_1", 0), 0x2c: ("aload_2", 0), 0x2d: ("aload_3", 0),
    0x2e: ("iaload", 0), 0x2f: ("laload", 0), 0x30: ("faload", 0), 0x31: ("daload", 0),
    0x32: ("aaload", 0), 0x33: ("baload", 0), 0x34: ("caload", 0), 0x35: ("saload", 0),
    0x36: ("istore", 1), 0x37: ("lstore", 1), 0x38: ("fstore", 1), 0x39: ("dstore", 1), 0x3a: ("astore", 1),
    0x3b: ("istore_0", 0), 0x3c: ("istore_1", 0), 0x3d: ("istore_2", 0), 0x3e: ("istore_3", 0),
    0x3f: ("lstore_0", 0), 0x40: ("lstore_1", 0), 0x41: ("lstore_2", 0), 0x42: ("lstore_3", 0),
    0x43: ("fstore_0", 0), 0x44: ("fstore_1", 0), 0x45: ("fstore_2", 0), 0x46: ("fstore_3", 0),
    0x47: ("dstore_0", 0), 0x48: ("dstore_1", 0), 0x49: ("dstore_2", 0), 0x4a: ("dstore_3", 0),
    0x4b: ("astore_0", 0), 0x4c: ("astore_1", 0), 0x4d: ("astore_2", 0), 0x4e: ("astore_3", 0),
    0x4f: ("iastore", 0), 0x50: ("lastore", 0), 0x51: ("fastore", 0), 0x52: ("dastore", 0),
    0x53: ("aastore", 0), 0x54: ("bastore", 0), 0x55: ("castore", 0), 0x56: ("sastore", 0),
    0x57: ("pop", 0), 0x58: ("pop2", 0), 0x59: ("dup", 0), 0x5a: ("dup_x1", 0), 0x5b: ("dup_x2", 0),
    0x5c: ("dup2", 0), 0x5d: ("dup2_x1", 0), 0x5e: ("dup2_x2", 0), 0x5f: ("swap", 0),
    0x60: ("iadd", 0), 0x61: ("ladd", 0), 0x62: ("fadd", 0), 0x63: ("dadd", 0), 0x64: ("isub", 0),
    0x65: ("lsub", 0), 0x66: ("fsub", 0), 0x67: ("dsub", 0), 0x68: ("imul", 0), 0x69: ("lmul", 0),
    0x6a: ("fmul", 0), 0x6b: ("dmul", 0), 0x6c: ("idiv", 0), 0x6d: ("ldiv", 0), 0x6e: ("fdiv", 0),
    0x6f: ("ddiv", 0), 0x70: ("irem", 0), 0x71: ("lrem", 0), 0x72: ("frem", 0), 0x73: ("drem", 0),
    0x74: ("ineg", 0), 0x75: ("lneg", 0), 0x76: ("fneg", 0), 0x77: ("dneg", 0), 0x78: ("ishl", 0),
    0x79: ("lshl", 0), 0x7a: ("ishr", 0), 0x7b: ("lshr", 0), 0x7c: ("iushr", 0), 0x7d: ("lushr", 0),
    0x7e: ("iand", 0), 0x7f: ("land", 0), 0x80: ("ior", 0), 0x81: ("lor", 0), 0x82: ("ixor", 0),
    0x83: ("lxor", 0), 0x84: ("iinc", 2), 0x85: ("i2l", 0), 0x86: ("i2f", 0), 0x87: ("i2d", 0),
    0x88: ("l2i", 0), 0x89: ("l2f", 0), 0x8a: ("l2d", 0), 0x8b: ("f2i", 0), 0x8c: ("f2l", 0),
    0x8d: ("f2d", 0), 0x8e: ("d2i", 0), 0x8f: ("d2l", 0), 0x90: ("d2f", 0), 0x91: ("i2b", 0),
    0x92: ("i2c", 0), 0x93: ("i2s", 0), 0x94: ("lcmp", 0), 0x95: ("fcmpl", 0), 0x96: ("fcmpg", 0),
    0x97: ("dcmpl", 0), 0x98: ("dcmpg", 0), 0x99: ("ifeq", 2), 0x9a: ("ifne", 2), 0x9b: ("iflt", 2),
    0x9c: ("ifge", 2), 0x9d: ("ifgt", 2), 0x9e: ("ifle", 2), 0x9f: ("if_icmpeq", 2),
    0xa0: ("if_icmpne", 2), 0xa1: ("if_icmplt", 2), 0xa2: ("if_icmpge", 2), 0xa3: ("if_icmpgt", 2),
    0xa4: ("if_icmple", 2), 0xa5: ("if_acmpeq", 2), 0xa6: ("if_acmpne", 2), 0xa7: ("goto", 2),
    0xa8: ("jsr", 2), 0xa9: ("ret", 1), 0xaa: ("tableswitch", -1), 0xab: ("lookupswitch", -1),
    0xac: ("ireturn", 0), 0xad: ("lreturn", 0), 0xae: ("freturn", 0), 0xaf: ("dreturn", 0),
    0xb0: ("areturn", 0), 0xb1: ("return", 0), 0xb2: ("getstatic", 2), 0xb3: ("putstatic", 2),
    0xb4: ("getfield", 2), 0xb5: ("putfield", 2), 0xb6: ("invokevirtual", 2),
    0xb7: ("invokespecial", 2), 0xb8: ("invokestatic", 2), 0xb9: ("invokeinterface", 4),
    0xba: ("invokedynamic", 4), 0xbb: ("new", 2), 0xbc: ("newarray", 1), 0xbd: ("anewarray", 2),
    0xbe: ("arraylength", 0), 0xbf: ("athrow", 0), 0xc0: ("checkcast", 2), 0xc1: ("instanceof", 2),
    0xc2: ("monitorenter", 0), 0xc3: ("monitorexit", 0), 0xc4: ("wide", -1),
    0xc5: ("multianewarray", 3), 0xc6: ("ifnull", 2), 0xc7: ("ifnonnull", 2),
    0xc8: ("goto_w", 4), 0xc9: ("jsr_w", 4),
}

DESC_PRIM = {"V": "void", "Z": "boolean", "B": "byte", "S": "short", "C": "char",
             "I": "int", "J": "long", "F": "float", "D": "double"}


def desc_to_java(t: str) -> str:
    """JVM/Dalvik 类型描述符 -> Java 类型名 (I->int, Ljava/lang/String;->java.lang.String, [I->int[])。"""
    if t in DESC_PRIM:
        return DESC_PRIM[t]
    if t.startswith("L") and t.endswith(";"):
        return t[1:-1].replace("/", ".")
    if t.startswith("["):
        return desc_to_java(t[1:]) + "[]"
    return t


def access_str(a: int) -> str:
    s = []
    for bit, n in [(1, "public"), (2, "private"), (4, "protected"), (8, "static"),
                   (0x10, "final"), (0x100, "native"), (0x400, "abstract"),
                   (0x1000, "synthetic")]:
        if a & bit:
            s.append(n)
    return " ".join(s)


# ============================================================ .class 解析 (BytecodeViewer/JDGUI)
class ClassError(Exception):
    pass


class ClassFile:
    """JVM .class 文件解析器: 常量池/this/super/interfaces/fields/methods/属性。"""

    def __init__(self, data: bytes):
        self.d = data
        if data[:4] != b"\xca\xfe\xba\xbe":
            raise ClassError("非 .class (magic 不符)")
        self.minor, self.major = struct.unpack_from(">HH", data, 4)
        self.cp_count = struct.unpack_from(">H", data, 8)[0]
        self.cp = [None] * self.cp_count
        self._parse_cp(10)
        p = self._cp_end
        self.access, self.this_class, self.super_class = struct.unpack_from(">HHH", data, p)
        p += 6
        ic = struct.unpack_from(">H", data, p)[0]
        p += 2
        self.interfaces = [struct.unpack_from(">H", data, p + i * 2)[0] for i in range(ic)]
        p += ic * 2
        self.fields, p = self._parse_members(p)
        self.methods, p = self._parse_members(p)
        self.attrs, p = self._parse_attrs(p)

    def _parse_cp(self, o):
        i = 1
        while i < self.cp_count:
            tag = self.d[o]
            o += 1
            if tag == 1:
                ln = struct.unpack_from(">H", self.d, o)[0]
                o += 2
                self.cp[i] = (1, self.d[o:o + ln].decode("utf-8", "replace"))
                o += ln
            elif tag in (7, 8, 16, 19, 20):
                self.cp[i] = (tag, struct.unpack_from(">H", self.d, o)[0])
                o += 2
            elif tag == 15:
                self.cp[i] = (tag, struct.unpack_from(">BH", self.d, o))
                o += 3
            elif tag in (3, 4, 9, 10, 11, 12, 17, 18):
                self.cp[i] = (tag, struct.unpack_from(">HH", self.d, o))
                o += 4
            elif tag in (5, 6):
                v = struct.unpack_from(">I", self.d, o)[0] | \
                    (struct.unpack_from(">I", self.d, o + 4)[0] << 32)
                o += 8
                self.cp[i] = (tag, v)
                i += 1
            else:
                raise ClassError("未知常量池 tag %d @%d" % (tag, o))
            i += 1
        self._cp_end = o

    def utf8(self, idx):
        e = self.cp[idx]
        return e[1] if e and e[1] is not None else ""

    def cp_str(self, idx):
        e = self.cp[idx]
        if not e:
            return "?"
        tag = e[0]
        if tag == 1:
            return e[1]
        if tag == 7:
            return self.utf8(e[1])
        if tag == 8:
            return '"%s"' % self.utf8(e[1])
        if tag in (9, 10, 11):
            cls = self.utf8(self.cp[e[1][0]][1])
            nt = e[1][1]
            n = self.utf8(self.cp[nt][1][0])
            desc = self.utf8(self.cp[nt][1][1])
            kind = {9: "field", 10: "method", 11: "interface-method"}[tag]
            return "%s.%s:%s" % (cls, n, desc)
        if tag == 12:
            return "%s:%s" % (self.utf8(e[1][0]), self.utf8(e[1][1]))
        if tag in (3, 4):
            return str(e[1])
        return str(e[1] if len(e) > 1 else e)

    def _parse_members(self, o):
        cnt = struct.unpack_from(">H", self.d, o)[0]
        o += 2
        out = []
        for _ in range(cnt):
            acc, name_i, desc_i, ac = struct.unpack_from(">HHHH", self.d, o)
            o += 8
            attrs = []
            for _ in range(ac):
                name_i2, ln = struct.unpack_from(">HI", self.d, o)
                o += 6
                attrs.append((self.utf8(name_i2), self.d[o:o + ln]))
                o += ln
            out.append((acc, self.utf8(name_i), self.utf8(desc_i), attrs))
        return out, o

    def _parse_attrs(self, o):
        cnt = struct.unpack_from(">H", self.d, o)[0]
        o += 2
        out = []
        for _ in range(cnt):
            name_i, ln = struct.unpack_from(">HI", self.d, o)
            o += 6
            out.append((self.utf8(name_i), self.d[o:o + ln]))
            o += ln
        return out, o

    def name(self) -> str:
        return self.cp_str(self.this_class)


# ============================================================ JVM 字节码反汇编 (BytecodeViewer)
def disasm_method_code(cw, code: bytes):
    out = []
    o = 0
    while o < len(code):
        op = code[o]
        if op not in JVM_OP:
            out.append("  %d: <db 0x%02x>" % (o, op))
            o += 1
            continue
        name, nlen = JVM_OP[op]
        if nlen == 0:
            out.append("  %d: %s" % (o, name))
            o += 1
        elif nlen == 1:
            v = code[o + 1]
            out.append("  %d: %s %d" % (o, name, v))
            o += 2
        elif nlen == 2:
            v = struct.unpack_from(">h", code, o + 1)[0]
            if name.startswith("if") or name in ("goto", "jsr"):
                out.append("  %d: %s %d (to %d)" % (o, name, v, o + v))
            elif name == "iinc":
                out.append("  %d: iinc %d, %d" % (o, code[o + 1], struct.unpack_from(">b", code, o + 2)[0]))
            else:
                idx = struct.unpack_from(">H", code, o + 1)[0]
                out.append("  %d: %s #%d // %s" % (o, name, idx,
                                                     cw.cp_str(idx) if idx < len(cw.cp) else ""))
            o += 3
        elif nlen == 4:
            idx = struct.unpack_from(">H", code, o + 1)[0]
            out.append("  %d: %s #%d" % (o, name, idx))
            o += 5
        else:
            out.append("  %d: %s ..." % (o, name))
            o += 1
    return out


def class_to_text(data: bytes) -> str:
    """class 文件 -> 结构化文本 (类/字段/方法 + Code 反汇编)。"""
    cw = ClassFile(data)
    L = []
    L.append("Class: %s  (major=%d)" % (cw.name(), cw.major))
    sup = cw.cp_str(cw.super_class) if cw.super_class else "-"
    L.append("Super: %s" % sup)
    L.append("Access: 0x%04x" % cw.access)
    if cw.interfaces:
        L.append("Interfaces: %s" % ", ".join(cw.cp_str(i) for i in cw.interfaces))
    L.append("Fields:")
    for acc, name, desc, attrs in cw.fields:
        L.append("  %s %s %s" % (hex(acc), name, desc))
    L.append("Methods:")
    for acc, name, desc, attrs in cw.methods:
        L.append("  %s %s %s%s" % (access_str(acc) or "0x%04x" % acc,
                                    desc_to_java(desc[1:desc.rfind(")")]),
                                    name, desc))
        for aname, ablob in attrs:
            if aname == "Code":
                max_stack, max_locals, clen = struct.unpack_from(">HHI", ablob, 0)
                code = ablob[8:8 + clen]
                L.append("    Code: stack=%d locals=%d len=%d" % (max_stack, max_locals, clen))
                for line in disasm_method_code(cw, code):
                    L.append("    " + line)
    return "\n".join(L)


def class_summary(data: bytes) -> dict:
    """JEB class_analyze: 类名/父类/方法/字段 摘要。"""
    cw = ClassFile(data)
    return {"name": cw.name(),
            "super": cw.cp_str(cw.super_class) if cw.super_class else None,
            "methods": [(m[1], m[2]) for m in cw.methods],
            "fields": [(f[1], f[2]) for f in cw.fields]}


# ============================================================ 字节码 -> Java (JDGUI 近似反编译)
def disasm_to_java(cw, code: bytes):
    """把 Code 字节码近似翻译为 Java 语句 (常用子集)。"""
    out = []
    o = 0
    while o < len(code):
        op = code[o]
        if op not in JVM_OP:
            o += 1
            continue
        name, n = JVM_OP[op]
        if n == 0:
            if name.startswith("iconst"):
                v = int(name[-1]) if name[-1].isdigit() else -1
                out.append("    // push %d" % v)
            elif name in ("ireturn", "lreturn", "freturn", "dreturn", "return"):
                out.append("    return;")
            elif name == "areturn":
                out.append("    return null;")
            o += 1
        elif n == 1 and name in ("bipush", "ldc", "iload", "aload", "istore", "astore", "newarray"):
            v = code[o + 1]
            if name == "bipush":
                out.append("    // push %d" % v)
            o += 2
        elif n == 2:
            idx = struct.unpack_from(">H", code, o + 1)[0]
            if name in ("getstatic", "getfield", "putstatic", "putfield"):
                out.append("    // %s %s" % (name, cw.cp_str(idx)))
            elif name.startswith("invoke"):
                out.append("    // %s %s" % (name, cw.cp_str(idx)))
            elif name == "new":
                out.append("    // new %s" % cw.cp_str(idx))
            elif name in ("ifeq", "ifne", "iflt", "ifge", "ifgt", "ifle",
                          "ifnull", "ifnonnull", "goto"):
                out.append("    // %s -> %d" % (name, o + struct.unpack_from(">h", code, o + 1)[0]))
            o += 3
        else:
            o += (n + 1) if n > 0 else 1
    if not out:
        out.append("    // (empty body)")
    return out


def class_to_java(data: bytes) -> str:
    """class 文件 -> 近似 Java 源码 (JDGUI 行为: 包/类/父类/字段/方法签名 + 方法体注释)。"""
    cw = ClassFile(data)
    name = cw.name().replace("/", ".")
    L = ["// JD-GUI (wizjava) 反编译结果"]
    if "." in name:
        L.append("package %s;" % name.rsplit(".", 1)[0])
    L.append("")
    cls_hdr = "%s class %s" % (access_str(cw.access) or "public", name.rsplit(".", 1)[-1])
    if cw.super_class and cw.super_class != 0:
        cls_hdr += " extends " + desc_to_java(cw.cp_str(cw.super_class))
    L.append(cls_hdr + " {")
    for acc, fn, fd, _attrs in cw.fields:
        L.append("    %s %s %s;" % (access_str(acc), desc_to_java(fd), fn))
    for acc, mn, md, attrs in cw.methods:
        lp = md.find("(")
        rp = md.find(")")
        m = md[lp + 1:rp] if lp >= 0 and rp > lp else ""
        ret = md[rp + 1:] if rp >= 0 else "void"
        params: list = []
        i = 0
        while i < len(m):
            j = i
            while j < len(m) and m[j] == "[":
                j += 1
            if j >= len(m):
                break
            if m[j] == "L":
                j = m.index(";", j) + 1
            else:
                j += 1
            params.append(desc_to_java(m[i:j]))
            i = j
        ps = ", ".join("%s p%d" % (t, k) for k, t in enumerate(params))
        L.append("    %s %s %s(%s) {" % (access_str(acc), desc_to_java(ret), mn, ps))
        for an, ab in attrs:
            if an == "Code":
                clen = struct.unpack_from(">I", ab, 4)[0]
                L += disasm_to_java(cw, ab[8:8 + clen])
        L.append("    }")
    L.append("}")
    return "\n".join(L)


# ============================================================ JVM 常量池构造器 (dex2jar 侧)
CONSTANT_Utf8 = 1
CONSTANT_Class = 7
CONSTANT_String = 8
CONSTANT_NameAndType = 12
CONSTANT_Fieldref = 9
CONSTANT_Methodref = 10


class ClassWriter:
    """JVM 常量池构造器 (dex2jar 用): 按 key 去重, 输出 1-based 索引。"""

    def __init__(self):
        self.cp = []
        self.cp_map = {}

    def _add(self, key, entry):
        idx = len(self.cp) + 1
        self.cp.append(entry)
        self.cp_map[key] = idx
        return idx

    def add_utf8(self, s):
        key = ("u", s)
        if key in self.cp_map:
            return self.cp_map[key]
        b = s.encode("utf-8")
        return self._add(key, bytes([CONSTANT_Utf8]) + struct.pack(">H", len(b)) + b)

    def add_class(self, name_idx):
        key = ("c", name_idx)
        if key in self.cp_map:
            return self.cp_map[key]
        return self._add(key, bytes([CONSTANT_Class]) + struct.pack(">H", name_idx))

    def add_string(self, utf8_idx):
        key = ("s", utf8_idx)
        if key in self.cp_map:
            return self.cp_map[key]
        return self._add(key, bytes([CONSTANT_String]) + struct.pack(">H", utf8_idx))

    def add_nameandtype(self, name_idx, desc_idx):
        key = ("nt", name_idx, desc_idx)
        if key in self.cp_map:
            return self.cp_map[key]
        return self._add(key, bytes([CONSTANT_NameAndType]) + struct.pack(">HH", name_idx, desc_idx))

    def add_fieldref(self, cls_idx, nt_idx):
        key = ("f", cls_idx, nt_idx)
        if key in self.cp_map:
            return self.cp_map[key]
        return self._add(key, bytes([CONSTANT_Fieldref]) + struct.pack(">HH", cls_idx, nt_idx))

    def add_methodref(self, cls_idx, nt_idx):
        key = ("m", cls_idx, nt_idx)
        if key in self.cp_map:
            return self.cp_map[key]
        return self._add(key, bytes([CONSTANT_Methodref]) + struct.pack(">HH", cls_idx, nt_idx))

    def serialize(self):
        out = struct.pack(">H", len(self.cp) + 1)
        for e in self.cp:
            out += e
        return out


# ============================================================ 容器: jar/zip 内 class 列表
def jar_class_names(path: str):
    """列出 jar/zip/apk 内全部 .class 条目 (JDGUI list 行为)。"""
    with zipfile.ZipFile(path) as z:
        return [n for n in z.namelist() if n.endswith(".class")]


def jar_dex_names(path: str):
    """列出 jar/zip/apk 内全部 .dex 条目。"""
    with zipfile.ZipFile(path) as z:
        return [n for n in z.namelist() if n.endswith(".dex")]


# ============================================================ 自检
def selftest() -> int:
    import struct as _s
    import tempfile
    import os

    ok = 0
    fail = 0

    def check(n, c):
        nonlocal ok, fail
        print("  [%s] %s" % ("OK " if c else "ERR", n))
        if c:
            ok += 1
        else:
            fail += 1

    check("JVM 操作码表 >= 200", len(JVM_OP) >= 200)
    check("含 aload_0", 0x2a in JVM_OP)
    check("含 invokevirtual", 0xb6 in JVM_OP)
    check("desc int", desc_to_java("I") == "int")
    check("desc obj", desc_to_java("Ljava/lang/String;") == "java.lang.String")
    check("desc 数组", desc_to_java("[I") == "int[]")
    check("access_str public static", "public" in access_str(0x09) and "static" in access_str(0x09))

    # 构造最小 class (BytecodeViewer selftest 布局)
    cp = bytearray()
    cp += _s.pack(">BH", 1, 5) + b"Hello"
    cp += _s.pack(">BH", 7, 1)
    cp += _s.pack(">BH", 1, 16) + b"java/lang/Object"
    cp += _s.pack(">BH", 7, 3)
    body = _s.pack(">IHHH", 0xCAFEBABE, 0, 52, 5) + cp
    body += _s.pack(">HHHHH", 0x21, 2, 4, 0, 0)
    body += _s.pack(">H", 0)
    body += _s.pack(">H", 0)
    cw = ClassFile(bytes(body))
    check("解析 class this", cw.name() == "Hello")
    check("class_to_text 含 Class:", "Class: Hello" in class_to_text(bytes(body)))

    # JDGUI 风格带 main 方法的 class
    cp2 = bytearray()
    cp2 += _s.pack('>BH', 1, 5) + b'Hello'
    cp2 += _s.pack('>BH', 7, 1)
    cp2 += _s.pack('>BH', 1, 16) + b'java/lang/Object'
    cp2 += _s.pack('>BH', 7, 3)
    cp2 += _s.pack('>BH', 1, 4) + b'main'
    cp2 += _s.pack('>BH', 1, 5) + b'(II)V'
    cp2 += _s.pack('>BH', 1, 4) + b'Code'
    code = b'\x04\x3b\xb1'
    cab = _s.pack('>HHI', 8, 2, len(code)) + code + _s.pack('>HH', 0, 0)
    ca = _s.pack('>HI', 7, len(cab)) + cab
    m = _s.pack('>HHHH', 9, 5, 6, 1) + ca
    body2 = _s.pack('>IHHH', 0xCAFEBABE, 0, 52, 8) + cp2 + \
        _s.pack('>HHHH', 0x21, 2, 4, 0) + _s.pack('>H', 0) + _s.pack('>H', 1) + m + _s.pack('>H', 0)
    j = class_to_java(body2)
    check("反编译含 class Hello", "class Hello" in j)
    check("反编译含 main", "main" in j)

    # ClassWriter (dex2jar)
    cw2 = ClassWriter()
    this_n = cw2.add_utf8("Hello")
    this_c = cw2.add_class(this_n)
    cp_ser = cw2.serialize()
    check("常量池以 count 开头", len(cp_ser) >= 2 and this_c > 0)

    print("结果: %d 通过, %d 失败" % (ok, fail))
    return 0 if fail == 0 else 1
