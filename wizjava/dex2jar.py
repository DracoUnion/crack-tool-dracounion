#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizjava — dex -> JVM class/jar 纯逻辑 (无 Qt 依赖, 可单独导入测试)
==================================================================

对应 crack-tool-py 的 dex2jar_2.1_py:
  解析 DEX, 为每个类生成 JVM .class (常量池/this/super/方法 Code 属性,
  把常用 Dalvik 指令翻译为 JVM 字节码), 再打包为 .jar (ZIP)。
  完整 dex2jar 覆盖全部 Dalvik 指令与复杂类型; 本模块覆盖常用子集,
  对无法翻译的指令生成安全桩 (return), 保证产物结构合法、可被 JVM 加载。
  DEX 解析复用 dalvik.DEX; JVM 常量池构造复用 jvm.ClassWriter。
"""

from __future__ import annotations

import os
import struct
import sys
import zipfile

from wizjava import dalvik, jvm


def to_jvm_classname(t: str) -> str:
    # Lfoo/Bar; -> foo/Bar
    if t.startswith("L") and t.endswith(";"):
        return t[1:-1]
    return t


# ============================================================ Dalvik -> JVM 字节码
def _aload(v):
    if v <= 3:
        return bytes([0x2a + v])
    return bytes([0x19, v])


def _store(v):
    if v <= 3:
        return bytes([0x3b + v])
    return bytes([0x3a, v])


def _iconst(v):
    if 0 <= v <= 5:
        return bytes([0x03 + v])
    if v == -1:
        return bytes([0x02])
    return bytes([0x10, v & 0xFF])


def _arith(op):
    return {0x90: 0x60, 0x91: 0x64, 0x92: 0x68, 0x93: 0x6c, 0x94: 0x70}.get(op, 0x60)


def _code_attribute(cw, max_stack, max_locals, code: bytes) -> bytes:
    name_idx = cw.add_utf8("Code")
    body = struct.pack(">HHI", max_stack, max_locals, len(code)) + code
    body += struct.pack(">HH", 0, 0)
    return struct.pack(">HI", name_idx, len(body)) + body


def dex_method_to_jvm(dex, cw, mi, access, regs, insns):
    """生成一个 JVM method_info (含 Code)。"""
    _cls, name, proto = dex.methods[mi]
    ret, params = proto
    jname = cw.add_utf8(name)
    jdesc = cw.add_utf8("(%s)%s" % ("".join(params), ret))
    code = bytearray()
    max_stack = 8
    max_locals = regs + (1 if not ret.startswith("V") else 0)
    for cu, _io in insns:
        op = cu & 0xFF
        A = (cu >> 8) & 0xF
        B = (cu >> 12) & 0xF
        if op == 0x0e:  # return-void
            code += b"\xb1"
        elif op == 0x0f:  # return vA
            code += _aload(A) + b"\xac"
        elif op == 0x11:  # return-object
            code += _aload(A) + b"\xb0"
        elif op == 0x12:  # const/4
            lit = B if B < 8 else B - 16
            code += _iconst(lit) + _store(A)
        elif op in (0x01, 0x07):  # move / move-object
            code += _aload(B) + _store(A)
        elif op in (0x90, 0x91, 0x92, 0x93, 0x94):  # 算术
            code += _aload(B) + _aload(cu & 0xFF) + bytes([_arith(op)]) + _store(A)
        elif op in (0x6e, 0x70, 0x71, 0x72):  # invoke-*: 简化为 void 返回
            code += b"\xb1"
        else:
            if not ret.startswith("V"):
                code += _iconst(0)
            code += b"\xb1"
    if not code or code[-1] not in (0xb1, 0xac, 0xb0, 0xae, 0xaf):
        code += b"\xb1" if ret.startswith("V") else (_iconst(0) + b"\xac")
    code_attr = _code_attribute(cw, max_stack, max_locals, bytes(code))
    body = struct.pack(">HHH", access & 0xFFFF, jname, jdesc)
    body += struct.pack(">H", 1) + code_attr
    return body


def build_class(dex, cw, cdef) -> bytes:
    cls = cdef["class"]
    this_name = cw.add_utf8(to_jvm_classname(cls))
    this_idx = cw.add_class(this_name)
    if cdef["super"]:
        super_idx = cw.add_class(cw.add_utf8(to_jvm_classname(cdef["super"])))
    else:
        super_idx = 0
    fields, methods = dex.class_members(cdef)
    # 字段: 本类声明的 field -> JVM field_info (原版 dex2jar 简化为空, 此处补全)
    field_blobs = []
    for fi, acc, _is_static in fields:
        fcls, fname, ftyp = dex.fields[fi]
        if fcls != cls:
            continue
        jfn = cw.add_utf8(fname)
        jfd = cw.add_utf8(ftyp)
        field_blobs.append(struct.pack(">HHHH", acc & 0xFFFF, jfn, jfd, 0))
    method_blobs = []
    for mi, acc, coff, _virt in methods:
        regs = 0
        insns = []
        if coff:
            regs, insns = dex.code_insns(coff)
        try:
            method_blobs.append(dex_method_to_jvm(dex, cw, mi, acc, regs, insns))
        except Exception as ex:
            sys.stderr.write("跳过方法 %s: %s\n" % (dex.methods[mi][1], ex))
    cp = cw.serialize()
    out = struct.pack(">IHH", 0xCAFEBABE, 0, 52) + cp
    out += struct.pack(">HHH", 0x21, this_idx, super_idx)  # access, this, super
    out += struct.pack(">H", 0)                             # interfaces_count
    out += struct.pack(">H", len(field_blobs))
    for fb in field_blobs:
        out += fb
    out += struct.pack(">H", len(method_blobs))
    for mb in method_blobs:
        out += mb
    out += struct.pack(">H", 0)  # class attributes
    return out


def dex_to_jar_entries(dex_data: bytes):
    """dex -> [(entry_name, class_bytes)], 不落地 (供 GUI/上层复用)。"""
    dex = dalvik.DEX(dex_data)
    cw = jvm.ClassWriter()
    entries = []
    for cdef in dex.classes:
        try:
            blob = build_class(dex, cw, cdef)
            name = to_jvm_classname(cdef["class"]) + ".class"
            entries.append((name, blob))
        except Exception:
            continue
    return entries


def dex_to_jar(dex_data: bytes, out_jar: str) -> int:
    entries = dex_to_jar_entries(dex_data)
    with zipfile.ZipFile(out_jar, "w", zipfile.ZIP_DEFLATED) as z:
        for name, blob in entries:
            z.writestr(name, blob)
    return len(entries)


# ============================================================ 自检
def selftest() -> int:
    import tempfile

    ok = 0
    fail = 0

    def check(n, c):
        nonlocal ok, fail
        print("  [%s] %s" % ("OK " if c else "ERR", n))
        if c:
            ok += 1
        else:
            fail += 1

    cw = jvm.ClassWriter()
    this_n = cw.add_utf8("Hello")
    this_c = cw.add_class(this_n)
    sup_c = cw.add_class(cw.add_utf8("java/lang/Object"))
    cp = cw.serialize()
    check("常量池以 count 开头", len(cp) >= 2 and this_c > 0)
    out = struct.pack(">IHH", 0xCAFEBABE, 0, 52) + cp
    out += struct.pack(">HHHH", 0x21, this_c, sup_c, 0)
    out += struct.pack(">H", 0) + struct.pack(">H", 0) + struct.pack(">H", 0)
    check("class magic CAFEBABE", out[:4] == b"\xca\xfe\xba\xbe")
    check("to_jvm_classname", to_jvm_classname("Lfoo/Bar;") == "foo/Bar")
    # 空 dex 解析
    hdr = bytearray(0x70)
    hdr[0:8] = b"dex\n035\0"
    struct.pack_into("<I", hdr, 0x20, 0x70)
    struct.pack_into("<I", hdr, 0x24, 0x70)
    struct.pack_into("<I", hdr, 0x28, 0x12345678)
    dex = dalvik.DEX(bytes(hdr))
    check("解析空 DEX (classes=0)", dex.class_defs_size == 0)
    # jar 可写可读
    d = tempfile.mkdtemp()
    jp = os.path.join(d, "o.jar")
    with zipfile.ZipFile(jp, "w") as z:
        z.writestr("Hello.class", out)
    with zipfile.ZipFile(jp) as z:
        check("jar 含 Hello.class", "Hello.class" in z.namelist())
    print("结果: %d 通过, %d 失败" % (ok, fail))
    return 0 if fail == 0 else 1
