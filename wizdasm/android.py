"""DEX / Android 解析 (对齐 crack-tool-py dex2jar/baksmali/smali/JADX).

纯标准库. 解析 DEX 头部与表 (string/type/proto/field/method/class/code),
提供:
  - dex_header: DEX 摘要
  - dex_classes: 列出类/方法/字段
  - dex_strings: 字符串常量池
  - dex_disasm:  dex -> smali 风格文本 (子集)
  - dex2jar:     委托本地 dex2jar (若存在), 否则提示
"""

from __future__ import annotations

import os
import shutil
import struct
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


class DexError(Exception):
    pass


def _uleb128(data: bytes, off: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    while True:
        byte = data[off]
        off += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            break
        shift += 7
    return result, off


@dataclass
class DexField:
    type_idx: int
    name_idx: int
    access_flags: int


@dataclass
class DexMethod:
    class_idx: int
    proto_idx: int
    name_idx: int
    access_flags: int
    code_off: int


@dataclass
class DexClass:
    class_idx: int
    super_class_idx: int
    source_file_idx: int
    fields: List[DexField] = field(default_factory=list)
    methods: List[DexMethod] = field(default_factory=list)


class Dex:
    def __init__(self, data: bytes):
        self.data = data
        if len(data) < 0x70 or data[:4] != b"dex\n":
            raise DexError("not a DEX file")
        self.endian = data[0x1C:0x20]
        self._u4 = lambda o: struct.unpack_from("<I", data, o)[0]
        self._u2 = lambda o: struct.unpack_from("<H", data, o)[0]
        self._u1 = lambda o: data[o]
        self.header_size = self._u4(0x20)
        self.link_size = self._u4(0x24)
        self.link_off = self._u4(0x28)
        self.map_off = self._u4(0x2C)
        self.string_ids_size = self._u4(0x38)
        self.string_ids_off = self._u4(0x3C)
        self.type_ids_size = self._u4(0x40)
        self.type_ids_off = self._u4(0x44)
        self.proto_ids_size = self._u4(0x48)
        self.proto_ids_off = self._u4(0x4C)
        self.field_ids_size = self._u4(0x50)
        self.field_ids_off = self._u4(0x54)
        self.method_ids_size = self._u4(0x58)
        self.method_ids_off = self._u4(0x5C)
        self.class_defs_size = self._u4(0x60)
        self.class_defs_off = self._u4(0x64)
        # 字符串池
        self.strings: List[str] = []
        for i in range(self.string_ids_size):
            str_data_off = self._u4(self.string_ids_off + i * 4)
            utf16_size, off = _uleb128(data, str_data_off)
            end = data.find(b"\x00", off)
            if end < 0:
                end = len(data)
            self.strings.append(data[off:end].decode("utf-8", errors="replace"))
        self.types = [self.strings[self._u4(self.type_ids_off + i * 4)]
                      for i in range(self.type_ids_size)]
        self.protos = []
        for i in range(self.proto_ids_size):
            o = self.proto_ids_off + i * 12
            shorty_idx = self._u4(o)
            ret_type_idx = self._u4(o + 4)
            params_off = self._u4(o + 8)
            params: List[str] = []
            if params_off:
                psize = self._u4(params_off)
                params = [self.types[self._u2(params_off + 4 + j * 2)]
                          for j in range(psize)]
            self.protos.append((self.types[ret_type_idx], params,
                                self.strings[shorty_idx] if shorty_idx < len(self.strings) else ""))
        self.fields = []
        for i in range(self.field_ids_size):
            o = self.field_ids_off + i * 8
            class_idx = self._u2(o)
            type_idx = self._u2(o + 2)
            name_idx = self._u4(o + 4)
            self.fields.append(DexField(type_idx=type_idx, name_idx=name_idx,
                                        access_flags=0))
        self.methods = []
        for i in range(self.method_ids_size):
            o = self.method_ids_off + i * 8
            class_idx = self._u2(o)
            proto_idx = self._u2(o + 2)
            name_idx = self._u4(o + 4)
            self.methods.append(DexMethod(class_idx=class_idx, proto_idx=proto_idx,
                                          name_idx=name_idx, access_flags=0, code_off=0))
        self.classes: List[DexClass] = []
        for i in range(self.class_defs_size):
            o = self.class_defs_off + i * 32
            class_idx = self._u4(o)
            access_flags = self._u4(o + 4)
            super_class_idx = self._u4(o + 8)
            interface_off = self._u4(o + 12)
            source_file_idx = self._u4(o + 16)
            annotations_off = self._u4(o + 20)
            class_data_off = self._u4(o + 24)
            static_values_off = self._u4(o + 28)
            dc = DexClass(class_idx=class_idx, super_class_idx=super_class_idx,
                          source_file_idx=source_file_idx)
            self.classes.append(dc)
            # 解析 class_data (fields/methods)
            if class_data_off:
                self._parse_class_data(dc, class_data_off)

    def _parse_class_data(self, dc: DexClass, off: int):
        data = self.data
        static_fields_size, off = _uleb128(data, off)
        instance_fields_size, off = _uleb128(data, off)
        direct_methods_size, off = _uleb128(data, off)
        virtual_methods_size, off = _uleb128(data, off)

        def read_encoded_field(off):
            diff, off = _uleb128(data, off)
            access, off = _uleb128(data, off)
            return diff, access, off

        def read_encoded_method(off):
            diff, off = _uleb128(data, off)
            access, off = _uleb128(data, off)
            code_off, off = _uleb128(data, off)
            return diff, access, code_off, off

        idx = 0
        for _ in range(static_fields_size):
            diff, access, off = read_encoded_field(off)
            idx += diff
            if idx < len(self.fields):
                self.fields[idx].access_flags = access
                dc.fields.append(self.fields[idx])
        idx = 0
        for _ in range(instance_fields_size):
            diff, access, off = read_encoded_field(off)
            idx += diff
            if idx < len(self.fields):
                self.fields[idx].access_flags = access
                dc.fields.append(self.fields[idx])
        idx = 0
        for _ in range(direct_methods_size):
            diff, access, code_off, off = read_encoded_method(off)
            idx += diff
            if idx < len(self.methods):
                m = self.methods[idx]
                m.access_flags = access
                m.code_off = code_off
                dc.methods.append(m)
        idx = 0
        for _ in range(virtual_methods_size):
            diff, access, code_off, off = read_encoded_method(off)
            idx += diff
            if idx < len(self.methods):
                m = self.methods[idx]
                m.access_flags = access
                m.code_off = code_off
                dc.methods.append(m)

    def class_name(self, class_idx: int) -> str:
        if class_idx < len(self.types):
            return self.types[class_idx]
        return f"type#{class_idx}"

    def method_name(self, method_idx: int) -> str:
        if method_idx < len(self.methods):
            m = self.methods[method_idx]
            return self.strings[m.name_idx] if m.name_idx < len(self.strings) else f"#{m.name_idx}"
        return f"method#{method_idx}"


def dex_header(path: str) -> dict:
    with open(path, "rb") as f:
        data = f.read()
    dex = Dex(data)
    return {
        "magic": data[:8].decode("latin1", errors="replace"),
        "checksum": f"0x{dex._u4(0x20 + 4):X}" if len(data) >= 0x28 else "",
        "signature": data[0x28:0x38].hex(),
        "string_ids": dex.string_ids_size,
        "type_ids": dex.type_ids_size,
        "proto_ids": dex.proto_ids_size,
        "field_ids": dex.field_ids_size,
        "method_ids": dex.method_ids_size,
        "class_defs": dex.class_defs_size,
        "classes": [dex.class_name(c.class_idx) for c in dex.classes],
    }


def dex_classes(path: str) -> List[DexClass]:
    with open(path, "rb") as f:
        data = f.read()
    return Dex(data).classes


def dex_strings(path: str) -> List[str]:
    with open(path, "rb") as f:
        data = f.read()
    return Dex(data).strings


def dex_disasm(path: str) -> str:
    """把 DEX 每个类反汇编为 smali 风格文本 (指令助记符子集)."""
    with open(path, "rb") as f:
        data = f.read()
    dex = Dex(data)
    lines: List[str] = []
    OPCODES = {
        0x00: "nop", 0x01: "move", 0x02: "move/from16", 0x03: "move/16",
        0x04: "move-wide", 0x05: "move-wide/from16", 0x06: "move-wide/16",
        0x07: "move-object", 0x08: "move-object/from16", 0x09: "move-object/16",
        0x0A: "move-result", 0x0B: "move-result-wide", 0x0C: "move-result-object",
        0x0D: "move-exception", 0x0E: "return-void", 0x0F: "return",
        0x10: "return-wide", 0x11: "return-object", 0x12: "const/4",
        0x13: "const/16", 0x14: "const", 0x15: "const/high16",
        0x16: "const-wide/16", 0x17: "const-wide/32", 0x18: "const-wide",
        0x19: "const-wide/high16", 0x1A: "const-string", 0x1B: "const-string/jumbo",
        0x1C: "const-class", 0x1D: "monitor-enter", 0x1E: "monitor-exit",
        0x1F: "check-cast", 0x20: "instance-of", 0x21: "array-length",
        0x22: "new-instance", 0x23: "new-array", 0x27: "throw",
        0x28: "goto", 0x29: "goto/16", 0x2A: "goto/32",
        0x44: "aget", 0x4B: "aput", 0x52: "iget", 0x59: "iput",
        0x6E: "invoke-virtual", 0x6F: "invoke-super", 0x70: "invoke-direct",
        0x71: "invoke-static", 0x72: "invoke-interface",
    }
    for dc in dex.classes:
        lines.append(f".class {dex.class_name(dc.class_idx)}")
        if dc.super_class_idx:
            lines.append(f"  super {dex.class_name(dc.super_class_idx)}")
        for fld in dc.fields:
            t = dex.types[fld.type_idx] if fld.type_idx < len(dex.types) else "?"
            n = dex.strings[fld.name_idx] if fld.name_idx < len(dex.strings) else "?"
            lines.append(f"  .field {n}:{t}")
        for mtd in dc.methods:
            n = dex.strings[mtd.name_idx] if mtd.name_idx < len(dex.strings) else "?"
            ret, params, _ = dex.protos[mtd.proto_idx] if mtd.proto_idx < len(dex.protos) else (str(mtd.proto_idx), [], "")
            lines.append(f"  .method {n}({','.join(params)}){ret}")
            code_off = mtd.code_off
            if code_off and code_off < len(data):
                # 简化: 只读 code item 头部与指令首字节
                try:
                    ins_size = dex._u2(code_off + 8)
                    outs = []
                    pos = code_off + 16  # 跳过 code item 头部 (简化)
                    for _ in range(min(ins_size, 32)):
                        if pos + 2 > len(data):
                            break
                        op = data[pos]
                        m = OPCODES.get(op, f"0x{op:02X}")
                        outs.append(f"    {m}")
                        pos += 2
                    lines.extend(outs)
                except Exception:
                    lines.append("    (code parse skipped)")
            lines.append(f"  .end method")
        lines.append("")
    return "\n".join(lines)


def dex2jar(path: str, out: Optional[str] = None) -> Tuple[bool, str]:
    """委托本地 dex2jar (d2j-dex2jar.sh/bat) 若存在, 否则提示."""
    for cand in ("d2j-dex2jar.bat", "d2j-dex2jar.sh", "dex2jar.bat"):
        if shutil.which(cand):
            cmd = [cand, path]
            if out:
                cmd += ["-o", out]
            try:
                import subprocess
                subprocess.run(cmd, check=True)
                return True, f"invoked {cand}"
            except Exception as e:
                return False, f"dex2jar invocation failed: {e}"
    return (False,
            "local dex2jar not found in PATH; install dex-tools or use crack-tool-py/dex2jar_2.1_py")
