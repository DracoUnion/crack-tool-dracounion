#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizdnet / cecil — Mono.Cecil 等价引擎 · .NET 程序集对象模型 (纯标准库)
====================================================================

汇总 crack-tool-py 的 Mono.Cecil_py (被 de4dot / 众多混淆器与反射工具引用的
程序集读写对象模型库), 复刻其**读取侧**对象模型, 基于 wizdnet.metad 引擎:

  ModuleDefinition.ReadModule(path)
    -> .Types        TypeDefinition (Name/Namespace/FullName/Methods/Fields)
    -> .Methods      MethodDefinition (Name/DeclaringType/Body)
    -> .Body         MethodBody.Instructions -> Instruction (OpCode/Operand/Offset)

诚实说明: Cecil 的**写入** (ILProcessor.Emit / WriteModule 重写程序集) 需完整
元数据写入器, 超出本核心范围; 本模块是其读取侧对象模型的忠实子集。
"""

from __future__ import annotations

from typing import List, Optional

from wizdnet import metad


class Instruction:
    """Cecil Instruction: OpCode / Operand / Offset。"""
    __slots__ = ("Offset", "OpCode", "Operand")

    def __init__(self, offset, mnem, operand, md=None):
        self.Offset = offset
        self.OpCode = mnem
        self.Operand = operand
        if md is not None and isinstance(operand, str) and operand.startswith("0x") and len(operand) == 10:
            kind, nm = md.token_info(int(operand, 16))
            self.Operand = "%s (%s)" % (operand, nm)

    def __str__(self):
        if self.Operand:
            return "IL_%04X: %-14s %s" % (self.Offset, self.OpCode, self.Operand)
        return "IL_%04X: %s" % (self.Offset, self.OpCode)


class MethodBody:
    def __init__(self, instructions):
        self.Instructions = instructions


class MethodDefinition:
    def __init__(self, name, declaring_type, rva, impl, md):
        self.Name = name
        self.DeclaringType = declaring_type
        self.RVA = rva
        self.ImplFlags = impl
        self._md = md
        self._body = None
        self._body_loaded = False

    @property
    def Body(self) -> Optional[MethodBody]:
        if not self._body_loaded:
            self._body_loaded = True
            b = self._md.method_body(self.RVA)
            if b and b[1] > 0:
                instrs = [Instruction(off, mn, op, self._md)
                          for off, mn, op in metad.read_il(b[3])]
                self._body = MethodBody(instrs)
        return self._body


class FieldDefinition:
    def __init__(self, name, flags):
        self.Name = name
        self.Attributes = flags


class TypeDefinition:
    def __init__(self, name, ns, flags, md):
        self.Name = name
        self.Namespace = ns
        self.Attributes = flags
        self._md = md
        self.Methods: List[MethodDefinition] = []
        self.Fields: List[FieldDefinition] = []
        self.NestedTypes: List[TypeDefinition] = []

    @property
    def FullName(self) -> str:
        return (self.Namespace + "." + self.Name) if self.Namespace else self.Name


class ModuleDefinition:
    def __init__(self, path):
        self.path = path
        self._pe, self._md = metad.load(path)
        self.Types: List[TypeDefinition] = []
        self._build()

    @classmethod
    def ReadModule(cls, path):
        return cls(path)

    def _build(self):
        md = self._md
        tds = md.typedefs()
        mds = md.methods()
        fds = md.fields()
        type_objs = []
        for td in tds:
            t = TypeDefinition(td["name"], td["ns"], td["flags"], md)
            type_objs.append((td, t))
            self.Types.append(t)
        # 按 TypeDef 的 method_list/field_list 区间分配方法/字段到声明类型
        for i, (td, t) in enumerate(type_objs):
            m_start = td["method_list"] - 1
            m_end = (type_objs[i + 1][0]["method_list"] - 1
                     if i + 1 < len(type_objs) else len(mds))
            for mi in range(m_start, min(m_end, len(mds))):
                m = mds[mi]
                t.Methods.append(MethodDefinition(m["name"], t, m["rva"], m["impl"], md))
            f_start = td["field_list"] - 1
            f_end = (type_objs[i + 1][0]["field_list"] - 1
                     if i + 1 < len(type_objs) else len(fds))
            for fi in range(f_start, min(f_end, len(fds))):
                f = fds[fi]
                t.Fields.append(FieldDefinition(f["name"], f["flags"]))

    def get_type(self, fullname: str) -> Optional[TypeDefinition]:
        for t in self.Types:
            if t.FullName == fullname or t.Name == fullname:
                return t
        return None
