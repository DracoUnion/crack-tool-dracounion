#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizdnet / reactor — .NET Reactor 引擎子包
=========================================

汇总 crack-tool-py 的 .NET_Reactor_py 包 (Eziriz .NET Reactor 的 Python 端口):

  opcodes      ECMA-335 完整操作码表 (单字节 + 0xFE 双字节) + get_opcode/opcode_length
  msil         MSIL 反汇编器 (Instruction/MethodBody/MsilParser/disassemble) +
               汇编器 (MsilAssembler/assemble/roundtrip)
  metadata     PEFile (PE/CLI 头 -> 元数据流/表/#Strings/#Blob + 方法体字节)
  obfuscator   混淆变换 (Rename/StringEncrypt/ControlFlow/DeadCode + AssemblyModel)
  protector    保护管线 (解析 -> 变换 -> 写受保护输出 + 完整性页脚 + 报告)
  licensing    许可证 (NRLC 信封 + zlib + HMAC-SHA256, 生成/校验/硬件 ID/确认码)
  stacktrace   堆栈去混淆器 (映射文件 -> 恢复方法帧名)
  project      项目选项 (.nrcfg JSON 读写)

无第三方依赖, 纯标准库。
"""

from . import opcodes, msil, metadata, obfuscator, protector, licensing, stacktrace, project
from .opcodes import (
    OperandType, FlowControl, OpCode, get_opcode, opcode_length, all_opcodes,
)
from .msil import (
    Instruction, MethodBody, MsilParser, disassemble, MsilAssembler, assemble, roundtrip,
)
from .metadata import PEFile, PEFormatError
from .obfuscator import (
    AssemblyModel, Identifier, MethodBodyInfo, RenameTransform,
    StringEncryptTransform, ControlFlowObfuscator, DeadCodeInjector,
)
from .protector import Protector, ProtectionResult, verify_integrity
from .licensing import (
    License, LicenseGenerator, LicenseStatus, LicenseError,
    get_hardware_id, check_confirmation_code,
)
from .stacktrace import StackTraceDeobfuscator, build_mapping
from .project import ProjectOptions

__all__ = [
    "opcodes", "msil", "metadata", "obfuscator", "protector", "licensing",
    "stacktrace", "project",
    "OperandType", "FlowControl", "OpCode", "get_opcode", "opcode_length",
    "all_opcodes", "Instruction", "MethodBody", "MsilParser", "disassemble",
    "MsilAssembler", "assemble", "roundtrip", "PEFile", "PEFormatError",
    "AssemblyModel", "Identifier", "MethodBodyInfo", "RenameTransform",
    "StringEncryptTransform", "ControlFlowObfuscator", "DeadCodeInjector",
    "Protector", "ProtectionResult", "verify_integrity", "License",
    "LicenseGenerator", "LicenseStatus", "LicenseError", "get_hardware_id",
    "check_confirmation_code", "StackTraceDeobfuscator", "build_mapping",
    "ProjectOptions",
]
