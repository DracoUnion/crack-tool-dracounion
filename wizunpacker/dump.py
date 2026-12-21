#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizunpacker.dump — 运行时转储与结构性重建 (pure stdlib + Windows ctypes)

包含:
  - run_and_dump: Windows 挂起启动 + ReadProcessMemory 转储 SizeOfImage 镜像
                  (参考 crack-tool-py 各脱壳工具的 run-and-dump 逻辑)
  - kill_loader_section_static: ASPack "抹除引导节" 的静态等效重建
  - rebuild_imports_zero: UIF 风格 IAT 置 0 / 去绑定重建

非 Windows 平台: run_and_dump 返回明确的 "Windows only" 错误, 不崩溃.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from typing import List, Optional

from .pe import PeImage, parse_pe


@dataclass
class DumpResult:
    ok: bool
    out: Optional[str] = None
    bytes: int = 0
    method: Optional[str] = None
    error: Optional[str] = None
    detail: dict = None


def _section_of_rva(sections, rva: int):
    for s in sections:
        if s.virtual_address <= rva < s.virtual_address + max(s.virtual_size, s.raw_size):
            return s
    return None


def run_and_dump(src: str, out: str, wait_ms: int = 2500) -> DumpResult:
    """Windows run-and-dump 脱壳.

    CreateProcessW(挂起) -> ResumeThread -> WaitForSingleObject(壳自解压) ->
    ReadProcessMemory(ImageBase, SizeOfImage) -> 写出 out.
    进程在 finally 中 TerminateProcess + 关闭句柄.
    非 Windows 返回 ok=False 并给出提示.
    """
    if os.name != "nt":
        return DumpResult(
            ok=False, error=(
                "run-and-dump 仅在 Windows 下可用 (ctypes CreateProcessW/ReadProcessMemory). "
                "当前平台: %s; 建议使用静态解压命令或在 Windows 上运行" % os.name),
            method=None,
        )
    import ctypes
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    CREATE_SUSPENDED = 0x4

    class STARTUPINFO(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD),
                    ("lpReserved", wintypes.LPWSTR),
                    ("lpDesktop", wintypes.LPWSTR),
                    ("lpTitle", wintypes.LPWSTR),
                    ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD),
                    ("dwXSize", wintypes.DWORD), ("dwYSize", wintypes.DWORD),
                    ("dwXCountChars", wintypes.DWORD), ("dwYCountChars", wintypes.DWORD),
                    ("dwFillAttribute", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
                    ("wShowWindow", wintypes.WORD), ("cbReserved2", wintypes.WORD),
                    ("lpReserved2", ctypes.POINTER(wintypes.BYTE)),
                    ("hStdInput", wintypes.HANDLE), ("hStdOutput", wintypes.HANDLE),
                    ("hStdError", wintypes.HANDLE)]

    class PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE),
                    ("dwProcessId", wintypes.DWORD), ("dwThreadId", wintypes.DWORD)]

    si = STARTUPINFO()
    si.cb = ctypes.sizeof(STARTUPINFO)
    pi = PROCESS_INFORMATION()
    cmd = ctypes.create_unicode_buffer('"%s"' % os.path.abspath(src))
    ok = k32.CreateProcessW(None, cmd, None, None, False, CREATE_SUSPENDED,
                            None, None, ctypes.byref(si), ctypes.byref(pi))
    if not ok:
        return DumpResult(
            ok=False,
            error="CreateProcessW failed %d" % ctypes.get_last_error(),
            method="run-and-dump",
        )
    try:
        k32.ResumeThread(pi.hThread)
        k32.WaitForSingleObject(pi.hProcess, wait_ms)
        # 以目标文件的 PE 头确定镜像大小与基址
        with open(src, "rb") as fh:
            data = fh.read()
        pe = parse_pe(data, src)
        if not pe.is_pe:
            return DumpResult(
                ok=False, error="target not a PE: %s" % (pe.error or "unknown"),
                method="run-and-dump",
            )
        size = pe.size_of_image or 0x1000
        base = pe.image_base
        buf = ctypes.create_string_buffer(size)
        read = ctypes.c_size_t(0)
        got = k32.ReadProcessMemory(pi.hProcess, ctypes.c_void_p(base), buf,
                                    ctypes.c_size_t(size), ctypes.byref(read))
        if not got or read.value == 0:
            return DumpResult(
                ok=False,
                error="ReadProcessMemory failed %d" % ctypes.get_last_error(),
                method="run-and-dump",
            )
        with open(out, "wb") as fh:
            fh.write(buf.raw[:read.value])
        return DumpResult(
            ok=True, out=out, bytes=read.value, method="run-and-dump",
            detail={"image_base": hex(base), "size_of_image": hex(size),
                    "dumped_bytes": read.value},
        )
    finally:
        k32.TerminateProcess(pi.hProcess, 0)
        k32.CloseHandle(pi.hThread)
        k32.CloseHandle(pi.hProcess)


# --------------------------------------------------------------------------- #
# ASPack "Kill ASPack loader section" 静态等效重建
# --------------------------------------------------------------------------- #
ASPack_SECTION_NAMES = (".aspack", ".adata", ".aspackr")


def find_loader_section(pe: PeImage):
    for s in pe.sections:
        if s.name.lower() in ASPack_SECTION_NAMES:
            return s
    ep_sec = _section_of_rva(pe.sections, pe.entry_rva)
    if ep_sec and ep_sec.is_writable:
        return ep_sec
    for s in reversed(pe.sections):
        if s.is_writable and s.is_executable:
            return s
    return None


def kill_loader_section_static(src_path: str, out_path: str) -> dict:
    """对已脱壳/已转储的 PE 抹除 ASPack 引导节 (名称清零 + Characteristics=0),
    保留其余结构. 对应原工具 "Kill ASPack loader section"."""
    with open(src_path, "rb") as fh:
        data = bytearray(fh.read())
    pe = parse_pe(bytes(data), src_path)
    if not pe.is_pe:
        return {"ok": False, "error": pe.error or "not a PE"}
    loader = find_loader_section(pe)
    if loader is None:
        return {"ok": False, "error": "no ASPack loader section found"}
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    fh = e_lfanew + 4
    nsec = struct.unpack_from("<H", data, fh + 2)[0]
    szopt = struct.unpack_from("<H", data, fh + 16)[0]
    st = fh + 20 + szopt
    SIZEOF_SECTION_HEADER = 40
    killed = []
    for i in range(nsec):
        o = st + i * SIZEOF_SECTION_HEADER
        if o + SIZEOF_SECTION_HEADER > len(data):
            break
        nm = bytes(data[o:o + 8]).split(b"\0", 1)[0].decode("ascii", "replace")
        if nm == loader.name:
            data[o:o + 8] = b"\0" * 8
            struct.pack_into("<I", data, o + 36, 0)  # Characteristics = 0
            killed.append(loader.name)
    with open(out_path, "wb") as fh:
        fh.write(data)
    return {"ok": True, "out": out_path, "killed": killed, "loader": loader.name}


# --------------------------------------------------------------------------- #
# UIF 风格 IAT 重建 (去绑定: 置 0)
# --------------------------------------------------------------------------- #
def rebuild_imports_zero(src_path: str, out_path: str) -> dict:
    """把导入表每个 IAT 槽位置为 0 并保存 (模拟 IAT 重建/去绑定框架)."""
    from .pe import parse_pe as _parse_pe, parse_imports as _parse_imports
    with open(src_path, "rb") as fh:
        data = bytearray(fh.read())
    pe = _parse_pe(bytes(data), src_path)
    if not pe.is_pe:
        return {"ok": False, "error": pe.error or "not a PE"}
    imports = _parse_imports(pe)
    count = 0
    for imp in imports:
        if not imp.iat_rva:
            continue
        off = pe.rva_to_off(imp.iat_rva)
        if off is None:
            continue
        j = 0
        while off + j * 4 + 4 <= len(data):
            val = struct.unpack_from("<I", data, off + j * 4)[0]
            if val == 0:
                break
            struct.pack_into("<I", data, off + j * 4, 0)
            count += 1
            j += 1
    with open(out_path, "wb") as fh:
        fh.write(bytes(data))
    return {"ok": True, "out": out_path, "zeroed_slots": count,
            "modules": [imp.dll for imp in imports]}
