#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizdnet / inject — CLR DLL 注入器 (CreateRemoteThread + LoadLibrary, 纯标准库)
=============================================================================

汇总 crack-tool-py 的 CLRInjection_py (原生 C++ 注入器, x86/x64)。原程序经
x64dbg 逐函数确认的注入流程 (标准 CreateRemoteThread + LoadLibrary, 带
SeDebugPrivilege 提权):

  1. OpenProcessToken + LookupPrivilegeValueW + AdjustTokenPrivileges
     -> 启用 SeDebugPrivilege
  2. OpenProcess(targetPid, PROCESS_ALL_ACCESS)
  3. VirtualAllocEx(MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)
  4. WriteProcessMemory 写入 DLL 路径
  5. GetProcAddress(kernel32, "LoadLibraryW")
  6. CreateRemoteThread(target, LoadLibraryW, remote)
  7. WaitForSingleObject(thread, INFINITE)
  8. VirtualFreeEx / CloseHandle 清理

本模块以 ctypes 忠实复刻每个 Win32 调用。

  enable_debug_privilege()   启用 SeDebugPrivilege
  inject_dll(pid, dll_path)  把 DLL 注入目标进程
  available()                当前平台是否可注入 (Windows)

安全说明: 注入是跨进程操作, 需管理员/提权; 请仅对你拥有的进程/测试环境使用。
Windows 以外平台 import 本模块安全 (ctypes.WinDLL 延迟到调用时)。
"""

from __future__ import annotations

import ctypes
import os
import sys
from typing import Optional


# ---- 常量 ----
PROCESS_ALL_ACCESS = 0x1F0FFF
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
PAGE_READWRITE = 0x04
INFINITE = 0xFFFFFFFF
SE_DEBUG_NAME = "SeDebugPrivilege"
TOKEN_ADJUST_PRIVILEGES = 0x0020
TOKEN_QUERY = 0x0008
SE_PRIVILEGE_ENABLED = 0x00000002


def _win() -> Optional[tuple]:
    """延迟加载 kernel32/advapi32 (仅 Windows)。返回 (kernel32, advapi32, LUID, ...)。"""
    if not hasattr(ctypes, "WinDLL"):
        return None
    try:
        import ctypes.wintypes as w
    except Exception:
        return None
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    return kernel32, advapi32, w


def available() -> bool:
    """当前平台是否支持注入 (Windows 且 ctypes 可载入 WinDLL)。"""
    return _win() is not None


class _LUID(ctypes.Structure):
    _fields_ = [("LowPart", ctypes.c_ulong), ("HighPart", ctypes.c_long)]


class _LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Luid", _LUID), ("Attributes", ctypes.c_ulong)]


class _TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [("PrivilegeCount", ctypes.c_ulong),
                ("Privileges", _LUID_AND_ATTRIBUTES * 1)]


def enable_debug_privilege() -> bool:
    ctx = _win()
    if ctx is None:
        raise RuntimeError("仅 Windows 支持 CLR 注入 (ctypes.WinDLL 不可用)")
    kernel32, advapi32, w = ctx

    h_token = w.HANDLE()
    if not advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            ctypes.byref(h_token)):
        raise ctypes.WinError(ctypes.get_last_error())

    luid = _LUID()
    if not advapi32.LookupPrivilegeValueW(None, SE_DEBUG_NAME, ctypes.byref(luid)):
        kernel32.CloseHandle(h_token)
        raise ctypes.WinError(ctypes.get_last_error())

    tp = _TOKEN_PRIVILEGES()
    tp.PrivilegeCount = 1
    tp.Privileges[0].Luid = luid
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED

    if not advapi32.AdjustTokenPrivileges(
            h_token, False, ctypes.byref(tp), ctypes.sizeof(tp), None, None):
        kernel32.CloseHandle(h_token)
        raise ctypes.WinError(ctypes.get_last_error())

    kernel32.CloseHandle(h_token)
    return True


def inject_dll(pid: int, dll_path: str, enable_priv: bool = True) -> int:
    """把 DLL 注入目标进程。返回 0 成功 / 1 失败。"""
    ctx = _win()
    if ctx is None:
        print("Error: CLR 注入仅支持 Windows 平台", file=sys.stderr)
        return 1
    kernel32, advapi32, w = ctx

    dll_path = os.path.abspath(dll_path)
    if not os.path.isfile(dll_path):
        print("Error: DLL not found: %s" % dll_path, file=sys.stderr)
        return 1

    if enable_priv:
        try:
            enable_debug_privilege()
            print("[Info] SeDebugPrivilege enabled")
        except Exception as e:
            print("Warning: enable privilege failed: %s (continuing)" % e, file=sys.stderr)

    h_proc = kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not h_proc:
        print("Error: OpenProcess(%d) failed: %s" % (pid, ctypes.WinError(ctypes.get_last_error())), file=sys.stderr)
        return 1
    print("[Info] Opened target process PID=%d" % pid)

    try:
        path_bytes = (dll_path + "\x00").encode("utf-16-le")
        buf_len = len(path_bytes)
        remote = kernel32.VirtualAllocEx(h_proc, None, buf_len,
                                         MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
        if not remote:
            print("Error: VirtualAllocEx failed: %s" % ctypes.WinError(ctypes.get_last_error()), file=sys.stderr)
            return 1
        print("[Info] Allocated %d bytes at 0x%08X in target" % (buf_len, remote))

        written = w.SIZE_T(0)
        if not kernel32.WriteProcessMemory(h_proc, remote, path_bytes, buf_len,
                                           ctypes.byref(written)):
            print("Error: WriteProcessMemory failed: %s" % ctypes.WinError(ctypes.get_last_error()), file=sys.stderr)
            return 1
        print("[Info] Wrote DLL path (%d bytes)" % written.value)

        h_kernel32 = kernel32.GetModuleHandleW("kernel32.dll")
        if not h_kernel32:
            print("Error: GetModuleHandle(kernel32) failed", file=sys.stderr)
            return 1
        load_lib = kernel32.GetProcAddress(h_kernel32, "LoadLibraryW")
        if not load_lib:
            print("Error: GetProcAddress(LoadLibraryW) failed", file=sys.stderr)
            return 1
        print("[Info] LoadLibraryW at 0x%08X" % load_lib)

        h_thread = kernel32.CreateRemoteThread(h_proc, None, 0, load_lib, remote, 0, None)
        if not h_thread:
            print("Error: CreateRemoteThread failed: %s" % ctypes.WinError(ctypes.get_last_error()), file=sys.stderr)
            return 1
        print("[Info] Created remote thread (LoadLibraryW)")

        rc = kernel32.WaitForSingleObject(h_thread, INFINITE)
        print("[Info] Remote thread finished (rc=%d)" % rc)
        kernel32.CloseHandle(h_thread)
    finally:
        kernel32.CloseHandle(h_proc)

    print("[Success] DLL injected: %s -> PID %d" % (dll_path, pid))
    return 0
