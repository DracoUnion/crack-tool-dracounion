#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizpatch.hook — 内联挂钩 (XH补丁制作工具 / HzorInline)

功能:
  hook <dll> <func> [--db-dir DIR] [--hook-addr VA] [--cave-addr VA]
       [--tramp-addr VA] [--orig-bytes HEX] [--assemble]
    从 Inline Hook API 数据库生成 5 字节 E9 JMP 内联挂点方案
    (目标处覆盖 JMP -> code cave; code cave 中放 pushad + 原字节 + popad + 跳回).
  checkhook <dll> [--db-dir DIR]
    列出指定 DLL 的全部可挂 API.
  build <target> <module.script> [-o out]
    HzorInline 脚本构建器: 根据脚本 (OUT/OUT_CODE/REST/FREE/MAX_SIZE/OEP/PROC/
    PUSH/RETN/PUSHAD/POPAD/P/BIN/ENDP) 生成内联补丁.
  free <file> [--min N]
    查找/显示文件中的空闲空间 (连续 0 填充区).
  script <module.script> [target.exe]
    处理模块脚本.

纯标准库, 参考 xhpatch_py + hzorinline_py.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
import zlib
from typing import Any, Dict, List, Optional, Tuple

from .pe import PeImage, parse_pe


# --------------------------------------------------------------------------- #
# 常量
# --------------------------------------------------------------------------- #
EMBEDDED_DB = {
    "user32.dll": [
        "MessageBoxA", "MessageBoxW", "MessageBoxExA", "MessageBoxExW",
        "CreateWindowExA", "CreateWindowExW", "GetMessageA", "DispatchMessageA",
        "SetWindowTextA", "GetWindowTextA", "CallWindowProcA",
    ],
    "kernel32.dll": [
        "CreateFileA", "CreateFileW", "ReadFile", "WriteFile", "CloseHandle",
        "GetProcAddress", "LoadLibraryA", "LoadLibraryW", "VirtualProtect",
        "VirtualAlloc", "GetModuleHandleA", "Sleep", "ExitProcess",
    ],
    "ws2_32.dll": ["socket", "connect", "send", "recv", "WSAStartup", "closesocket"],
    "wininet.dll": ["InternetOpenA", "InternetConnectA", "HttpOpenRequestA",
                    "HttpSendRequestA", "InternetReadFile"],
    "advapi32.dll": ["RegOpenKeyExA", "RegQueryValueExA", "RegSetValueExA",
                     "CreateProcessA", "OpenProcessToken"],
}


DEFAULT_DB_DIRS = [
    os.path.join(
        r"D:\Program Files\crack-tool-patcher",
        "XH补丁制作工具_1.3.6",
        "XH 补丁制作工具1.3.6",
        "Inline Hook",
    ),
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "Inline Hook"),
]


def parse_hex_bytes(text: str) -> bytes:
    s = str(text).strip()
    for ch in (" ", "-", ":", "\t", "\n", "\r"):
        s = s.replace(ch, "")
    if not s:
        return b""
    if len(s) % 2 != 0:
        raise ValueError("odd number of hex digits")
    return bytes.fromhex(s)


# --------------------------------------------------------------------------- #
# Inline Hook API 数据库 (xhpatch 风格)
# --------------------------------------------------------------------------- #
class HookDB:
    def __init__(self, db_dir: Optional[str] = None):
        self.dir: Optional[str] = None
        self.source = "embedded"
        self.entries: Dict[str, dict] = {}   # dll_lower -> {"dll": 原始名, "funcs": [(func, note), ...]}
        self.order: List[str] = []
        if db_dir is None:
            db_dir = self._locate()
        if db_dir and os.path.isdir(db_dir):
            self._load_dir(db_dir)
            self.dir = db_dir
            self.source = "file"
        else:
            self._load_embedded()

    @staticmethod
    def _locate() -> Optional[str]:
        env = os.environ.get("XH_INLINE_HOOK_DIR")
        if env and os.path.isdir(env):
            return env
        for d in DEFAULT_DB_DIRS:
            if os.path.isdir(d):
                return d
        return None

    def _add(self, dll: str, func: str, note: str = "") -> None:
        key = dll.lower()
        if key not in self.entries:
            self.entries[key] = {"dll": dll, "funcs": []}
            self.order.append(key)
        for idx, (f, n) in enumerate(self.entries[key]["funcs"]):
            if f.lower() == func.lower():
                if note and not n:
                    self.entries[key]["funcs"][idx] = (f, note)
                return
        self.entries[key]["funcs"].append((func, note))

    def _load_dir(self, db_dir: str) -> None:
        try:
            names = os.listdir(db_dir)
        except OSError:
            return

        def has_pipe(fn: str) -> bool:
            p = os.path.join(db_dir, fn)
            try:
                if not os.path.isfile(p):
                    return False
                return "|" in _read_text(p)
            except OSError:
                return False

        ordered = sorted(names, key=lambda fn: (0 if has_pipe(fn) else 1, fn.lower()))
        for fn in ordered:
            if not fn.lower().endswith(".txt"):
                continue
            path = os.path.join(db_dir, fn)
            if not os.path.isfile(path):
                continue
            text = _read_text(path)
            if "|" in text:
                for line in text.splitlines():
                    line = line.strip()
                    if not line or line.startswith(";") or line.startswith("#"):
                        continue
                    parts = line.split("|")
                    if len(parts) >= 2 and parts[0].strip() and parts[1].strip():
                        note = parts[2].strip() if len(parts) > 2 else ""
                        self._add(parts[0].strip(), parts[1].strip(), note)
                continue
            base = fn[:-4]
            dll = base if base.lower().endswith(".dll") else base + ".dll"
            for line in text.splitlines():
                fn_name = line.strip()
                if not fn_name or fn_name.startswith(";") or fn_name.startswith("#"):
                    continue
                self._add(dll, fn_name, "")

    def _load_embedded(self) -> None:
        for dll, funcs in EMBEDDED_DB.items():
            for f in funcs:
                self._add(dll, f, "")

    def dlls(self) -> List[str]:
        return [self.entries[k]["dll"] for k in self.order]

    def funcs(self, dll: str) -> Optional[List[Tuple[str, str]]]:
        key = dll.lower()
        if not key.endswith(".dll"):
            key += ".dll"
        e = self.entries.get(key)
        return e["funcs"] if e else None

    def find(self, dll: str, func: str) -> Optional[Tuple[str, str, str]]:
        key = dll.lower()
        if not key.endswith(".dll"):
            key += ".dll"
        e = self.entries.get(key)
        if not e:
            return None
        for f, note in e["funcs"]:
            if f.lower() == func.lower():
                return (e["dll"], f, note)
        return None

    def total(self) -> int:
        return sum(len(self.entries[k]["funcs"]) for k in self.order)


def _read_text(path: str) -> str:
    for enc in ("gbk", "utf-8-sig", "utf-8", "latin-1"):
        try:
            with open(path, "r", encoding=enc) as f:
                return f.read()
        except (UnicodeDecodeError, LookupError):
            continue
        except OSError:
            return ""
    return ""


# --------------------------------------------------------------------------- #
# 内联挂钩方案生成 (xhpatch 风格)
# --------------------------------------------------------------------------- #
def fmt_stub(hook_addr: int, cave_addr: int, tramp_addr: int,
             orig5: bytes) -> Tuple[List[str], dict]:
    """
    生成内联挂钩的字节模板与说明.
    返回 (plan_lines, concrete).
    """
    lines: List[str] = []
    concrete: dict = {}

    # 1) 目标处的 5 字节 JMP E9 rel32 -> handler(cave)
    rel_to_handler = cave_addr - (hook_addr + 5)
    jmp = b"\xE9" + struct.pack("<i", rel_to_handler)
    lines.append("目标处 (覆盖 API 头 5 字节) @ 0x%08X:" % hook_addr)
    lines.append("    %s          ; E9 rel32 -> 0x%08X (handler/code cave)"
                 % (jmp.hex(" "), cave_addr))
    lines.append("    ; rel32 = cave - (hook+5) = 0x%08X - 0x%08X = %d (0x%08X)"
                 % (cave_addr, hook_addr + 5, rel_to_handler,
                    rel_to_handler & 0xFFFFFFFF))
    lines.append("")

    # 2) 蹦床 (trampoline) 在 code cave: pushad + 原5字节 + popad + jmp 回 hook+5
    tramp = b"\x60" + orig5 + b"\x61"  # pushad / <orig5> / popad
    back = (hook_addr + 5) - (tramp_addr + len(tramp) + 4)
    jmp_back = b"\xE9" + struct.pack("<i", back)
    lines.append("蹦床 (trampoline) @ 0x%08X  (执行原始 5 字节后跳回):" % tramp_addr)
    lines.append("    60                      ; pushad")
    lines.append("    %s      ; 原始 5 字节 (被覆盖的 API 序言)" % orig5.hex(" "))
    lines.append("    61                      ; popad")
    lines.append("    %s   ; E9 rel32 -> 0x%08X (hook+5)"
                 % (jmp_back.hex(" "), hook_addr + 5))
    lines.append("    ; rel32_back = (hook+5) - (tramp+7+4) = %d (0x%08X)"
                 % (back, back & 0xFFFFFFFF))
    lines.append("")

    # 3) 完整蹦床字节串
    full_tramp = tramp + jmp_back
    lines.append("蹦床完整字节 (%d 字节): %s" % (len(full_tramp), full_tramp.hex(" ")))
    concrete = {
        "hook_jmp": jmp,
        "trampoline": full_tramp,
        "rel_to_handler": rel_to_handler,
        "rel_back": back,
    }
    return lines, concrete


def cmd_hook(args) -> int:
    db = HookDB(args.db_dir)
    if args.list:
        return _hook_list(db)

    dll = args.dll
    func = args.func
    hit = db.find(dll, func)
    if not hit:
        key = dll.lower()
        if not key.endswith(".dll"):
            key += ".dll"
        e = db.entries.get(key)
        if not e:
            sys.stderr.write("错误: 数据库中没有 DLL '%s' (可用: %s)\n"
                             % (dll, ", ".join(db.dlls())))
        else:
            names = [f for f, _ in e["funcs"]]
            import difflib
            close = difflib.get_close_matches(func, names, n=5, cutoff=0.4)
            sys.stderr.write("错误: %s 中找不到函数 '%s'.\n" % (e["dll"], func))
            if close:
                sys.stderr.write("  最相近: %s\n" % ", ".join(close))
        return 2

    real_dll, real_func, note = hit
    print("Inline Hook 方案: %s!%s" % (real_dll, real_func))
    if note:
        print("  备注: %s" % note)
    print("  数据库: %s (%s, 共 %d 个 API)"
          % (db.dir or "<embedded>", db.source, db.total()))
    print()

    hook_addr = _addr(args.hook_addr, 0x00401000)
    cave_addr = _addr(args.cave_addr, 0x00500000)
    tramp_addr = _addr(args.tramp_addr, cave_addr + 0x100)
    orig5 = parse_hex_bytes(args.orig_bytes) if args.orig_bytes else b"\x55\x8B\xEC\x83\xEC"
    if len(orig5) != 5:
        sys.stderr.write("警告: 原始字节应为 5 字节, 实际 %d 字节\n" % len(orig5))
        orig5 = (orig5 + b"\x90" * 5)[:5]

    stub_lines, concrete = fmt_stub(hook_addr, cave_addr, tramp_addr, orig5)
    print("\n".join(stub_lines))
    print("说明: 5 字节 E9 是 x86 近跳转, 覆盖 API 头 5 字节; 代码洞(cave)通常")
    print("      追加在目标模块 .text 末尾或新加节; 若原始 5 字节内含相对 call/jmp")
    print("      (E8/E9/EB/70-7F), 蹦床里需把 rel 修正为相对蹦床的新位置。")
    if args.assemble:
        print()
        print("NASM 风格清单 (占位地址, 用 --hook-addr/--cave-addr 改):")
        print("  ; --- 目标处 ---")
        print("  hook_addr:  jmp handler        ; E9 -> cave")
        print("  ; --- handler (cave) ---")
        print("handler:    pushad")
        print("            ; 你的 Hook 逻辑 / call 用户过程")
        print("            popad")
        print("            jmp trampoline")
        print("  ; --- trampoline (cave) ---")
        print("trampoline: pushad")
        print("            %s   ; 原始 5 字节" % orig5.hex(" "))
        print("            popad")
        print("            jmp hook_addr+5")
    return 0


def _hook_list(db: HookDB) -> int:
    print("Inline Hook 可用 API (来源: %s [%s])"
          % (db.dir or "<embedded>", db.source))
    print("共 %d 个 DLL / %d 个 API\n" % (len(db.order), db.total()))
    for k in db.order:
        e = db.entries[k]
        funcs = e["funcs"]
        print("== %s  (%d) ==" % (e["dll"], len(funcs)))
        names = [f for f, _ in funcs]
        for i in range(0, len(names), 6):
            print("  " + "  ".join("%-22s" % n for n in names[i:i + 6]))
        print()
    return 0


def cmd_checkhook(args) -> int:
    db = HookDB(args.db_dir)
    dll = args.dll
    funcs = db.funcs(dll)
    if funcs is None:
        sys.stderr.write("错误: 数据库中没有 DLL '%s'\n可用: %s\n"
                         % (dll, ", ".join(db.dlls())))
        return 2
    key = dll.lower()
    if not key.endswith(".dll"):
        key += ".dll"
    e = db.entries.get(key)
    real_name = e["dll"] if e else dll
    print("%s  可挂 API (%d 个)  [来源: %s]"
          % (real_name, len(funcs), db.dir or "<embedded>"))
    for i, (f, note) in enumerate(funcs):
        if note:
            print("  %4d  %-32s %s" % (i, f, note))
        else:
            print("  %4d  %s" % (i, f))
    return 0


def _addr(val: Any, default: int) -> int:
    if val is None:
        return default
    if isinstance(val, str):
        return int(val, 0)
    return int(val)


# --------------------------------------------------------------------------- #
# HzorInline 脚本构建器
# --------------------------------------------------------------------------- #
# PE 最小解析 (供 free/build 用)
def _u16(b: bytes, o: int) -> int:
    return struct.unpack_from("<H", b, o)[0]


def _u32(b: bytes, o: int) -> int:
    return struct.unpack_from("<I", b, o)[0]


class _MiniPE:
    def __init__(self, data: bytes):
        self.data = data
        self._parse()

    def _parse(self) -> None:
        d = self.data
        if len(d) < 0x40 or d[0:2] != b"MZ":
            raise ValueError("not a PE (no MZ)")
        self.e_lfanew = _u32(d, 0x3C)
        if self.e_lfanew + 24 > len(d) or d[self.e_lfanew:self.e_lfanew + 4] != b"PE\0\0":
            raise ValueError("not a PE (no PE sig)")
        coff = self.e_lfanew + 4
        self.machine = _u16(d, coff + 0)
        self.num_sections = _u16(d, coff + 2)
        self.timestamp = _u32(d, coff + 4)
        self.size_opt = _u16(d, coff + 16)
        self.characteristics = _u16(d, coff + 18)
        opt = coff + 20
        self.magic = _u16(d, opt)
        self.is64 = (self.magic == 0x20B)
        if self.magic == 0x10B:
            self.entry_rva = _u32(d, opt + 16)
            self.image_base = _u32(d, opt + 28)
        elif self.magic == 0x20B:
            self.entry_rva = _u32(d, opt + 16)
            self.image_base = self._u64(d, opt + 24)
        else:
            raise ValueError("unknown opt magic")
        sec = opt + self.size_opt
        self.sections: List[dict] = []
        for i in range(self.num_sections):
            off = sec + i * 40
            if off + 40 > len(d):
                break
            raw_name = d[off:off + 8]
            name = raw_name.split(b"\x00", 1)[0].decode("latin-1", "replace")
            vsize = _u32(d, off + 8)
            vaddr = _u32(d, off + 12)
            rawsize = _u32(d, off + 16)
            rawptr = _u32(d, off + 20)
            chars = _u32(d, off + 36)
            self.sections.append({
                "name": name, "vsize": vsize, "vaddr": vaddr,
                "rawsize": rawsize, "rawptr": rawptr, "chars": chars,
            })

    def _u64(self, b: bytes, o: int) -> int:
        return struct.unpack_from("<Q", b, o)[0]

    def rva_to_offset(self, rva: int) -> Optional[int]:
        for s in self.sections:
            span = max(s["vsize"], s["rawsize"])
            if s["vaddr"] <= rva < s["vaddr"] + span:
                return s["rawptr"] + (rva - s["vaddr"])
        if rva < (self.e_lfanew + 24 + self.size_opt + self.num_sections * 40):
            return rva
        return None

    def find_free_space(self, min_len: int = 16) -> List[Tuple[int, int]]:
        """查找连续 0 填充区域 (file offset, length)."""
        d = self.data
        n = len(d)
        out: List[Tuple[int, int]] = []
        i = 0
        while i < n:
            if d[i] != 0:
                i += 1
                continue
            j = i
            while j < n and d[j] == 0:
                j += 1
            if j - i >= min_len:
                out.append((i, j - i))
            i = j
        return out


def cmd_build(args) -> int:
    """HzorInline 脚本构建器."""
    try:
        with open(args.script, "r", encoding="utf-8", errors="replace") as f:
            script = f.read()
    except OSError as e:
        sys.stderr.write("Error: cannot read script: %s\n" % e)
        return 1

    lines = [ln.strip() for ln in script.splitlines()]
    # 解析脚本
    out_va: Optional[int] = None
    out_code: Optional[bytes] = None
    free_mode: str = "auto"  # auto / append / fixed
    free_va: Optional[int] = None
    max_size: Optional[int] = None
    oep_va: Optional[int] = None
    proc: bool = False
    inline: bytearray = bytearray()
    simple_patches: List[Tuple[int, bytes]] = []  # (raw_offset, bytes) for P before PROC
    errors: List[str] = []

    def err(msg: str) -> None:
        errors.append(msg)

    def parse_byte_list(tok: str) -> bytes:
        # 支持 "XX YY ZZ" 或 "#XXYYZZ#" 或 "XX,YY"
        t = tok.strip()
        if t.startswith("#") and t.endswith("#"):
            t = t[1:-1]
        t = t.replace("-", " ").replace(",", " ")
        toks = t.split()
        out = bytearray()
        for tk in toks:
            if tk in ("??", "?", "*"):
                out.append(0)
            else:
                out.append(int(tk, 16))
        return bytes(out)

    for ln in lines:
        if not ln or ln.startswith(";") or ln.startswith("#"):
            continue
        up = ln.upper()
        if up.startswith("OUT="):
            val = ln.split("=", 1)[1].strip()
            try:
                out_va = int(val, 0)
            except ValueError:
                err("invalid OUT= %r" % val)
        elif up.startswith("OUT_CODE="):
            val = ln.split("=", 1)[1].strip()
            out_code = parse_byte_list(val)
        elif up.startswith("REST"):
            pass  # 还原被偷字节 (在此简化处理)
        elif up.startswith("FREE="):
            val = ln.split("=", 1)[1].strip().upper()
            if val == "AUTO":
                free_mode = "auto"
            elif val == "APPEND":
                free_mode = "append"
            else:
                free_mode = "fixed"
                try:
                    free_va = int(val, 0)
                except ValueError:
                    err("invalid FREE= %r" % val)
        elif up.startswith("MAX_SIZE="):
            val = ln.split("=", 1)[1].strip()
            try:
                max_size = int(val, 0)
            except ValueError:
                err("invalid MAX_SIZE= %r" % val)
        elif up.startswith("OEP="):
            val = ln.split("=", 1)[1].strip()
            try:
                oep_va = int(val, 0)
            except ValueError:
                err("invalid OEP= %r" % val)
        elif up == "PROC":
            proc = True
        elif up.startswith("PUSH "):
            val = ln[5:].strip().upper()
            if val == "FREE":
                # 地址在 ENDP 定，此处做占位，后续 fixup
                inline += b"\x68" + b"\x00\x00\x00\x00"
            elif val == "OEP":
                if oep_va is None:
                    err("PUSH OEP but OEP not defined")
                else:
                    inline += b"\x68" + struct.pack("<I", oep_va)
            elif val == "OUT":
                if out_va is None:
                    err("PUSH OUT but OUT not defined")
                else:
                    inline += b"\x68" + struct.pack("<I", out_va)
            else:
                err("unknown PUSH %r" % val)
        elif up == "RETN":
            inline.append(0xC3)
        elif up in ("PUSHAD", "POPAD"):
            inline.append(0x60 if up == "PUSHAD" else 0x61)
        elif up == "ENDP":
            pass  # 收尾逻辑在循环后统一处理
        elif up.startswith("P,"):
            # P,XXXXXXXX,YY,YY,..  -> simple patch (直接改文件 RAW)
            parts = ln[2:].split(",")
            if len(parts) < 2:
                err("invalid P, line: %r" % ln)
                continue
            try:
                off = int(parts[0], 0)
            except ValueError:
                err("invalid P, offset: %r" % parts[0])
                continue
            b = parse_byte_list(",".join(parts[1:]))
            simple_patches.append((off, b))
        elif up.startswith("BIN="):
            val = ln.split("=", 1)[1].strip()
            inline += parse_byte_list(val)
        else:
            # 尝试按字节列表解析
            try:
                inline += parse_byte_list(ln)
            except ValueError:
                err("unknown command: %r" % ln)

    if errors:
        for e in errors:
            sys.stderr.write("Error: %s\n" % e)
        return 1

    # 确定 free 地址
    target_path = args.target
    pe_mini: Optional[_MiniPE] = None
    if target_path and os.path.isfile(target_path):
        try:
            with open(target_path, "rb") as f:
                data = f.read()
            pe_mini = _MiniPE(data)
        except (ValueError, OSError) as e:
            sys.stderr.write("Warning: cannot parse target PE: %s\n" % e)

    if free_mode == "auto":
        if pe_mini is None:
            sys.stderr.write("Error: FREE=AUTO requires a valid target PE\n")
            return 1
        free_list = pe_mini.find_free_space(min_len=max(16, len(inline)))
        if not free_list:
            sys.stderr.write("Error: no free space found (MAX_SIZE limit)\n")
            return 1
        free_va = free_list[0][0]  # 用 file offset 作为近似 VA
    elif free_mode == "append":
        if pe_mini is None:
            sys.stderr.write("Error: FREE=APPEND requires a valid target PE\n")
            return 1
        # 追加到文件尾
        free_va = len(pe_mini.data)

    # 收尾 ENJP
    # 生成默认 JMP (若未覆盖 OUT_CODE)
    if out_code is None:
        # 默认 E9 JMP rel32 -> out_va
        if out_va is None:
            sys.stderr.write("Error: OUT not defined\n")
            return 1
        rel = out_va - (0 + 5)  # 简化
        out_code = b"\xE9" + struct.pack("<i", rel & 0xFFFFFFFF)

    # ENDP 处理: 把 inline 写入 free 地址，回填 PUSH FREE
    # 此处简化：输出方案文本
    print("== HzorInline build 方案 ==")
    print("脚本: %s" % args.script)
    print("OUT=0x%08X" % (out_va or 0))
    print("OUT_CODE=%s" % (out_code.hex(" ") if out_code else "(default E9)"))
    print("FREE=%s  free_addr=0x%08X" % (free_mode, free_va or 0))
    if oep_va is not None:
        print("OEP=0x%08X" % oep_va)
    print("inline 字节 (%d 字节): %s" % (len(inline), inline.hex(" ")))
    print("simple patches (P,): %d" % len(simple_patches))
    for off, b in simple_patches:
        print("  P 0x%08X <- %s" % (off, b.hex(" ")))

    out_path = args.output or (os.path.splitext(args.script)[0] + ".patched")
    if target_path and os.path.isfile(target_path):
        with open(target_path, "rb") as f:
            data = bytearray(f.read())
        # 应用 simple patches
        for off, b in simple_patches:
            if off + len(b) > len(data):
                sys.stderr.write("Error: simple patch out of range: off 0x%X\n" % off)
                return 1
            data[off:off + len(b)] = b
        # 写入 inline 到 free 地址
        if free_va is not None and free_va + len(inline) <= len(data):
            data[free_va:free_va + len(inline)] = inline
        with open(out_path, "wb") as f:
            f.write(bytes(data))
        print("已写出构建结果 -> %s" % out_path)
    return 0


def cmd_free(args) -> int:
    """查找文件中的空闲空间 (连续 0 填充区)."""
    try:
        with open(args.file, "rb") as f:
            data = f.read()
    except OSError as e:
        sys.stderr.write("Error: cannot read file: %s\n" % e)
        return 1
    pe = _MiniPE(data)
    free_list = pe.find_free_space(min_len=args.min)
    print("== 空闲空间扫描: %s  (min=%d) ==" % (args.file, args.min))
    if not free_list:
        print("未发现连续 %d 字节以上的 0 填充区" % args.min)
        return 0
    for off, length in free_list:
        print("  0x%08X  长度 %d 字节" % (off, length))
    return 0


def cmd_script(args) -> int:
    """处理模块脚本 (目前与 build 共享解析，输出解析摘要)."""
    try:
        with open(args.script, "r", encoding="utf-8", errors="replace") as f:
            script = f.read()
    except OSError as e:
        sys.stderr.write("Error: cannot read script: %s\n" % e)
        return 1
    lines = [ln.strip() for ln in script.splitlines() if ln.strip()
             and not ln.strip().startswith(";") and not ln.strip().startswith("#")]
    print("== 模块脚本: %s ==" % args.script)
    print("命令行数: %d" % len(lines))
    for i, ln in enumerate(lines):
        print("  %3d: %s" % (i, ln[:80]))
    if args.target and os.path.isfile(args.target):
        try:
            with open(args.target, "rb") as f:
                data = f.read()
            pe = _MiniPE(data)
            free_list = pe.find_free_space(min_len=16)
            print("\n目标文件空闲空间 (%d 处):" % len(free_list))
            for off, length in free_list[:20]:
                print("  0x%08X  长度 %d 字节" % (off, length))
        except (ValueError, OSError) as e:
            sys.stderr.write("Warning: cannot scan target: %s\n" % e)
    return 0
