#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizdnet / mpress — MPress .NET 解包器 (纯标准库)
=================================================

汇总 crack-tool-py 的 Mpress.NetUnpacker_py (by COB)。MPress 把 .NET 程序集
压缩成 LZMAT 块并把资源段剥离到壳里。本模块逐行移植其解压核心:

  lzmat(pOs, pIs, cI)  LZMAT 半字节 nibble 状态机 (与 MpressClass.dll 位级一致)
  lz(c, l)             校验压缩流头并调用 lzmat
  lf(fn)               定位并解压 MPress 数据块
  fix_resource(...)     把资源目录数据 RVA 从壳基址改写到解包基址
  unpack_one(path)      解包 + 资源回填, 写出 <name>.unpacked<ext>
"""

from __future__ import annotations

import os
import sys
from typing import List, Tuple


def rd(buf, off: int, n: int) -> int:
    """小端读取 n 字节, 越界以 0 填充 (合法 MPress 数据自带足够填充)。"""
    if off < 0:
        off = 0
    chunk = buf[off:off + n]
    if len(chunk) < n:
        chunk = bytes(chunk) + b"\x00" * (n - len(chunk))
    return int.from_bytes(chunk, "little")


def rd_u16(buf, off: int) -> int:
    return rd(buf, off, 2)


def rd_u32(buf, off: int) -> int:
    return rd(buf, off, 4)


def w32(out, off: int, value: int) -> None:
    """向 out 写 4 字节小端, 越界忽略 (保持与定长输出缓冲一致)。"""
    if off < 0 or off + 4 > len(out):
        return
    out[off:off + 4] = (value & 0xFFFFFFFF).to_bytes(4, "little")


def lzmat(pOs, pIs, cI: int) -> int:
    """LZMAT 解压 (mpress.Unpack.lzmat 的精确移植)。返回写入字节数; 0 失败。"""
    out = pOs
    inp = pIs
    out[0] = inp[4] & 0xFF
    num = 5          # 输入游标
    num2 = 1         # 输出游标
    b = 0            # 半字节(nibble) 状态: 0=高优先, 1=已用低

    while num < cI - b:
        b2 = inp[num] & 0xFF
        num += 1
        if b != 0:
            b2 = (b2 >> 4) & 0xFF
            b2 = (b2 + ((inp[num] << 4) & 0xFF)) & 0xFF
        num3 = 0
        while num3 < 8 and num < cI - b:
            if (b2 & 0x80) == 0x80:
                # ---- 匹配(压缩)块 ----
                num4 = rd_u32(inp, num)
                if b != 0:
                    num4 >>= 4
                num += 1
                num4 &= 0xFFFFF
                if num2 < 2177:
                    num5 = num4 >> 1
                    if (num4 & 1) == 1:
                        num += b
                        num5 = (num5 & 0x7FF) + 129
                        b = (b ^ 1) & 0xFF
                    else:
                        num5 = (num5 & 0x7F) + 1
                else:
                    num5 = num4 >> 2
                    low = num4 & 3
                    if low == 0:
                        num5 = (num5 & 0x3F) + 1
                    elif low == 1:
                        num += b
                        num5 = (num5 & 0x3FF) + 65
                        b = (b ^ 1) & 0xFF
                    elif low == 2:
                        num5 = (num5 & 0x3FFF) + 1089
                        num += 1
                    else:
                        num += 1 + b
                        num5 = (num5 & 0x3FFFF) + 17473
                        b = (b ^ 1) & 0xFF
                num6 = rd_u16(inp, num)
                if b != 0:
                    num6 >>= 4
                    b = 0
                    num += 1
                else:
                    num6 &= 0xFFF
                    b = 1
                if (num6 & 0xF) != 15:
                    num6 = (num6 & 0xF) + 3
                else:
                    num += 1
                    if num6 != 4095:
                        num6 = (num6 >> 4) + 18
                    else:
                        num6 = rd_u32(inp, num)
                        if b != 0:
                            num6 >>= 4
                        num6 &= 0xFFFF
                        num += 2
                        if num6 == 65535:
                            if b != 0:
                                num6 = (rd_u32(inp, num - 4) & 0xFC) << 5
                                num += 1
                                b = 0
                            else:
                                num6 = (rd_u32(inp, num - 5) & 0xFC0) << 1
                            num6 += (b2 & 0x7F) + 4
                            num6 <<= 1
                            while num6 != 0:
                                w32(out, num2, rd_u32(inp, num))
                                num += 4
                                num2 += 4
                                num6 -= 1
                            break
                        num6 += 273
                num7 = num2 - num5
                while num6 != 0:
                    if 0 <= num7 < len(out):
                        out[num2] = out[num7]
                    num2 += 1
                    num7 += 1
                    num6 -= 1
            else:
                # ---- 字面量(未压缩)块 ----
                if num2 < len(out):
                    out[num2] = inp[num] & 0xFF
                if b != 0:
                    if 0 <= num2 < len(out):
                        out[num2] = (out[num2] >> 4) & 0xFF
                        out[num2] = (out[num2] + ((inp[num + 1] << 4) & 0xFF)) & 0xFF
                num2 += 1
                num += 1
            num3 += 1
            b2 = (b2 << 1) & 0xFF
    return num2


def lz(c: bytes, l: int) -> Tuple[bool, object]:
    """校验压缩流头并调用 lzmat。成功 (True, 解压字节); 失败 (False, None)。"""
    if c[4] != 77 or c[6] != 90:  # 'M' ... 'Z'
        return False, None
    size = 8 + c[0] + (c[1] << 8) + (c[2] << 16) + (c[3] << 24)
    out = bytearray(size)
    written = lzmat(out, c, l)
    if written != 0:
        return True, bytes(out)
    return False, None


def lf(fn: str) -> Tuple[bool, object]:
    """打开文件, 定位并解压 MPress 数据块。成功 (True, 解压字节)。"""
    with open(fn, "rb") as f:
        data = f.read()
    total = len(data)
    if total < 0x40:
        return False, None
    num2 = rd_u32(data, 60)
    if 2 <= num2 <= total - 512:
        num3 = rd_u32(data, num2)
        if num3 == 17744:  # 0x4550 "PE\0\0"
            num2 += 348
            num4 = rd_u32(data, num2)  # 压缩数据块偏移
            if num4 < total and num4 >= 768:
                num4 += 16
                length = total - num4
                if length > 0:
                    comp = data[num4:num4 + length]
                    return lz(comp, length)
    return False, None


def convert_rva_to_offset(rva: int, pe: bytes) -> int:
    """RVA -> 文件偏移 (mpress 原版 ConvertRVA2OFFSET)。"""
    num = pe[60]  # e_lfanew 低字节
    if rva < rd_u32(pe, num + 248 + 12):
        return rva
    num_sections = rd_u16(pe, num + 6)
    for i in range(1, num_sections):
        va = rd_u32(pe, num + 248 + i * 40 + 12)
        if rva < va:
            prev_va = rd_u32(pe, num + 248 + i * 40 + 12 - 40)
            raw_ptr = rd_u32(pe, num + 248 + i * 40 + 12 - 40 + 8)
            return (rva - prev_va) + raw_ptr
    return 0


def fix_resource(resource_section, packed_res_dir: int, unpacked_res_dir: int) -> None:
    """把资源目录数据 RVA 从壳基址改写到解包后基址 (就地修改)。"""
    ms = resource_section
    num = rd_u16(ms, 14)
    num += rd_u16(ms, 12)
    for i in range(num):
        num2 = rd_u32(ms, 16 + i * 8 + 4) & 0x7FFFFFFF
        num3 = rd_u16(ms, num2 + 12)
        num3 += rd_u16(ms, num2 + 14)
        for j in range(num3):
            num4 = rd_u32(ms, num2 + 16 + j * 8 + 4) & 0x7FFFFFFF
            num5 = rd_u16(ms, num4 + 12)
            num5 += rd_u16(ms, num4 + 14)
            for k in range(num5):
                num6 = rd_u32(ms, num4 + 16 + k * 8 + 4) & 0x7FFFFFFF
                value = rd_u32(ms, num6) - packed_res_dir + unpacked_res_dir
                w32(ms, num6, value)


def unpack_one(path: str, verbose: bool = True) -> bool:
    """解包单个 MPress .NET 文件, 写出 <name>.unpacked<ext>。成功 True。"""
    base = os.path.basename(path)

    def say(msg):
        if verbose:
            print(msg)

    ok, a = lf(path)
    if not ok:
        say("[Error] Not .net mpress: %s" % base)
        return False
    say("[Info] Mpressed file unpacked: %s" % base)

    # ---- 从壳文件提取原始资源段 ----
    with open(path, "rb") as f:
        packed = f.read()
    res_bytes = None
    packed_res_dir = 0
    packed_res_off = 0
    packed_res_size = 0
    flag = False

    e_lfanew = rd_u32(packed, 60)
    packed_res_dir = rd_u32(packed, e_lfanew + 136)
    if packed_res_dir != 0:
        packed_res_size = rd_u32(packed, e_lfanew + 140)
        if packed_res_size != 0:
            packed_res_off = convert_rva_to_offset(packed_res_dir, packed)
            res_bytes = bytearray(packed[packed_res_off:packed_res_off + packed_res_size])
            flag = True
            say("[Info] (Packed) Resource RVA=0x%X size=0x%X off=0x%X" %
                (packed_res_dir, packed_res_size, packed_res_off))
        else:
            say("[Info] (Packed) Resource is null")
    else:
        say("[Info] (Packed) Resource not found")

    # ---- 在解包数据里定位资源目录并回填 ----
    unpacked = bytearray(a)
    unpacked_res_off = 0
    if flag:
        u_e_lfanew = rd_u32(unpacked, 60)
        unpacked_res_dir = rd_u32(unpacked, u_e_lfanew + 136)
        if unpacked_res_dir != 0:
            unpacked_res_off = convert_rva_to_offset(unpacked_res_dir, unpacked)
            say("[Info] (Unpacked) Resource RVA=0x%X off=0x%X" %
                (unpacked_res_dir, unpacked_res_off))
            try:
                say("[Info] Fixing resource directory")
                fix_resource(res_bytes, packed_res_dir, unpacked_res_dir)
            except Exception:
                say("[Error] Can't fix resource")
                flag = False
        else:
            say("[Info] (Unpacked) Resource not found")
            flag = False

    if flag:
        for idx in range(len(res_bytes)):
            pos = unpacked_res_off + idx
            if 0 <= pos < len(unpacked):
                unpacked[pos] = res_bytes[idx]
        say("[Info] Resource copied")
    else:
        say("[Info] Resource not copied")

    root, ext = os.path.splitext(path)
    out_path = root + ".unpacked" + ext
    with open(out_path, "wb") as f:
        f.write(unpacked)
    say("[Success] %s -> %s" % (base, os.path.basename(out_path)))
    return True


def unpack_many(paths: List[str], verbose: bool = True) -> int:
    ok_count = 0
    for path in paths:
        if not os.path.isfile(path):
            say_msg = "[Error] File not found: %s" % path
            if verbose:
                print(say_msg, file=sys.stderr)
            continue
        try:
            if unpack_one(path, verbose=verbose):
                ok_count += 1
        except Exception as e:
            if verbose:
                print("[Error] %s: %s" % (path, e), file=sys.stderr)
    return ok_count
