#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizdnet / deob — .NET 去混淆 / 混淆检测分析核心 (纯标准库)
========================================================

汇总 crack-tool-py 的 de4dot_2.0.3_py (de4dot.cui CLI 契约 + 轻量启发式) 与
其 deobfuscate_core (分析侧), 基于 wizdnet.metad 引擎识别常见混淆特征并给出
证据:

  - 字符串加密: 返回 string、带 int/token 参数、被多处用常量整数调用的方法
    (经典 `string Decrypt(int id)` 模式)
  - 代理/转发方法: 方法体仅 `ldarg.0; call/callvirt; ret`
  - 控制流平坦化: 含 >=5 目标 switch 且存在回边跳转
  - 标识符重命名: 全符号/极短随机名的类型/方法/字段统计
  - P/Invoke: pinvokeimpl 方法计数

这是「检测 + 证据」引擎; 真正字节级改写需完整元数据写入器, 超出本核心范围。
"""

from __future__ import annotations

import os
from typing import Dict, List, Tuple

from wizdnet import metad


def _is_weird_name(name: str) -> bool:
    """真正像随机/重命名的标识符: 全符号/数字, 或极短且无字母。"""
    if not name:
        return False
    has_letter = any(("a" <= c <= "z") or ("A" <= c <= "Z") for c in name)
    if has_letter and any(ord(c) > 126 for c in name):
        return True
    if not has_letter:
        return True
    if len(name) <= 2 and name[0] not in "_.<>@":
        return True
    return False


def _is_suspicious_name(name: str) -> bool:
    """轻量启发式: 判断一个元数据名是否疑似被混淆重命名 (de4dot.main)。"""
    if not name:
        return False
    low = name.lower()
    if len(name) == 1:
        return True
    if len(name) > 4 and all(c in "abcdefghijklmnopqrstuvwxyz" for c in low) \
            and len(set(low)) > len(low) // 2:
        return True
    if any(ord(c) > 127 for c in name):
        return True
    return False


def _compressed(b, o: int):
    b0 = b[o]
    if b0 & 0x80 == 0:
        return b0, o + 1
    if b0 & 0xC0 == 0x80:
        return ((b0 & 0x3F) << 8) | b[o + 1], o + 2
    return ((b0 & 0x1F) << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3], o + 4


def _sig_paramcount_ret(md, blobidx):
    """解析方法签名头: (参数个数, 返回类型字节)。"""
    if blobidx is None:
        return (0, None)
    b = md.blob(blobidx)
    if len(b) < 2:
        return (0, None)
    pc, o = _compressed(b, 1)
    ret = b[o] if o < len(b) else None
    return (pc, ret)


def analyze(path: str) -> Dict:
    """解析程序集并返回混淆分析报告 dict。"""
    pe, md = metad.load(path)
    methods = md.methods()
    tds = md.typedefs()
    fds = md.fields()

    bodies = {}
    for i, m in enumerate(methods):
        b = md.method_body(m["rva"])
        if b and b[1] > 0:
            bodies[i] = (m, b[3])

    report = {
        "file": path, "is_dotnet": True,
        "clr": "v%d.%d" % (md.clr["major"], md.clr["minor"]),
        "counts": {"typedef": len(tds), "methoddef": len(methods), "field": len(fds)},
        "string_decryptors": [], "proxy_methods": [], "flattened": [],
        "renamed": {"types": 0, "methods": 0, "fields": 0, "examples": []},
        "pinvoke": 0,
    }

    # ---- 重命名统计 (严格) ----
    for td in tds:
        if _is_weird_name(td["name"]):
            report["renamed"]["types"] += 1
            if len(report["renamed"]["examples"]) < 5:
                report["renamed"]["examples"].append("type:" + td["name"][:24])
    for m in methods:
        if _is_weird_name(m["name"]):
            report["renamed"]["methods"] += 1
            if len(report["renamed"]["examples"]) < 8:
                report["renamed"]["examples"].append("method:" + m["name"][:24])
        if m["impl"] & 0x1000:
            report["pinvoke"] += 1
    for f in fds:
        if _is_weird_name(f["name"]):
            report["renamed"]["fields"] += 1

    # ---- 候选字符串解密器: 返回 string(0x0E) 且带 >=1 参数 ----
    decrypt_candidates = set()
    for m in methods:
        pc, ret = _sig_paramcount_ret(md, m["sig"])
        if ret == 0x0E and pc >= 1:
            decrypt_candidates.add(m["name"])

    # ---- 逐方法 IL 模式识别 ----
    call_evidence: Dict[str, set] = {}
    for i, (m, code) in bodies.items():
        ins = metad.read_il(code)
        if (len(ins) == 3 and ins[0][1] == "ldarg.0"
                and ins[1][1] in ("call", "callvirt") and ins[2][1] == "ret"):
            report["proxy_methods"].append(m["name"])
        for x in ins:
            if x[1] == "switch":
                tgt = x[2].strip("()").split(", ")
                has_back = any(y[1] in ("br", "br.s") and y[2].startswith("IL_")
                               and int(y[2][3:], 16) < y[0] for y in ins)
                if len(tgt) >= 5 and has_back and m["name"] not in report["flattened"]:
                    report["flattened"].append(m["name"])
                break
        prev = None
        for off, mn, op in ins:
            if mn in ("call", "callvirt") and op.startswith("0x"):
                kind, nm = md.token_info(int(op, 16))
                if kind in ("method", "memberref") and nm in decrypt_candidates and prev == "ldc.i4":
                    call_evidence.setdefault(nm, set()).add(off)
            prev = mn

    for nm, ev in call_evidence.items():
        if len(ev) >= 2:
            report["string_decryptors"].append({"name": nm, "calls": len(ev)})

    # ---- 汇总判定 ----
    score = (len(report["string_decryptors"]) * 5 +
             len(report["flattened"]) * 3 +
             (3 if report["renamed"]["methods"] > 20 else
              (1 if report["renamed"]["methods"] > 5 else 0)) +
             (1 if report["pinvoke"] else 0))
    report["obfuscated"] = score >= 5
    report["score"] = score
    return report


def format_report(rep: Dict) -> str:
    L = []
    L.append("File: %s  (CLR %s)" % (rep["file"], rep["clr"]))
    c = rep["counts"]
    L.append("  TypeDef=%d MethodDef=%d Field=%d  PInvoke=%d" %
             (c["typedef"], c["methoddef"], c["field"], rep["pinvoke"]))
    L.append("  Obfuscated: %s (score=%d)" % ("YES" if rep["obfuscated"] else "no", rep["score"]))
    if rep["string_decryptors"]:
        L.append("  String decryptors:")
        for d in rep["string_decryptors"][:8]:
            L.append("    - %s (const-int calls: %d)" % (d["name"], d["calls"]))
    if rep["proxy_methods"]:
        L.append("  Proxy/forwarder methods: %d  e.g. %s" %
                 (len(rep["proxy_methods"]), ", ".join(rep["proxy_methods"][:5])))
    if rep["flattened"]:
        L.append("  Control-flow flattened: %d  e.g. %s" %
                 (len(rep["flattened"]), ", ".join(rep["flattened"][:5])))
    r = rep["renamed"]
    if r["types"] or r["methods"] or r["fields"]:
        L.append("  Renamed identifiers: types=%d methods=%d fields=%d  e.g. %s" %
                 (r["types"], r["methods"], r["fields"], ", ".join(r["examples"][:4])))
    return "\n".join(L)


def detect_obfuscation(path: str) -> Tuple[bool, str]:
    """轻量混淆检测 (de4dot.main): 读 #Strings 统计可疑名占比。

    返回 (is_obfuscated, reason)。"""
    ok, clr = metad.is_dotnet(path)
    if not ok:
        return False, "非 .NET 程序集"
    import mmap
    try:
        with open(path, "rb") as f:
            try:
                data = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            except ValueError:
                data = f.read()
    except OSError as e:
        return False, "读取失败: %s" % e

    # 定位 #Strings 流
    e_lfanew = metad.u32(data, 60)
    opt = e_lfanew + 24
    is64 = metad.u16(data, opt) == 0x20B
    dd = opt + (112 if is64 else 96)
    clr_rva = metad.u32(data, dd + 14 * 8)
    nsec = metad.u16(data, e_lfanew + 6)
    sec_tab = e_lfanew + 24 + metad.u16(data, e_lfanew + 20)
    clr_off = 0
    for i in range(nsec):
        s = sec_tab + i * 40
        va, vs, rs, rp = (metad.u32(data, s + 12), metad.u32(data, s + 8),
                          metad.u32(data, s + 16), metad.u32(data, s + 20))
        if va <= clr_rva < va + max(vs, rs):
            clr_off = rp + (clr_rva - va)
            break
    md_rva = metad.u32(data, clr_off + 8)
    md_size = metad.u32(data, clr_off + 12)
    md_off = 0
    for i in range(nsec):
        s = sec_tab + i * 40
        va, vs, rs, rp = (metad.u32(data, s + 12), metad.u32(data, s + 8),
                          metad.u32(data, s + 16), metad.u32(data, s + 20))
        if va <= md_rva < va + max(vs, rs):
            md_off = rp + (md_rva - va)
            break
    if md_off == 0 or data[md_off:md_off + 4] != b"BSJB":
        return False, "无法定位元数据"

    # 流表定位 #Strings
    ver_len = metad.u32(data, md_off + 12)
    streams_off = md_off + 16 + ((ver_len + 3) & ~3)
    num_streams = metad.u16(data, streams_off + 2)
    p = streams_off + 4
    strings_off = None
    for _ in range(num_streams):
        so = metad.u32(data, p)
        ss = metad.u32(data, p + 4)
        p += 8
        nm = b""
        while p < len(data) and data[p] != 0:
            nm += bytes([data[p]])
            p += 1
        p += 1
        while (p - md_off) % 4 != 0:
            p += 1
        if nm.decode("latin1") == "#Strings":
            strings_off = md_off + so
            break
    if strings_off is None or strings_off + 4 > len(data):
        return False, "无 #Strings 流"

    strings_start = strings_off + 4
    end = min(strings_start + md_size, len(data))
    blob = data[strings_start:end]
    names = []
    cur = bytearray()
    for byte in blob:
        if byte == 0:
            names.append(cur.decode("utf-8", "replace"))
            cur = bytearray()
        else:
            cur.append(byte)

    total = max(1, len(names))
    if total < 15:
        return False, "元数据字符串过少, 无法判断 (共 %d)" % total
    suspicious = sum(1 for x in names if _is_suspicious_name(x))
    ratio = suspicious / total
    if ratio >= 0.5:
        return True, "高比例可疑重命名 (%.0f%%)" % (ratio * 100)
    if ratio >= 0.2:
        return True, "部分可疑重命名 (%.0f%%)" % (ratio * 100)
    return False, "未发现明显混淆特征 (%.0f%%)" % (ratio * 100)
