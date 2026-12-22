#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizpacket — 纯逻辑 HTTP 代理/会话解析核心 (无 Qt 依赖, 可单独导入测试)
==================================================================

汇总 crack-tool-py 里 3 个 HTTP 分析工具的逻辑:

  HTTPDebuggerProfessional_9.11_py     请求头解析 / Cookie 提取 / Content-Type 缩写 /
                                       gzip-deflate 解压 / 上游转发 / 重发(Resubmit) /
                                       导出 txt / CONNECT 隧道语义
  IEInspectorHTTPAnalyzer_7.6.4_py     会话结构化分析 (请求/响应头表、查询参数、
                                       表单参数、Cookie 表、耗时/大小) + 按
                                       状态码/Content-Type/方法/域名 的聚合统计 + 多维过滤
  HttpSpy_py                           原始请求报文构造 (方法/头/体/HTTP 版本) /
                                       原始响应报文解析 (状态行/头/体)

本模块全部为纯标准库函数与类; 代理服务器的套接字循环 (QObject) 在 main.py。
"""

from __future__ import annotations

import gzip
import http.client
import io
import time
import zlib
from collections import defaultdict
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit


# --------------------------------------------------------------------------- #
#  报文解析
# --------------------------------------------------------------------------- #
def parse_head(head_bytes: bytes) -> Optional[Tuple[str, str, str, List[Tuple[str, str]]]]:
    """返回 (method, target, version, headers[(k,v)]) 或 None。

    对响应报文同样适用 (method='HTTP/1.1', target='200', version=原因短语)。
    """
    try:
        lines = head_bytes.decode("latin1").split("\r\n")
    except Exception:
        return None
    if not lines or not lines[0]:
        return None
    parts = lines[0].split(" ")
    if len(parts) < 3:
        return None
    method, target, version = parts[0], parts[1], parts[2]
    headers: List[Tuple[str, str]] = []
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers.append((k.strip(), v.strip()))
    return method, target, version, headers


def hget(headers: List[Tuple[str, str]], name: str) -> Optional[str]:
    name = name.lower()
    for k, v in headers:
        if k.lower() == name:
            return v
    return None


def parse_params(target: str, headers, body: bytes) -> Tuple[List[tuple], List[tuple]]:
    """返回 (query 参数, 表单参数) —— IEInspector 的查询/表单参数表。"""
    query: List[tuple] = []
    form: List[tuple] = []
    if "?" in target:
        query = parse_qsl(target.split("?", 1)[1], keep_blank_values=True)
    ct = (hget(headers, "content-type") or "").lower()
    if body and "application/x-www-form-urlencoded" in ct:
        try:
            form = parse_qsl(body.decode("latin1"), keep_blank_values=True)
        except Exception:
            pass
    return query, form


def parse_cookies(headers) -> List[Tuple[str, str]]:
    """从请求头解析 Cookie 列表。"""
    out: List[Tuple[str, str]] = []
    raw = hget(headers, "cookie")
    if raw:
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out.append((k.strip(), v.strip()))
    return out


def ctype_short(headers) -> str:
    return (hget(headers, "content-type") or "-").split(";")[0].strip() or "-"


def decompress_body(body: bytes, headers) -> bytes:
    """按 Content-Encoding 解压响应 body (等价 HTTPDebugger 的 gzip/deflate 内嵌)。"""
    enc = (hget(headers, "content-encoding") or "").lower()
    try:
        if "gzip" in enc:
            return gzip.GzipFile(fileobj=io.BytesIO(body)).read()
        if "deflate" in enc:
            try:
                return zlib.decompress(body)
            except zlib.error:
                return zlib.decompress(body, -zlib.MAX_WBITS)
    except Exception:
        return body
    return body


def parse_raw_response(raw: bytes) -> Tuple[str, List[Tuple[str, str]], bytes]:
    """把原始响应字节拆成 (status_line, headers, body_bytes) —— HttpSpy。"""
    idx = raw.find(b"\r\n\r\n")
    if idx < 0:
        head, body = raw, b""
    else:
        head, body = raw[:idx], raw[idx + 4:]
    lines = head.split(b"\r\n")
    status = lines[0].decode("latin1", "replace") if lines else ""
    headers: List[Tuple[str, str]] = []
    for ln in lines[1:]:
        if b":" in ln:
            k, v = ln.split(b":", 1)
            headers.append((k.decode("latin1"), v.strip().decode("latin1")))
    return status, headers, body


def build_raw_request(method: str, path: str, host: str,
                      headers: Dict[str, str], body: Optional[bytes],
                      version: str = "HTTP/1.1") -> bytes:
    """构造原始请求报文 (等价 HttpSpy 的 WinHttpOpenRequest+AddRequestHeaders)。"""
    lines = ["%s %s %s" % (method, path or "/", version)]
    have_host = any(k.lower() == "host" for k in headers)
    if not have_host:
        lines.append("Host: %s" % host)
    for k, v in headers.items():
        lines.append("%s: %s" % (k, v))
    if body and not any(k.lower() == "content-length" for k in headers):
        lines.append("Content-Length: %d" % len(body))
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin1")
    return head + (body or b"")


def raw_response_bytes(version: str, status: int, reason: str,
                       rheaders: List[Tuple[str, str]], body: bytes) -> bytes:
    """由 http.client 响应重建"原始响应报文" (状态行 + 头 + 体)。"""
    out = ["%s %d %s" % (version, status, reason)]
    for k, v in rheaders:
        out.append("%s: %s" % (k, v))
    return ("\r\n".join(out) + "\r\n\r\n").encode("latin1") + body


# --------------------------------------------------------------------------- #
#  会话数据模型 (IEInspector 结构化分析 + HTTPDebugger 字段)
# --------------------------------------------------------------------------- #
class Session:
    def __init__(self, method: str, host: str, port: int, path: str,
                 status: int, ctype: str, size: int, tse: float, dur: float,
                 raw_req: bytes, raw_resp: bytes):
        self.no = 0
        self.method, self.host, self.port, self.path = method, host, port, path
        self.status, self.ctype, self.size = status, ctype, size
        self.tse, self.dur = tse, dur
        self.raw_req, self.raw_resp = raw_req, raw_resp
        self.req_headers: List[Tuple[str, str]] = []
        self.resp_headers: List[Tuple[str, str]] = []
        self.query: List[tuple] = []
        self.form: List[tuple] = []
        self.cookies: List[Tuple[str, str]] = []
        self._analyze()

    def _analyze(self):
        """结构化分析: 请求/响应头表, 查询/表单参数, Cookie 表。"""
        if b"\r\n\r\n" in self.raw_req:
            head, _, body = self.raw_req.partition(b"\r\n\r\n")
            r = parse_head(head)
            if r:
                self.req_headers = r[3]
                self.query, self.form = parse_params(r[1], r[3], body)
                self.cookies = parse_cookies(r[3])
        if b"\r\n\r\n" in self.raw_resp:
            head = self.raw_resp.split(b"\r\n\r\n", 1)[0]
            r = parse_head(head)
            if r:
                self.resp_headers = r[3]

    def export_dict(self) -> dict:
        return {"no": self.no, "method": self.method, "host": self.host,
                "port": self.port, "path": self.path, "status": self.status,
                "ctype": self.ctype, "size": self.size,
                "req_headers": self.req_headers, "resp_headers": self.resp_headers,
                "query": self.query, "form": self.form, "cookies": self.cookies}


def session_stats(sessions: List[Session]):
    """聚合统计 (IEInspector): 按 状态码/Content-Type/方法/域名 的 [数量, 字节]。"""
    by = {"status": defaultdict(lambda: [0, 0]), "ctype": defaultdict(lambda: [0, 0]),
          "method": defaultdict(lambda: [0, 0]), "host": defaultdict(lambda: [0, 0])}
    tot_n = tot_b = 0
    for s in sessions:
        tot_n += 1
        tot_b += s.size
        by["status"][str(s.status)][0] += 1
        by["status"][str(s.status)][1] += s.size
        by["ctype"][s.ctype][0] += 1
        by["ctype"][s.ctype][1] += s.size
        by["method"][s.method][0] += 1
        by["method"][s.method][1] += s.size
        by["host"][s.host][0] += 1
        by["host"][s.host][1] += s.size
    return by, (tot_n, tot_b)


def match_session_filters(s: Session, method: str, status: str, domain: str,
                          ctype: str, text: str) -> bool:
    """多维过滤 (HTTPDebugger + IEInspector 并集): 方法/状态码/域名/Content-Type/关键字。"""
    ok = method == "All" or s.method == method
    if ok and status:
        ok = status in str(s.status)
    if ok and domain:
        ok = domain in s.host.lower()
    if ok and ctype:
        ok = ctype in s.ctype.lower()
    if ok and text:
        hay = ("%s:%s%s %s" % (s.host, s.port, s.path, s.ctype)).lower()
        ok = text in hay
    return ok


# --------------------------------------------------------------------------- #
#  上游转发 (等价 HTTPDebugger/IEInspector 的 _forward)
# --------------------------------------------------------------------------- #
def forward_request(host: str, port: int, method: str, path: str,
                   headers: List[Tuple[str, str]], body: bytes,
                   timeout: int = 15):
    """经 http.client 转发请求到上游, 返回 (status, rheaders, rbody, raw_resp)。"""
    try:
        if port == 443:
            import ssl
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            c = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
        else:
            c = http.client.HTTPConnection(host, port, timeout=timeout)
        fwd = {k: v for k, v in headers if k.lower() not in
               ("proxy-connection", "connection", "proxy-authorization")}
        c.request(method, path, body=body if body else None, headers=fwd)
        r = c.getresponse()
        data = r.read()
        rh = r.getheaders()
        raw = raw_response_bytes("HTTP/1.1", r.status, r.reason, rh, data)
        c.close()
        return r.status, rh, data, raw
    except Exception as e:
        return 502, [], b"", ("HTTP/1.1 502 Bad Gateway\r\n\r\nProxy upstream error: %s"
                              % e).encode("latin1")


def resubmit_session(s: Session, timeout: int = 15):
    """重发一个已捕获会话 (HTTPDebugger Resubmit): 用原始请求打到 s.host。"""
    return forward_request(s.host, s.port, s.method, s.path,
                          s.req_headers, s.raw_req.split(b"\r\n\r\n", 1)[1]
                          if b"\r\n\r\n" in s.raw_req else b"", timeout)


# --------------------------------------------------------------------------- #
#  自检
# --------------------------------------------------------------------------- #
def selftest() -> int:
    import socket

    # 请求头 / Cookie / 参数 / Content-Type
    h = parse_head(b"GET /x?y=1 HTTP/1.1\r\nHost: a.com\r\nCookie: k=v; a=b\r\n"
                   b"Content-Type: application/x-www-form-urlencoded\r\n\r\n")
    assert h[0] == "GET" and h[1] == "/x?y=1"
    assert parse_cookies(h[3]) == [("k", "v"), ("a", "b")]
    q, fm = parse_params(h[1], h[3], b"x=9&y=8")
    assert q == [("y", "1")] and fm == [("x", "9"), ("y", "8")]
    assert ctype_short([("Content-Type", "text/html; charset=utf-8")]) == "text/html"

    # gzip body 解压
    raw = b"hi" * 10
    assert decompress_body(gzip.compress(raw), [("Content-Encoding", "gzip")]) == raw

    # 原始报文构造 / 解析 (HttpSpy)
    br = build_raw_request("POST", "/a", "h.com", {"X": "1"}, b"hello")
    assert br.startswith(b"POST /a HTTP/1.1\r\nHost: h.com\r\nX: 1\r\n"
                         b"Content-Length: 5\r\n\r\nhello")
    st, hd, body = parse_raw_response(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nBODY")
    assert st == "HTTP/1.1 200 OK" and ("Content-Type", "text/plain") in hd and body == b"BODY"

    # 会话结构化分析
    s = Session("GET", "h.com", 80, "/p?a=1", 200, "text/html", 10, time.time(), 0.1,
                b"GET /p?a=1 HTTP/1.1\r\nHost: h.com\r\n\r\n",
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nbody")
    assert s.query == [("a", "1")] and s.resp_headers and s.status == 200
    d = s.export_dict()
    assert d["host"] == "h.com" and d["query"] == [("a", "1")]

    # 聚合统计
    by, (tn, tb) = session_stats([s, s])
    assert tn == 2 and by["method"]["GET"][0] == 2 and by["status"]["200"][1] == tb
    # 过滤
    assert match_session_filters(s, "All", "", "", "", "")
    assert match_session_filters(s, "GET", "200", "h.com", "html", "p?a=1")
    assert not match_session_filters(s, "POST", "", "", "", "")

    print("[selftest] wizpacket proxy logic OK")
    return 0
