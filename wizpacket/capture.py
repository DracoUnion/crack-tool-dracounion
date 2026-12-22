#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizpacket — 纯逻辑抓包内核 (无 Qt 依赖, 可单独导入测试)
==================================================================

汇总 crack-tool-py 里 4 个网络嗅探/分析工具的逻辑:

  MiniSniffer_py                    raw socket SIO_RCVALL 混杂抓包 / IPv4+TCP/UDP/ICMP 解析
                                    / 本机 IP 枚举 / .sfd 抓包文件存取
  Smsniff_x64_py (SmartSniff)       TCP 流重组 (seq 排序去重) / HTTP gzip-deflate 解压 /
                                    方向(入站/出站)判定
  WSockExpert_py                   TCP 连接表枚举 (iphlpapi!GetExtendedTcpTable) /
                                   Winsock 函数级着色 (send/recv/connect/...)
  MicrosoftNetworkMonitor_3.4_py    帧分层协议解码 (IPv4→TCP/UDP/ICMP→HTTP/DNS) /
                                    NPL 风格显示过滤器 / 协议分布统计

本模块全部为纯标准库函数与类, 不 import 任何 Qt 符号; GUI 引擎在 main.py。
"""

from __future__ import annotations

import ctypes
import gzip
import io
import os
import socket
import struct
import time
import zlib
from collections import defaultdict
from typing import Dict, List, Optional, Tuple

SIO_RCVALL = 0x98000001
IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP = 1, 6, 17
PROTO_NAME = {1: "ICMP", 6: "TCP", 17: "UDP"}
PROTO_NUM = {v: k for k, v in PROTO_NAME.items()}

# .sfd 文件魔数 (沿用 MiniSniffer 语义: SnifferDataFile(*.sfd))
SFD_MAGIC = b"SFD\x1a"

# WSockExpert: 按调用的 Winsock 函数分色 (本工具用方向近似 send/recv)
FUNC_COLOR = {
    "send": "#1565c0", "recv": "#2e7d32",
    "sendto": "#6a1b9a", "recvfrom": "#ef6c00",
    "connect": "#c62828", "accept": "#00838f",
    "conn": "#455a64", "-": "#607d8b",
}
# 方向颜色 (SmartSniff: -> 出站 / <- 入站)
DIR_COLOR = {"->": "#2e7d32", "<-": "#c62828", "-": "#607d8b"}


# --------------------------------------------------------------------------- #
#  本机地址 / 连接表
# --------------------------------------------------------------------------- #
def local_ipv4_addresses() -> List[str]:
    """枚举本机 IPv4 地址 (等价 MiniSniffer 的 GetIpAddrTable 用法, 保序去重)。"""
    res: List[str] = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            res.append(s.getsockname()[0])
        except OSError:
            pass
        finally:
            s.close()
    except OSError:
        pass
    res.append("127.0.0.1")
    seen, out = set(), []
    for ip in res:
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out


def local_ip() -> str:
    return local_ipv4_addresses()[0]


def enum_tcp_connections() -> List[Tuple[str, int, str, int, int, int]]:
    """返回 [(local_ip, local_port, remote_ip, remote_port, state, pid)]。

    等价 WSockExpert 的"目标进程/连接"面板 (iphlpapi!GetExtendedTcpTable,
    TCP_TABLE_OWNER_PID_ALL)。非 Windows 平台返回 []。
    """
    if not hasattr(ctypes, "WinDLL"):
        return []
    try:
        from ctypes import wintypes
        iphlp = ctypes.WinDLL("iphlpapi.dll")
    except (OSError, AttributeError):
        return []
    buf = ctypes.create_string_buffer(1)
    size = wintypes.DWORD(0)
    AF_INET, TCP_TABLE_OWNER_PID_ALL = 2, 5
    rc = iphlp.GetExtendedTcpTable(buf, ctypes.byref(size), False, AF_INET,
                                   TCP_TABLE_OWNER_PID_ALL, 0)
    if rc != 0:  # ERROR_INSUFFICIENT_BUFFER
        buf = ctypes.create_string_buffer(size.value)
        rc = iphlp.GetExtendedTcpTable(buf, ctypes.byref(size), False, AF_INET,
                                       TCP_TABLE_OWNER_PID_ALL, 0)
    if rc != 0:
        return []
    n = struct.unpack_from("<I", buf.raw, 0)[0]
    out: List[Tuple[str, int, str, int, int, int]] = []
    off = 4
    for _ in range(n):
        # MIB_TCPROW_OWNER_PID: dwState,dwLocalAddr,dwLocalPort,dwRemoteAddr,dwRemotePort,dwOwningPid
        state, loc, lport, rem, rport, pid = struct.unpack_from("<IIIIII", buf.raw, off)
        off += 24
        lport = (lport >> 16) & 0xFFFF
        rport = (rport >> 16) & 0xFFFF
        out.append((socket.inet_ntoa(struct.pack("<I", loc)), lport,
                    socket.inet_ntoa(struct.pack("<I", rem)), rport, state, pid))
    return out


# --------------------------------------------------------------------------- #
#  raw socket 混杂接收
# --------------------------------------------------------------------------- #
def rcvall_enable(sock) -> bool:
    """对底层 SOCKET 句柄调用 WSAIoctl(SIO_RCVALL, level=1) 开启混杂接收。

    成功返回 True (等价 MiniSniffer/SmartSniff/NetMon 重写版的 _wsaioctl_rcvall)。
    """
    from ctypes import wintypes
    ws2 = ctypes.WinDLL("ws2_32.dll")
    fn = ws2.WSAIoctl
    fn.restype = ctypes.c_int
    fn.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p,
                   wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                   ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p, ctypes.c_void_p]
    inbuf = ctypes.c_ulong(1)
    outlen = wintypes.DWORD(0)
    return fn(wintypes.HANDLE(sock.fileno()), SIO_RCVALL,
              ctypes.byref(inbuf), ctypes.sizeof(inbuf), None, 0,
              ctypes.byref(outlen), None, None) == 0


# --------------------------------------------------------------------------- #
#  IP 包解析 (MiniSniffer 字段 + SmartSniff 的 seq/ack)
# --------------------------------------------------------------------------- #
def parse_ip_packet(data: bytes) -> Optional[dict]:
    """解析一个 IPv4 数据报, 返回 dict(src/dst/sport/dport/seq/ack/proto/payload/raw)。"""
    if len(data) < 20 or data[0] >> 4 != 4:
        return None
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20 or len(data) < ihl:
        return None
    total = struct.unpack_from("!H", data, 2)[0]
    proto = data[9]
    src = socket.inet_ntoa(data[12:16])
    dst = socket.inet_ntoa(data[16:20])
    sport = dport = seq = ack = 0
    end = total if (total and total <= len(data)) else len(data)
    payload = data[ihl:end]
    if proto in (IPPROTO_TCP, IPPROTO_UDP) and len(payload) >= 4:
        sport, dport = struct.unpack_from("!HH", payload, 0)
        if proto == IPPROTO_TCP and len(payload) >= 20:
            seq, ack = struct.unpack_from("!II", payload, 4)
            payload = payload[max(20, (payload[12] >> 4) * 4):]
        elif proto == IPPROTO_UDP:
            payload = payload[8:]
    return {"src": src, "dst": dst, "sport": sport, "dport": dport,
            "seq": seq, "ack": ack, "proto": PROTO_NAME.get(proto, str(proto)),
            "payload": payload, "raw": data}


def direction(src: str, dst: str, local_ips) -> str:
    """方向判定 (SmartSniff 的 +/- 概念, 按本机地址表而非源端口启发式):
    -> 出站 / <- 入站 / - 旁观(两端都不是本机)。"""
    sl, dl = src in local_ips, dst in local_ips
    if dl and not sl:
        return "<-"
    if sl:
        return "->"
    return "-"


# --------------------------------------------------------------------------- #
#  TCP 流重组 (SmartSniff TcpReassembler, 增加 flush_all)
# --------------------------------------------------------------------------- #
class TcpReassembler:
    """按 (src,sport,dst,dport) 单向流缓存段。

    push 仅返回从"期望序列号"起连续的字节 (去重/重传合并), 乱序段留待后续;
    停止抓包时用 flush_all 冲刷各流残留 (允许空洞, 全量返回)。"""

    def __init__(self):
        self.buf: Dict[tuple, Dict[int, bytes]] = defaultdict(dict)  # key -> {seq: bytes}
        self.exp: Dict[tuple, int] = {}                              # key -> 期望的下一个 seq

    @staticmethod
    def key(p: dict) -> tuple:
        return (p["src"], p["sport"], p["dst"], p["dport"])

    def push(self, key: tuple, seq: int, data: bytes) -> bytes:
        if not data:
            return b""
        m = self.buf[key]
        if seq in m:
            m[seq] = m[seq] + data  # 重传/重叠: 追加
        else:
            m[seq] = data
        exp = self.exp.get(key, seq)
        self.exp[key] = exp
        out = bytearray()
        while exp in m:
            chunk = m.pop(exp)
            out += chunk
            exp += len(chunk)
        self.exp[key] = exp
        return bytes(out)

    def flush_all(self) -> Dict[tuple, bytes]:
        out: Dict[tuple, bytes] = {}
        for k, m in self.buf.items():
            if m:
                out[k] = b"".join(m[s] for s in sorted(m))
        self.buf.clear()
        self.exp.clear()
        return out


# --------------------------------------------------------------------------- #
#  HTTP 解码 (SmartSniff DecompressHTTP)
# --------------------------------------------------------------------------- #
def decompress_http(body: bytes, content_encoding: str = "") -> bytes:
    """按 Content-Encoding 对 HTTP body 做 gzip/deflate 解压, 失败原样返回。"""
    enc = (content_encoding or "").lower()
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


def parse_http_headers(data: bytes):
    """若 data 以 HTTP 方法/状态行开头, 返回 (start_bytes, headers[(k,v)], body_offset)。"""
    if not data:
        return None
    idx = data.find(b"\r\n\r\n")
    if idx < 0:
        return None
    head = data[:idx]
    lines = head.split(b"\r\n")
    start = lines[0]
    if not (start.startswith(b"HTTP/") or start[:4] in
            (b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"OPTI", b"PATC")):
        return None
    headers: List[Tuple[str, str]] = []
    for ln in lines[1:]:
        if b":" in ln:
            k, v = ln.split(b":", 1)
            headers.append((k.decode("latin1", "replace").strip(),
                            v.decode("latin1", "replace").strip()))
    return start, headers, idx + 4


def stream_text(data: bytes, decompress: bool = True) -> Tuple[str, str]:
    """流数据 → 可显示文本。返回 (text, kind): kind ∈ {"HTTP",""}。
    HTTP 响应在 decompress=True 时自动解压 body。"""
    h = parse_http_headers(data)
    if h:
        start, headers, off = h
        body = data[off:]
        if start.startswith(b"HTTP/") and decompress:
            enc = ""
            for k, v in headers:
                if k.lower() == "content-encoding":
                    enc = v
            body = decompress_http(body, enc)
        text = start + b"\n"
        for k, v in headers:
            text += (" %s: %s\n" % (k, v)).encode("latin1", "replace")
        text += b"\n" + body
        return text.decode("latin1", "replace"), "HTTP"
    return data.decode("latin1", "replace"), ""


def stream_layers(data: bytes) -> List[Tuple[str, List[Tuple[str, str]]]]:
    """重组流的协议分层 (供帧详情树显示): HTTP 请求/响应 或 原始载荷。"""
    h = parse_http_headers(data)
    if not h:
        return [("Payload", [("Len", str(len(data))),
                             ("Text", data[:120].decode("latin1", "replace"))])]
    start, headers, off = h
    kind = "Response" if start.startswith(b"HTTP/") else "Request"
    return [("HTTP " + kind,
             [("StartLine", start.decode("latin1", "replace"))] +
             [(k, v) for k, v in headers] +
             [("BodyLen", str(len(data) - off))])]


# --------------------------------------------------------------------------- #
#  帧分层解码 (NetMon 重写版 decode_frame: IPv4 → TCP/UDP/ICMP → HTTP/DNS)
# --------------------------------------------------------------------------- #
def decode_dns(payload: bytes) -> str:
    """极简 DNS 问题域名解析, 失败返回空串。"""
    try:
        _, _, qd, _, _, _ = struct.unpack_from("!HHHHHH", payload, 0)
        if qd < 1:
            return ""
        off = 12
        labels: List[str] = []
        while off < len(payload) and payload[off] != 0:
            ln = payload[off]
            off += 1
            labels.append(payload[off:off + ln].decode("latin1", "replace"))
            off += ln
        return ".".join(labels)
    except Exception:
        return ""


def _detect_app(payload: bytes) -> str:
    if payload[:4] in (b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"OPTI"):
        return "HTTP"
    if payload[:5] == b"HTTP/":
        return "HTTP"
    return ""


def decode_frame(data: bytes) -> Optional[Tuple[str, str, list]]:
    """分层解码一个 IP 帧, 返回 (proto_label, summary, layers)。"""
    if len(data) < 20 or data[0] >> 4 != 4:
        return None
    ihl = (data[0] & 0x0F) * 4
    total = struct.unpack_from("!H", data, 2)[0]
    proto = data[9]
    src = socket.inet_ntoa(data[12:16])
    dst = socket.inet_ntoa(data[16:20])
    ttl = data[8]
    layers = [("IPv4", [("Version", "4"), ("IHL", "%d*4=%d" % (ihl // 4, ihl)),
                        ("Total Length", str(total)), ("TTL", str(ttl)),
                        ("Protocol", PROTO_NAME.get(proto, str(proto))),
                        ("Source", src), ("Destination", dst)])]
    end = total if (total and total <= len(data)) else len(data)
    pl = data[ihl:end]
    proto_label = PROTO_NAME.get(proto, "IP-%d" % proto)
    summary = "%s %s -> %s" % (proto_label, src, dst)

    if proto == IPPROTO_TCP and len(pl) >= 20:
        sp, dp, seq, ack = struct.unpack_from("!HHII", pl, 0)
        doff = (pl[12] >> 4) * 4
        flags = pl[13]
        payload = pl[doff:]
        layers.append(("TCP", [("Src Port", str(sp)), ("Dst Port", str(dp)),
                               ("Seq", str(seq)), ("Ack", str(ack)),
                               ("Flags", "0x%02X" % flags)]))
        summary = "TCP %s:%d -> %s:%d" % (src, sp, dst, dp)
        proto_label = "TCP"
        if payload:
            app = _detect_app(payload)
            if app:
                proto_label = app
                summary = "%s %s:%d -> %s:%d" % (app, src, sp, dst, dp)
                layers.append((app, [("Payload", payload[:120].decode("latin1", "replace"))]))
    elif proto == IPPROTO_UDP and len(pl) >= 8:
        sp, dp, ln = struct.unpack_from("!HHH", pl, 0)
        payload = pl[8:]
        layers.append(("UDP", [("Src Port", str(sp)), ("Dst Port", str(dp)),
                               ("Length", str(ln))]))
        summary = "UDP %s:%d -> %s:%d" % (src, sp, dst, dp)
        proto_label = "UDP"
        if sp == 53 or dp == 53:
            name = decode_dns(payload)
            proto_label = "DNS"
            summary = "DNS %s -> %s %s" % (src, dst, name)
            layers.append(("DNS", [("Query", name)]))
    elif proto == IPPROTO_ICMP and len(pl) >= 4:
        t, code = pl[0], pl[1]
        layers.append(("ICMP", [("Type", str(t)), ("Code", str(code))]))
        summary = "ICMP %s -> %s type=%d" % (src, dst, t)
    return proto_label, summary, layers


# --------------------------------------------------------------------------- #
#  显示过滤器 (NetMon NPL 风格子集: 协议名 / 关键字 / ip.addr==x)
# --------------------------------------------------------------------------- #
def match_filter(proto: str, summary: str, expr: str) -> bool:
    expr = expr.strip().lower()
    if not expr:
        return True
    if expr.startswith("ip.addr=="):
        want = expr.split("==", 1)[1].strip()
        return want in summary
    return expr in proto.lower() or expr in summary.lower()


# --------------------------------------------------------------------------- #
#  十六进制视图 (WSockExpert PacketViewHex + PacketViewText)
# --------------------------------------------------------------------------- #
def hex_dump(data: bytes) -> str:
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hexs = " ".join("%02X" % b for b in chunk)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append("%04X  %-47s  %s" % (i, hexs, text))
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
#  .sfd 抓包文件存取 (MiniSniffer SnifferDataFile 语义)
# --------------------------------------------------------------------------- #
def save_sfd(path: str, records: List[dict]) -> None:
    """records 需含 ts/datalen/src/sport/dst/dport/proto/content。"""
    with open(path, "wb") as f:
        f.write(SFD_MAGIC)
        f.write(struct.pack("<I", len(records)))
        for r in records:
            c = r["content"]
            pn = PROTO_NUM.get(r.get("proto", "?"), 0)
            f.write(struct.pack("<dI4sH4sHBBH", r.get("ts", 0.0), r["datalen"],
                                socket.inet_aton(r["src"]), r["sport"],
                                socket.inet_aton(r["dst"]), r["dport"],
                                pn, 0, len(c)))
            f.write(c)


def load_sfd(path: str) -> List[dict]:
    out: List[dict] = []
    with open(path, "rb") as f:
        if f.read(4) != SFD_MAGIC:
            raise ValueError("bad magic (not a .sfd sniffer data file)")
        (n,) = struct.unpack("<I", f.read(4))
        for _ in range(n):
            hdr = f.read(28)
            ts, dlen, src, sport, dst, dport, pn, _res, clen = struct.unpack(
                "<dI4sH4sHBBH", hdr)
            c = f.read(clen)
            out.append({"ts": ts, "datalen": dlen,
                        "src": socket.inet_ntoa(src), "sport": sport,
                        "dst": socket.inet_ntoa(dst), "dport": dport,
                        "proto": PROTO_NAME.get(pn, "?"),
                        "content": c})
    return out


# --------------------------------------------------------------------------- #
#  自检
# --------------------------------------------------------------------------- #
def selftest() -> int:
    import tempfile

    # IP+TCP+HTTP 解析
    payload = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
    tcp = struct.pack("!HHIIBBHHH", 12345, 80, 1, 0, 5 << 4, 0x18, 0, 0, 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0,
                     socket.inet_aton("10.0.0.1"), socket.inet_aton("10.0.0.2"))
    p = parse_ip_packet(ip + tcp)
    assert p["src"] == "10.0.0.1" and p["dst"] == "10.0.0.2"
    assert p["sport"] == 12345 and p["dport"] == 80 and p["proto"] == "TCP"
    assert p["payload"] == payload

    # TCP 流重组 + 冲刷
    r = TcpReassembler()
    k = ("1.1.1.1", 1000, "2.2.2.2", 80)
    out = r.push(k, 100, b"GET / HTTP/1.0\r\n")
    out += r.push(k, 116, b"\r\n")
    assert out == b"GET / HTTP/1.0\r\n\r\n", out
    r.push(k, 500, b"late")
    assert r.flush_all()[k] == b"late"

    # HTTP 解压 (gzip + deflate/zlib)
    raw = b"hello world" * 10
    assert decompress_http(gzip.compress(raw), "gzip") == raw
    assert decompress_http(zlib.compress(b"ab"), "deflate") == b"ab"

    # HTTP 头解析
    msg = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc"
    st, hd, off = parse_http_headers(msg)
    assert st == b"HTTP/1.1 200 OK" and off == len(msg) - 3
    assert ("Content-Encoding", "gzip") in hd

    # 帧分层解码 (TCP/HTTP + DNS)
    dl, summary, layers = decode_frame(ip + tcp)
    assert dl == "HTTP" and "10.0.0.1" in summary and layers[0][0] == "IPv4"
    dnsq = struct.pack("!HHHHHH", 1, 0x100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + b"\x00\x01\x00\x01"
    udp = struct.pack("!HHHH", 5555, 53, 8 + len(dnsq), 0) + dnsq
    ip2 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                      socket.inet_aton("1.1.1.1"), socket.inet_aton("8.8.8.8"))
    dl2, summary2, _ = decode_frame(ip2 + udp)
    assert dl2 == "DNS" and "example.com" in summary2, (dl2, summary2)

    # 过滤器
    assert match_filter("TCP", "TCP a -> b", "tcp")
    assert match_filter("ICMP", "ICMP 1.1.1.1 -> 2.2.2.2", "ip.addr==1.1.1.1")
    assert not match_filter("UDP", "UDP a -> b", "tcp")

    # 方向判定
    assert direction("192.168.1.10", "8.8.8.8", {"192.168.1.10"}) == "->"
    assert direction("8.8.8.8", "192.168.1.10", {"192.168.1.10"}) == "<-"
    assert direction("1.1.1.1", "2.2.2.2", {"3.3.3.3"}) == "-"

    # .sfd 往返
    fd, tmp = tempfile.mkstemp(suffix=".sfd")
    os.close(fd)
    recs = [{"ts": time.time(), "datalen": 3, "src": "1.1.1.1", "sport": 80,
             "dst": "2.2.2.2", "dport": 5555, "proto": "TCP", "content": b"abc"}]
    save_sfd(tmp, recs)
    back = load_sfd(tmp)
    os.remove(tmp)
    assert back[0]["content"] == b"abc" and back[0]["proto"] == "TCP"

    # hex 视图
    assert "AB" in hex_dump(b"\xab")

    # 连接表 (Windows 返回 list, 其他平台 [])
    assert isinstance(enum_tcp_connections(), list)

    print("[selftest] wizpacket capture logic OK; local IPs:", local_ipv4_addresses())
    return 0
