#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizpacket — 统一网络封包 Python GUI 工具 (PySide6)
==================================================================

把 crack-tool-py 里分散的 7 个网络封包工具汇总为单一 GUI, 三个功能面板:

  Sniffer  嗅探面板  统一 4 个工具:
      MiniSniffer_py                 raw socket SIO_RCVALL 混杂抓包 / 实时列表 / .sfd 存取
      Smsniff_x64_py (SmartSniff)   TCP 流重组 / HTTP gzip-deflate 自动解压 / 方向显示
      WSockExpert_py               TCP 连接表枚举 / Winsock 函数分色 / Hex+Text 双视图
      MicrosoftNetworkMonitor_py    帧分层协议解码 / NPL 风格显示过滤器 / 协议分布统计
  HttpSpy  HTTP 请求面板  (HttpSpy_py):
      方法/头/体/版本 → 经 http.client 发送 → 查看完整原始请求/响应报文, 语法高亮,
      支持代理与重定向跟随
  Proxy    调试代理面板  (HTTPDebuggerProfessional_9.11_py + IEInspectorHTTPAnalyzer):
      本地 MITM 抓取代理 (默认 127.0.0.1:8080, CONNECT 隧道) + 会话结构化分析
      (头/查询/表单/Cookie 表) + 聚合统计 + 多维过滤 + 重发(Resubmit) + 导出 txt/json

纯逻辑模块 (无 Qt 依赖, 可单独导入测试):
  capture.py  抓包内核: IP 解析 / TCP 流重组 / HTTP 解压 / 帧分层解码 / 过滤器 /
              .sfd 存取 / 连接表枚举 / 方向判定
  proxy.py    HTTP 内核: 报文解析 / 会话结构化分析 / 聚合统计 / 上游转发 / 重发

依赖: 纯标准库 + PySide6 (pip install PySide6)。抓包需管理员权限 (SIO_RCVALL)。

用法:
  python -m wizpacket             # GUI
  python -m wizpacket --selftest  # 无界面自检 (纯逻辑 + GUI 离屏构建)
"""

from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
from collections import defaultdict
from typing import List, Optional
from urllib.parse import urljoin, urlsplit

try:
    import http.client
except ImportError:  # pragma: no cover
    raise

try:
    from wizpacket import capture, proxy
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from wizpacket import capture, proxy

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def _pipe(a, b):
    """双向中继 (CONNECT 隧道, 等价 HTTPDebugger/IEInspector 的 _pipe)。"""
    import select as _select
    socks = [a, b]
    try:
        while True:
            r, _, _ = _select.select(socks, [], [], 5)
            if not r:
                break
            for s in r:
                data = s.recv(8192)
                if not data:
                    return
                (b if s is a else a).sendall(data)
    except OSError:
        pass


# --------------------------------------------------------------------------- #
#  GUI (延迟 import PySide6, 使 --selftest 纯逻辑部分在缺 Qt 环境也能跑)
# --------------------------------------------------------------------------- #
def build_gui():
    from PySide6.QtWidgets import (
        QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QPushButton,
        QTableWidget, QTableWidgetItem, QLabel, QLineEdit, QComboBox, QCheckBox,
        QSpinBox, QPlainTextEdit, QSplitter, QTabWidget, QTreeWidget,
        QTreeWidgetItem, QAbstractItemView, QHeaderView, QFormLayout,
        QFileDialog, QMessageBox,
    )
    from PySide6.QtCore import Qt, Signal, QObject
    from PySide6.QtGui import QColor, QSyntaxHighlighter, QTextCharFormat, QFont

    S_COLS = ["No", "Time", "Dir", "Func", "Source", "Dest", "Proto", "Description", "Data"]
    P_COLS = ["No", "Time", "Method", "Host", "Port", "Path", "Status", "Type", "Size", "ms"]
    METHODS = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "TRACE"]

    # ---------------- 抓包引擎 (统一 MiniSniffer/SmartSniff/WSockExpert/NetMon) ----------------
    class CaptureEngine(QObject):
        """raw socket SIO_RCVALL 抓包 + TCP 流重组, 后台线程运行。"""
        packet = Signal(dict)    # 单个 IP 包 (UDP/ICMP 直接成行)
        stream = Signal(dict)   # 重组后的 TCP 流
        status = Signal(str)
        finished = Signal()

        def __init__(self, bind_ip: str):
            super().__init__()
            self.bind_ip = bind_ip
            self._stop = threading.Event()
            self._sock = None
            self.reasm = capture.TcpReassembler()

        def start(self):
            self._stop.clear()
            threading.Thread(target=self._run, daemon=True).start()

        def stop(self):
            self._stop.set()
            if self._sock:
                try:
                    self._sock.close()
                except OSError:
                    pass

        def _run(self):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                self._sock = s
                s.bind((self.bind_ip, 0))
                try:
                    ok = capture.rcvall_enable(s)
                except OSError as e:
                    self.status.emit("WSAIoctl unavailable (仅 Windows): %s" % e)
                    s.close()
                    self.finished.emit()
                    return
                if not ok:
                    self.status.emit("WSAIoctl failed (需管理员权限)")
                    s.close()
                    self.finished.emit()
                    return
                self.status.emit("Sniffer Running... (%s, raw socket)" % self.bind_ip)
                while not self._stop.is_set():
                    try:
                        data, _ = s.recvfrom(65535)
                    except OSError:
                        break
                    p = capture.parse_ip_packet(data)
                    if not p:
                        continue
                    p["ts"] = time.time()
                    self.packet.emit(p)
                    if p["proto"] == "TCP" and p["payload"]:
                        k = capture.TcpReassembler.key(p)
                        out = self.reasm.push(k, p["seq"], p["payload"])
                        if out:
                            self.stream.emit({"key": k, "data": out, "ts": p["ts"],
                                              "src": p["src"], "sport": p["sport"],
                                              "dst": p["dst"], "dport": p["dport"]})
            except PermissionError:
                self.status.emit("Create Socket Error! (需管理员权限)")
            except OSError as e:
                self.status.emit("Bind Error! %s" % e)
            finally:
                # 停止时冲刷各流残留数据 (新逻辑, 原版丢弃)
                for k, d in self.reasm.flush_all().items():
                    self.stream.emit({"key": k, "data": d, "ts": time.time(),
                                      "src": k[0], "sport": k[1], "dst": k[2],
                                      "dport": k[3], "flush": True})
                self.finished.emit()

    # ---------------- HttpSpy 请求 worker ----------------
    class _HttpWorker(QObject):
        done = Signal(dict)

        def __init__(self, method, url, headers, body, timeout, proxy_addr, follow):
            super().__init__()
            self.method, self.url = method, url
            self.headers, self.body = headers, body
            self.timeout, self.proxy, self.follow = timeout, proxy_addr, follow

        def run(self):
            res = {"raw_req": b"", "raw_resp": b"", "error": "", "hops": 0}
            try:
                self._fetch(res)
            except Exception as e:
                res["error"] = str(e)
            self.done.emit(res)

        def _fetch(self, res):
            method, url, body = self.method, self.url, self.body
            while True:
                parts = urlsplit(url)
                scheme = parts.scheme or "http"
                host = parts.hostname or ""
                port = parts.port or (443 if scheme == "https" else 80)
                path = parts.path or "/"
                if parts.query:
                    path += "?" + parts.query
                res["raw_req"] = capture.build_raw_request(method, path, host,
                                                           self.headers, body)
                if self.proxy:
                    phost, _, pport = self.proxy.partition(":")
                    conn = http.client.HTTPConnection(phost, int(pport or 8080),
                                                       timeout=self.timeout)
                    full = "%s://%s%s" % (scheme, host, path)
                    conn.request(method, full, body=body, headers=self.headers)
                elif scheme == "https":
                    import ssl
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    conn = http.client.HTTPSConnection(host, port, timeout=self.timeout,
                                                       context=ctx)
                    conn.request(method, path, body=body, headers=self.headers)
                else:
                    conn = http.client.HTTPConnection(host, port, timeout=self.timeout)
                    conn.request(method, path, body=body, headers=self.headers)
                r = conn.getresponse()
                data = r.read()
                res["raw_resp"] = proxy.raw_response_bytes("HTTP/1.1", r.status, r.reason,
                                                           r.getheaders(), data)
                conn.close()
                loc = r.getheader("Location")
                if self.follow and loc and 300 <= r.status < 400 and res["hops"] < 5:
                    res["hops"] += 1
                    if r.status in (301, 302, 303):
                        method, body = "GET", None
                    url = urljoin(url, loc)
                    continue
                break

    # ---------------- 调试代理服务器 (统一 HTTPDebugger + IEInspector) ----------------
    class ProxyServer(QObject):
        session = Signal(object)
        status = Signal(str)

        def __init__(self, host: str, port: int):
            super().__init__()
            self.host, self.port = host, port
            self._stop = threading.Event()
            self._srv = None

        def start(self):
            self._stop.clear()
            threading.Thread(target=self._run, daemon=True).start()

        def stop(self):
            self._stop.set()
            if self._srv:
                try:
                    self._srv.close()
                except OSError:
                    pass

        def _run(self):
            try:
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self._srv = srv
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind((self.host, self.port))
                srv.listen(50)
                self.status.emit("Proxy listening on %s:%d" % (self.host, self.port))
                while not self._stop.is_set():
                    try:
                        srv.settimeout(0.5)
                        conn, _ = srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    threading.Thread(target=self._handle, args=(conn,),
                                     daemon=True).start()
            except OSError as e:
                self.status.emit("Proxy error: %s" % e)

        def _handle(self, conn):
            try:
                conn.settimeout(10)
                buf = b""
                while b"\r\n\r\n" not in buf:
                    d = conn.recv(4096)
                    if not d:
                        break
                    buf += d
                head, _, rest = buf.partition(b"\r\n\r\n")
                req = proxy.parse_head(head)
                if not req:
                    conn.close()
                    return
                method, target, version, headers = req
                if method.upper() == "CONNECT":
                    host, _, port = target.partition(":")
                    port = int(port or 443)
                    try:
                        up = socket.create_connection((host, port), timeout=10)
                    except OSError:
                        conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                        conn.close()
                        return
                    conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    s = proxy.Session("CONNECT", host, port, "", 200, "tunnel", 0,
                                      time.time(), 0.0, head, b"(HTTPS tunnel)")
                    self.session.emit(s)
                    _pipe(conn, up)
                    conn.close()
                    return
                clen = int(proxy.hget(headers, "content-length") or 0)
                body = rest
                while len(body) < clen:
                    d = conn.recv(4096)
                    if not d:
                        break
                    body += d
                body = body[:clen] if clen else b""
                raw_req = head + b"\r\n\r\n" + body
                pth = target
                if target.startswith(("http://", "https://")):
                    sp = urlsplit(target)
                    host = sp.hostname or ""
                    port = sp.port or (443 if target.startswith("https://") else 80)
                    pth = sp.path or "/"
                    if sp.query:
                        pth += "?" + sp.query
                else:
                    host = proxy.hget(headers, "host") or ""
                    port = 80
                t0 = time.time()
                status_code, rh, rbody, raw_resp = proxy.forward_request(
                    host, port, method, pth, headers, body)
                dur = time.time() - t0
                s = proxy.Session(method, host, port, pth, status_code,
                                  proxy.ctype_short(rh), len(rbody), t0, dur,
                                  raw_req, raw_resp)
                self.session.emit(s)
                conn.sendall(raw_resp if raw_resp else b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    # ---------------- HTTP 报文高亮 (等价 ICSharpCode 语法高亮) ----------------
    class HttpHighlighter(QSyntaxHighlighter):
        def __init__(self, doc):
            super().__init__(doc)
            self.rules = []

            def add(pat, color, bold=False):
                f = QTextCharFormat()
                f.setForeground(QColor(color))
                if bold:
                    f.setFontWeight(QFont.Bold)
                self.rules.append((pat, f))

            add(r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE|CONNECT)\b", "#1565c0", True)
            add(r"^HTTP/\d\.\d \d{3}.*$", "#2e7d32", True)
            add(r"^[A-Za-z][A-Za-z0-9-]*(?=:)", "#6a1b9a")
            add(r"\b\d{3}\b", "#ef6c00")

        def highlightBlock(self, text):
            import re as _re
            for pat, fmt in self.rules:
                for m in _re.finditer(pat, text):
                    self.setFormat(m.start(), m.end() - m.start(), fmt)

    # ---------------- 面板 1: 嗅探 (Sniffer) ----------------
    class SnifferTab(QWidget):
        sig_status = Signal(str)

        def __init__(self):
            super().__init__()
            self.records: List[dict] = []
            self.engine: Optional[CaptureEngine] = None
            self.count = 0
            self.recv = 0
            self.local_ips = set(capture.local_ipv4_addresses())
            self._cap_warned = False
            self._build_ui()

        def _build_ui(self):
            lay = QVBoxLayout(self)

            bar = QHBoxLayout()
            self.btn_start = QPushButton("Start Capture")
            self.btn_start.clicked.connect(self.start)
            self.btn_stop = QPushButton("Stop")
            self.btn_stop.clicked.connect(self.stop)
            self.btn_stop.setEnabled(False)
            self.btn_clear = QPushButton("Clear")
            self.btn_clear.clicked.connect(self.clear)
            self.btn_open = QPushButton("Open .sfd")
            self.btn_open.clicked.connect(self.open_sfd)
            self.btn_save = QPushButton("Save .sfd")
            self.btn_save.clicked.connect(self.save_sfd)
            self.btn_txt = QPushButton("Save Text")
            self.btn_txt.clicked.connect(self.save_txt)
            self.btn_conn = QPushButton("Refresh Connections")
            self.btn_conn.clicked.connect(self.refresh_connections)
            self.cmb_adapter = QComboBox()
            self.cmb_adapter.addItems(capture.local_ipv4_addresses() or ["127.0.0.1"])
            self.cmb_adapter.addItem("127.0.0.1")
            self.spin_cap = QSpinBox()
            self.spin_cap.setRange(0, 1000000)
            self.spin_cap.setValue(100000)
            for w in (self.btn_start, self.btn_stop, self.btn_clear, self.btn_open,
                      self.btn_save, self.btn_txt, self.btn_conn):
                bar.addWidget(w)
            bar.addWidget(QLabel("Adapter:"))
            bar.addWidget(self.cmb_adapter)
            bar.addWidget(QLabel("MaxPackets:"))
            bar.addWidget(self.spin_cap)
            lay.addLayout(bar)

            fb = QHBoxLayout()
            self.cmb_proto = QComboBox()
            self.cmb_proto.addItems(["All", "TCP", "UDP", "ICMP"])
            self.ed_npl = QLineEdit()
            self.ed_npl.setPlaceholderText("过滤器 (NPL): tcp / http / dns / ip.addr==1.2.3.4")
            self.ed_npl.setFixedWidth(320)
            self.chk_dc = QCheckBox("Decompress HTTP")
            self.chk_dc.setChecked(True)
            fb.addWidget(QLabel("Filter:"))
            fb.addWidget(self.cmb_proto)
            fb.addWidget(self.ed_npl)
            fb.addWidget(self.chk_dc)
            fb.addStretch()
            lay.addLayout(fb)

            self.table = QTableWidget(0, len(S_COLS))
            self.table.setHorizontalHeaderLabels(S_COLS)
            self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
            self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
            self.table.verticalHeader().setVisible(False)
            hh = self.table.horizontalHeader()
            hh.setSectionResizeMode(QHeaderView.ResizeToContents)
            hh.setSectionResizeMode(S_COLS.index("Data"), QHeaderView.Stretch)
            self.table.itemSelectionChanged.connect(self.on_select)

            self.tree = QTreeWidget()
            self.tree.setHeaderLabel("Frame Detail (协议分层)")

            bottom = QSplitter(Qt.Horizontal)
            left = QSplitter(Qt.Vertical)
            left.addWidget(self.tree)
            self.hexview = QPlainTextEdit()
            self.hexview.setReadOnly(True)
            self.hexview.setPlaceholderText("Hex + Text view (选中行显示)")
            left.addWidget(self.hexview)
            self.stat = QTreeWidget()
            self.stat.setHeaderLabels(["Protocol", "Count", "Bytes"])
            bottom.addWidget(left)
            bottom.addWidget(self.stat)
            bottom.setSizes([900, 300])

            split = QSplitter(Qt.Vertical)
            split.addWidget(self.table)
            split.addWidget(bottom)
            split.setSizes([380, 320])
            lay.addWidget(split)

            self.cmb_proto.currentTextChanged.connect(lambda _: self.apply_filter())
            self.ed_npl.textChanged.connect(lambda _: self.apply_filter())

        # ---- 引擎 ----
        def start(self):
            if self.engine:
                return
            self._cap_warned = False
            self.recv = 0
            self.engine = CaptureEngine(self.cmb_adapter.currentText())
            self.engine.packet.connect(self.on_packet)
            self.engine.stream.connect(self.on_stream)
            self.engine.status.connect(self.sig_status.emit)
            self.engine.finished.connect(self._finished)
            self.engine.start()
            self.btn_start.setEnabled(False)
            self.btn_stop.setEnabled(True)

        def stop(self):
            if self.engine:
                self.engine.stop()
                self.sig_status.emit("Stopped.")

        def _finished(self):
            self.engine = None
            self.btn_start.setEnabled(True)
            self.btn_stop.setEnabled(False)

        # ---- 数据行 ----
        def clear(self):
            self.records = []
            self.count = 0
            self.recv = 0
            self._cap_warned = False
            self.table.setRowCount(0)
            self.tree.clear()
            self.hexview.clear()
            self._recount()

        def on_packet(self, p: dict):
            if p["proto"] not in ("UDP", "ICMP"):
                return
            d = capture.direction(p["src"], p["dst"], self.local_ips)
            f = "send" if d == "->" else ("recv" if d == "<-" else "-")
            frame = capture.decode_frame(p["raw"])
            desc = frame[1] if frame else p["proto"]
            if not self._pass(p["proto"], desc):
                return
            self.recv += 1
            if self._cap_reached():
                return
            data = p["payload"]
            self._addrow(p["ts"], d, f, p["src"], p["sport"], p["dst"], p["dport"],
                         p["proto"], desc, data, raw=p["raw"],
                         layers=frame[2] if frame else None)

        def on_stream(self, s: dict):
            d = capture.direction(s["src"], s["dst"], self.local_ips)
            f = "send" if d == "->" else ("recv" if d == "<-" else "-")
            text, kind = capture.stream_text(s["data"], self.chk_dc.isChecked())
            desc = ("HTTP" if kind else "TCP") + " stream (%d bytes)" % len(s["data"])
            if not self._pass("TCP", desc):
                return
            if self._cap_reached():
                return
            self._addrow(s["ts"], d, f, s["src"], s["sport"], s["dst"], s["dport"],
                         "TCP", desc, text, raw=None,
                         layers=capture.stream_layers(s["data"]))

        def _pass(self, proto: str, desc: str) -> bool:
            f = self.cmb_proto.currentText()
            if f != "All" and f != proto:
                return False
            return capture.match_filter(proto, desc, self.ed_npl.text())

        def _cap_reached(self) -> bool:
            cap = self.spin_cap.value()
            if cap and self.count >= cap:
                if not self._cap_warned:
                    self._cap_warned = True
                    self.sig_status.emit("MaxPackets reached (%d), 停止添加行" % cap)
                return True
            return False

        def _addrow(self, ts, d, f, srcip, sport, dstip, dport, proto, desc,
                   data, raw=None, layers=None):
            self.count += 1
            rec = {"ts": ts, "dir": d, "func": f, "srcip": srcip, "sport": sport,
                   "dstip": dstip, "dport": dport, "proto": proto, "desc": desc,
                   "data": data, "raw": raw, "layers": layers or []}
            self.records.append(rec)
            r = self.table.rowCount()
            self.table.insertRow(r)
            src = "%s:%d" % (srcip, sport) if sport else srcip
            dst = "%s:%d" % (dstip, dport) if dport else dstip
            if isinstance(data, (bytes, bytearray)):
                datatext = " ".join("%02X" % b for b in bytes(data)[:80]).upper()
            else:
                datatext = str(data)[:80]
            vals = [str(self.count), time.strftime("%H:%M:%S", time.localtime(ts)),
                    d, f, src, dst, proto, desc, datatext]
            for c, v in enumerate(vals):
                it = QTableWidgetItem(v)
                if c == 2:
                    it.setForeground(QColor(capture.DIR_COLOR.get(d, "#000000")))
                if c == 3 and f in capture.FUNC_COLOR:
                    it.setForeground(QColor(capture.FUNC_COLOR[f]))
                self.table.setItem(r, c, it)
            self.table.setRowHidden(r, not self._pass(proto, desc))
            self.table.scrollToBottom()
            self._recount()

        def _recount(self):
            c = defaultdict(int)
            b = defaultdict(int)
            for rec in self.records:
                c[rec["proto"]] += 1
                data = rec["data"]
                b[rec["proto"]] += (len(data) if isinstance(data, (bytes, bytearray))
                                    else len(str(data).encode("latin1", "replace")))
            self.stat.clear()
            for k in sorted(c, key=lambda x: -c[x]):
                self.stat.addTopLevelItem(QTreeWidgetItem([k, str(c[k]), str(b[k])]))
            self.sig_status.emit("Packets Count: Receive %d" % self.recv)

        def apply_filter(self):
            for i, rec in enumerate(self.records):
                self.table.setRowHidden(i,
                                        not self._pass(rec["proto"], rec["desc"]))

        def on_select(self):
            i = self.table.currentRow()
            if i < 0 or i >= len(self.records):
                return
            rec = self.records[i]
            data = rec["data"]
            if isinstance(data, (bytes, bytearray)):
                self.hexview.setPlainText(
                    capture.hex_dump(bytes(data)) if data else "(empty)")
            else:
                self.hexview.setPlainText(str(data))
            self.tree.clear()
            root = QTreeWidgetItem(["%s  %s" % (rec["proto"], rec["desc"])])
            for name, fields in rec["layers"]:
                node = QTreeWidgetItem(root, [name])
                for k, v in fields:
                    QTreeWidgetItem(node, ["%s: %s" % (k, v)])
            self.tree.addTopLevelItem(root)
            self.tree.expandAll()

        # ---- 连接表 / 文件 ----
        def refresh_connections(self):
            conns = capture.enum_tcp_connections()
            if not conns:
                self.sig_status.emit("无法枚举 TCP 连接 (需管理员权限, 或非 Windows)")
                return
            self.clear()
            for lip, lp, rip, rp, st, pid in conns:
                self._addrow(time.time(), "-", "conn", lip, lp, rip, rp,
                             "TCP", "state=%d pid=%d" % (st, pid), b"")
            self.sig_status.emit("TCP Connections: %d" % len(conns))

        def open_sfd(self):
            fn, _ = QFileDialog.getOpenFileName(
                self, "Open Sniffer Data", filter="SnifferDataFile(*.sfd);;All Files(*.*)")
            if not fn:
                return
            try:
                recs = capture.load_sfd(fn)
            except Exception as e:
                QMessageBox.critical(self, "ERROR", "Read file failure: %s" % e)
                return
            self.clear()
            for rec in recs:
                self._addrow(rec["ts"], "-", "-", rec["src"], rec["sport"],
                             rec["dst"], rec["dport"], rec["proto"],
                             "loaded .sfd", rec["content"])
            self.sig_status.emit("Loaded file [%s] (%d records)"
                                 % (os.path.basename(fn), len(recs)))

        def save_sfd(self):
            fn, _ = QFileDialog.getSaveFileName(
                self, "Save Sniffer Data", "undefined.sfd", "SnifferDataFile(*.sfd)")
            if not fn:
                return
            sfdrecs = []
            for rec in self.records:
                data = rec["data"]
                content = (data if isinstance(data, (bytes, bytearray))
                           else str(data).encode("latin1", "replace"))
                sfdrecs.append({"ts": rec["ts"], "datalen": len(content),
                                "src": rec["srcip"], "sport": rec["sport"],
                                "dst": rec["dstip"], "dport": rec["dport"],
                                "proto": rec["proto"], "content": content})
            try:
                capture.save_sfd(fn, sfdrecs)
            except Exception as e:
                QMessageBox.critical(self, "ERROR", "Save file failure! %s" % e)
                return
            self.sig_status.emit("Save file [%s] success! (%d records)"
                                 % (os.path.basename(fn), len(sfdrecs)))

        def save_txt(self):
            fn, _ = QFileDialog.getSaveFileName(self, "Save Text", filter="Text (*.txt)")
            if not fn:
                return
            with open(fn, "w", encoding="utf-8", errors="replace") as f:
                for rec in self.records:
                    data = rec["data"]
                    text = data if isinstance(data, str) else \
                        bytes(data).decode("latin1", "replace")
                    src = ("%s:%d" % (rec["srcip"], rec["sport"]) if rec["sport"]
                           else rec["srcip"])
                    dst = ("%s:%d" % (rec["dstip"], rec["dport"]) if rec["dport"]
                           else rec["dstip"])
                    f.write("[%s] %s %s -> %s %s\n%s\n\n" % (
                        time.strftime("%H:%M:%S", time.localtime(rec["ts"])),
                        rec["dir"], src, dst, rec["proto"], text))
            self.sig_status.emit("Text saved to %s" % os.path.basename(fn))

    # ---------------- 面板 2: HTTP 请求 (HttpSpy) ----------------
    class HttpSpyTab(QWidget):
        sig_status = Signal(str)

        def __init__(self):
            super().__init__()
            self._worker: Optional[_HttpWorker] = None
            self._build_ui()

        def _build_ui(self):
            lay = QVBoxLayout(self)
            top = QHBoxLayout()
            self.cmb_method = QComboBox()
            self.cmb_method.addItems(METHODS)
            self.ed_url = QLineEdit("http://example.com/")
            self.ed_url.setPlaceholderText("URL")
            self.btn_send = QPushButton("Send")
            self.btn_send.clicked.connect(self.send)
            self.spin_timeout = QSpinBox()
            self.spin_timeout.setRange(1, 120)
            self.spin_timeout.setValue(15)
            self.spin_timeout.setSuffix(" s")
            self.ed_proxy = QLineEdit()
            self.ed_proxy.setPlaceholderText("proxy host:port (可选)")
            self.ed_proxy.setFixedWidth(160)
            self.chk_follow = QCheckBox("跟随重定向")
            self.chk_follow.setChecked(True)
            top.addWidget(self.cmb_method)
            top.addWidget(self.ed_url, 1)
            top.addWidget(self.btn_send)
            top.addWidget(self.spin_timeout)
            top.addWidget(QLabel("Proxy"))
            top.addWidget(self.ed_proxy)
            top.addWidget(self.chk_follow)
            lay.addLayout(top)

            form = QFormLayout()
            self.ed_hdrs = QPlainTextEdit("User-Agent: wizpacket (PySide6)\nAccept: */*")
            self.ed_hdrs.setFixedHeight(60)
            self.ed_body = QPlainTextEdit()
            self.ed_body.setPlaceholderText("请求体 (POST/PUT)")
            self.ed_body.setFixedHeight(60)
            form.addRow("请求头:", self.ed_hdrs)
            form.addRow("请求体:", self.ed_body)
            lay.addLayout(form)

            split = QSplitter(Qt.Vertical)
            for lbl, view in (("Request", "req"), ("Response", "resp")):
                split.addWidget(QLabel(lbl))
                v = QPlainTextEdit()
                v.setReadOnly(True)
                v.setPlaceholderText("原始%s报文" % ("请求" if view == "req" else "响应"))
                split.addWidget(v)
                if view == "req":
                    self.ed_req = v
                else:
                    self.ed_resp = v
            split.setSizes([20, 280, 20, 320])
            lay.addWidget(split)
            self.hl = HttpHighlighter(self.ed_req.document())
            self.hl2 = HttpHighlighter(self.ed_resp.document())

        def send(self):
            if self._worker:
                self.sig_status.emit("请求进行中...")
                return
            headers: dict = {}
            for ln in self.ed_hdrs.toPlainText().splitlines():
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    headers[k.strip()] = v.strip()
            body = (self.ed_body.toPlainText().encode("utf-8")
                    if self.ed_body.toPlainText() else None)
            self.ed_req.clear()
            self.ed_resp.clear()
            self._worker = _HttpWorker(self.cmb_method.currentText(),
                                       self.ed_url.text().strip(), headers, body,
                                       self.spin_timeout.value(),
                                       self.ed_proxy.text().strip(),
                                       self.chk_follow.isChecked())
            self._worker.done.connect(self.on_done)
            threading.Thread(target=self._worker.run, daemon=True).start()
            self.btn_send.setEnabled(False)

        def on_done(self, res: dict):
            self._worker = None
            self.btn_send.setEnabled(True)
            self.ed_req.setPlainText(
                res["raw_req"].decode("latin1", "replace") if res["raw_req"] else "")
            if res["error"]:
                self.ed_resp.setPlainText("ERROR: " + res["error"])
                self.sig_status.emit("Error: " + res["error"])
            else:
                self.ed_resp.setPlainText(res["raw_resp"].decode("latin1", "replace"))
                st, _, _ = proxy.parse_raw_response(res["raw_resp"])
                extra = " (%d hops)" % res["hops"] if res["hops"] else ""
                self.sig_status.emit((st or "Done") + extra)

    # ---------------- 面板 3: 调试代理 (HTTPDebugger + IEInspector) ----------------
    class ProxyTab(QWidget):
        sig_status = Signal(str)

        def __init__(self):
            super().__init__()
            self.proxy_srv: Optional[ProxyServer] = None
            self.sessions: List[proxy.Session] = []
            self.count = 0
            self._build_ui()

        def _build_ui(self):
            lay = QVBoxLayout(self)
            bar = QHBoxLayout()
            self.btn_start = QPushButton("Start Proxy")
            self.btn_start.clicked.connect(self.start)
            self.btn_stop = QPushButton("Stop")
            self.btn_stop.clicked.connect(self.stop)
            self.btn_stop.setEnabled(False)
            self.btn_clear = QPushButton("Clear")
            self.btn_clear.clicked.connect(self.clear)
            self.btn_resub = QPushButton("Resubmit")
            self.btn_resub.clicked.connect(self.resubmit)
            self.btn_ext = QPushButton("Export TXT")
            self.btn_ext.clicked.connect(self.export_txt)
            self.btn_extj = QPushButton("Export JSON")
            self.btn_extj.clicked.connect(self.export_json)
            self.ed_host = QLineEdit("127.0.0.1")
            self.ed_host.setFixedWidth(100)
            self.spin_port = QSpinBox()
            self.spin_port.setRange(1, 65535)
            self.spin_port.setValue(8080)
            bar.addWidget(QLabel("Proxy"))
            bar.addWidget(self.ed_host)
            bar.addWidget(self.spin_port)
            for w in (self.btn_start, self.btn_stop, self.btn_clear, self.btn_resub,
                      self.btn_ext, self.btn_extj):
                bar.addWidget(w)
            bar.addStretch()
            lay.addLayout(bar)

            fb = QHBoxLayout()
            self.f_method = QComboBox()
            self.f_method.addItems(["All", "GET", "POST", "PUT", "DELETE",
                                    "HEAD", "CONNECT"])
            self.f_status = QLineEdit()
            self.f_status.setPlaceholderText("状态码 e.g. 200")
            self.f_status.setFixedWidth(90)
            self.f_domain = QLineEdit()
            self.f_domain.setPlaceholderText("域名")
            self.f_domain.setFixedWidth(110)
            self.f_ctype = QLineEdit()
            self.f_ctype.setPlaceholderText("Content-Type")
            self.f_ctype.setFixedWidth(120)
            self.f_text = QLineEdit()
            self.f_text.setPlaceholderText("关键字")
            fb.addWidget(QLabel("过滤:"))
            for w in (self.f_method, self.f_status, self.f_domain, self.f_ctype, self.f_text):
                fb.addWidget(w)
            fb.addStretch()
            lay.addLayout(fb)

            self.table = QTableWidget(0, len(P_COLS))
            self.table.setHorizontalHeaderLabels(P_COLS)
            self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
            self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
            self.table.verticalHeader().setVisible(False)
            hh = self.table.horizontalHeader()
            hh.setSectionResizeMode(QHeaderView.ResizeToContents)
            hh.setSectionResizeMode(P_COLS.index("Path"), QHeaderView.Stretch)
            self.table.itemSelectionChanged.connect(self.on_select)

            views = QTabWidget()
            self.ed_rawreq = QPlainTextEdit()
            self.ed_rawreq.setReadOnly(True)
            self.ed_rawresp = QPlainTextEdit()
            self.ed_rawresp.setReadOnly(True)
            self.ed_cookies = QPlainTextEdit()
            self.ed_cookies.setReadOnly(True)
            views.addTab(self.ed_rawreq, "原始请求")
            views.addTab(self.ed_rawresp, "原始响应")
            views.addTab(self.ed_cookies, "Cookies")
            self.tb_headers = self._kv_table(["Name", "Value"])
            views.addTab(self.tb_headers, "请求/响应头")
            self.tb_query = self._kv_table(["Key", "Value"])
            views.addTab(self.tb_query, "查询参数")
            self.tb_form = self._kv_table(["Key", "Value"])
            views.addTab(self.tb_form, "表单参数")
            views.addTab(self._make_raw_combined(), "Raw 双栏")

            self.stat = QTreeWidget()
            self.stat.setHeaderLabels(["统计", "数量", "字节"])
            self.stat.setFixedWidth(360)

            bottom = QSplitter(Qt.Horizontal)
            bottom.addWidget(views)
            bottom.addWidget(self.stat)
            bottom.setSizes([880, 360])

            split = QSplitter(Qt.Vertical)
            split.addWidget(self.table)
            split.addWidget(bottom)
            split.setSizes([340, 360])
            lay.addWidget(split)

            self.f_method.currentTextChanged.connect(lambda _: self.apply_filter())
            for w in (self.f_status, self.f_domain, self.f_ctype, self.f_text):
                w.textChanged.connect(lambda _: self.apply_filter())

        def _kv_table(self, cols):
            t = QTableWidget(0, len(cols))
            t.setHorizontalHeaderLabels(cols)
            t.setEditTriggers(QAbstractItemView.NoEditTriggers)
            t.verticalHeader().setVisible(False)
            t.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
            return t

        def _make_raw_combined(self):
            return QLabel("原始报文见左侧 “原始请求/响应” 标签页")

        # ---- 代理 ----
        def start(self):
            if self.proxy_srv:
                return
            self.proxy_srv = ProxyServer(self.ed_host.text().strip(),
                                         self.spin_port.value())
            self.proxy_srv.session.connect(self.on_session)
            self.proxy_srv.status.connect(self.sig_status.emit)
            self.proxy_srv.start()
            self.btn_start.setEnabled(False)
            self.btn_stop.setEnabled(True)
            self.sig_status.emit("把浏览器/应用代理设为 %s:%d 即可捕获"
                                 % (self.ed_host.text().strip(), self.spin_port.value()))

        def stop(self):
            if self.proxy_srv:
                self.proxy_srv.stop()
            self.proxy_srv = None
            self.btn_start.setEnabled(True)
            self.btn_stop.setEnabled(False)

        def clear(self):
            self.sessions = []
            self.count = 0
            self.table.setRowCount(0)
            self._recount_stats()

        def on_session(self, s: proxy.Session):
            self.count += 1
            s.no = self.count
            self.sessions.append(s)
            r = self.table.rowCount()
            self.table.insertRow(r)
            vals = [str(s.no), time.strftime("%H:%M:%S", time.localtime(s.tse)),
                    s.method, s.host, str(s.port), s.path[:120], str(s.status),
                    s.ctype, str(s.size), "%.1f" % (s.dur * 1000)]
            for c, v in enumerate(vals):
                it = QTableWidgetItem(v)
                if c == 6 and s.status >= 400:
                    it.setForeground(QColor("#c62828"))
                self.table.setItem(r, c, it)
            self.table.scrollToBottom()
            self._recount_stats()
            self.apply_filter()

        def _recount_stats(self):
            by, (tn, tb) = proxy.session_stats(self.sessions)
            self.stat.clear()
            self.stat.addTopLevelItem(QTreeWidgetItem(["总计", str(tn), str(tb)]))
            for key, title in (("status", "按状态码"), ("ctype", "按 Content-Type"),
                               ("method", "按方法"), ("host", "按域名")):
                node = QTreeWidgetItem([title, "", ""])
                for k, (n, b) in sorted(by[key].items(), key=lambda x: -x[1][0]):
                    QTreeWidgetItem(node, [k, str(n), str(b)])
                self.stat.addTopLevelItem(node)
            self.stat.expandAll()

        def apply_filter(self):
            m = self.f_method.currentText()
            st = self.f_status.text().strip()
            dom = self.f_domain.text().strip().lower()
            ct = self.f_ctype.text().strip().lower()
            qt = self.f_text.text().strip().lower()
            shown = 0
            for i, s in enumerate(self.sessions):
                ok = proxy.match_session_filters(s, m, st, dom, ct, qt)
                self.table.setRowHidden(i, not ok)
                if ok:
                    shown += 1
            self.sig_status.emit("%d Requests, %d Filtered" % (len(self.sessions), shown))

        def on_select(self):
            r = self.table.currentRow()
            if r < 0 or r >= len(self.sessions):
                return
            s = self.sessions[r]
            self.ed_rawreq.setPlainText(s.raw_req.decode("latin1", "replace"))
            self.ed_rawresp.setPlainText(s.raw_resp.decode("latin1", "replace"))
            self.ed_cookies.setPlainText(
                "\n".join("%s = %s" % (k, v) for k, v in s.cookies) if s.cookies
                else "(无 Cookie)")
            self._fill(self.tb_headers,
                       [("REQ", "%s: %s" % (k, v)) for k, v in s.req_headers] +
                       [("RESP", "%s: %s" % (k, v)) for k, v in s.resp_headers])
            self._fill(self.tb_query, s.query)
            self._fill(self.tb_form, s.form)

        def _fill(self, table, pairs):
            table.setRowCount(0)
            for k, v in pairs:
                r = table.rowCount()
                table.insertRow(r)
                table.setItem(r, 0, QTableWidgetItem(str(k)))
                table.setItem(r, 1, QTableWidgetItem(str(v)))

        def resubmit(self):
            r = self.table.currentRow()
            if r < 0 or r >= len(self.sessions):
                self.sig_status.emit("请先选择一个会话")
                return
            s = self.sessions[r]
            if s.method == "CONNECT":
                self.sig_status.emit("CONNECT 隧道无法重发")
                return
            threading.Thread(target=self._do_resubmit, args=(s,), daemon=True).start()

        def _do_resubmit(self, s: proxy.Session):
            st, _, rb, _ = proxy.resubmit_session(s)
            self.sig_status.emit("Resubmitted %s %s:%d%s -> %d (%d bytes)"
                                 % (s.method, s.host, s.port, s.path, st, len(rb)))

        def export_txt(self):
            fn, _ = QFileDialog.getSaveFileName(self, "Export Session",
                                                filter="Text (*.txt)")
            if not fn:
                return
            with open(fn, "w", encoding="utf-8", errors="replace") as f:
                for s in self.sessions:
                    f.write("==== #%d %s %s:%d%s [%d] %s ====\n"
                            % (s.no, s.method, s.host, s.port, s.path, s.status, s.ctype))
                    f.write(s.raw_req.decode("latin1", "replace"))
                    f.write("\n----\n")
                    f.write(s.raw_resp.decode("latin1", "replace"))
                    f.write("\n\n")
            self.sig_status.emit("Exported %d sessions -> %s"
                                 % (len(self.sessions), os.path.basename(fn)))

        def export_json(self):
            fn, _ = QFileDialog.getSaveFileName(self, "Export JSON",
                                                filter="JSON (*.json)")
            if not fn:
                return
            with open(fn, "w", encoding="utf-8") as f:
                json.dump([s.export_dict() for s in self.sessions], f,
                          ensure_ascii=False, indent=2)
            self.sig_status.emit("Exported %d sessions -> %s"
                                 % (len(self.sessions), os.path.basename(fn)))

    # ---------------- 主窗口 ----------------
    class WizPacketWindow(QMainWindow):
        def __init__(self):
            super().__init__()
            self.setWindowTitle("wizpacket — 统一网络封包工具")
            self.resize(1240, 800)
            central = QWidget()
            self.setCentralWidget(central)
            lay = QVBoxLayout(central)
            self.sniffer = SnifferTab()
            self.httpspy = HttpSpyTab()
            self.prox = ProxyTab()
            tabs = QTabWidget()
            tabs.addTab(self.sniffer, "Sniffer 嗅探")
            tabs.addTab(self.httpspy, "HTTP 请求")
            tabs.addTab(self.prox, "调试代理")
            lay.addWidget(tabs)
            for t in (self.sniffer, self.httpspy, self.prox):
                t.sig_status.connect(self.statusBar().showMessage)
            self.statusBar().showMessage(
                "Ready. 嗅探需管理员权限; 代理面板启动后把浏览器代理设为 127.0.0.1:8080")

        def closeEvent(self, e):
            self.sniffer.stop()
            self.prox.stop()
            super().closeEvent(e)

    return WizPacketWindow


# --------------------------------------------------------------------------- #
#  自检 (纯逻辑 + 离屏 GUI)
# --------------------------------------------------------------------------- #
def selftest() -> int:
    rc = 0
    rc |= capture.selftest()
    rc |= proxy.selftest()
    try:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication
        W = build_gui()
        app = QApplication.instance() or QApplication(sys.argv)
        win = W()
        assert win.sniffer.records == [] and win.prox.sessions == []
        # 模拟一条嗅探行 + 统计
        win.sniffer._addrow(time.time(), "->", "send", "192.168.0.1", 54321,
                            "93.184.216.34", 80, "TCP", "HTTP stream (12 bytes)",
                            b"GET / HTTP/1.0\r\n\r\n")
        assert win.sniffer.table.rowCount() == 1
        # 模拟一个代理会话 + 统计
        s = proxy.Session("GET", "h.com", 80, "/p?a=1", 200, "text/html", 5,
                          time.time(), 0.01,
                          b"GET /p?a=1 HTTP/1.1\r\nHost: h.com\r\n\r\n",
                          b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nhello")
        win.prox.on_session(s)
        assert win.prox.table.rowCount() == 1 and win.prox.stat.topLevelItemCount() >= 5
        print("[selftest] wizpacket GUI offscreen build OK")
    except ImportError:
        print("[selftest] PySide6 未安装, 跳过 GUI 离屏构建")
    print("[selftest] wizpacket OK")
    return rc


# --------------------------------------------------------------------------- #
def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--selftest" in argv:
        return selftest()
    W = build_gui()
    from PySide6.QtWidgets import QApplication
    app = QApplication(sys.argv)
    win = W()
    win.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
