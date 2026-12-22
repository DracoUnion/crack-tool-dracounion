#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizeditor — 统一 Python GUI 编辑器工具箱 (PySide6)
==================================================

把 crack-tool-py 里分散的「编辑器」工具汇总为单一 GUI, 一套共享文件缓冲区
(打开一次, 四个面板各自呈现/编辑), 按面板组织:

  Hex 面板      (HexWorkshop + WinHex 十六进制核心)
                 打开 / 跳转 / 搜索 / 编辑字节 / 填充 / 复制 Hex / 保存 /
                 文件信息 (大小 / 熵) + Data Inspector (u8..u64/i32/f32/f64/ascii)
  Template 面板 (010 Editor Binary Template 引擎)
                 载入 .bt 模板 -> 解析二进制为字段树
  Text 面板     (UltraEdit + EverEdit 文本/代码核心)
                 文本/Hex 双模式 / 语法高亮 / 查找替换 / 编码 / 统计 / .uep 偏好
  Resource 面板 (ResEdit + ResourceHacker + ResScope + ResHacker 资源核心)
                 PE 资源树 / 图标位图预览 / RC 反编译 / 导出 / 替换

依赖: 纯标准库 + PySide6。
用法:
  python -m wizeditor            # GUI
  python -m wizeditor --selftest # 无界面自检 (纯逻辑)
  python -m wizeditor file.bin   # GUI 并打开文件
"""

from __future__ import annotations

import os
import re
import struct
import sys
from typing import List, Optional

from wizeditor import hexcore, textcore, template, rc, pe as pefile
from wizeditor import __version__

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def _to_int(s: str) -> int:
    """把用户输入的偏移/地址解析为 int (支持 0x 前缀或纯十六进制/十进制)。"""
    s = s.strip()
    if s.lower().startswith("0x"):
        return int(s, 16)
    if s.isdigit():
        return int(s, 10)
    return int(s, 16)


def _build_codehl():
    """构造文本面板的语法高亮器类 (延迟 import PySide6, 纯逻辑模块无 Qt 依赖)。"""
    from PySide6.QtGui import QTextCharFormat, QSyntaxHighlighter, QColor, QFont

    class CodeHL(QSyntaxHighlighter):
        def __init__(self, doc):
            super().__init__(doc)
            self.rules = []
            for pat, color in textcore.highlight_rules():
                fmt = QTextCharFormat()
                fmt.setForeground(QColor(color))
                if pat.startswith(r"\b"):
                    fmt.setFontWeight(QFont.Bold)
                self.rules.append((pat, fmt))

        def highlightBlock(self, text):
            for pat, fmt in self.rules:
                for m in re.finditer(pat, text):
                    self.setFormat(m.start(), m.end() - m.start(), fmt)

    return CodeHL


# --------------------------------------------------------------------------- #
#  GUI 主窗口
# --------------------------------------------------------------------------- #
def build_gui():
    """构造并返回 GUI 主窗口类。

    所有 PySide6 符号在 build_gui 顶层 import, 类方法通过闭包引用,
    这样纯逻辑模块仍可脱离 Qt 独立测试。
    """
    from PySide6.QtWidgets import (
        QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
        QPushButton, QLabel, QFileDialog, QMessageBox, QPlainTextEdit,
        QLineEdit, QInputDialog, QSplitter, QTreeWidget, QTreeWidgetItem,
        QTableWidget, QTableWidgetItem, QTabWidget, QComboBox,
    )
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QPixmap, QImage, QFont

    CodeHL = _build_codehl()

    class WizeditorWindow(QMainWindow):
        def __init__(self, path=None):
            super().__init__()
            self.setWindowTitle("wizeditor %s — 统一编辑器工具箱" % __version__)
            self.resize(1080, 720)
            self.data: bytearray = bytearray()
            self.path: Optional[str] = None
            self.cfg = textcore.load_uep("wizeditor.uep")
            self.enc = self.cfg.get("encoding", "utf-8")
            self.text_mode = "text"
            self._tpl_text = ""
            self._res: list = []
            self._build_ui()
            self.statusBar().showMessage("wizeditor ready (纯逻辑 + PySide6)")
            if path:
                self.open(path)

        # ---------- UI 构造 ----------
        def _build_ui(self):
            c = QWidget()
            self.setCentralWidget(c)
            lay = QVBoxLayout(c)

            bar = QHBoxLayout()
            for t, s in [("打开", lambda: self.open(None)),
                         ("保存", self.save), ("另存", self.save_as)]:
                b = QPushButton(t)
                b.clicked.connect(s)
                bar.addWidget(b)
            bar.addStretch()
            self.file_lbl = QLabel("(no file)")
            bar.addWidget(self.file_lbl)
            lay.addLayout(bar)

            self.tabs = QTabWidget()
            lay.addWidget(self.tabs, 1)
            self.tabs.addTab(self._hex_tab(), "Hex 十六进制")
            self.tabs.addTab(self._template_tab(), "Template 模板")
            self.tabs.addTab(self._text_tab(), "Text 文本")
            self.tabs.addTab(self._resource_tab(), "Resources 资源")

        def _hex_tab(self):
            w = QWidget()
            lay = QVBoxLayout(w)
            row = QHBoxLayout()
            for t, s in [("编辑字节", self.edit_byte), ("填充", self.fill_range),
                         ("复制Hex", self.copy_hex)]:
                b = QPushButton(t)
                b.clicked.connect(s)
                row.addWidget(b)
            row.addStretch()
            lay.addLayout(row)

            nav = QHBoxLayout()
            nav.addWidget(QLabel("Goto:"))
            self.go = QLineEdit()
            self.go.setPlaceholderText("offset (hex, 0x.. 亦可)")
            self.go.returnPressed.connect(self.goto_off)
            self.btn_goto = QPushButton("Go")
            self.btn_goto.clicked.connect(self.goto_off)
            nav.addWidget(self.go)
            nav.addWidget(self.btn_goto)
            nav.addWidget(QLabel("Find:"))
            self.find = QLineEdit()
            self.find.setPlaceholderText("find hex (4D5A) or text")
            self.btn_find = QPushButton("Find")
            self.btn_find.clicked.connect(self.find_it)
            nav.addWidget(self.find)
            nav.addWidget(self.btn_find)
            lay.addLayout(nav)

            split = QSplitter(Qt.Horizontal)
            self.hex_view = QPlainTextEdit()
            self.hex_view.setFont(QFont("Consolas", 10))
            split.addWidget(self.hex_view)

            right = QVBoxLayout()
            right.addWidget(QLabel("Data Inspector"))
            self.insp = QTableWidget(0, 2)
            self.insp.setHorizontalHeaderLabels(["Type", "Value"])
            self.insp.setMaximumHeight(220)
            right.addWidget(self.insp)
            self.info_lbl = QLabel("size=0 entropy=0.00")
            right.addWidget(self.info_lbl)
            sp = QWidget()
            sp.setLayout(right)
            split.addWidget(sp)
            split.setSizes([720, 360])
            lay.addWidget(split)
            return w

        def _template_tab(self):
            w = QWidget()
            lay = QVBoxLayout(w)
            row = QHBoxLayout()
            self.btn_load_tpl = QPushButton("载入模板")
            self.btn_load_tpl.clicked.connect(self.load_tpl)
            self.btn_apply_tpl = QPushButton("应用模板")
            self.btn_apply_tpl.clicked.connect(self.apply_tpl)
            row.addWidget(self.btn_load_tpl)
            row.addWidget(self.btn_apply_tpl)
            row.addStretch()
            self.tpl_lbl = QLabel("(未载入模板)")
            row.addWidget(self.tpl_lbl)
            lay.addLayout(row)
            self.tree = QTreeWidget()
            self.tree.setHeaderLabels(["Field (type)", "Offset", "Value"])
            lay.addWidget(self.tree, 1)
            return w

        def _text_tab(self):
            w = QWidget()
            lay = QVBoxLayout(w)
            row = QHBoxLayout()
            for t, s in [("新建", self.new_file), ("切换Hex", self.toggle_text_mode),
                         ("查找", self.text_find), ("替换", self.text_replace)]:
                b = QPushButton(t)
                b.clicked.connect(s)
                row.addWidget(b)
            row.addStretch()
            row.addWidget(QLabel("编码:"))
            self.cmb_enc = QComboBox()
            self.cmb_enc.addItems(["utf-8", "gbk", "latin1"])
            self.cmb_enc.setCurrentText(self.enc)
            row.addWidget(self.cmb_enc)
            lay.addLayout(row)
            self.edit = QPlainTextEdit()
            self.edit.setFont(QFont("Consolas", 10))
            self.hl = CodeHL(self.edit.document())
            lay.addWidget(self.edit, 1)
            self.stat_lbl = QLabel("Ln 0  |  Text  |  UTF-8  |  0 bytes")
            lay.addWidget(self.stat_lbl)
            return w

        def _resource_tab(self):
            w = QWidget()
            lay = QVBoxLayout(w)
            row = QHBoxLayout()
            for t, s in [("重新解析资源", self.refresh_resources),
                         ("导出选中", self.export_sel), ("导出全部", self.export_all),
                         ("反编译RC", self.decompile_rc), ("替换资源", self.replace_sel)]:
                b = QPushButton(t)
                b.clicked.connect(s)
                row.addWidget(b)
            row.addStretch()
            lay.addLayout(row)
            sp = QSplitter(Qt.Horizontal)
            self.res_tree = QTreeWidget()
            self.res_tree.setHeaderLabels(["Resource Tree"])
            self.res_tree.itemSelectionChanged.connect(self.on_res_sel)
            sp.addWidget(self.res_tree)
            self.res_preview = QLabel("(preview)")
            self.res_preview.setAlignment(Qt.AlignCenter)
            self.res_preview.setMinimumHeight(220)
            self.res_text = QPlainTextEdit()
            self.res_text.setReadOnly(True)
            right = QSplitter(Qt.Vertical)
            right.addWidget(self.res_preview)
            right.addWidget(self.res_text)
            sp.addWidget(right)
            sp.setSizes([340, 700])
            lay.addWidget(sp)
            return w

        # ---------- 共享缓冲 ----------
        def open(self, path):
            if not path:
                fn, _ = QFileDialog.getOpenFileName(self, "Open", filter="All (*.*)")
                if not fn:
                    return
                path = fn
            try:
                self.data = bytearray(open(path, "rb").read())
            except OSError as e:
                QMessageBox.critical(self, "wizeditor", str(e))
                return
            self.path = path
            self.file_lbl.setText(os.path.basename(path))
            self.setWindowTitle("wizeditor — %s" % os.path.basename(path))
            self._render_hex(0)
            self._render_text()
            self._render_resources()
            self.statusBar().showMessage("Opened %s (%d bytes)" % (path, len(self.data)))

        def save(self):
            if not self.path:
                return self.save_as()
            self._write(self.path)

        def save_as(self):
            fn, _ = QFileDialog.getSaveFileName(self, "Save As")
            if fn:
                self.path = fn
                self._write(fn)

        def _write(self, path):
            if self.text_mode == "hex":
                self.data = bytearray(hexcore.replace_hex_text(self.edit.toPlainText()))
            try:
                with open(path, "wb") as f:
                    f.write(self.data)
                self.statusBar().showMessage("Saved %s" % path)
            except OSError as e:
                QMessageBox.critical(self, "wizeditor", str(e))

        # ---------- Hex 面板 ----------
        def _render_hex(self, start=0, length=0x4000):
            self.hex_view.setPlainText(
                "\n".join(hexcore.hexdump(self.data, start, min(length, len(self.data)))))
            self._inspect(start)
            self.info_lbl.setText("size=%d  entropy=%.2f" % (
                len(self.data), hexcore.entropy(self.data[:65536])))

        def _inspect(self, off):
            self.insp.setRowCount(0)
            for typ, v in template.inspect(self.data, off):
                r = self.insp.rowCount()
                self.insp.insertRow(r)
                self.insp.setItem(r, 0, QTableWidgetItem(typ))
                self.insp.setItem(r, 1, QTableWidgetItem(str(v)))

        def goto_off(self):
            t = self.go.text().strip()
            if not t:
                return
            try:
                off = _to_int(t)
            except ValueError:
                self.statusBar().showMessage("bad offset")
                return
            self._render_hex(off & ~0xF, 0x2000)
            self.statusBar().showMessage("Goto 0x%X" % off)

        def find_it(self):
            t = self.find.text().strip()
            if not t:
                return
            pat, kind = hexcore.parse_needle(t)
            hits = hexcore.find_bytes(self.data, pat)
            if hits:
                self._render_hex(hits[0] & ~0xF, 0x800)
                self.statusBar().showMessage("[%s] found %d hit(s), first @0x%X" % (
                    kind, len(hits), hits[0]))
            else:
                self.statusBar().showMessage("Not found")

        def edit_byte(self):
            off, ok = QInputDialog.getText(self, "Edit Byte", "Offset (hex):")
            if not ok:
                return
            try:
                o = _to_int(off)
            except ValueError:
                return
            val, ok = QInputDialog.getText(self, "Edit Byte", "New byte(s) hex (e.g. 90 CC):")
            if not ok:
                return
            try:
                bs = bytes.fromhex(val.replace(" ", ""))
            except ValueError:
                QMessageBox.critical(self, "wizeditor", "bad hex")
                return
            self.data[o:o + len(bs)] = bs
            self._render_hex(o & ~0xF, 0x1000)

        def fill_range(self):
            a, ok = QInputDialog.getText(self, "Fill", "Range start,end (hex):")
            if not ok:
                return
            parts = a.split(",")
            if len(parts) != 2:
                return
            try:
                s, e = _to_int(parts[0]), _to_int(parts[1])
            except ValueError:
                return
            v, ok = QInputDialog.getText(self, "Fill", "Byte value (hex):")
            if not ok:
                return
            try:
                bv = bytes.fromhex(v.strip())[0]
            except (ValueError, IndexError):
                return
            for i in range(s, min(e, len(self.data))):
                self.data[i] = bv
            self._render_hex(s & ~0xF, 0x1000)

        def copy_hex(self):
            QApplication.clipboard().setText("\n".join(
                hexcore.hexdump(self.data, 0, min(len(self.data), 0x2000))))
            self.statusBar().showMessage("Copied hex to clipboard")

        # ---------- Template 面板 ----------
        def load_tpl(self):
            fn, _ = QFileDialog.getOpenFileName(self, "Open Template", "Template (*.bt *.txt)")
            if fn:
                self._tpl_text = open(fn, encoding="utf-8", errors="ignore").read()
                self.tpl_lbl.setText("模板: %s" % os.path.basename(fn))

        def apply_tpl(self):
            if not self._tpl_text:
                QMessageBox.information(self, "wizeditor", "No template loaded.")
                return
            fields = template.parse_template(self._tpl_text)
            rows = template.apply_template(self.data, fields)
            self.tree.clear()
            for name, typ, off, val in rows:
                it = QTreeWidgetItem(self.tree, ["%s : %s" % (name, typ),
                                                  "0x%X" % off, val])
                it.setData(0, Qt.UserRole, off)
            self.tree.expandAll()
            self.statusBar().showMessage("Template applied: %d fields" % len(rows))

        # ---------- Text 面板 ----------
        def new_file(self):
            self.path = None
            self.data = bytearray()
            self.edit.setPlainText("")
            self.file_lbl.setText("(new, no file)")
            self._stat()

        def _render_text(self):
            if not self.data:
                self.edit.setPlainText("")
                self._stat()
                return
            if self.text_mode == "hex":
                self.edit.setPlainText(textcore.hex_view(self.data))
            else:
                txt, used = textcore.decode_bytes(self.data)
                self.enc = used
                self.edit.setPlainText(txt)
            self._stat()

        def toggle_text_mode(self):
            self.text_mode = "hex" if self.text_mode == "text" else "text"
            self._render_text()

        def _stat(self):
            t = self.edit.toPlainText()
            lines = t.count("\n") + 1
            mode = "Hex" if self.text_mode == "hex" else "Text"
            self.stat_lbl.setText("Ln %d  |  %s  |  %s  |  %d bytes" % (
                lines, mode, self.enc.upper(), len(self.data)))

        def text_find(self):
            t, ok = QInputDialog.getText(self, "Find", "Text:")
            if ok and t:
                if self.edit.find(t):
                    self.statusBar().showMessage("Found")
                else:
                    self.statusBar().showMessage("Not found: " + t)

        def text_replace(self):
            a, ok = QInputDialog.getText(self, "Replace", "Find:")
            if not ok or not a:
                return
            b, ok = QInputDialog.getText(self, "Replace", "With:")
            if not ok:
                return
            t = self.edit.toPlainText().replace(a, b)
            self.edit.setPlainText(t)
            self.data = bytearray(textcore.encode_text(t, self.enc))
            self.statusBar().showMessage("Replaced")

        # ---------- Resource 面板 ----------
        def _render_resources(self):
            self._res = []
            if self.data[:2] == b"MZ":
                p = pefile.PE(bytes(self.data))
                self._res = p.resources() if p.valid else []
            self._fill_res_tree()

        def refresh_resources(self):
            self._render_resources()
            self.statusBar().showMessage("Resources re-parsed (%d)" % len(self._res))

        def _fill_res_tree(self):
            self.res_tree.clear()
            groups = {}
            for tname, name, lang, blob in self._res:
                groups.setdefault(tname, []).append((name, lang, blob))
            for tname, items in groups.items():
                top = QTreeWidgetItem(self.res_tree, [tname])
                for name, lang, blob in items:
                    it = QTreeWidgetItem(top, ["%s  (%d bytes)" % (name, len(blob))])
                    it.setData(0, Qt.UserRole, (tname, name, lang))
                self.res_tree.addTopLevelItem(top)
            self.res_tree.expandAll()

        def _cur_res(self):
            it = self.res_tree.currentItem()
            if not it:
                return None
            return it.data(0, Qt.UserRole)

        def _res_blob(self, d):
            tname, name, lang = d
            return next((b for t, n, l, b in self._res
                         if t == tname and n == name and l == lang), b"")

        def on_res_sel(self):
            d = self._cur_res()
            if not d:
                return
            tname, name, lang = d
            blob = self._res_blob(d)
            self.res_text.setPlainText(rc.rc_decompile([(tname, name, lang, blob)]))
            if tname in ("ICON", "BITMAP", "CURSOR"):
                pm = QPixmap()
                if tname == "BITMAP":
                    img = QImage.fromData(blob)
                    if not img.isNull():
                        pm = QPixmap.fromImage(img)
                else:
                    pm.loadFromData(blob)
                if not pm.isNull():
                    self.res_preview.setPixmap(pm.scaled(200, 200, Qt.KeepAspectRatio))
                else:
                    self.res_preview.setText("(no preview)")
            elif tname == "GROUP_ICON":
                self.res_preview.setText("Icons: " + str(rc.extract_icon_group(blob)))
            else:
                self.res_preview.setText(tname)

        def export_sel(self):
            d = self._cur_res()
            if not d:
                return
            tname, name, lang = d
            fn, _ = QFileDialog.getSaveFileName(self, "Export", "%s_%s.bin" % (tname, name))
            if fn:
                with open(fn, "wb") as f:
                    f.write(self._res_blob(d))
                self.statusBar().showMessage("Exported " + fn)

        def export_all(self):
            d = QFileDialog.getExistingDirectory(self, "Export All To")
            if not d:
                return
            for tname, name, lang, blob in self._res:
                with open(os.path.join(d, "%s_%s_%s.bin" % (tname, name, lang)), "wb") as f:
                    f.write(blob)
            self.statusBar().showMessage("Exported %d resources" % len(self._res))

        def decompile_rc(self):
            self.res_text.setPlainText(rc.rc_decompile(self._res))

        def replace_sel(self):
            d = self._cur_res()
            if not d:
                return
            fn, _ = QFileDialog.getOpenFileName(self, "Replacement Data")
            if fn:
                data = open(fn, "rb").read()
                tname, name, lang = d
                for i, (t, n, l, b) in enumerate(self._res):
                    if t == tname and n == name and l == lang:
                        self._res[i] = (t, n, l, data)
                        break
                self.statusBar().showMessage("Replaced (in-memory) %s %s" % (tname, name))

    return WizeditorWindow


# --------------------------------------------------------------------------- #
#  自检 (无界面, 纯逻辑)
# --------------------------------------------------------------------------- #
def _sp(fmt, buf, off, val):
    struct.pack_into(fmt, buf, off, val)


def selftest() -> int:
    # hexcore
    d = bytearray(b"MZ\x90\x00\x03\x00\x00\x00" + bytes(range(64)))
    txt = hexcore.hexdump(d, 0, 32)
    assert txt[0].startswith("00000000") and "4D 5A" in txt[0], txt
    assert hexcore.find_bytes(d, b"MZ")[0] == 0
    assert hexcore.entropy(bytes([0] * 256)) < 1e-9
    assert hexcore.entropy(bytes(range(256))) > 7.9
    pat, kind = hexcore.parse_needle("4D5A")
    assert pat == b"MZ" and kind == "hex"
    pat, kind = hexcore.parse_needle("hello")
    assert pat == b"hello" and kind == "text"
    assert hexcore.replace_hex_text("4D 5A 90") == b"MZ\x90"

    # template
    tpl = ("typedef struct {\n char magic[4];\n uint version;\n ushort width;\n"
           " ushort height;\n float fps;\n} Header;\n")
    fields = template.parse_template(tpl)
    assert [f[1] for f in fields] == ["magic", "version", "width", "height", "fps"], fields
    data = b"RIFF" + struct.pack("<IHHf", 1, 640, 480, 29.97)
    rows = template.apply_template(data, fields)
    rd = dict((n, v) for n, t, o, v in rows)
    assert rd["version"].startswith("0x1") and "640" in rd["width"] and "29.97" in rd["fps"], rd
    ins = dict(template.inspect(data, 4))
    assert ins["u32"] == 1 and ins["u16"] == 1, ins

    # textcore
    tb = "hello 世界\r\nline2".encode("utf-8")
    t2, e2 = textcore.decode_bytes(tb)
    assert "世界" in t2 and e2.startswith("utf-8")
    assert textcore.encode_text(t2, "utf-8") == tb
    g = "中文".encode("gbk")
    t3, e3 = textcore.decode_bytes(g)
    assert t3 == "中文" and e3 == "gbk"
    assert "4D 5A 90" in textcore.hex_view(b"MZ\x90")

    # pe + rc (构造最小 PE + 资源目录, 复用原版 selftest 布局)
    db = bytearray(0x600)
    db[0:2] = b"MZ"
    _sp("I", db, 0x3C, 0x80)
    db[0x80:0x84] = b"PE\x00\x00"
    _sp("H", db, 0x84, 0x14C)
    _sp("H", db, 0x86, 1)
    _sp("H", db, 0x94, 0xE0)
    opt = 0x98
    _sp("H", db, opt, 0x10B)
    _sp("I", db, opt + 28, 0x400000)
    _sp("I", db, opt + 92, 16)
    secoff = opt + 0xE0
    _sp("8s", db, secoff, b".rsrc\x00\x00\x00")
    _sp("I", db, secoff + 8, 0x1000)
    _sp("I", db, secoff + 12, 0x1000)
    _sp("I", db, secoff + 16, 0x200)
    _sp("I", db, secoff + 20, 0x400)
    _sp("I", db, opt + 96 + 16, 0x1000)
    r = 0x400
    _sp("H", db, r + 14, 1)
    _sp("I", db, r + 16, 10)
    _sp("I", db, r + 20, 0x80000000 | 0x20)
    _sp("H", db, r + 0x20 + 14, 1)
    _sp("I", db, r + 0x20 + 16, 1)
    _sp("I", db, r + 0x20 + 20, 0x80000000 | 0x40)
    _sp("H", db, r + 0x40 + 14, 1)
    _sp("I", db, r + 0x40 + 16, 0x409)
    _sp("I", db, r + 0x40 + 20, 0x60)
    _sp("I", db, r + 0x60, 0x1100)
    _sp("I", db, r + 0x64, 4)
    db[r + 0x100:r + 0x104] = b"DATA"
    p = pefile.PE(bytes(db))
    assert p.valid, "PE parse failed"
    res = p.resources()
    assert any(t == "RCDATA" and b == b"DATA" for t, n, l, b in res), res
    assert rc.extract_icon_group(b"\x01\x00\x01\x00") == []
    assert "RCDATA" in rc.rc_decompile(res)

    print("[wizeditor selftest] hexcore/template/textcore/pe/rc 全部通过 "
          "(resources=%d)" % len(res))
    return 0


# --------------------------------------------------------------------------- #
#  入口
# --------------------------------------------------------------------------- #
def main(argv: Optional[List[str]] = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    argv = list(argv)
    if "--selftest" in argv:
        return selftest()
    files = [a for a in argv if not a.startswith("-")]
    W = build_gui()
    from PySide6.QtWidgets import QApplication
    app = QApplication(sys.argv)
    w = W(files[0] if files else None)
    w.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
