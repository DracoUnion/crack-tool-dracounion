"""PE 资源枚举 / 导出 / 替换 (对齐 crack-tool-py ResourceHacker/ResHacker/PEExplorer).

纯标准库. 基于 ``PEImage.parse_resources()``:
  - res-list:  列出资源目录树 (类型/名称/语言/大小/RVA)
  - res-export: 导出单个资源或整棵树到目录
  - res-replace: 用文件数据替换某资源 (仅替换 .rsrc 节内对应数据条目)
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import List, Optional

from .pe import PEImage, ResourceEntry


@dataclass
class ResourceRef:
    type_id: int
    type_name: str
    name_id: int
    name: str
    lang_id: int
    sublang_id: int
    offset_rva: int
    size: int
    codepage: int


def list_resources(path: str) -> List[ResourceEntry]:
    pe = PEImage(path)
    if not pe.valid:
        raise ValueError(pe.error or "invalid PE")
    return pe.parse_resources()


def _resource_type_dirty(pe: PEImage, type_id: int) -> Optional[int]:
    """返回给定类型的资源目录节区文件偏离 (仅用于 replace 的粗略定位)."""
    return None


def export_resource(path: str, out_dir: str, type_filter: Optional[int] = None,
                    name_filter: Optional[str] = None, lang_filter: Optional[int] = None,
                    export_all: bool = False) -> List[str]:
    """导出资源到 out_dir. 返回写出的文件路径列表."""
    pe = PEImage(path)
    if not pe.valid:
        raise ValueError(pe.error or "invalid PE")
    resources = pe.parse_resources()
    if not os.path.isdir(out_dir):
        os.makedirs(out_dir, exist_ok=True)
    written: List[str] = []
    for idx, res in enumerate(resources):
        if type_filter is not None and res.type_id != type_filter:
            continue
        if name_filter is not None and res.name != name_filter:
            continue
        if lang_filter is not None and res.lang_id != lang_filter:
            continue
        # 读取资源数据
        off = pe.rva_to_off(res.offset_rva)
        if off is None:
            continue
        buf = pe._buf
        end = off + res.size
        if end > len(buf):
            end = len(buf)
        data = buf[off:end]
        safe_type = res.type_name.replace("/", "_").replace("\\", "_")
        safe_name = res.name or f"id{res.name_id}"
        safe_name = safe_name.replace("/", "_").replace("\\", "_")
        fname = f"{idx:04d}_{safe_type}_{safe_name}_"
        fname += f"{res.lang_id:04X}.bin"
        fpath = os.path.join(out_dir, fname)
        with open(fpath, "wb") as f:
            f.write(data)
        written.append(fpath)
    return written


def replace_resource(path: str, out: str, type_id: int, name_id: int,
                     lang_id: int, data_path: str) -> str:
    """把 data_path 的内容写入匹配 (type_id,name_id,lang_id) 的资源数据位置.

    注: 仅做同长度或截断/扩展写入到原文件偏移, 不重新构建资源目录;
    若新数据长度不同, 仅覆盖等长前缀并截断/补零到原长度 (粗略等效).
    """
    pe = PEImage(path)
    if not pe.valid:
        raise ValueError(pe.error or "invalid PE")
    resources = pe.parse_resources()
    target: Optional[ResourceEntry] = None
    for res in resources:
        if res.type_id == type_id and res.name_id == name_id and res.lang_id == lang_id:
            target = res
            break
    if target is None:
        raise ValueError(f"resource not found: type={type_id} name={name_id} lang={lang_id}")
    with open(data_path, "rb") as f:
        new_data = f.read()
    buf = bytearray(pe.data or b"")
    off = pe.rva_to_off(target.offset_rva)
    if off is None:
        raise ValueError("resource data rva not mappable")
    n = min(len(new_data), target.size)
    buf[off:off + n] = new_data[:n]
    # 若新数据更短, 补零剩余; 若更长, 多余部分丢弃 (保持文件长度不变)
    if len(new_data) < target.size:
        buf[off + len(new_data):off + target.size] = b"\x00" * (target.size - len(new_data))
    with open(out, "wb") as f:
        f.write(buf)
    return f"replaced resource type={type_id} name={name_id} lang={lang_id} -> {out}"
