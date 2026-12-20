"""二进制 / PE 比对 (对齐 crack-tool-py ZynamicsBinDiff/CmpPE 双文件比较).

纯标准库. 提供:
  - compare_files(a, b): 逐字节比对, 返回差异偏移列表与统计
  - pe_compare(a, b):    比对两个 PE 的头/节区/数据目录
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Tuple

from .pe import PEImage


@dataclass
class DiffResult:
    same: bool
    size_a: int
    size_b: int
    diff_count: int
    diffs: List[Tuple[int, int, int]]  # (offset, byte_a, byte_b)
    first_diff: Optional[int]


def compare_files(path_a: str, path_b: str, max_diffs: int = 1000) -> DiffResult:
    with open(path_a, "rb") as f:
        data_a = f.read()
    with open(path_b, "rb") as f:
        data_b = f.read()
    diffs: List[Tuple[int, int, int]] = []
    n = min(len(data_a), len(data_b))
    for i in range(n):
        if data_a[i] != data_b[i]:
            diffs.append((i, data_a[i], data_b[i]))
            if len(diffs) >= max_diffs:
                break
    same = (len(data_a) == len(data_b)) and (len(diffs) == 0)
    first = diffs[0][0] if diffs else None
    return DiffResult(
        same=same,
        size_a=len(data_a),
        size_b=len(data_b),
        diff_count=len(diffs) + max(0, abs(len(data_a) - len(data_b))),
        diffs=diffs,
        first_diff=first,
    )


def pe_compare(path_a: str, path_b: str) -> dict:
    pa = PEImage(path_a)
    pb = PEImage(path_b)
    out = {
        "a_valid": pa.valid, "b_valid": pb.valid,
        "a_bits": pa.bits, "b_bits": pb.bits,
        "a_machine": pa.machine_name, "b_machine": pb.machine_name,
        "a_entry": f"0x{pa.entry:X}" if pa.entry else None,
        "b_entry": f"0x{pb.entry:X}" if pb.entry else None,
        "a_base": f"0x{pa.base:X}", "b_base": f"0x{pb.base:X}",
        "a_num_sections": pa.num_sections, "b_num_sections": pb.num_sections,
        "a_time_date_stamp": f"0x{pa.time_date_stamp:X}",
        "b_time_date_stamp": f"0x{pb.time_date_stamp:X}",
        "a_subsystem": pa.subsystem_name, "b_subsystem": pb.subsystem_name,
        "a_dotnet": pa.is_dotnet(), "b_dotnet": pb.is_dotnet(),
    }
    # 节区名对比
    sa = [s.name for s in pa.sections]
    sb = [s.name for s in pb.sections]
    out["a_sections"] = sa
    out["b_sections"] = sb
    out["section_names_equal"] = sa == sb
    # 数据目录对比 (RVA,size)
    da = [(hex(r), s) for r, s in pa.data_dirs]
    db = [(hex(r), s) for r, s in pb.data_dirs]
    out["a_data_dirs"] = da
    out["b_data_dirs"] = db
    out["data_dirs_equal"] = da == db
    return out
