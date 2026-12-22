"""
Stack-trace deobfuscator (Reactor SDK StackTraceDeobfuscator equivalent).

Given a raw stack-trace string and a name mapping (obfuscated -> original),
rewrite the method frames so obfuscated traces show meaningful names.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional

_TRACE_LINE = re.compile(r"(?m)^\s*at\s+(.+)$")


class StackTraceDeobfuscator:
    def __init__(self, mapping: Optional[Dict[str, str]] = None,
                 mapping_file: Optional[str] = None):
        self.mapping: Dict[str, str] = dict(mapping or {})
        if mapping_file:
            self._load(mapping_file)

    def _load(self, path: str) -> None:
        """Load a Reactor-style mapping file.

        Auto-detected formats:
          * ``<obf> <original>``  one pair per line
          * ``<obf>=<original>``  key=value
          * JSON object           ``{"__obf": "Original"}``
        """
        text = Path(path).read_text(encoding="utf-8", errors="replace").strip()
        if text.startswith("{"):
            import json
            data = json.loads(text)
            self.mapping.update({str(k): str(v) for k, v in data.items()})
            return
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line and "\t" not in line and re.match(r"^[^=]+=.*$", line):
                k, v = line.split("=", 1)
                self.mapping[k.strip()] = v.strip()
                continue
            parts = line.split(maxsplit=1)
            if len(parts) == 2:
                self.mapping[parts[0]] = parts[1]

    def deobfuscate(self, trace: str) -> str:
        out_lines: List[str] = []
        for line in trace.splitlines():
            m = _TRACE_LINE.match(line)
            if m:
                frame = m.group(1)
                replaced = self._substitute(frame)
                if replaced != frame:
                    line = line.replace(frame, replaced, 1)
            out_lines.append(line)
        return "\n".join(out_lines)

    def _substitute(self, frame: str) -> str:
        if frame in self.mapping:
            return self.mapping[frame]
        for obf in sorted(self.mapping, key=len, reverse=True):
            if obf in frame:
                frame = frame.replace(obf, self.mapping[obf])
        return frame


def build_mapping(pairs: Iterable[Iterable[str]]) -> Dict[str, str]:
    return {o: r for o, r in pairs}
