"""
Reactor project file (.nrcfg) reader / writer.

Models the per-project option set the Reactor GUI saves, so the CLI can load a
configuration and produce a reproducible obfuscation.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Dict, Optional


@dataclass
class ProjectOptions:
    preserve_names: bool = False
    preserve_comments: bool = False
    preserve_resources: bool = False
    strip_debug_symbols: bool = True
    strip_local_vars: bool = True

    rename_methods: bool = True
    rename_classes: bool = True
    rename_fields: bool = True
    rename_local_vars: bool = True
    rename_parameters: bool = True
    rename_event_names: bool = False
    rename_property_names: bool = False

    encrypt_strings: bool = True
    protect_method_bodies: bool = False
    anti_tamper: bool = True
    anti_debug: bool = True
    anti_reverse: bool = True
    control_flow: bool = False
    dead_code: bool = False
    virtualize: bool = False
    msil_crypt: bool = False

    stack_trace_file: str = ""
    license_file: str = ""

    evaluation_lock: Optional[int] = None
    expiration_date: str = ""
    hardware_lock: bool = False
    max_instances: Optional[int] = None
    max_uses: Optional[int] = None
    feature: str = "all"
    sign_with: str = ""

    seed: int = 0

    def to_dict(self) -> Dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Dict) -> "ProjectOptions":
        valid = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in d.items() if k in valid})

    def save(self, path: str) -> str:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
        return path

    @classmethod
    def load(cls, path: str) -> "ProjectOptions":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    @property
    def project_id(self) -> str:
        return hashlib.sha256(
            json.dumps(self.to_dict(), sort_keys=True).encode()).hexdigest()[:32]
