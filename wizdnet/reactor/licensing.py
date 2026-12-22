"""
License management for the .NET Reactor port (SDK LicenseGen/License model).

A license file is a small binary container:

    magic  b"NRLC"     4 bytes
    format u32         1
    length u32         payload length
    payload            zlib-compressed, HMAC-SHA256 authenticated JSON

The HMAC key is derived from the project_id so a license is tied to the
protected project.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import platform
import socket
import struct
import uuid
import zlib
from dataclasses import asdict, dataclass, field
from datetime import date, datetime
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional

MAGIC = b"NRLC"
FORMAT_VERSION = 1


class EvaluationType(str, Enum):
    Trial_Days = "days"
    Runtime_Minutes = "minutes"


@dataclass
class License:
    licensed: bool = True
    hardware_id: str = ""
    hardware_lock_enabled: bool = False
    evaluation_lock_enabled: bool = False
    evaluation_type: str = EvaluationType.Trial_Days.value
    evaluation_time: int = 0
    evaluation_time_current: int = 0
    expiration_date_lock_enable: bool = False
    expiration_date: str = ""
    number_of_uses_lock_enable: bool = False
    number_of_uses: int = 0
    number_of_uses_current: int = 0
    number_of_instances_lock_enable: bool = False
    number_of_instances: int = 0
    key_value: Dict[str, str] = field(default_factory=dict)
    issued_at: str = ""
    project_id: str = ""

    def is_expired(self, today: Optional[date] = None) -> bool:
        if not self.expiration_date_lock_enable or not self.expiration_date:
            return False
        today = today or date.today()
        try:
            exp = datetime.strptime(self.expiration_date, "%Y-%m-%d").date()
        except ValueError:
            return True
        return today > exp

    def evaluation_remaining(self) -> int:
        if not self.evaluation_lock_enabled:
            return 0
        return max(0, self.evaluation_time - self.evaluation_time_current)

    def uses_remaining(self) -> int:
        if not self.number_of_uses_lock_enable:
            return 0
        return max(0, self.number_of_uses - self.number_of_uses_current)


class LicenseGenerator:
    """Create license files (SDK LicenseGen "LicenseGenerator")."""

    def __init__(self, project_filename: str = ""):
        self.project_filename = project_filename
        self.project_id = self._derive_project_id(project_filename)
        self._additional_info: Dict[str, str] = {}
        self.hardware_lock_enabled = False
        self.hardware_id = ""
        self.evaluation_lock_enabled = False
        self.evaluation_type = EvaluationType.Trial_Days
        self.evaluation_time = 0
        self.expiration_date_lock_enable = False
        self.expiration_date = ""
        self.number_of_uses_lock_enable = False
        self.number_of_uses = 0
        self.number_of_instances_lock_enable = False
        self.number_of_instances = 0

    @property
    def additional_info(self) -> Dict[str, str]:
        return self._additional_info

    @staticmethod
    def _derive_project_id(project_filename) -> str:
        if not project_filename:
            return ""
        try:
            data = Path(project_filename).read_bytes()
        except OSError:
            data = str(project_filename).encode()
        return hashlib.sha256(data).hexdigest()[:32]

    def build_license(self) -> License:
        return License(
            licensed=True,
            hardware_id=self.hardware_id,
            hardware_lock_enabled=self.hardware_lock_enabled,
            evaluation_lock_enabled=self.evaluation_lock_enabled,
            evaluation_type=(self.evaluation_type.value
                             if isinstance(self.evaluation_type, EvaluationType)
                             else str(self.evaluation_type)),
            evaluation_time=self.evaluation_time,
            expiration_date_lock_enable=self.expiration_date_lock_enable,
            expiration_date=self.expiration_date,
            number_of_uses_lock_enable=self.number_of_uses_lock_enable,
            number_of_uses=self.number_of_uses,
            number_of_instances_lock_enable=self.number_of_instances_lock_enable,
            number_of_instances=self.number_of_instances,
            key_value=dict(self.additional_info),
            issued_at=datetime.utcnow().isoformat() + "Z",
            project_id=self.project_id,
        )

    def _signing_key(self) -> bytes:
        return hashlib.sha256(("NETReactor:" + self.project_id).encode()).digest()

    def serialize(self, lic: License) -> bytes:
        payload = json.dumps(asdict(lic), separators=(",", ":")).encode()
        comp = zlib.compress(payload, 9)
        mac = hmac.new(self._signing_key(), comp, hashlib.sha256).digest()
        return MAGIC + struct.pack("<I", FORMAT_VERSION) + struct.pack("<I", len(comp)) + comp + mac

    def create_license_file(self, output_path: str) -> str:
        blob = self.serialize(self.build_license())
        Path(output_path).write_bytes(blob)
        return output_path


class LicenseError(Exception):
    pass


class LicenseStatus:
    """Load & check a license (SDK License.Status)."""

    def __init__(self, lic: License, signing_key: bytes):
        self._lic = lic
        self._key = signing_key

    @classmethod
    def from_file(cls, path: str, project_filename: str = "") -> "LicenseStatus":
        return cls.from_bytes(Path(path).read_bytes(), project_filename)

    @classmethod
    def from_bytes(cls, blob: bytes, project_filename: str = "") -> "LicenseStatus":
        if not blob.startswith(MAGIC):
            raise LicenseError("bad license magic")
        if len(blob) < 12 + 32:
            raise LicenseError("license too short")
        version, length = struct.unpack_from("<II", blob, 4)
        if version != FORMAT_VERSION:
            raise LicenseError(f"unsupported license version {version}")
        comp = blob[12:12 + length]
        mac = blob[12 + length:12 + length + 32]
        lic = cls._decode(comp)
        project_id = lic.project_id or ""
        key = None
        if project_filename:
            pid = LicenseGenerator._derive_project_id(project_filename)
            key = hashlib.sha256(("NETReactor:" + pid).encode()).digest()
        if key is None:
            key = hashlib.sha256(("NETReactor:" + project_id).encode()).digest()
        expected = hmac.new(key, comp, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, mac):
            raise LicenseError("license signature verification failed")
        return cls(lic, key)

    @staticmethod
    def _decode(comp: bytes) -> License:
        try:
            data = json.loads(zlib.decompress(comp))
        except Exception as e:
            raise LicenseError(f"cannot decode license payload: {e}")
        flds = License.__dataclass_fields__
        return License(**{k: v for k, v in data.items() if k in flds})

    @property
    def Licensed(self) -> bool:
        return self._lic.licensed and not self._lic.is_expired()

    @property
    def HardwareID(self) -> str:
        return self._lic.hardware_id

    @property
    def Hardware_Lock_Enabled(self) -> bool:
        return self._lic.hardware_lock_enabled

    @property
    def Expiration_Date(self) -> str:
        return self._lic.expiration_date

    @property
    def Number_Of_Uses(self) -> int:
        return self._lic.number_of_uses

    def check_hardware(self, hardware_id: str) -> bool:
        if not self._lic.hardware_lock_enabled:
            return True
        return hardware_id == self._lic.hardware_id

    def summary(self) -> str:
        lic = self._lic
        lines = [
            f"Licensed            : {self.Licensed}",
            f"Hardware lock       : {lic.hardware_lock_enabled} ({lic.hardware_id})",
            f"Evaluation lock     : {lic.evaluation_lock_enabled} "
            f"{lic.evaluation_time_current}/{lic.evaluation_time} {lic.evaluation_type}",
            f"Expiration date     : {lic.expiration_date or '-'} "
            f"({'locked' if lic.expiration_date_lock_enable else 'open'})",
            f"Uses                : {lic.number_of_uses_current}/{lic.number_of_uses} "
            f"({'locked' if lic.number_of_uses_lock_enable else 'open'})",
            f"Issued at           : {lic.issued_at}",
        ]
        if lic.key_value:
            lines.append("Key/value           :")
            for k, v in lic.key_value.items():
                lines.append(f"    {k} = {v}")
        return "\n".join(lines)


def get_hardware_id(board=True, cpu=True, hdd=True, mac=True) -> str:
    """Deterministic hardware identifier (SDK GetHardwareID(board,cpu,hdd,mac))."""
    parts: List[str] = []
    if cpu:
        parts.append(platform.machine() or platform.processor())
        parts.append(str(platform.processor()))
    if board:
        parts.append(socket.gethostname())
        try:
            parts.append(str(uuid.getnode()))
        except Exception:
            pass
    if hdd:
        root = "C:\\" if os.name == "nt" else "/"
        try:
            parts.append(str(uuid.uuid5(uuid.NAMESPACE_DNS, root)))
        except Exception:
            pass
    if mac:
        parts.append(":".join([f"{(uuid.getnode() >> i) & 0xFF:02x}"
                               for i in range(0, 40, 8)][::-1]))
    raw = "|".join(p for p in parts if p)
    digest = hashlib.sha256(raw.encode()).hexdigest().upper()
    return "-".join(digest[i:i + 4] for i in range(0, 20, 4))


def check_confirmation_code(hardware_id: str, confirmation_code: str,
                            project_id: str = "") -> bool:
    key = hashlib.sha256(("NETReactor-confirm:" + project_id).encode()).digest()
    expected = hmac.new(key, hardware_id.encode(), hashlib.sha256).hexdigest()[:16].upper()
    return hmac.compare_digest(expected, confirmation_code.strip().upper())
