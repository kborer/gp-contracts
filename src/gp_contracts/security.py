"""Export content and logical path checks."""
from enum import IntEnum
import re
from typing import Any


class ExitCode(IntEnum):
    OK = 0
    INVALID_INPUT = 2
    HELD_GATE = 3
    RUNTIME_IO_ERROR = 4


class UnsafeInput(ValueError):
    """The data cannot cross the contract boundary."""


_HOST = re.compile(r"(?:^|[^\w])/(?:home|Users|tmp|var/tmp)(?:/|\b)", re.I)
_D1 = re.compile(
    r"(?i)(?:\b(?:private|protected|restricted)[_ .:/-]+d1\b|\bd1[_ .:/-]*"
    r"(?:seed|private|restricted|coord(?:inate)?s?|atom[_-]?ids)(?:\b|_)"
    r"|\b(?:article[_-]n23h|localized[_-]n23[_-]seed)\b)"
)
_TRAVERSAL = re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)")


def scan_text(value: str) -> None:
    folded = value.lower()
    restricted = ("d1" in folded or "n23" in folded) and _D1.search(value)
    path = ("/" in value or "\\" in value or value == "..") and (_HOST.search(value) or _TRAVERSAL.search(value))
    if path or restricted:
        raise UnsafeInput("restricted identifier, host path or traversal in export")


def scan_export(value: Any) -> None:
    if isinstance(value, str):
        scan_text(value)
    elif isinstance(value, bytes):
        scan_text(value.decode("latin-1"))
    elif isinstance(value, dict):
        for key, member in value.items():
            scan_text(key)
            scan_export(member)
    elif isinstance(value, (list, tuple)):
        for member in value:
            scan_export(member)


def relative_path(value: str) -> str:
    if (type(value) is not str or "\\" in value or ":" in value
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
            or any(part in {"", ".", ".."} for part in value.split("/"))):
        raise UnsafeInput("expected a normalized relative POSIX path")
    scan_text(value)
    return value
