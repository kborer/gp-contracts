"""The byte encoding shared by all gp-bundle/v1 producers."""
import hashlib
import json
import math
from typing import Any


def canonical_dumps(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n"


def canonical_bytes(obj: Any) -> bytes:
    return canonical_dumps(obj).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("nonfinite JSON number")
    return number


def _invalid_constant(_: str) -> None:
    raise ValueError("nonfinite JSON number")


def loads_strict(data: bytes | str) -> Any:
    if isinstance(data, bytes):
        data = data.decode("utf-8")
    try:
        value = json.loads(data, object_pairs_hook=_object, parse_float=_float,
                           parse_constant=_invalid_constant)
        # JSON escapes can otherwise introduce invalid Unicode scalar values.
        canonical_bytes(value)
    except RecursionError as error:
        raise ValueError("JSON nesting exceeds the supported depth") from error
    return value
