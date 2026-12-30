"""Bounded local inputs and atomic report writes."""

import json
import math
import os
import stat
import tempfile
from pathlib import Path


class InputError(ValueError):
    """A safe diagnostic that never includes untrusted document values."""


def read_text(path: Path, limit: int) -> str:
    if not stat.S_ISREG(path.stat().st_mode):
        raise InputError("input must be a regular file")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise InputError("input exceeds the size limit")
    try:
        return raw.decode("utf-8")
    except UnicodeError as exc:
        raise InputError("input must be UTF-8") from exc


def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise InputError("JSON contains a duplicate key")
        result[key] = value
    return result


def finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise InputError("JSON contains a non-finite number")
    return number


def load_json(path: Path, limit: int) -> object:
    try:
        return json.loads(
            read_text(path, limit),
            object_pairs_hook=unique_object,
            parse_float=finite_float,
            parse_constant=finite_float,
        )
    except (ValueError, RecursionError) as exc:
        if isinstance(exc, InputError):
            raise
        raise InputError("input must be valid, bounded JSON") from exc


def fields(
    value: object, required: set[str], optional: set[str] | frozenset[str] = frozenset()
) -> dict[str, object]:
    if not isinstance(value, dict) or required - value.keys() or value.keys() - required - optional:
        raise InputError("object has missing or unexpected fields")
    return value


def items(value: object, limit: int) -> list:
    if not isinstance(value, list) or len(value) > limit:
        raise InputError("expected a bounded array")
    return value


def one_of(value: object, options: set[str] | frozenset[str]) -> str:
    if not isinstance(value, str) or value not in options:
        raise InputError("unsupported field value")
    return value


def write_report(path: Path, content: str, inputs: list[Path]) -> None:
    if path.resolve() in {source.resolve() for source in inputs}:
        raise InputError("output must be different from the inputs")
    pending = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", newline="", dir=path.parent, delete=False
        ) as stream:
            pending = Path(stream.name)
            stream.write(content)
        os.replace(pending, path)
    finally:
        if pending is not None:
            pending.unlink(missing_ok=True)
