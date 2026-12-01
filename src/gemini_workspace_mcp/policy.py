"""Validation shared by trusted registration and untrusted tool calls."""
import math
import re
from datetime import datetime, timezone


class Fault(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def text(value, name: str, maximum: int = 4096, *, empty: bool = False) -> str:
    if not isinstance(value, str) or '\x00' in value or len(value) > maximum or (not value and not empty):
        raise Fault('invalid_input', f'{name} must be a string of 1..{maximum} characters')
    return value


def identifier(value, name: str = 'id') -> str:
    text(value, name, 128)
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]*', value):
        raise Fault('invalid_input', f'{name} contains unsupported characters')
    return value


def timestamp(value: str) -> datetime:
    text(value, 'timestamp', 64)
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError as exc:
        raise Fault('invalid_input', 'timestamp must be ISO 8601 with a timezone') from exc
    if parsed.tzinfo is None:
        raise Fault('invalid_input', 'timestamp must include a timezone')
    return parsed.astimezone(timezone.utc)


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def integer(value, name: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise Fault('invalid_input', f'{name} must be an integer in {minimum}..{maximum}')
    return value


def seconds(value) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 <= value <= 30:
        raise Fault('invalid_input', 'timeout_seconds must be in 0..30')
    return float(value)
