"""Strict validation at the raw-command boundary."""
from hashlib import sha256
import json


class Rejected(ValueError):
    def __init__(self, code, **detail):
        super().__init__(code)
        self.result = {"status": code, **detail}


def require(condition, code, **detail):
    if not condition:
        raise Rejected(code, **detail)


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      separators=(",", ":"))


def digest(value):
    return sha256(value).hexdigest()


def signature(value):
    return digest(canonical(value).encode("ascii"))


def text(value, field):
    require(isinstance(value, str) and 0 < len(value) <= 128 and value == value.strip()
            and not any(ord(char) < 32 for char in value), "invalid_text", field=field)
    return value


def integer(value, field, low=0, high=2**53 - 1):
    require(type(value) is int and low <= value <= high, "invalid_integer", field=field)
    return value


def one_of(value, field, choices):
    require(value in choices, "invalid_choice", field=field)
    return value


def fields(value, required, optional=()):
    require(isinstance(value, dict), "invalid_object")
    missing = sorted(set(required) - value.keys())
    unknown = sorted(value.keys() - set(required) - set(optional))
    require(not missing and not unknown, "invalid_fields", missing=missing, unknown=unknown)
    return value


def no_constant(value):
    raise ValueError(f"Non-finite JSON number: {value}")


def unique_keys(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"Duplicate JSON member: {key}")
        result[key] = value
    return result


def parse_json(raw):
    return json.loads(raw, parse_constant=no_constant, object_pairs_hook=unique_keys)
