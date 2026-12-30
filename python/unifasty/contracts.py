"""Versioned data contracts. Only load schemas shipped by UniFasty."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, ValidationError, validators

KINDS = ("config", "operation", "probe", "release", "snapshot")
KEYWORDS = frozenset(
    "$schema title description type properties required additionalProperties "
    "items minItems maxItems minimum maximum minLength maxLength pattern enum".split()
)


def _object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("duplicate property")
        result[name] = value
    return result


def _reject_number(_):
    raise ValueError("only integer literals are permitted")


def decode(data: bytes) -> Any:
    if len(data) > 1 << 20:
        raise ValueError("oversize contract")
    try:
        root = json.loads(data.decode("utf-8"), object_pairs_hook=_object,
                          parse_float=_reject_number, parse_constant=_reject_number)
    except RecursionError as exc:
        raise ValueError("excessive nesting") from exc
    pending = [(root, 0)]
    while pending:
        item, depth = pending.pop()
        if isinstance(item, str):
            item.encode("utf-8")  # Reject unpaired surrogate escapes.
        elif isinstance(item, (dict, list)):
            if depth >= 32:
                raise ValueError("excessive nesting")
            if isinstance(item, dict):
                for key in item:
                    key.encode("utf-8")
                item = item.values()
            pending.extend((child, depth + 1) for child in item)
    return root


def _pattern(validator, pattern, instance, schema):
    if isinstance(instance, str) and not re.fullmatch(pattern, instance):
        yield ValidationError("string does not match the contract")


def _check_keywords(schema):
    if unknown := schema.keys() - KEYWORDS:
        raise ValueError(f"unsupported schema keywords: {sorted(unknown)}")
    for child in schema.get("properties", {}).values():
        _check_keywords(child)
    if "items" in schema:
        _check_keywords(schema["items"])


_Validator = validators.extend(
    Draft202012Validator,
    validators={"pattern": _pattern},
    type_checker=Draft202012Validator.TYPE_CHECKER.redefine(
        "integer", lambda _, value: type(value) is int
    ),
)


def load_validators(directory: Path):
    result = {}
    for kind in KINDS:
        schema = decode((directory / f"{kind}.schema.json").read_bytes())
        Draft202012Validator.check_schema(schema)
        _check_keywords(schema)
        result[kind] = _Validator(schema)
    return result
