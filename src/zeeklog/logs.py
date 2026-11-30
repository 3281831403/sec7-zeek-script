"""Zeek ASCII log decoding and script driven notice generation.

Sensor output arrives as tab separated logs with a ``#`` header block that
declares the separator, the set separator and the field/type columns.  A
policy script selects records, groups them by a key and fires a notice once
a threshold is reached inside a time window.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

DEFAULT_SET_SEPARATOR = ","
DEFAULT_EMPTY = "(empty)"
DEFAULT_UNSET = "-"
_HEX = frozenset("0123456789abcdefABCDEF")
_SCALARS = frozenset(
    {"string", "count", "int", "port", "bool", "time", "interval", "addr"}
)
_RULE_RE = re.compile(
    r'^when\s+(?P<cond>.+?)\s*->\s*notice\s+"(?P<name>[^"]+)"(?P<tail>.*)$'
)
_TERM_RE = re.compile(
    r"^(?P<field>[A-Za-z_][A-Za-z0-9_.]*)\s*(?P<op>==|!=|<=|>=|<|>)\s*(?P<value>.+)$"
)
_NUMBER_RE = re.compile(r"^-?\d+(?:\.\d+)?$")


class LogError(ValueError):
    """Raised when a Zeek log block cannot be decoded."""


class ScriptError(ValueError):
    """Raised when a policy script cannot be parsed or validated."""


@dataclass(frozen=True)
class Schema:
    """Decoded ``#`` header of one log stream."""

    separator: str
    fields: tuple
    types: tuple
    path: str = ""
    set_separator: str = DEFAULT_SET_SEPARATOR
    empty: str = DEFAULT_EMPTY
    unset: str = DEFAULT_UNSET


@dataclass(frozen=True)
class ZeekLog:
    """A decoded log: its schema plus typed records."""

    schema: Schema
    records: tuple


@dataclass(frozen=True)
class Condition:
    field: str
    op: str
    value: object


@dataclass(frozen=True)
class Rule:
    name: str
    conditions: tuple
    window: float | None = None
    count: int | None = None
    per: str | None = None


@dataclass(frozen=True)
class Script:
    rules: tuple


@dataclass(frozen=True)
class Alert:
    rule: str
    key: str | None
    count: int
    ts: float


def _unescape(text):
    out = []
    index = 0
    while index < len(text):
        char = text[index]
        if char != "\\":
            out.append(char)
            index += 1
            continue
        if index + 1 < len(text) and text[index + 1] == "\\":
            out.append("\\")
            index += 2
            continue
        chunk = text[index + 2:index + 4]
        if text[index + 1:index + 2] == "x" and len(chunk) == 2 and all(
            item in _HEX for item in chunk
        ):
            out.append(chr(int(chunk, 16)))
            index += 4
            continue
        raise LogError("bad escape sequence")
    return "".join(out)


def _escape(text, schema):
    out = []
    for char in text:
        if char == "\\":
            out.append("\\\\")
        elif char == schema.separator or char == schema.set_separator:
            out.append("\\x%02x" % ord(char))
        elif ord(char) < 0x20 or ord(char) == 0x7F:
            out.append("\\x%02x" % ord(char))
        else:
            out.append(char)
    return "".join(out)


def _inner_type(type_name):
    if type_name.startswith("set[") and type_name.endswith("]"):
        return type_name[4:-1]
    return None


def parse_schema(text):
    """Decode the ``#`` header block into a :class:`Schema`."""
    if not isinstance(text, str):
        raise LogError("header must be text")
    directives = {}
    for line in text.splitlines():
        if not line:
            continue
        if not line.startswith("#"):
            raise LogError("header line must start with #")
        key, sep, value = line[1:].partition("\t")
        if not sep:
            key, sep, value = line[1:].partition(" ")
            if not sep or key != "separator":
                raise LogError("header directive must use a tab separator")
            value = value.strip()
        if key in directives:
            raise LogError("duplicate header field: %s" % key)
        directives[key] = value
    for needed in ("separator", "fields", "types"):
        if needed not in directives:
            raise LogError("missing header field: %s" % needed)
    separator = _unescape(directives["separator"])
    if len(separator) != 1:
        raise LogError("separator must decode to one character")
    fields = tuple(directives["fields"].split("\t"))
    types = tuple(directives["types"].split("\t"))
    if len(fields) != len(types):
        raise LogError("field and type counts differ")
    if len(set(fields)) != len(fields):
        raise LogError("duplicate field name")
    for type_name in types:
        inner = _inner_type(type_name)
        base = inner if inner is not None else type_name
        if base not in _SCALARS:
            raise LogError("unsupported type: %s" % type_name)
    schema = Schema(
        separator=separator,
        fields=fields,
        types=types,
        path=directives.get("path", ""),
        set_separator=DEFAULT_SET_SEPARATOR,
        empty=DEFAULT_EMPTY,
        unset=DEFAULT_UNSET,
    )
    if "set_separator" in directives:
        set_separator = _unescape(directives["set_separator"])
        if len(set_separator) != 1:
            raise LogError("set separator must decode to one character")
        schema = Schema(
            separator=schema.separator,
            fields=schema.fields,
            types=schema.types,
            path=schema.path,
            set_separator=set_separator,
            empty=schema.empty,
            unset=schema.unset,
        )
    if "empty_field" in directives:
        schema = Schema(
            separator=schema.separator,
            fields=schema.fields,
            types=schema.types,
            path=schema.path,
            set_separator=schema.set_separator,
            empty=_unescape(directives["empty_field"]),
            unset=schema.unset,
        )
    if "unset_field" in directives:
        schema = Schema(
            separator=schema.separator,
            fields=schema.fields,
            types=schema.types,
            path=schema.path,
            set_separator=schema.set_separator,
            empty=schema.empty,
            unset=_unescape(directives["unset_field"]),
        )
    return schema


def _decode_scalar(text, type_name, schema):
    if type_name == "string":
        return _unescape(text)
    if type_name in ("count", "int", "port"):
        if not re.fullmatch(r"-?\d+", text):
            raise LogError("bad integer field")
        return int(text)
    if type_name == "bool":
        if text == "T":
            return True
        if text == "F":
            return False
        raise LogError("bad bool field")
    if type_name in ("time", "interval"):
        try:
            return float(text)
        except ValueError:
            raise LogError("bad time field")
    if type_name == "addr":
        try:
            ipaddress.ip_address(text)
        except ValueError:
            raise LogError("bad address field")
        return text
    raise LogError("unsupported type: %s" % type_name)


def decode_value(raw, type_name, schema):
    """Decode one log cell of ``type_name`` into a Python value."""
    if not isinstance(raw, str):
        raise LogError("cell must be text")
    if not isinstance(schema, Schema):
        raise LogError("decode_value needs a schema")
    if raw == schema.unset:
        return None
    inner = _inner_type(type_name)
    if inner is not None:
        if raw == schema.empty:
            return ()
        items = raw.split(schema.set_separator)
        return tuple(_decode_scalar(item, inner, schema) for item in items)
    if raw == schema.empty:
        if type_name == "string":
            return ""
        raise LogError("empty cell is only valid for strings and sets")
    return _decode_scalar(raw, type_name, schema)


def _encode_scalar(value, type_name, schema):
    if type_name == "string":
        if not isinstance(value, str):
            raise LogError("string value must be text")
        return _escape(value, schema)
    if type_name in ("count", "int", "port"):
        return str(int(value))
    if type_name == "bool":
        return "T" if value else "F"
    if type_name in ("time", "interval"):
        return "%.6f" % float(value)
    if type_name == "addr":
        try:
            ipaddress.ip_address(value)
        except ValueError:
            raise LogError("bad address value")
        return value
    raise LogError("unsupported type: %s" % type_name)


def encode_value(value, type_name, schema):
    """Encode one Python value back into a log cell."""
    if not isinstance(schema, Schema):
        raise LogError("encode_value needs a schema")
    if value is None:
        return schema.unset
    inner = _inner_type(type_name)
    if inner is not None:
        if not value:
            return schema.empty
        return schema.set_separator.join(
            _encode_scalar(item, inner, schema) for item in sorted(value)
        )
    if type_name == "string":
        if value == "":
            return schema.empty
        return _encode_scalar(value, type_name, schema)
    return _encode_scalar(value, type_name, schema)


def parse_log(text):
    """Decode a whole log block: header first, then one record per data row."""
    if not isinstance(text, str):
        raise LogError("log must be text")
    lines = text.splitlines()
    index = 0
    while index < len(lines) and lines[index].startswith("#"):
        index += 1
    if index == 0:
        raise LogError("log has no header")
    schema = parse_schema("\n".join(lines[:index]))
    records = []
    for line in lines[index:]:
        if not line:
            continue
        if line.startswith("#"):
            raise LogError("header after data")
        cells = line.split(schema.separator)
        if len(cells) != len(schema.fields):
            raise LogError("wrong column count")
        record = {}
        for position, cell in enumerate(cells):
            record[schema.fields[position]] = decode_value(
                cell, schema.types[position], schema
            )
        records.append(record)
    return ZeekLog(schema=schema, records=tuple(records))


def _parse_literal(text):
    text = text.strip()
    if not text:
        raise ScriptError("empty literal")
    if text.startswith('"'):
        if len(text) < 2 or not text.endswith('"'):
            raise ScriptError("unterminated literal")
        return text[1:-1]
    if text in ("true", "false"):
        return text == "true"
    if _NUMBER_RE.match(text):
        return float(text) if "." in text else int(text)
    raise ScriptError("bad literal: %s" % text)


def parse_script(text):
    """Parse policy lines of the form ``when ... -> notice "name" [clauses]``."""
    if not isinstance(text, str):
        raise ScriptError("script must be text")
    rules = []
    names = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = _RULE_RE.match(line)
        if not match:
            raise ScriptError("malformed rule line")
        name = match.group("name")
        if name in names:
            raise ScriptError("duplicate notice name: %s" % name)
        names.add(name)
        terms = [term.strip() for term in match.group("cond").split(" and ")]
        conditions = []
        for term in terms:
            parsed = _TERM_RE.match(term)
            if not parsed:
                raise ScriptError("malformed condition term")
            conditions.append(
                Condition(
                    field=parsed.group("field"),
                    op=parsed.group("op"),
                    value=_parse_literal(parsed.group("value")),
                )
            )
        window = None
        count = None
        per = None
        tokens = match.group("tail").split()
        index = 0
        while index < len(tokens):
            token = tokens[index]
            if token == "within" and index + 1 < len(tokens):
                try:
                    window = float(tokens[index + 1])
                except ValueError:
                    raise ScriptError("bad within value: %s" % tokens[index + 1])
                index += 2
            elif token == "count" and index + 1 < len(tokens):
                try:
                    count = int(tokens[index + 1])
                except ValueError:
                    raise ScriptError("bad count value: %s" % tokens[index + 1])
                index += 2
            elif token == "per" and index + 1 < len(tokens):
                per = tokens[index + 1]
                index += 2
            else:
                raise ScriptError("unknown clause: %s" % token)
        if (window is None) != (count is None):
            raise ScriptError("within and count must appear together")
        if count is not None and count < 1:
            raise ScriptError("count must be positive")
        if window is not None and window < 0:
            raise ScriptError("window must not be negative")
        rules.append(
            Rule(
                name=name,
                conditions=tuple(conditions),
                window=window,
                count=count,
                per=per,
            )
        )
    if not rules:
        raise ScriptError("script has no rules")
    return Script(rules=tuple(rules))


def _compatible(type_name, value):
    if _inner_type(type_name) is not None:
        return False
    if type_name in ("count", "int", "port", "time", "interval"):
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if type_name == "bool":
        return isinstance(value, bool)
    return isinstance(value, str)


def validate_script(script, schema):
    """Reject rules that name unknown fields or compare incompatible literals."""
    if not isinstance(script, Script):
        raise ScriptError("validate_script needs a script")
    if not isinstance(schema, Schema):
        raise ScriptError("validate_script needs a schema")
    for rule in script.rules:
        if not rule.conditions:
            raise ScriptError("rule has no conditions")
        for condition in rule.conditions:
            if condition.field not in schema.fields:
                raise ScriptError("unknown field: %s" % condition.field)
            position = schema.fields.index(condition.field)
            if not _compatible(schema.types[position], condition.value):
                raise ScriptError("incompatible literal for: %s" % condition.field)
        if rule.per is not None and rule.per not in schema.fields:
            raise ScriptError("unknown key field: %s" % rule.per)


def _compare(value, op, literal):
    if op == "==":
        return value == literal
    if op == "!=":
        return value != literal
    if op == "<":
        return value < literal
    if op == "<=":
        return value <= literal
    if op == ">":
        return value > literal
    if op == ">=":
        return value >= literal
    raise ScriptError("unknown operator: %s" % op)


def _matches(rule, record):
    for condition in rule.conditions:
        value = record.get(condition.field)
        if value is None:
            return False
        if not _compare(value, condition.op, condition.value):
            return False
    return True


def _key(rule, record):
    if rule.per is None:
        return None
    value = record.get(rule.per)
    if value is None:
        return ""
    if isinstance(value, bool):
        return "T" if value else "F"
    if isinstance(value, tuple):
        return ",".join(str(item) for item in value)
    return str(value)


def run_script(log, script):
    """Apply ``script`` to ``log`` and return alerts in firing order."""
    if not isinstance(log, ZeekLog):
        raise ScriptError("run_script needs a decoded log")
    validate_script(script, log.schema)
    records = list(log.records)
    if "ts" in log.schema.fields:
        records.sort(
            key=lambda record: float(record["ts"])
            if record["ts"] is not None
            else float("-inf")
        )
    if any(rule.count is not None for rule in script.rules):
        if "ts" not in log.schema.fields:
            raise ScriptError("threshold rules need a ts field")
    alerts = []
    fired = set()
    for rule in script.rules:
        matched = [record for record in records if _matches(rule, record)]
        if rule.count is None:
            for record in matched:
                key = _key(rule, record)
                if rule.per is not None:
                    if (rule.name, key) in fired:
                        continue
                    fired.add((rule.name, key))
                alerts.append(
                    Alert(rule=rule.name, key=key, count=1, ts=float(record["ts"]))
                )
            continue
        queues = {}
        for record in matched:
            key = _key(rule, record)
            queue = queues.setdefault(key, [])
            queue.append(record)
            while queue and float(record["ts"]) - float(queue[0]["ts"]) > rule.window:
                queue.pop(0)
            if len(queue) >= rule.count:
                queue.clear()
                if rule.per is not None:
                    if (rule.name, key) in fired:
                        continue
                    fired.add((rule.name, key))
                alerts.append(
                    Alert(
                        rule=rule.name,
                        key=key,
                        count=rule.count,
                        ts=float(record["ts"]),
                    )
                )
    return alerts


def alert_report(alerts):
    """Render alerts ordered by time, then rule name, then key."""
    lines = []
    for alert in sorted(
        alerts, key=lambda item: (item.ts, item.rule, "" if item.key is None else item.key)
    ):
        lines.append(
            "%s %.6f %s count=%d"
            % (alert.rule, alert.ts, "-" if alert.key is None else alert.key, alert.count)
        )
    return "\n".join(lines)