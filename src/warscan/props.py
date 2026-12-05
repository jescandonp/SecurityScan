"""Lectura de configuración Spring: .properties (formato java.util.Properties) y YAML aplanado.

Devuelve pares (clave, valor) como texto. No interpreta perfiles ni resuelve ${...}.
"""
from __future__ import annotations

from collections.abc import Iterator


def _unescape(s: str) -> str:
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            n = s[i + 1]
            if n == "u" and i + 5 < len(s):
                try:
                    out.append(chr(int(s[i + 2 : i + 6], 16)))
                    i += 6
                    continue
                except ValueError:
                    pass
            out.append({"t": "\t", "n": "\n", "r": "\r", "f": "\f"}.get(n, n))
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _logical_lines(text: str) -> Iterator[str]:
    buf = ""
    for raw in text.splitlines():
        line = raw.lstrip() if buf else raw
        if not buf and (not line.strip() or line.lstrip()[:1] in "#!"):
            continue
        # número impar de '\' al final → continúa en la siguiente línea
        trailing = len(line) - len(line.rstrip("\\"))
        if trailing % 2 == 1:
            buf += line[:-1]
            continue
        yield buf + line
        buf = ""
    if buf:
        yield buf


def parse_properties(text: str) -> list[tuple[str, str]]:
    pairs = []
    for line in _logical_lines(text):
        line = line.lstrip()
        i, n = 0, len(line)
        while i < n:
            c = line[i]
            if c == "\\":
                i += 2
                continue
            if c in "=: \t\f":
                break
            i += 1
        key = line[:i]
        rest = line[i:].lstrip(" \t\f")
        if rest[:1] in ("=", ":"):
            rest = rest[1:].lstrip(" \t\f")
        pairs.append((_unescape(key), _unescape(rest)))
    return pairs


def _flatten(prefix: str, node, out: list[tuple[str, str]]) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            _flatten(f"{prefix}.{k}" if prefix else str(k), v, out)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            _flatten(f"{prefix}[{i}]", v, out)
    else:
        out.append((prefix, "" if node is None else str(node)))


def parse_yaml(text: str) -> list[tuple[str, str]]:
    import yaml  # dependencia de warscan-core

    out: list[tuple[str, str]] = []
    for doc in yaml.safe_load_all(text):
        if doc is not None:
            _flatten("", doc, out)
    return out


def parse_config(name: str, text: str) -> list[tuple[str, str]]:
    lower = name.lower()
    if lower.endswith((".yml", ".yaml")):
        return parse_yaml(text)
    return parse_properties(text)
