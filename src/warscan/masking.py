"""Enmascarador central (reglas de la v1.0 §5.4.1, sin cambios de fondo).

Toda salida que deja el volumen `work` pasa por aquí. Tres piezas:

* `is_sensitive_key(clave)`: decide si el nombre de una propiedad es sensible.
* `mask_value(valor)`: representación segura de un valor (nunca el valor ni el default).
* `sanitize_text(texto, registro)`: redacción de texto libre (logs, mensajes, reportes):
  llaves PEM, JWT, URL, IP, claves de AWS, asignaciones `clave=valor` sensibles y cualquier
  valor registrado en el `SecretRegistry`.

Decisiones que van más allá de la letra de la v1.0 están en docs/SUPUESTOS.md (S-01…S-05).
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

EMPTY = "<vacío>"

# Patrones sensibles (v1.0 §5.4.1). Coincidencia por subcadena sobre la clave en minúsculas,
# a propósito conservadora: "password", "passwd", "keystore" o "apiUrl" son sensibles.
_SENSITIVE = re.compile(
    r"pass(?!ed)|pwd|secret|token|key|credential|jwt|username|url|(?<!sec)uri|private|salt|auth|api",
    re.IGNORECASE,
)
# Sufijos que vuelven NO sensible una clave (último segmento del nombre).
_EXCLUDED_SUFFIXES = frozenset(
    {"enabled", "expiration", "expire", "timeout", "time", "header", "prefix", "length",
     "size", "alias"}
)
_SEGMENT_SPLIT = re.compile(r"[._\-\[\]/]+|(?<=[a-z0-9])(?=[A-Z])")


def _last_segment(key: str) -> str:
    parts = [p for p in _SEGMENT_SPLIT.split(key.strip()) if p]
    return parts[-1].lower() if parts else ""


def is_sensitive_key(key: str) -> bool:
    if not key or not _SENSITIVE.search(key):
        return False
    return _last_segment(key) not in _EXCLUDED_SUFFIXES


# ---------------------------------------------------------------- referencias ${...}

@dataclass(frozen=True)
class _Ref:
    var: str
    default: str | None  # None = sin valor por defecto


@dataclass(frozen=True)
class _Lit:
    text: str


def _parse(value: str) -> list[_Ref | _Lit]:
    """Divide un valor en literales y referencias ${VAR[:default]} (con llaves anidadas)."""
    out: list[_Ref | _Lit] = []
    i, n, buf = 0, len(value), []
    while i < n:
        if value.startswith("${", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if value.startswith("${", j):
                    depth += 1
                    j += 2
                    continue
                if value[j] == "}":
                    depth -= 1
                j += 1
            if depth:  # llave sin cerrar: todo lo demás es literal
                buf.append(value[i:])
                break
            if buf:
                out.append(_Lit("".join(buf)))
                buf = []
            inner = value[i + 2 : j - 1]
            var, sep, default = inner.partition(":")
            out.append(_Ref(var.strip(), default if sep else None))
            i = j
        else:
            buf.append(value[i])
            i += 1
    if buf:
        out.append(_Lit("".join(buf)))
    return out


def mask_value(value: str | None) -> str:
    """Representación segura de un valor sensible (regla de la v1.0 §5.4.1).

    vacío → <vacío>; ${VAR} → ref:${VAR}; ${VAR:def} → ref:${VAR} <default len=N>;
    mezcla → estructura con defaults como <…> y literales como <literal len=N>;
    literal → <literal len=N>.
    """
    if value is None or value.strip() == "":
        return EMPTY
    parts = _parse(value)
    if len(parts) == 1 and isinstance(parts[0], _Ref):
        ref = parts[0]
        if ref.default is None:
            return f"ref:${{{ref.var}}}"
        return f"ref:${{{ref.var}}} <default len={len(ref.default)}>"
    if all(isinstance(p, _Lit) for p in parts):
        return f"<literal len={len(value)}>"
    rendered = []
    for p in parts:
        if isinstance(p, _Ref):
            rendered.append(f"${{{p.var}}}" if p.default is None else f"${{{p.var}:<…>}}")
        else:
            rendered.append(f"<literal len={len(p.text)}>")
    return "".join(rendered)


_DB_URL = re.compile(r"^(jdbc:[a-z0-9]+(?::[a-z0-9]+)*:(?:@|//)?|[a-z][a-z0-9+.\-]*://)", re.I)


def mask_for_sheet(value: str | None) -> str:
    """Valor para la hoja Config_secretos: asteriscos + longitud, o solo el esquema si es URL.

    Las referencias se muestran con mask_value (no son secreto y documentan buena práctica).
    """
    if value is None or value.strip() == "":
        return EMPTY
    parts = _parse(value)
    if any(isinstance(p, _Ref) for p in parts):
        return mask_value(value)
    m = _DB_URL.match(value.strip())
    if m:
        return m.group(1) + "***"
    return f"{'*' * len(value)} (len {len(value)})"


def display_value(key: str, value: str | None) -> str:
    """Valor de una propiedad para reportes: completo solo si la clave no es sensible,
    y aun así pasado por sanitize_text (IP, URL, hosts)."""
    if is_sensitive_key(key):
        return mask_value(value)
    return sanitize_text(value or "")


# ---------------------------------------------------------------- registro de secretos

MIN_REGISTERED_LEN = 4  # valores más cortos producirían redacción masiva (ver S-03)


@dataclass
class SecretRegistry:
    """Valores sensibles vistos durante la corrida. Vive SOLO dentro de /work."""

    values: set[str] = field(default_factory=set)

    def add(self, value: str | None) -> None:
        if value is None:
            return
        v = value.strip()
        if len(v) >= MIN_REGISTERED_LEN:
            self.values.add(v)

    def add_property(self, key: str, value: str | None) -> None:
        """Registra literales y defaults de una propiedad sensible."""
        if not is_sensitive_key(key) or value is None:
            return
        for p in _parse(value):
            if isinstance(p, _Lit):
                self.add(p.text)
            elif p.default:
                self.add(p.default)

    def redact(self, text: str) -> str:
        for v in sorted(self.values, key=len, reverse=True):
            if v in text:
                text = text.replace(v, f"<redactado len={len(v)}>")
        return text

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(sorted(self.values), fh)
        tmp.replace(path)

    @classmethod
    def load(cls, path: Path) -> SecretRegistry:
        if not path.is_file():
            return cls()
        return cls(set(json.loads(path.read_text(encoding="utf-8"))))


# ---------------------------------------------------------------- texto libre

_PEM = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
    re.S,
)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")
_AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
# Sin «\\»: dentro de JSON una URL termina antes de la comilla escapada (\\"), así que el
# reemplazo no se come el escape y el JSON publicado sigue siendo válido.
# Forma Oracle con credenciales en línea: jdbc:oracle:thin:usuario/clave@host (Fase 10).
_JDBC_CRED = re.compile(r"(jdbc:[a-z0-9]+(?::[a-z0-9]+)*:)[^\s'\"<>;,\\/@:]+/[^\s'\"<>;,\\@]+@[^\s'\"<>;,\\]+", re.I)
_JDBC_AT = re.compile(r"(jdbc:[a-z0-9]+(?::[a-z0-9]+)*:@)[^\s'\"<>;,\\]+", re.I)
_URL = re.compile(r"\b([a-z][a-z0-9+.\-]*://)[^\s'\"<>\\]+", re.I)
_IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
_IPV6 = re.compile(
    r"(?<![0-9A-Fa-f:])(?=[0-9A-Fa-f:]*[A-Fa-f])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}"
    r"(?![0-9A-Fa-f:])|(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:?){1,7}"
    r"(?![0-9A-Fa-f:])"
)
# clave=valor / clave: valor / "clave": "valor" con clave sensible → se conserva la clave.
_ASSIGN = re.compile(
    r"""(?P<k>["']?[A-Za-z_][\w.\-\[\]]*["']?)(?P<sep>\s*[=:]\s*)(?P<v>"[^"\n]*"|'[^'\n]*'|[^\s,;}\]]+)"""
)


_JSON_SCALAR = re.compile(r"-?\d+(?:\.\d+)?|true|false|null")


def _assign_sub(m: re.Match) -> str:
    key = m.group("k").strip("\"'")
    if not is_sensitive_key(key):
        return m.group(0)
    raw = m.group("v")
    quoted = raw[:1] in "\"'" and raw[-1:] == raw[:1] and len(raw) >= 2
    inner = raw[1:-1] if quoted else raw
    if inner.startswith("<") and inner.endswith(">"):
        return m.group(0)  # ya enmascarado
    if not quoted and inner[:1] in "{[":
        return m.group(0)  # abre un objeto/lista (JSON o YAML en línea): no es un valor
    if inner.startswith(("ref:", "${")) or "***" in inner:
        return m.group(0)
    if not quoted and m.group("k")[:1] == '"' and _JSON_SCALAR.fullmatch(inner):
        return m.group(0)  # número/booleano/null de JSON (contadores de estado): no es un secreto
    masked = mask_value(inner)
    if quoted:
        masked = raw[0] + masked + raw[0]
    elif m.group("k")[:1] == '"':
        masked = f'"{masked}"'   # clave JSON con valor sin comillas: el resultado sigue siendo JSON
    return f"{m.group('k')}{m.group('sep')}{masked}"


def sanitize_text(text: str, registry: SecretRegistry | None = None) -> str:
    if not text:
        return text
    if registry is not None:
        text = registry.redact(text)
    text = _PEM.sub("<llave privada PEM redactada>", text)
    text = _JWT.sub(lambda m: f"<jwt len={len(m.group(0))}>", text)
    text = _AWS_KEY.sub("<clave AWS redactada>", text)
    text = _JDBC_CRED.sub(r"\1***", text)
    text = _JDBC_AT.sub(r"\1***", text)
    text = _URL.sub(r"\1***", text)
    text = _IPV4.sub("***", text)
    text = _IPV6.sub("***", text)
    text = _ASSIGN.sub(_assign_sub, text)
    return text
