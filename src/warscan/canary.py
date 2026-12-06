"""canary-check: última barrera antes de entregar /out (spec v2 §7.5, AC-T1, AC-P2).

Recorre todos los archivos de /out buscando:
  1. cada valor del registro de secretos de la corrida y cada canario sembrado,
     en UTF-8 y UTF-16 (LE/BE), en el archivo plano, dentro de contenedores zip
     (xlsx, docx) y en los flujos comprimidos de PDF;
  2. patrones de secreto evidentes (llave privada PEM, clave AWS, JWT, IP privada);
  3. si está disponible, Gitleaks sobre /out (salida redactada, a /tmp).
Si encuentra algo, BORRA el archivo contaminado y deja estado `violacion` (→ código 5).
Nunca escribe el valor encontrado: solo archivo, tipo de detector y longitud.
"""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path

from .masking import SecretRegistry

_PATTERNS: dict[str, re.Pattern[bytes]] = {
    "pem-private-key": re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    "aws-access-key": re.compile(rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "jwt": re.compile(rb"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
    "ip-privada": re.compile(
        rb"(?<![\d.])(?:10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
        rb"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?![\d.])"
    ),
}
_PDF_STREAM = re.compile(rb"stream\r?\n(.*?)endstream", re.S)
MAX_MEMBER_BYTES = 256 * 1024 * 1024


@dataclass(frozen=True)
class Hit:
    file: str
    detector: str
    length: int | None = None

    def as_dict(self) -> dict:
        d = {"archivo": self.file, "detector": self.detector}
        if self.length is not None:
            d["longitud"] = self.length
        return d


def _blobs(path: Path):
    data = path.read_bytes()
    yield data
    if data[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(path) as zf:
                for info in zf.infolist():
                    if not info.is_dir() and info.file_size <= MAX_MEMBER_BYTES:
                        yield zf.read(info)
        except (zipfile.BadZipFile, OSError):
            pass
    if data[:5] == b"%PDF-":
        for m in _PDF_STREAM.finditer(data):
            yield from _pdf_stream(m.group(1))


def _pdf_stream(raw: bytes):
    """Decodifica un flujo PDF: Flate, ASCII85+Flate (ReportLab) o ASCII85 solo. Sin /Length: el
    flujo termina en `endstream` (con o sin salto de línea antes), como lo escriben ReportLab y otros."""
    body = raw.rstrip(b"\r\n")
    if body.endswith(b"~>"):
        try:
            body = base64.a85decode(body.strip()[:-2], adobe=False, ignorechars=b" \t\r\n")
        except ValueError:
            return
        yield body
    try:
        yield zlib.decompress(body)
    except zlib.error:
        try:
            yield zlib.decompressobj().decompress(body)   # flujo truncado o con basura al final
        except zlib.error:
            return


def _needles(values: set[str]) -> list[tuple[bytes, int]]:
    out = []
    for v in values:
        for enc in ("utf-8", "utf-16-le", "utf-16-be"):
            out.append((v.encode(enc), len(v)))
    return out


def load_canaries(work: Path) -> set[str]:
    vals: set[str] = set(SecretRegistry.load(work / "secrets" / "registry.json").values)
    extra = os.environ.get("WARSCAN_CANARIES_FILE")
    for f in filter(None, [work / "secrets" / "canaries.json", Path(extra) if extra else None]):
        if f.is_file():
            vals.update(json.loads(f.read_text(encoding="utf-8")))
    return vals


def scan_file(path: Path, rel: str, needles: list[tuple[bytes, int]]) -> list[Hit]:
    hits: list[Hit] = []
    for blob in _blobs(path):
        for needle, n in needles:
            if needle in blob:
                hits.append(Hit(rel, "valor-sensible-registrado", n))
        for name, rx in _PATTERNS.items():
            if rx.search(blob):
                hits.append(Hit(rel, name))
    return hits


def _gitleaks(out_dir: Path) -> list[Hit]:
    exe = shutil.which("gitleaks")
    if not exe or os.environ.get("WARSCAN_CANARY_GITLEAKS", "on") == "off":
        return []
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "gl.json"
        cmd = [exe, "dir", str(out_dir), "--no-banner", "--redact", "--log-level", "error",
               "--report-format", "json", "--report-path", str(report), "--exit-code", "0"]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0 or not report.is_file():
            return [Hit("<gitleaks>", "gitleaks-no-ejecuto")]
        found = json.loads(report.read_text() or "[]")
    hits = []
    for f in found:
        file = str(Path(f.get("File", "")).resolve().relative_to(out_dir.resolve()))
        hits.append(Hit(file, f"gitleaks:{f.get('RuleID', '?')}"))
    return hits


def check(out_dir: Path, work_dir: Path, delete: bool = True) -> list[Hit]:
    needles = _needles(load_canaries(work_dir))
    hits: list[Hit] = []
    for path in sorted(p for p in out_dir.rglob("*") if p.is_file() and not p.is_symlink()):
        hits.extend(scan_file(path, str(path.relative_to(out_dir)), needles))
    gl = _gitleaks(out_dir)
    if any(h.detector == "gitleaks-no-ejecuto" for h in gl):
        raise RuntimeError("gitleaks no pudo ejecutarse sobre /out; canary-check incompleto")
    hits.extend(gl)
    if delete:
        for rel in sorted({h.file for h in hits if not h.file.startswith("<")}):
            try:
                (out_dir / rel).unlink()
            except FileNotFoundError:
                pass
    return hits
