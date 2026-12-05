"""Filtro de saneamiento obligatorio para todos los logs (v1.0 §6.4).

Se instala en el logger raíz: todo mensaje (y toda traza de excepción) pasa por
masking.sanitize_text con el registro de secretos de la corrida antes de llegar a
cualquier handler, sea consola o archivo.
"""
from __future__ import annotations

import json
import logging
import sys
import time
from pathlib import Path

from . import paths
from .masking import SecretRegistry, sanitize_text


class SanitizingFilter(logging.Filter):
    def __init__(self, registry: SecretRegistry | None = None) -> None:
        super().__init__()
        self.registry = registry or SecretRegistry()

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        if record.exc_info:
            msg = msg + "\n" + logging.Formatter().formatException(record.exc_info)
            record.exc_info = None
            record.exc_text = None
        if record.stack_info:
            msg = msg + "\n" + record.stack_info
            record.stack_info = None
        record.msg = sanitize_text(msg, self.registry)
        record.args = None
        return True


class JsonLineFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return json.dumps(
            {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record.created)),
                "nivel": record.levelname,
                "etapa": getattr(record, "stage", None) or record.name,
                "msg": record.getMessage(),
            },
            ensure_ascii=False,
        )


def setup(stage: str, registry: SecretRegistry | None = None, to_file: bool = True,
          level: int = logging.INFO) -> logging.Logger:
    """Configura el logger raíz con el filtro de saneamiento en cada handler."""
    if registry is None:
        registry = SecretRegistry.load(paths.registry_file())
    root = logging.getLogger()
    for h in list(root.handlers):
        root.removeHandler(h)
    root.setLevel(level)
    flt = SanitizingFilter(registry)
    console = logging.StreamHandler(sys.stderr)
    console.setFormatter(logging.Formatter(f"%(asctime)s %(levelname)s [{stage}] %(message)s"))
    console.addFilter(flt)
    root.addHandler(console)
    if to_file:
        d = paths.logs_dir()
        try:
            d.mkdir(parents=True, exist_ok=True)
            fh = logging.FileHandler(Path(d) / f"{stage}.log", encoding="utf-8")
            fh.setFormatter(JsonLineFormatter())
            fh.addFilter(flt)
            root.addHandler(fh)
        except OSError:
            root.warning("no se pudo abrir el log de etapa en %s", d)
    return logging.getLogger(f"warscan.{stage}")
