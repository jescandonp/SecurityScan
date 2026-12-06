"""Estado por etapa en /work/status/<etapa>.json (la etapa sale con 0; `gate` decide)."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from . import __version__, paths

# Resultados posibles de una etapa.
OK, OMITIDA, FALLO, PENDIENTE, VIOLACION = "ok", "omitida", "fallo", "pendiente", "violacion"

# Etapas obligatorias (un fallo → código 3) frente a opcionales (fallo → código 4).
OPTIONAL_STAGES = frozenset({"dependency-check", "frontend", "license", "iac"})


def write(stage: str, result: str, *, started: float, details: dict[str, Any] | None = None,
          image: str | None = None) -> Path:
    d = paths.status_dir()
    d.mkdir(parents=True, exist_ok=True)
    payload = {
        "etapa": stage,
        "resultado": result,
        "obligatoria": stage not in OPTIONAL_STAGES,
        "duracion_s": round(time.time() - started, 3),
        "warscan": __version__,
        "imagen": image or os.environ.get("WARSCAN_IMAGE", "desconocida"),
        "detalles": details or {},
    }
    target = d / f"{stage}.json"
    tmp = target.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                   encoding="utf-8")
    tmp.replace(target)
    return target


def read_all(status_dir: Path | None = None) -> dict[str, dict[str, Any]]:
    d = status_dir or paths.status_dir()
    out: dict[str, dict[str, Any]] = {}
    if d.is_dir():
        for f in sorted(d.glob("*.json")):
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                data = {"etapa": f.stem, "resultado": FALLO, "obligatoria": True,
                        "detalles": {"error": "estado ilegible"}}
            out[data.get("etapa", f.stem)] = data
    return out
