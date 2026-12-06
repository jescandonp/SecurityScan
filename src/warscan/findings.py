"""Modelo canónico mínimo de hallazgo (v1.0 §7.4) y persistencia por etapa en /work/findings."""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

SEVERITIES = ("critica", "alta", "media", "baja", "informativa")


@dataclass
class Finding:
    id: str
    category: str                    # DEP CFG COD FRT ARQ LIC MNT SQL
    severity_raw: str
    title: str
    description: str
    components: list[str] = field(default_factory=list)
    evidence: list[dict] = field(default_factory=list)   # ruta/clave/clase/línea, NUNCA valores
    recommendation: str = ""
    sources: list[str] = field(default_factory=list)
    needs_confirmation: bool = False
    positive_control: bool = False
    severity_adjusted: str | None = None
    adjust_reason: str | None = None
    fingerprint: str = ""
    cves: list[str] = field(default_factory=list)
    current_version: str | None = None
    fixed_version: str | None = None

    def __post_init__(self) -> None:
        if self.severity_raw not in SEVERITIES:
            raise ValueError(f"severidad inválida: {self.severity_raw}")
        if not self.fingerprint:
            key = f"{self.category}|{self.id}|{'|'.join(sorted(self.components))}"
            self.fingerprint = hashlib.sha256(key.encode()).hexdigest()[:16]


def write(work: Path, stage: str, items: list[Finding]) -> Path:
    d = work / "findings"
    d.mkdir(parents=True, exist_ok=True)
    out = d / f"{stage}.json"
    data = [asdict(f) for f in sorted(items, key=lambda f: (f.category, f.id))]
    out.write_text(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                   encoding="utf-8")
    return out
