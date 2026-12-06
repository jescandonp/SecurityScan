"""Ubicación del fuente copiado por `prepare` (modo fuente, spec v2 §13.3)."""
from __future__ import annotations

from pathlib import Path


def java_dirs(work: Path) -> list[tuple[str, Path]]:
    """[(id_del_fuente, carpeta src/main/java)] bajo /work/src, en orden estable; vacío si no hay fuente."""
    root = work / "src"
    if not root.is_dir():
        return []
    out = []
    for sid in sorted(d for d in root.iterdir() if d.is_dir()):
        for j in sorted(sid.rglob("src/main/java")):
            if ".git" in j.relative_to(sid).parts or not j.is_dir():
                continue
            if any(j.rglob("*.java")):
                out.append((sid.name, j))
    return out
