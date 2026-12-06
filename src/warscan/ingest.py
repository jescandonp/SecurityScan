"""Ingesta (RF-01, RF-02, RF-05, §13.2): inventario de la entrega, SHA-256 y clasificación.

La entrega se lee SOLO desde /input (montado de solo lectura). Los zip contenedores se
extraen de forma segura a /work/input/<zip>/; los WAR se desempaquetan a /work/wars/<id>/.
El código fuente no se copia: las etapas lo leen directamente de /input.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from . import safezip

SKIP_DIRS = {".git", "node_modules", "target", "build", ".idea", ".vscode", "dist", ".angular"}
SOURCE_MARKERS = {
    "pom.xml": "fuente-java", "build.gradle": "fuente-java", "build.gradle.kts": "fuente-java",
    "mvnw": "fuente-java", "angular.json": "fuente-angular",
}
DEPLOY_PATTERNS = (re.compile(r"(^|/)Dockerfile[^/]*$"), re.compile(r"\.tf$"),
                   re.compile(r"(^|/)(k8s|kubernetes|helm|charts?)/.*\.ya?ml$"))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_id(name: str, taken: set[str]) -> str:
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", name)[:120] or "x"
    cand, i = base, 2
    while cand in taken:
        cand, i = f"{base}~{i}", i + 1
    taken.add(cand)
    return cand


@dataclass
class WarEntry:
    id: str
    nombre: str
    origen: str            # ruta relativa dentro de la entrega (p. ej. "binarios/x.war" o "e.zip!/x.war")
    sha256: str
    bytes: int
    estado: str = "pendiente"   # desempaquetado | rechazado
    motivo: str | None = None
    entradas: int = 0


@dataclass
class Inventory:
    entradas: list[dict] = field(default_factory=list)   # archivos de primer nivel con SHA-256
    wars: list[WarEntry] = field(default_factory=list)
    sql: list[dict] = field(default_factory=list)
    sql_paths: list[tuple[Path, str]] = field(default_factory=list)   # no va al manifiesto
    readme: list[str] = field(default_factory=list)
    fuentes: list[dict] = field(default_factory=list)     # raíces de código fuente detectadas
    despliegue: list[str] = field(default_factory=list)
    git: list[str] = field(default_factory=list)
    rechazados: list[dict] = field(default_factory=list)
    otros: int = 0

    @property
    def tipo(self) -> str:
        has_bin, has_src = bool(self.wars), bool(self.fuentes)
        if has_bin and has_src:
            return "mixta"
        if has_src:
            return "fuente"
        if has_bin:
            return "binario"
        return "vacia"


def _walk(root: Path):
    """Recorre la entrega sin seguir enlaces y saltando carpetas de dependencias/compilados."""
    for p in sorted(root.iterdir()):
        if p.is_symlink():
            continue
        if p.is_dir():
            if p.name in SKIP_DIRS:
                if p.name == ".git":
                    yield p
                continue
            yield p
            yield from _walk(p)
        elif p.is_file():
            yield p


def _scan_tree(root: Path, label: str, inv: Inventory, containers: list[tuple[Path, str]],
               war_files: list[tuple[Path, str]], only: str | None) -> None:
    for p in _walk(root):
        rel = p.relative_to(root).as_posix()
        if only and rel != only and not rel.startswith(only + "/"):
            continue
        shown = f"{label}{rel}"
        if p.is_dir():
            if p.name == ".git":
                inv.git.append(shown)
            continue
        low = p.name.lower()
        if low in SOURCE_MARKERS:
            entry = {"raiz": f"{label}{p.parent.relative_to(root).as_posix()}",
                     "tipo": SOURCE_MARKERS[low]}
            if entry not in inv.fuentes:
                inv.fuentes.append(entry)
        if low.endswith(".war"):
            war_files.append((p, shown))
        elif low.endswith(".zip") and not label:
            containers.append((p, shown))
        elif low.endswith(".sql"):
            inv.sql.append({"ruta": shown, "sha256": sha256_file(p), "bytes": p.stat().st_size})
            inv.sql_paths.append((p, shown))
        elif low.startswith("readme"):
            inv.readme.append(shown)
        elif any(rx.search(rel) for rx in DEPLOY_PATTERNS):
            inv.despliegue.append(shown)
        else:
            inv.otros += 1


def build_inventory(input_dir: Path, work: Path, limits: safezip.Limits,
                    only: str | None = None) -> tuple[Inventory, list[tuple[Path, str]]]:
    """Inventario + extracción de zip contenedores. Devuelve también los WAR a desempaquetar."""
    inv = Inventory()
    containers: list[tuple[Path, str]] = []
    war_files: list[tuple[Path, str]] = []
    for p in sorted(input_dir.iterdir()):
        if p.is_file() and not p.is_symlink() and (not only or p.name == only):
            inv.entradas.append({"ruta": p.name, "sha256": sha256_file(p), "bytes": p.stat().st_size})
    _scan_tree(input_dir, "", inv, containers, war_files, only)
    staging = work / "input"
    if staging.exists():
        shutil.rmtree(staging)
    taken: set[str] = set()
    for zpath, shown in containers:
        dest = staging / safe_id(zpath.stem, taken)
        try:
            safezip.extract(zpath, dest, limits)
        except safezip.UnsafeArchive as exc:
            inv.rechazados.append({"ruta": shown, "motivo": exc.reason})
            continue
        _scan_tree(dest, f"{shown}!/", inv, [], war_files, None)
    inv.fuentes.sort(key=lambda f: (f["raiz"], f["tipo"]))
    return inv, war_files


def unpack_wars(war_files: list[tuple[Path, str]], work: Path, limits: safezip.Limits,
                parallelism: int = 2) -> list[WarEntry]:
    wars_dir = work / "wars"
    if wars_dir.exists():
        shutil.rmtree(wars_dir)
    taken: set[str] = set()
    entries: list[tuple[Path, WarEntry]] = []
    for path, shown in sorted(war_files, key=lambda t: t[1]):
        wid = safe_id(path.stem, taken)
        entries.append((path, WarEntry(id=wid, nombre=path.name, origen=shown,
                                       sha256=sha256_file(path), bytes=path.stat().st_size)))
    summaries = []
    for path, e in entries:
        try:
            summaries.append(safezip.inspect(path, limits))
        except safezip.UnsafeArchive as exc:
            e.estado, e.motivo = "rechazado", exc.reason
    safezip.check_free_space(wars_dir, safezip.required_space(summaries))

    def one(item: tuple[Path, WarEntry]) -> None:
        path, e = item
        if e.estado == "rechazado":
            return
        try:
            s = safezip.extract(path, wars_dir / e.id, limits)
            e.estado, e.entradas = "desempaquetado", s.entries
        except safezip.UnsafeArchive as exc:
            e.estado, e.motivo = "rechazado", exc.reason

    with ThreadPoolExecutor(max_workers=max(1, parallelism)) as pool:
        list(pool.map(one, entries))
    return [e for _, e in entries]


def write_manifest(work: Path, inv: Inventory, extra: dict) -> Path:
    doc = {
        "tipo_entrega": inv.tipo,
        "entradas": inv.entradas,
        "wars": [w.__dict__ for w in inv.wars],
        "sql": inv.sql,
        "readme": inv.readme,
        "fuentes": inv.fuentes,
        "historial_git": inv.git,
        "despliegue": inv.despliegue,
        "rechazados": inv.rechazados,
        "otros_archivos": inv.otros,
        **extra,
    }
    out = work / "manifest.json"
    out.write_text(json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                   encoding="utf-8")
    return out


def copy_sql(inv: Inventory, work: Path) -> list[str]:
    """Copia los .sql a /work/sql para la etapa `sql` (nombres únicos y seguros)."""
    dest = work / "sql"
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    taken: set[str] = set()
    names = []
    for src, _shown in inv.sql_paths:
        name = safe_id(src.stem, taken) + ".sql"
        shutil.copyfile(src, dest / name)
        names.append(name)
    return names
