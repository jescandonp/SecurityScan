"""Desempaquetado seguro de zip / WAR / JAR (RF-03, RF-07).

Nunca ejecuta nada. Rechaza el archivo completo (sin dejar nada a medias) ante:
  * rutas absolutas, '..', unidades de Windows o barras invertidas que escapan (zip-slip);
  * enlaces simbólicos (atributo Unix S_IFLNK);
  * más entradas, bytes totales o bytes por entrada que los límites;
  * una proporción de compresión anómala (bomba), medida con los bytes REALES leídos,
    no con los que declara la cabecera (que puede mentir).
"""
from __future__ import annotations

import os
import shutil
import stat
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

GiB = 1 << 30
MiB = 1 << 20


class UnsafeArchive(Exception):
    """El archivo fue rechazado. `reason` es un código estable para reportes."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class Limits:
    max_entries: int = 500_000
    max_total_bytes: int = 20 * GiB
    max_entry_bytes: int = 4 * GiB
    max_ratio: float = 200.0          # solo para entradas que descomprimen más de ratio_min_bytes
    ratio_min_bytes: int = 1 * MiB

    @classmethod
    def from_dict(cls, d: dict | None) -> Limits:
        if not d:
            return cls()
        known = {k: d[k] for k in cls.__dataclass_fields__ if k in d}
        return cls(**known)


@dataclass
class ArchiveSummary:
    entries: int = 0
    declared_bytes: int = 0
    class_bytes: int = 0
    names: list[str] = field(default_factory=list)


def _check_name(name: str) -> PurePosixPath:
    if "\x00" in name:
        raise UnsafeArchive("nombre-invalido", "byte nulo en el nombre")
    norm = name.replace("\\", "/")
    p = PurePosixPath(norm)
    if p.is_absolute() or ".." in p.parts or (len(norm) > 1 and norm[1] == ":"):
        raise UnsafeArchive("zip-slip", "ruta fuera del destino")
    return p


def inspect(path: Path, limits: Limits) -> ArchiveSummary:
    """Valida el índice central sin extraer: nombres, enlaces, conteos y tamaños declarados."""
    s = ArchiveSummary()
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        raise UnsafeArchive("zip-corrupto", type(exc).__name__) from None
    with zf:
        infos = zf.infolist()
        if len(infos) > limits.max_entries:
            raise UnsafeArchive("demasiadas-entradas", f"{len(infos)} > {limits.max_entries}")
        for info in infos:
            _check_name(info.filename)
            mode = (info.external_attr >> 16) & 0o177777
            if stat.S_ISLNK(mode):
                raise UnsafeArchive("enlace-simbolico", "entrada de tipo enlace")
            if info.file_size > limits.max_entry_bytes:
                raise UnsafeArchive("entrada-demasiado-grande", f"{info.file_size} bytes")
            if (info.file_size > limits.ratio_min_bytes and info.compress_size > 0
                    and info.file_size / info.compress_size > limits.max_ratio):
                raise UnsafeArchive("bomba-compresion",
                                    f"proporción {info.file_size / info.compress_size:.0f}:1")
            s.entries += 1
            s.declared_bytes += info.file_size
            if info.filename.endswith(".class"):
                s.class_bytes += info.file_size
            s.names.append(info.filename)
        if s.declared_bytes > limits.max_total_bytes:
            raise UnsafeArchive("demasiado-grande", f"{s.declared_bytes} bytes declarados")
    return s


def required_space(summaries: list[ArchiveSummary], margin: int = 512 * MiB) -> int:
    """RF-07: tamaño descomprimido declarado × 1,5 + margen de descompilación."""
    declared = sum(s.declared_bytes for s in summaries)
    classes = sum(s.class_bytes for s in summaries)
    return int(declared * 1.5) + 2 * classes + margin


def check_free_space(target: Path, needed: int) -> None:
    target.mkdir(parents=True, exist_ok=True)
    free = shutil.disk_usage(target).free
    if free < needed:
        raise UnsafeArchive("sin-espacio", f"se necesitan {needed // MiB} MiB, hay {free // MiB} MiB")


def extract(path: Path, dest: Path, limits: Limits) -> ArchiveSummary:
    """Extrae `path` en `dest` (que no debe existir). Si algo falla, borra `dest` y relanza."""
    summary = inspect(path, limits)
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    root = dest.resolve()
    total = 0
    try:
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                rel = _check_name(info.filename)
                out = (dest / rel).resolve()
                if out != root and root not in out.parents:
                    raise UnsafeArchive("zip-slip", "ruta fuera del destino")
                if info.is_dir():
                    out.mkdir(parents=True, exist_ok=True)
                    continue
                out.parent.mkdir(parents=True, exist_ok=True)
                written = 0
                with zf.open(info) as src, open(out, "wb") as fh:
                    while chunk := src.read(MiB):
                        written += len(chunk)
                        total += len(chunk)
                        if written > limits.max_entry_bytes:
                            raise UnsafeArchive("entrada-demasiado-grande", "bytes reales")
                        if total > limits.max_total_bytes:
                            raise UnsafeArchive("demasiado-grande", "bytes reales")
                        if (written > limits.ratio_min_bytes and info.compress_size > 0
                                and written / info.compress_size > limits.max_ratio):
                            raise UnsafeArchive("bomba-compresion", "bytes reales")
                        fh.write(chunk)
                os.chmod(out, 0o640)   # nada del contenido es ejecutable
    except UnsafeArchive:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    except (zipfile.BadZipFile, OSError, EOFError, RuntimeError) as exc:
        shutil.rmtree(dest, ignore_errors=True)
        raise UnsafeArchive("zip-corrupto", type(exc).__name__) from None
    return summary
