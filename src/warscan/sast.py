"""Etapa `sast` (imagen warscan-sast, spec v2 §5.3.3): Semgrep CE solo con reglas locales.

- Reglas propias: /opt/warscan/rules/custom. Reglas comunitarias `java` fijadas por commit:
  /opt/warscan/rules/community/java (uso interno; la imagen no sale del registro privado).
- Objetivo: el fuente entregado (/work/src/<id>/**/src/main/java) cuando existe; si no,
  /work/decomp (código descompilado de las clases propias).
- Nunca `--config auto` ni `p/...`: solo se aceptan rutas ABSOLUTAS a carpetas que existen.
  Ojo: Semgrep interpreta una ruta relativa que empieza por `r/` como regla del registro
  (descubierto en la Fase 3). Sin red cualquier intento de descarga falla y la etapa lo
  convierte en error explícito.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import time
from collections import Counter
from pathlib import Path

from . import paths, sources, status
from .masking import SecretRegistry, sanitize_text

log = logging.getLogger("warscan.sast")
RULES = Path(os.environ.get("SEMGREP_RULES_LOCAL", "/opt/warscan/rules"))
TIMEOUT = int(os.environ.get("SAST_TIMEOUT_S", "3600"))
_REMOTE = re.compile(r"semgrep\.dev|registry|Failed to resolve|Max retries exceeded|download", re.I)


class UsageError(ValueError):
    pass


def rule_dirs(rules: Path, community: bool) -> list[Path]:
    dirs = [rules / "custom"]
    if community:
        dirs.append(rules / "community" / "java")
    for d in dirs:
        if not d.is_absolute() or not d.is_dir():
            raise UsageError(f"carpeta de reglas inexistente o no absoluta: {d}")
        if not any(p.suffix in (".yaml", ".yml") for p in d.rglob("*")):
            raise UsageError(f"carpeta de reglas sin archivos .yaml: {d}")
    return dirs


def semgrep_cmd(configs: list[Path], target: Path | list[Path], out: Path) -> list[str]:
    cmd = ["semgrep", "scan", "--metrics=off", "--disable-version-check", "--no-git-ignore",
           "--oss-only", "--json", "--output", str(out), "-q",
           "--jobs", os.environ.get("PARALLELISM", "2"),
           "--timeout", os.environ.get("SEMGREP_TIMEOUT_S", "30"),
           "--max-memory", os.environ.get("SEMGREP_MAX_MEMORY_MB", "0")]
    for c in configs:
        cmd += ["--config", str(c)]
    targets = target if isinstance(target, list) else [target]
    return cmd + [str(t) for t in targets]


def normalize_rule_id(check_id: str) -> str:
    """El id lleva la ruta de la carpeta de reglas como prefijo; se deja estable y corto."""
    for marker in (".custom.", ".community.java."):
        if marker in check_id:
            tail = check_id.split(marker, 1)[1]
            return ("community:java." + tail) if "community" in marker else tail.split(".")[-1]
    return check_id


def parse(doc: dict, base: Path) -> tuple[list[dict], list[dict], int]:
    rows = []
    for r in doc.get("results") or []:
        p = Path(r.get("path", ""))
        try:
            rel = p.relative_to(base)
        except ValueError:
            rel = p
        parts = rel.parts
        extra = r.get("extra") or {}
        rows.append({
            "war": parts[0] if parts else "?", "archivo": str(Path(*parts[1:])) if len(parts) > 1 else str(rel),
            "linea": (r.get("start") or {}).get("line"), "regla": normalize_rule_id(r.get("check_id", "")),
            "severidad": extra.get("severity"), "mensaje": (extra.get("message") or "").strip()[:400],
            "cwe": (extra.get("metadata") or {}).get("cwe"),
            "warscan": (extra.get("metadata") or {}).get("warscan"),
            # extra.lines (el código coincidente) NO se guarda: puede contener literales sensibles.
        })
    errors = [{"tipo": e.get("type"), "nivel": e.get("level"),
               "mensaje": (e.get("message") or "")[:300], "ruta": Path(e.get("path") or "").name}
              for e in doc.get("errors") or []]
    scanned = len((doc.get("paths") or {}).get("scanned") or [])
    return rows, errors, scanned


def run() -> int:
    t0 = time.time()
    work = paths.work()
    reg = SecretRegistry.load(paths.registry_file())
    engine = os.environ.get("SAST_ENGINE", "semgrep")
    community = os.environ.get("SAST_RULES_COMMUNITY", "on").lower() not in ("off", "false", "0", "no")
    try:
        if engine != "semgrep":
            raise UsageError(f"SAST_ENGINE={engine} no está disponible en esta imagen (solo semgrep)")
        configs = rule_dirs(RULES, community)
    except UsageError as exc:
        log.error("%s", exc)
        status.write("sast", status.FALLO, started=t0, details={"error": str(exc), "uso": True})
        return 0
    src_dirs = sources.java_dirs(work)
    if src_dirs:
        base, targets, objetivo = work / "src", [d for _, d in src_dirs], "fuente"
    else:
        base, objetivo = work / "decomp", "descompilado"
        targets = [base]
    out = work / "raw" / "semgrep"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    if not src_dirs and (not base.is_dir() or not any(base.rglob("*.java"))):
        status.write("sast", status.OMITIDA, started=t0, details={"nota": "sin fuente ni código descompilado"})
        return 0
    report = out / "semgrep.json"
    t1 = time.time()
    try:
        res = subprocess.run(semgrep_cmd(configs, targets, report), capture_output=True, text=True,
                             timeout=TIMEOUT, env={**os.environ, "SEMGREP_SEND_METRICS": "off",
                                                   "SEMGREP_ENABLE_VERSION_CHECK": "0"})
        rc, err = res.returncode, res.stderr or ""
    except subprocess.TimeoutExpired:
        rc, err = -1, f"tiempo agotado ({TIMEOUT} s)"
    (out / "semgrep.log").write_text(sanitize_text(err, reg), encoding="utf-8")
    if rc not in (0, 1) or not report.is_file():
        remote = bool(_REMOTE.search(err))
        msg = ("Semgrep intentó resolver reglas remotas (prohibido)" if remote
               else f"Semgrep terminó con código {rc}")
        log.error("%s; ver raw/semgrep/semgrep.log", msg)
        status.write("sast", status.FALLO, started=t0, details={"error": msg, "rc": rc})
        return 0
    rows, errors, scanned = parse(json.loads(report.read_text(encoding="utf-8")), base)
    for r in rows:
        r["origen"] = objetivo
    rule_errors = [e for e in errors if "rule" in (e["tipo"] or "").lower()]
    summary = {"resultados": len(rows), "archivos": scanned, "errores": len(errors),
               "por_regla": dict(Counter(r["regla"] for r in rows).most_common()),
               "por_war": dict(sorted(Counter(r["war"] for r in rows).items())),
               "motor": "semgrep", "reglas_comunitarias": community, "objetivo": objetivo,
               "reglas": [str(c) for c in configs], "duracion_semgrep_s": round(time.time() - t1, 2)}
    (work / "semgrep_resultados.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2) + "\n",
                                                  encoding="utf-8")
    (work / "semgrep_resumen.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True)
                                               + "\n", encoding="utf-8")
    details = {"objetivo": objetivo,
               "resumen": {k: summary[k] for k in ("resultados", "archivos", "errores", "por_regla")},
               "errores": errors[:20]}
    if rule_errors:
        status.write("sast", status.FALLO, started=t0,
                     details={**details, "error": f"{len(rule_errors)} errores en reglas"})
    else:
        if errors:
            log.warning("Semgrep: %d errores sobre archivos (se continúa)", len(errors))
        status.write("sast", status.OK, started=t0, details=details)
    log.info("sast: %d resultados en %d archivos, %d errores", len(rows), scanned, len(errors))
    return 0
