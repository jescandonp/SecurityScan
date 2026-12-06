"""Etapa `deps` (imagen warscan-deps): SBOM con Syft, Trivy sobre el WAR y Grype sobre el SBOM.

Todo sin red: Trivy con --offline-scan y --skip-*-db-update leyendo /db/trivy (solo lectura,
vía enlaces en /tmp); Grype con GRYPE_DB_AUTO_UPDATE=false sobre /db/grype. Solo biblioteca
estándar (esta imagen no lleva dependencias Python).

Salidas en /work: sbom/<war>.cdx.json, raw/trivy/<war>.json, raw/grype/<war>.json,
raw/inventory_diff.json y raw/<herramienta>/<war>.log (stderr saneado).
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import paths, status
from .masking import SecretRegistry, sanitize_text

log = logging.getLogger("warscan.deps")
TIMEOUT = int(os.environ.get("DEPS_TIMEOUT_S", "1800"))


def _trivy_cache(db: Path) -> Path:
    """Trivy espera su caché escribible: se arma en /tmp con enlaces a las bases de solo lectura."""
    cache = Path("/tmp/warscan-trivy-cache")
    cache.mkdir(parents=True, exist_ok=True)
    for name in ("db", "java-db"):
        link = cache / name
        if not link.exists():
            link.symlink_to(db / "trivy" / name)
    return cache


def _grype_cache(db: Path) -> Path:
    """Grype también recibe una vista en /tmp (enlaces) para no escribir en /db."""
    cache = Path("/tmp/warscan-grype-cache")
    if cache.exists():
        return cache
    src = db / "grype"
    for f in src.rglob("*"):
        if f.is_file():
            dst = cache / f.relative_to(src)
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.symlink_to(f)
    return cache


def commands(war_id: str, war_dir: Path, work: Path, trivy_cache: Path) -> dict[str, list[str]]:
    sbom = work / "sbom" / f"{war_id}.cdx.json"
    return {
        "syft": ["syft", "scan", f"dir:{war_dir}", "--source-name", war_id, "-q",
                 "-o", f"cyclonedx-json={sbom}"],
        "trivy": ["trivy", "rootfs", "--cache-dir", str(trivy_cache), "--offline-scan",
                  "--skip-db-update", "--skip-java-db-update", "--disable-telemetry",
                  "--skip-version-check", "--scanners", "vuln,license", "--list-all-pkgs",
                  "--format", "json", "--output", str(work / "raw" / "trivy" / f"{war_id}.json"),
                  "-q", str(war_dir)],
        "grype": ["grype", f"sbom:{sbom}", "--by-cve", "-q",
                  "-o", f"json={work / 'raw' / 'grype' / f'{war_id}.json'}"],
    }


def front_command(war_id: str, synth_dir: Path, work: Path, trivy_cache: Path) -> list[str]:
    return ["trivy", "fs", "--cache-dir", str(trivy_cache), "--offline-scan", "--skip-db-update",
            "--skip-java-db-update", "--disable-telemetry", "--skip-version-check", "--scanners", "vuln",
            "--format", "json", "--output", str(work / "raw" / "trivy-front" / f"{war_id}.json"), "-q",
            str(synth_dir)]


def src_command(sid: str, src_dir: Path, work: Path, trivy_cache: Path) -> list[str]:
    """Modo fuente: lockfiles reales (package-lock.json, yarn.lock...). Sin red; .git fuera."""
    return ["trivy", "fs", "--cache-dir", str(trivy_cache), "--offline-scan", "--skip-db-update",
            "--skip-java-db-update", "--disable-telemetry", "--skip-version-check", "--scanners", "vuln",
            "--skip-dirs", "**/.git", "--format", "json",
            "--output", str(work / "raw" / "trivy-src" / f"{sid}.json"), "-q", str(src_dir)]


def _env(db: Path) -> dict[str, str]:
    env = dict(os.environ)
    env.update({
        "GRYPE_DB_AUTO_UPDATE": "false",
        "GRYPE_DB_CACHE_DIR": str(_grype_cache(db)) if (db / "grype").is_dir() else "/tmp/sin-grype-db",
        "GRYPE_DB_VALIDATE_AGE": os.environ.get("GRYPE_DB_VALIDATE_AGE", "false"),
        "GRYPE_CHECK_FOR_APP_UPDATE": "false",
        "SYFT_CHECK_FOR_APP_UPDATE": "false",
        "SYFT_JAVA_USE_NETWORK": "false",
        "SYFT_ENRICH": "",
        "TRIVY_DISABLE_TELEMETRY": "true",
    })
    return env


def _run(tool: str, cmd: list[str], war_id: str, work: Path, env: dict, reg: SecretRegistry) -> dict:
    t0 = time.time()
    logdir = work / "raw" / tool
    logdir.mkdir(parents=True, exist_ok=True)
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=TIMEOUT)
        rc, err = res.returncode, res.stderr
    except subprocess.TimeoutExpired:
        rc, err = -1, f"tiempo agotado ({TIMEOUT} s)"
    except OSError as exc:
        rc, err = -2, f"no ejecuta: {exc}"
    (logdir / f"{war_id}.log").write_text(sanitize_text(err or "", reg), encoding="utf-8")
    shown = " ".join(c.replace(str(work), "/work") for c in cmd)
    return {"herramienta": tool, "war": war_id, "rc": rc, "duracion_s": round(time.time() - t0, 2),
            "comando": shown}


def maven_key(group: str | None, name: str, version: str | None) -> str:
    return f"{group + ':' if group else ''}{name}@{version or '?'}"


def sbom_inventory(path: Path) -> set[str]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    out = set()
    for c in doc.get("components", []):
        purl = c.get("purl") or ""
        if c.get("type") == "library" and purl.startswith("pkg:maven/"):
            out.add(maven_key(c.get("group"), c["name"], c.get("version")))
    return out


def trivy_inventory(path: Path) -> set[str]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    out = set()
    for r in doc.get("Results") or []:
        if r.get("Type") not in ("jar", "pom", "gradle"):
            continue
        for p in r.get("Packages") or []:
            name = p.get("Name", "")
            group, _, art = name.rpartition(":")
            out.add(maven_key(group or None, art, p.get("Version")))
    return out


def inventory_diff(work: Path, war_ids: list[str]) -> dict:
    result = {}
    for w in war_ids:
        s, t = work / "sbom" / f"{w}.cdx.json", work / "raw" / "trivy" / f"{w}.json"
        if not (s.is_file() and t.is_file()):
            continue
        a, b = sbom_inventory(s), trivy_inventory(t)
        result[w] = {"solo_trivy": sorted(b - a), "solo_sbom": sorted(a - b), "comunes": len(a & b)}
    return result


def run() -> int:
    t0 = time.time()
    work, db = paths.work(), paths.db()
    reg = SecretRegistry.load(paths.registry_file())
    stack_file = work / "stack.json"
    if not stack_file.is_file():
        status.write("deps", status.FALLO, started=t0, details={"error": "falta stack.json (prepare)"})
        return 0
    wars = [r["war"] for r in json.loads(stack_file.read_text(encoding="utf-8"))]
    missing = [n for n, p in (("trivy-db", db / "trivy" / "db"), ("trivy-java-db", db / "trivy" / "java-db"),
                              ("grype-db", db / "grype")) if not p.is_dir()]
    for d in ("sbom", "raw/trivy", "raw/grype", "raw/syft", "raw/trivy-front", "raw/trivy-src"):
        shutil.rmtree(work / d, ignore_errors=True)
        (work / d).mkdir(parents=True, exist_ok=True)
    if not wars:
        status.write("deps", status.OMITIDA, started=t0, details={"nota": "sin WAR que analizar"})
        return 0
    env = _env(db)   # arma la vista de Grype una sola vez, antes de los hilos
    tcache = _trivy_cache(db) if "trivy-db" not in missing and "trivy-java-db" not in missing else Path("/tmp")

    def one(w: str) -> list[dict]:
        cmds = commands(w, work / "wars" / w, work, tcache)
        out = [_run("syft", cmds["syft"], w, work, env, reg)]
        if "trivy-db" not in missing and "trivy-java-db" not in missing:
            out.append(_run("trivy", cmds["trivy"], w, work, env, reg))
        if "grype-db" not in missing and out[0]["rc"] == 0:
            out.append(_run("grype", cmds["grype"], w, work, env, reg))
        return out

    par = max(1, int(os.environ.get("PARALLELISM", "2")))
    with ThreadPoolExecutor(max_workers=par) as pool:
        runs = [r for rs in pool.map(one, sorted(wars)) for r in rs]
    # Front: package-lock sintético (prepare) → trivy fs sin red (filas heurísticas).
    synth = work / "front_synth"
    if synth.is_dir() and "trivy-db" not in missing:
        for d in sorted(p for p in synth.iterdir() if p.is_dir()):
            runs.append(_run("trivy-front", front_command(d.name, d, work, tcache), d.name, work, env, reg))
    src_root = work / "src"
    if src_root.is_dir() and "trivy-db" not in missing and "trivy-java-db" not in missing:
        for d in sorted(p for p in src_root.iterdir() if p.is_dir()):
            runs.append(_run("trivy-src", src_command(d.name, d, work, tcache), d.name, work, env, reg))
    diff = inventory_diff(work, wars)
    (work / "raw" / "inventory_diff.json").write_text(
        json.dumps(diff, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    failed = [r for r in runs if r["rc"] != 0]
    for r in failed:
        log.error("%s falló sobre %s (rc=%s); ver raw/%s/%s.log", r["herramienta"], r["war"], r["rc"],
                  r["herramienta"], r["war"])
    details = {"ejecuciones": runs, "bases_faltantes": missing,
               "diferencias_inventario": {w: len(d["solo_trivy"]) + len(d["solo_sbom"]) for w, d in diff.items()}}
    if missing or failed:
        details["error"] = ("bases faltantes en warscan-db: " + ", ".join(missing)) if missing else \
            f"{len(failed)} ejecuciones fallidas"
        status.write("deps", status.FALLO, started=t0, details=details)
    else:
        status.write("deps", status.OK, started=t0, details=details)
    log.info("deps: %d WAR, %d ejecuciones, %d fallidas, bases faltantes: %s", len(wars), len(runs),
             len(failed), missing or "ninguna")
    return 0
