"""Punto de entrada de las etapas: `python -m warscan <etapa> [<etapa> ...]`.

Convención (spec v2 §7.5): cada etapa escribe /work/status/<etapa>.json y sale con 0; solo un
fallo de infraestructura propio sale distinto de 0. `gate` es quien decide el código final.
Las herramientas de diagnóstico (`version`, `netcheck`, `check-compose`) sí devuelven código.
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import socket
import sys
import time

from . import __version__, canary, composecheck, gate, logfilter, paths, status, toolversions
from .masking import SecretRegistry, sanitize_text

# Etapas del pipeline en el orden de la spec. Las que aún no existen dejan estado `pendiente`.
PIPELINE_STAGES = (
    "prepare", "deps", "bytecode", "decompile", "sast", "frontend", "config", "secrets",
    "sql", "license", "consolidate", "report", "canary-check",
)


def _pending(stage: str) -> int:
    t0 = time.time()
    log = logfilter.setup(stage)
    log.info("etapa no implementada todavía; se registra como pendiente")
    status.write(stage, status.PENDIENTE, started=t0,
                 details={"nota": "no implementada en esta versión"})
    return 0


def _run_init() -> int:
    """Inicio de corrida: limpia estados, logs y registro de secretos de la corrida anterior.
    No toca el material desempaquetado (eso lo gestiona `prepare` y la caché)."""
    for d in (paths.status_dir(), paths.logs_dir(), paths.registry_file().parent):
        if d.is_dir():
            for f in d.iterdir():
                if f.is_file():
                    f.unlink()
    print("run-init: estado de la corrida anterior limpiado")
    return 0


def _prepare() -> int:
    from . import prepare

    logfilter.setup("prepare")
    t0 = time.time()
    try:
        return prepare.run()
    except Exception as exc:  # noqa: BLE001 - fallo propio: se registra y gate decide
        logging.getLogger("warscan.prepare").exception("prepare falló")
        status.write("prepare", status.FALLO, started=t0, details={"error": type(exc).__name__})
        return 0


def _report() -> int:
    """Provisional: publica estados, logs, stack y hallazgos saneados en /out. Reportes completos en la Fase 5."""
    t0 = time.time()
    registry = SecretRegistry.load(paths.registry_file())
    log = logfilter.setup("report", registry)
    out = paths.out()
    (out / "estado").mkdir(parents=True, exist_ok=True)
    states = status.read_all()
    for name, st in states.items():
        text = sanitize_text(json.dumps(st, ensure_ascii=False, indent=2, sort_keys=True), registry)
        (out / "estado" / f"{name}.json").write_text(text + "\n", encoding="utf-8")
    lines = []
    for f in sorted(paths.logs_dir().glob("*.log")) if paths.logs_dir().is_dir() else []:
        for ln in f.read_text(encoding="utf-8", errors="replace").splitlines():
            lines.append(sanitize_text(ln, registry))
    (out / "run.log").write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    publicados = 0
    for name in ("manifest.json", "stack.json", "eol.json"):
        src = paths.work() / name
        if src.is_file():
            (out / name).write_text(sanitize_text(src.read_text(encoding="utf-8"), registry),
                                    encoding="utf-8")
            publicados += 1
    fdir = paths.work() / "findings"
    if fdir.is_dir():
        (out / "hallazgos").mkdir(exist_ok=True)
        for f in sorted(fdir.glob("*.json")):
            (out / "hallazgos" / f.name).write_text(
                sanitize_text(f.read_text(encoding="utf-8"), registry), encoding="utf-8")
            publicados += 1
    rows = ["| Etapa | Resultado | Duración (s) |", "|---|---|---|"]
    for name in PIPELINE_STAGES:
        st = states.get(name)
        if st:
            rows.append(f"| {name} | {st['resultado']} | {st.get('duracion_s', '')} |")
    resumen = (
        f"# warscan {__version__}: resumen de etapas\n\n"
        "Material CONFIDENCIAL. Versión en construcción: `prepare` (ingesta, desempaquetado, "
        "stack y fin de soporte) está implementada; las demás etapas de análisis están "
        "pendientes.\n\n"
        + "\n".join(rows) + "\n"
    )
    (out / "resumen.md").write_text(resumen, encoding="utf-8")
    status.write("report", status.OK, started=t0, details={"archivos": 3 + publicados})
    # copia el propio estado de report
    shutil.copyfile(paths.status_dir() / "report.json", out / "estado" / "report.json")
    log.info("resumen escrito en /out (%d etapas)", len(states))
    return 0


def _canary_check() -> int:
    t0 = time.time()
    log = logfilter.setup("canary-check")
    out = paths.out()
    try:
        hits = canary.check(out, paths.work(), delete=True)
    except Exception as exc:  # noqa: BLE001 - se registra como fallo de etapa
        log.error("canary-check no pudo completarse: %s", exc)
        status.write("canary-check", status.FALLO, started=t0, details={"error": str(exc)})
    else:
        result = status.VIOLACION if hits else status.OK
        details = {"hallazgos": [h.as_dict() for h in hits],
                   "archivos_borrados": sorted({h.file for h in hits if not h.file.startswith("<")})}
        status.write("canary-check", result, started=t0, details=details)
        if hits:
            log.error("VIOLACIÓN de confidencialidad: %d hallazgos; archivos contaminados borrados",
                      len(hits))
        else:
            log.info("sin valores sensibles en /out")
    (out / "estado").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(paths.status_dir() / "canary-check.json", out / "estado" / "canary-check.json")
    return 0


def _gate() -> int:
    d = paths.out() / "estado"
    states = status.read_all(d)
    code, reasons = gate.decide(states)
    for r in reasons:
        print(f"gate: {r}", file=sys.stderr)
    print(f"gate: código de salida {code}", file=sys.stderr)
    return code


def _version() -> int:
    lock = paths.opt() / "versions.lock"
    tools = os.environ.get("WARSCAN_TOOLS", "").split()
    rows = toolversions.check(lock, tools)
    bad = 0
    print(f"warscan {__version__} · imagen {os.environ.get('WARSCAN_IMAGE', '?')}")
    for tool, want, ok, info in rows:
        bad += not ok
        print(f"  [{'OK' if ok else 'XX'}] {tool:<17} {want:<12} {info}")
    return 0 if bad == 0 else 1


def _netcheck() -> int:
    """Debe FALLAR cualquier intento de red. Devuelve 0 si no hay red, 5 si la hay."""
    targets = [("1.1.1.1", 443), ("8.8.8.8", 53)]
    reached = []
    for host, port in targets:
        try:
            with socket.create_connection((host, port), timeout=3):
                reached.append(f"{host}:{port}")
        except OSError:
            pass
    try:
        socket.getaddrinfo("github.com", 443)
        reached.append("dns:github.com")
    except OSError:
        pass
    if reached:
        print(f"netcheck: HAY RED desde el contenedor ({', '.join(reached)})", file=sys.stderr)
        return 5
    print("netcheck: sin red (correcto)")
    return 0


def _check_compose() -> int:
    cfg = json.load(sys.stdin)
    errors = composecheck.check(cfg)
    for e in errors:
        print(f"compose: {e}", file=sys.stderr)
    if errors:
        return 2
    print(f"compose: {len(cfg.get('services', {}))} servicios sin red y endurecidos (correcto)")
    return 0


COMMANDS = {
    "run-init": _run_init,
    "prepare": _prepare,
    "report": _report,
    "canary-check": _canary_check,
    "gate": _gate,
    "version": _version,
    "netcheck": _netcheck,
    "check-compose": _check_compose,
}


def main(argv: list[str] | None = None) -> int:
    # Sin acceso para "otros": la salida es confidencial. Grupo con escritura para que el
    # usuario del host (vía group_add / setgid en OUT_DIR) pueda gestionar los archivos.
    os.umask(0o007)
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        print(__doc__)
        print("Etapas:", " ".join(PIPELINE_STAGES))
        print("Diagnóstico:", "version netcheck check-compose gate")
        return 0 if args else 2
    code = 0
    for stage in args:
        fn = COMMANDS.get(stage)
        if fn is None:
            if stage not in PIPELINE_STAGES:
                print(f"etapa desconocida: {stage}", file=sys.stderr)
                return 2
            fn = lambda s=stage: _pending(s)  # noqa: E731
        rc = fn()
        code = max(code, rc) if stage not in ("gate",) else rc
    return code


if __name__ == "__main__":
    sys.exit(main())
