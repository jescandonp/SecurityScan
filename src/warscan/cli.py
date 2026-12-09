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
from pathlib import Path

from . import __version__, canary, composecheck, gate, logfilter, paths, status, toolversions
from .masking import SecretRegistry, sanitize_text

# Etapas del pipeline en el orden de la spec. Las que aún no existen dejan estado `pendiente`.
PIPELINE_STAGES = (
    "prepare", "deps", "iac", "bytecode", "decompile", "pmd", "sast", "frontend", "correspondence", "config", "secrets",
    "sql", "license", "consolidate", "diff", "report", "canary-check",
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


def _guarded(stage: str, module: str, func: str = "run") -> int:
    """Ejecuta <module>.<func>() registrando cualquier excepción como FALLO de la etapa."""
    import importlib

    logfilter.setup(stage)
    t0 = time.time()
    try:
        return getattr(importlib.import_module(f"warscan.{module}"), func)()
    except Exception as exc:  # noqa: BLE001 - fallo propio: se registra y gate decide
        logging.getLogger(f"warscan.{stage}").exception("%s falló", stage)
        status.write(stage, status.FALLO, started=t0, details={"error": type(exc).__name__})
        return 0


_INVALID_JSON: list[str] = []


def _write_sanitized(text: str, dst, registry) -> None:
    """Escribe en /out el texto saneado. Si era JSON y el saneado lo rompe, se registra (report
    falla) para que nadie consuma un archivo corrupto como si fuera válido."""
    clean = sanitize_text(text, registry)
    if dst.suffix == ".json":
        try:
            json.loads(text)
        except ValueError:
            pass        # ya venía inválido (lo informa la etapa que lo produjo)
        else:
            try:
                json.loads(clean)
            except ValueError:
                _INVALID_JSON.append(str(dst.relative_to(paths.out())))
    dst.write_text(clean, encoding="utf-8")


# Crudos que NO se publican: contienen fragmentos de código (Semgrep `extra.lines`) o duplican
# un resumen ya publicado. Sus versiones procesadas sí salen (spotbugs_*, pmd_*, semgrep_*).
_UNPUBLISHED_RAW = {"semgrep", "pmd"}


def _publish_tree(src, dst, registry, skip=frozenset()) -> int:
    """Copia saneada de un árbol de JSON/logs de /work a /out."""
    n = 0
    if not src.is_dir():
        return 0
    for f in sorted(src.rglob("*")):
        rel = f.relative_to(src)
        if rel.parts and rel.parts[0] in skip and f.suffix == ".json":
            continue
        if f.is_file() and f.suffix in (".json", ".log"):
            target = dst / f.relative_to(src)
            target.parent.mkdir(parents=True, exist_ok=True)
            _write_sanitized(f.read_text(encoding="utf-8", errors="replace"), target, registry)
            n += 1
    return n


def _report() -> int:
    """Provisional: publica estados, logs, stack y hallazgos saneados en /out. Reportes completos en la Fase 5."""
    t0 = time.time()
    _INVALID_JSON.clear()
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
    for name in ("manifest.json", "stack.json", "eol.json", "cve_detalle.json", "cve_resumen.json",
                 "spotbugs_resumen.json", "spotbugs_seguridad.json", "pmd_resumen.json",
                 "pmd_violaciones.json", "semgrep_resumen.json", "semgrep_resultados.json",
                 "config_secretos.json", "secretos.json", "sql_resumen.json", "licencias.json",
                 "front_inventario.json", "front_resumen.json", "retire.json", "fuentes.json",
                 "correspondencia.json", "iac.json"):
        src = paths.work() / name
        if src.is_file():
            _write_sanitized(src.read_text(encoding="utf-8"), out / name, registry)
            publicados += 1
    fdir = paths.work() / "findings"
    if fdir.is_dir():
        (out / "hallazgos").mkdir(exist_ok=True)
        for f in sorted(fdir.glob("*.json")):
            _write_sanitized(f.read_text(encoding="utf-8"), out / "hallazgos" / f.name, registry)
            publicados += 1
    publicados += _publish_tree(paths.work() / "sbom", out / "sbom", registry)
    publicados += _publish_tree(paths.work() / "raw", out / "raw", registry, _UNPUBLISHED_RAW)
    report_files, report_errors = _final_reports(out, registry, log)
    publicados += len(report_files)
    rows = ["| Etapa | Resultado | Duración (s) |", "|---|---|---|"]
    for name in PIPELINE_STAGES:
        st = states.get(name)
        if st:
            rows.append(f"| {name} | {st['resultado']} | {st.get('duracion_s', '')} |")
    resumen = (
        f"# warscan {__version__}: resumen de etapas\n\n"
        "Material CONFIDENCIAL. Informes: "
        + (", ".join(f"`{f}`" for f in report_files) or "no generados (ver estado/report.json)") + ".\n\n"
        + _cve_summary_md(paths.work() / "cve_resumen.json")
        + _code_summary_md(paths.work())
        + "\n".join(rows) + "\n"
    )
    (out / "resumen.md").write_text(resumen, encoding="utf-8")
    if _INVALID_JSON:
        log.error("el saneado dejó JSON inválido en: %s", ", ".join(_INVALID_JSON))
        report_errors.append("JSON inválido tras sanear")
    if report_errors:
        if not _INVALID_JSON:
            log.error("informes: %s", "; ".join(report_errors))
        details = {"archivos": 3 + publicados, "error": "; ".join(report_errors)[:2000], "informes": report_files}
        if _INVALID_JSON:
            details["json_invalidos"] = list(_INVALID_JSON)
        status.write("report", status.FALLO, started=t0, details=details)
    else:
        status.write("report", status.OK, started=t0, details={"archivos": 3 + publicados,
                                                                "informes": report_files})
    # copia el propio estado de report
    shutil.copyfile(paths.status_dir() / "report.json", out / "estado" / "report.json")
    log.info("resumen escrito en /out (%d etapas)", len(states))
    return 0


def _final_reports(out, registry, log) -> tuple[list[str], list[str]]:
    """Fase 5: findings.json saneado → MD, Excel, SARIF, HTML y PDF (todos desde el mismo doc)."""
    from . import report_html, report_md, report_pdf, report_sarif, report_xlsx, validate
    src = paths.work() / "findings.json"
    if not src.is_file():
        log.warning("sin findings.json: no se generan informes (consolidate no corrió)")
        return [], []
    clean = sanitize_text(src.read_text(encoding="utf-8"), registry)
    try:
        doc = json.loads(clean)
    except ValueError:
        _INVALID_JSON.append("findings.json")
        return [], []
    files, errors = [], []
    dsrc = paths.work() / "diff.json"
    if dsrc.is_file():
        try:
            doc["diff"] = json.loads(sanitize_text(dsrc.read_text(encoding="utf-8"), registry))
        except ValueError:
            _INVALID_JSON.append("diff.json")

    def put(name, fn):
        try:
            fn(out / name)
            files.append(name)
        except Exception as exc:  # noqa: BLE001 - un informe roto no debe tapar a los demás
            log.exception("no se pudo generar %s", name)
            errors.append(f"{name}: {exc.__class__.__name__}")

    put("findings.json", lambda p: p.write_text(clean, encoding="utf-8"))
    sarif = report_sarif.render(doc)
    for e in validate.sarif_errors(sarif):
        errors.append(f"SARIF fuera de esquema: {e}")
    if doc.get("diff"):
        from . import diff as _diff
        put("diff.json", lambda p: p.write_text(json.dumps(doc["diff"], ensure_ascii=False, indent=2,
                                                           sort_keys=True) + "\n", encoding="utf-8"))
        put("diff.md", lambda p: p.write_text(_diff.render_md(doc["diff"]), encoding="utf-8"))
    put(report_sarif.FILE_NAME, lambda p: p.write_text(
        sanitize_text(json.dumps(sarif, ensure_ascii=False, indent=2), registry), encoding="utf-8"))
    put(report_xlsx.file_name(doc), lambda p: report_xlsx.render(doc, p))
    put(report_html.file_name(doc), lambda p: p.write_text(report_html.render(doc), encoding="utf-8"))
    put(report_pdf.file_name(doc), lambda p: report_pdf.render(doc, p))
    names = files + [report_md.file_name(doc)]
    put(report_md.file_name(doc), lambda p: p.write_text(report_md.render(doc, names), encoding="utf-8"))
    return files, errors


def _cve_summary_md(f) -> str:
    if not f.is_file():
        return ""
    s = json.loads(f.read_text(encoding="utf-8"))
    fu = s.get("fuentes", {})
    adj = ", ".join(f"{k} {v}" for k, v in s.get("por_severidad_ajustada", {}).items())
    raw = ", ".join(f"{k} {v}" for k, v in s.get("por_severidad_escaner", {}).items())
    return (f"## Dependencias\n\n- Filas CVE×librería: {s.get('filas_cve_libreria', 0)}; "
            f"CVE distintos: {s.get('cve_distintos', 0)}; hallazgos DEP: {s.get('hallazgos_dep', 0)}.\n"
            f"- Fuentes: Trivy {fu.get('trivy', 0)} (en ambas {fu.get('ambas', 0)}), "
            f"solo Grype {fu.get('solo_grype', 0)}.\n"
            f"- Severidad del escáner: {raw or 'sin filas'}.\n"
            f"- Severidad ajustada: {adj or 'sin filas'}.\n\n")


def _code_summary_md(work) -> str:
    def load(name):
        f = work / name
        return json.loads(f.read_text(encoding="utf-8")) if f.is_file() else None
    sb, pmd, sg = load("spotbugs_resumen.json"), load("pmd_resumen.json"), load("semgrep_resumen.json")
    if not (sb or pmd or sg):
        return ""
    lines = ["## Código propio\n"]
    if sb:
        top = ", ".join(f"{k} {v}" for k, v in list(sb.get("security_por_tipo", {}).items())[:8])
        lines.append(f"- SpotBugs + FSB: {sb.get('total', 0)} avisos, {sb.get('security', 0)} SECURITY"
                     + (f" ({top})" if top else "") + ".")
    if sg:
        lines.append(f"- Semgrep: {sg.get('resultados', 0)} resultados en {sg.get('archivos', 0)} archivos, "
                     f"{sg.get('errores', 0)} errores.")
    if pmd:
        lines.append(f"- PMD (indicativo, código descompilado): {pmd.get('total', 0)} violaciones.")
    return "\n".join(lines) + "\n\n"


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
    usage, breached, extra = False, False, []
    import yaml
    try:
        from .prepare import load_config
        ov_dir = Path(os.environ.get("WARSCAN_OVERRIDES", "/overrides"))
        pol = gate.policy(load_config(ov_dir))
        project = os.environ.get("PROJECT", "default") or "default"
        import datetime as dt

        pfile = next((p for p in (ov_dir / f"{project}.yaml", ov_dir / f"{project.lower()}.yaml") if p.is_file()), None)
        pdoc = yaml.safe_load(pfile.read_text(encoding="utf-8")) if pfile else None
        # Supresiones escritas por la consola (Fase 10), en archivo aparte para no reescribir el YAML a mano.
        sfile = ov_dir / f"{project}.supresiones.yaml"
        sdoc = yaml.safe_load(sfile.read_text(encoding="utf-8")) if sfile.is_file() else None
        sup, expired = gate.suppressions(gate.merge_suppress(pdoc, sdoc), dt.date.today())
        for s in expired:
            extra.append(f"supresión {s['indice']} vencida el {s['expires']}: el hallazgo vuelve a contar")
        load = lambda n: json.loads((paths.out() / n).read_text(encoding="utf-8")) \
            if (paths.out() / n).is_file() else None  # noqa: E731
        breached, why = gate.evaluate_thresholds(load("findings.json"), load("diff.json"), pol, sup)
        extra += why
    except (gate.PolicyError, ValueError, yaml.YAMLError) as exc:
        usage = True
        extra.append(f"política de compuerta inválida: {exc}")
    code, reasons = gate.decide(states, usage_error=usage, threshold_breached=breached)
    for r in reasons + extra:
        print(f"gate: {r}", file=sys.stderr)
    print(f"gate: código de salida {code}", file=sys.stderr)
    return code


def _diff_files(args: list[str]) -> int:
    """Uso: diff-files <base/findings.json> <actual/findings.json> → /out/diff.{json,md}."""
    from . import diff as _diff
    if len(args) != 2:
        print("uso: diff-files <base/findings.json> <actual/findings.json>", file=sys.stderr)
        return 2
    try:
        d = _diff.compare_files(Path(args[0]), Path(args[1]))
    except (OSError, ValueError, KeyError) as exc:
        print(f"diff-files: entrada inválida ({exc.__class__.__name__})", file=sys.stderr)
        return 2
    out = paths.out()
    (out / "diff.json").write_text(json.dumps(d, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out / "diff.md").write_text(_diff.render_md(d), encoding="utf-8")
    print(f"diff: {'sin cambios' if d['sin_cambios'] else d['totales']}", file=sys.stderr)
    return 0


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
    svcs = cfg.get("services", {})
    ui = sorted(composecheck.UI_SERVICES & set(svcs))
    print(f"compose: {len(svcs) - len(ui)} servicios sin red y endurecidos"
          + (f"; consola ({', '.join(ui)}) solo en 127.0.0.1 y sin salida" if ui else "") + " (correcto)")
    return 0


COMMANDS = {
    "run-init": _run_init,
    "prepare": _prepare,
    "deps": lambda: _guarded("deps", "deps"),
    "iac": lambda: _guarded("iac", "iac"),
    "consolidate": lambda: _guarded("consolidate", "consolidate"),
    "diff": lambda: _guarded("diff", "diff"),
    "bytecode": lambda: _guarded("bytecode", "jvm", "run_bytecode"),
    "decompile": lambda: _guarded("decompile", "jvm", "run_decompile"),
    "pmd": lambda: _guarded("pmd", "jvm", "run_pmd"),
    "sast": lambda: _guarded("sast", "sast"),
    "frontend": lambda: _guarded("frontend", "front"),
    "correspondence": lambda: _guarded("correspondence", "correspondence"),
    "config": lambda: _guarded("config", "configstage", "run_config"),
    "secrets": lambda: _guarded("secrets", "configstage", "run_secrets"),
    "sql": lambda: _guarded("sql", "configstage", "run_sql"),
    "license": lambda: _guarded("license", "configstage", "run_license"),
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
        print("Diagnóstico:", "version netcheck check-compose gate diff-files")
        return 0 if args else 2
    if args[0] == "diff-files":
        return _diff_files(args[1:])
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
