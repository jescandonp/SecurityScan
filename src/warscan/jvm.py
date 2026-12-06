"""Etapas de la imagen warscan-jvm (spec v2 §5.3.2, §5.3.3): `bytecode`, `decompile` y `pmd`.

- bytecode: SpotBugs 4.10.5 + Find Security Bugs 1.14.0 sobre las clases propias de cada WAR
  (WEB-INF/classes + JAR internos extraídos por prepare), classpath auxiliar = lib + lib-provided,
  `-onlyAnalyze <prefijo>.-`. Salida XML (con mensajes) y SARIF en la misma corrida. Los errores
  de detector (p. ej. el NPE del detector de CORS de FSB) se registran como advertencia.
- decompile: Vineflower 1.12.0 sobre las mismas clases propias → /work/decomp/<war>/; y `jdeps`
  sobre clases propias + JAR → raw/jdeps/<war>.txt y raw/jdeps/no_referenciadas.json (regla G-04).
- pmd: PMD 7.30.0 con rules/pmd/warscan-pmd.xml sobre /work/decomp (resultados indicativos).

Solo biblioteca estándar. Nada se ejecuta del código analizado: SpotBugs, Vineflower, jdeps y
PMD solo leen bytecode o fuente.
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
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from xml.etree import ElementTree as ET

from . import paths, sources, stack, status
from .masking import SecretRegistry, sanitize_text

log = logging.getLogger("warscan.jvm")
TIMEOUT = int(os.environ.get("JVM_TIMEOUT_S", "3600"))
FSB_JAR = os.environ.get("WARSCAN_FSB_JAR", "/opt/warscan/lib/fsb.jar")
VINEFLOWER_JAR = os.environ.get("WARSCAN_VINEFLOWER_JAR", "/opt/warscan/lib/vineflower.jar")
PMD_RULESET = os.environ.get("WARSCAN_PMD_RULESET", "/opt/warscan/rules/pmd/warscan-pmd.xml")
# Ruido de arranque de log4j sin red (no puede resolver el nombre del host): no es un error.
_NOISE = re.compile(r"UnknownHostException|Could not determine local host name|^\s+at |^\s*\.\.\. \d+ more|"
                    r"^Caused by: java\.net\.UnknownHost|^Picked up JAVA_TOOL_OPTIONS")


# ---------------------------------------------------------------- utilidades

def _registry() -> SecretRegistry:
    return SecretRegistry.load(paths.registry_file())


def _run(cmd: list[str], logfile: Path, reg: SecretRegistry, cwd: Path | None = None) -> tuple[int, float]:
    t0 = time.time()
    logfile.parent.mkdir(parents=True, exist_ok=True)
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT, cwd=cwd)
        rc, text = res.returncode, (res.stdout or "") + (res.stderr or "")
    except subprocess.TimeoutExpired:
        rc, text = -1, f"tiempo agotado ({TIMEOUT} s)"
    except OSError as exc:
        rc, text = -2, f"no ejecuta: {exc}"
    lines = [ln for ln in text.splitlines() if not _NOISE.search(ln)]
    logfile.write_text(sanitize_text("\n".join(lines) + "\n", reg), encoding="utf-8")
    return rc, round(time.time() - t0, 2)


def _load_json(f: Path, default):
    return json.loads(f.read_text(encoding="utf-8")) if f.is_file() else default


def _context(work: Path) -> tuple[list[dict], str | None]:
    recs = _load_json(work / "stack.json", None)
    if recs is None:
        raise FileNotFoundError("falta stack.json (prepare)")
    return recs, _load_json(work / "manifest.json", {}).get("org_prefix")


def own_targets(work: Path, rec: dict) -> list[Path]:
    """Clases propias: WEB-INF/classes (si tiene .class) y los JAR internos extraídos."""
    out = []
    classes = work / "wars" / rec["war"] / "WEB-INF" / "classes"
    if classes.is_dir() and any(classes.rglob("*.class")):
        out.append(classes)
    jars = work / "jars" / rec["war"]
    if jars.is_dir():
        out.extend(sorted(d for d in jars.iterdir() if d.is_dir() and any(d.rglob("*.class"))))
    return out


def lib_jars(work: Path, war: str) -> list[Path]:
    web_inf = work / "wars" / war / "WEB-INF"
    return sorted(p for loc in ("lib", "lib-provided") if (web_inf / loc).is_dir()
                  for p in (web_inf / loc).glob("*.jar"))


def _parallel(fn, items: list, default: int = 2) -> list:
    par = max(1, int(os.environ.get("PARALLELISM", str(default))))
    with ThreadPoolExecutor(max_workers=par) as pool:
        return list(pool.map(fn, items))


# ---------------------------------------------------------------- SpotBugs

def spotbugs_cmd(war: str, targets: list[Path], aux_file: Path, out_dir: Path, prefix: str | None,
                 heap_mb: int) -> list[str]:
    cmd = ["spotbugs", "-textui", "-maxHeap", str(heap_mb), "-pluginList", FSB_JAR, "-effort:max",
           "-medium", f"-xml:withMessages={out_dir / (war + '.xml')}",
           f"-sarif={out_dir / (war + '.sarif')}", "-auxclasspathFromFile", str(aux_file)]
    if prefix:
        cmd += ["-onlyAnalyze", f"{prefix}.-"]
    return cmd + [str(t) for t in targets]


def parse_spotbugs(xml_path: Path, war: str) -> tuple[list[dict], dict]:
    root = ET.parse(xml_path).getroot()
    rows = []
    for b in root.iter("BugInstance"):
        cls = b.find("Class")
        meth = b.find("Method")
        line = b.find("SourceLine[@primary='true']")
        if line is None:
            line = b.find("SourceLine")
        msg = b.find("LongMessage")
        rows.append({
            "war": war, "tipo": b.get("type"), "categoria": b.get("category"),
            "prioridad": int(b.get("priority", "0") or 0), "rango": int(b.get("rank", "0") or 0),
            "clase": cls.get("classname") if cls is not None else None,
            "metodo": meth.get("name") if meth is not None else None,
            "linea": int(line.get("start")) if line is not None and line.get("start") else None,
            "mensaje": (msg.text or "").strip() if msg is not None else "",
        })
    err = root.find("Errors")
    errors = {
        "errores": int(err.get("errors", "0")) if err is not None else 0,
        "clases_faltantes": int(err.get("missingClasses", "0")) if err is not None else 0,
        "detalle": [(e.findtext("ErrorMessage") or "").strip()[:300] for e in root.iter("Error")],
    }
    return rows, errors


def run_bytecode() -> int:
    t0 = time.time()
    work = paths.work()
    reg = _registry()
    recs, prefix = _context(work)
    out_dir = work / "raw" / "spotbugs"
    shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True)
    heap = int(os.environ.get("SPOTBUGS_HEAP_MB", "3072"))
    todo = [(r, own_targets(work, r)) for r in recs]
    skipped = [r["war"] for r, t in todo if not t]
    todo = [(r, t) for r, t in todo if t]
    if not prefix:
        log.warning("sin prefijo de paquete propio: SpotBugs analiza todas las clases de WEB-INF/classes")

    def one(item):
        rec, targets = item
        war = rec["war"]
        aux = out_dir / f"{war}.aux.txt"
        aux.write_text("\n".join(str(j) for j in lib_jars(work, war)) + "\n", encoding="utf-8")
        rc, dur = _run(spotbugs_cmd(war, targets, aux, out_dir, prefix, heap), out_dir / f"{war}.log", reg)
        res = {"war": war, "rc": rc, "duracion_s": dur}
        xml = out_dir / f"{war}.xml"
        if rc == 0 and xml.is_file():
            rows, errs = parse_spotbugs(xml, war)
            res.update(rows=rows, errores=errs)
        return res

    results = _parallel(one, todo, default=1)
    rows = [r for res in results for r in res.get("rows", [])]
    failed = [res["war"] for res in results if "rows" not in res]
    det_errors = {res["war"]: res["errores"] for res in results
                  if res.get("errores", {}).get("errores")}
    sec = [r for r in rows if r["categoria"] == "SECURITY"]
    summary = {
        "total": len(rows), "security": len(sec),
        "security_por_tipo": dict(Counter(r["tipo"] for r in sec).most_common()),
        "por_categoria": dict(sorted(Counter(r["categoria"] for r in rows).items())),
        "por_tipo": dict(Counter(r["tipo"] for r in rows).most_common()),
        "por_war": dict(sorted(Counter(r["war"] for r in rows).items())),
    }
    key = lambda r: (r["war"], r["tipo"], r["clase"] or "", r["metodo"] or "", r["linea"] or 0)  # noqa: E731
    (work / "spotbugs_seguridad.json").write_text(
        json.dumps(sorted(sec, key=key), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (work / "spotbugs_resumen.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    for war, e in det_errors.items():
        log.warning("SpotBugs en %s: %d errores de detector (se continúa; ver raw/spotbugs/%s.log)",
                    war, e["errores"], war)
    details = {"wars": len(todo), "omitidos_sin_clases": skipped, "prefijo": prefix,
               "resumen": {k: summary[k] for k in ("total", "security", "security_por_tipo")},
               "advertencias_detector": det_errors, "fallidos": failed}
    if not todo:
        status.write("bytecode", status.OMITIDA, started=t0, details={**details, "nota": "sin clases propias"})
    elif failed:
        status.write("bytecode", status.FALLO, started=t0,
                     details={**details, "error": f"SpotBugs falló en {len(failed)} WAR"})
    else:
        status.write("bytecode", status.OK, started=t0, details=details)
    log.info("bytecode: %d WAR, %d avisos, %d SECURITY", len(todo), len(rows), len(sec))
    return 0


# ---------------------------------------------------------------- Vineflower + jdeps

def vineflower_cmd(src: Path, dst: Path) -> list[str]:
    threads = os.environ.get("PARALLELISM", "2")
    return ["java", "-jar", VINEFLOWER_JAR, "--bytecode-source-mapping=1", "--dump-code-lines=1",
            "--log-level=warn", f"--thread-count={threads}", str(src), str(dst)]


def jdeps_cmd(war_dir: Path, targets: list[Path], jars: list[Path]) -> list[str]:
    cp = os.pathsep.join(str(j) for j in jars)
    cmd = ["jdeps", "--multi-release", "21", "--ignore-missing-deps", "-summary"]
    if cp:
        cmd += ["-cp", cp]
    return cmd + [str(t) for t in targets] + [str(j) for j in jars]


_EDGE = re.compile(r"^(\S+)\s+->\s+(\S+)")


def parse_jdeps_summary(text: str) -> list[tuple[str, str]]:
    return [(m.group(1), m.group(2)) for m in map(_EDGE.match, text.splitlines()) if m]


def unreferenced_jars(edges: list[tuple[str, str]], jar_names: list[str]) -> list[str]:
    """JAR que ningún otro archivo (clases propias u otro JAR) referencia."""
    inbound = {dst for src, dst in edges if src != dst}
    return sorted(j for j in jar_names if j not in inbound)


def run_decompile() -> int:
    t0 = time.time()
    work = paths.work()
    reg = _registry()
    recs, _ = _context(work)
    decomp, jdir = work / "decomp", work / "raw" / "jdeps"
    for d in (decomp, jdir):
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True)
    todo = [(r, own_targets(work, r)) for r in recs]
    todo = [(r, t) for r, t in todo if t]

    def one(item):
        rec, targets = item
        war = rec["war"]
        res = {"war": war, "vineflower": [], "jdeps": None}
        for t in targets:
            name = "classes" if t.name == "classes" else t.name
            rc, dur = _run(vineflower_cmd(t, decomp / war / name), jdir.parent / "vineflower" / f"{war}-{name}.log", reg)
            res["vineflower"].append({"objetivo": name, "rc": rc, "duracion_s": dur})
        jars = lib_jars(work, war)
        rc, dur = _run(jdeps_cmd(work / "wars" / war, targets, jars), jdir / f"{war}.txt", reg)
        res["jdeps"] = {"rc": rc, "duracion_s": dur}
        if rc == 0:
            edges = parse_jdeps_summary((jdir / f"{war}.txt").read_text(encoding="utf-8"))
            names = [j.name for j in jars]
            unref = unreferenced_jars(edges, names)
            libs = []
            for j in jars:
                if j.name in unref:
                    info = stack.jar_info(j, j.parent.name)
                    if info.group and info.artifact:
                        libs.append(f"{info.group}:{info.artifact}")
            res["no_referenciadas"] = sorted(set(libs))
        return res

    results = _parallel(one, todo)
    unref = {r["war"]: r["no_referenciadas"] for r in results if "no_referenciadas" in r}
    (jdir / "no_referenciadas.json").write_text(
        json.dumps(unref, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    vf_failed = [f"{r['war']}/{v['objetivo']}" for r in results for v in r["vineflower"] if v["rc"] != 0]
    jd_failed = [r["war"] for r in results if r["jdeps"]["rc"] != 0]
    files = sum(1 for _ in decomp.rglob("*.java"))
    details = {"wars": len(todo), "archivos_java": files, "vineflower_fallidos": vf_failed,
               "jdeps_sin_datos": jd_failed,
               "no_referenciadas": {w: len(v) for w, v in unref.items()}}
    for w in jd_failed:
        log.warning("jdeps falló en %s: la regla G-04 no se aplica a ese WAR", w)
    if not todo:
        status.write("decompile", status.OMITIDA, started=t0, details={**details, "nota": "sin clases propias"})
    elif vf_failed:
        status.write("decompile", status.FALLO, started=t0,
                     details={**details, "error": f"Vineflower falló en {len(vf_failed)} objetivos"})
    else:
        status.write("decompile", status.OK, started=t0, details=details)
    log.info("decompile: %d WAR, %d archivos .java, jdeps sin datos en %d", len(todo), files, len(jd_failed))
    return 0


# ---------------------------------------------------------------- PMD

def pmd_cmd(src: Path, report: Path) -> list[str]:
    return ["pmd", "check", "--no-cache", "--no-progress", "--no-fail-on-violation",
            "--threads", os.environ.get("PARALLELISM", "2"), "-R", PMD_RULESET,
            "-d", str(src), "-f", "json", "-r", str(report)]


def parse_pmd(doc: dict, war: str, base: Path) -> tuple[list[dict], list[dict]]:
    rows = []
    for f in doc.get("files") or []:
        fname = f.get("filename", "")
        try:
            rel = str(Path(fname).relative_to(base))
        except ValueError:
            rel = Path(fname).name
        for v in f.get("violations") or []:
            rows.append({"war": war, "archivo": rel, "linea": v.get("beginline"), "regla": v.get("rule"),
                         "conjunto": v.get("ruleset"), "prioridad": v.get("priority"),
                         "clase": v.get("class"), "metodo": v.get("method"),
                         "mensaje": (v.get("description") or "")[:300]})
    errors = [{"war": war, "archivo": Path(e.get("filename", "")).name, "mensaje": (e.get("message") or "")[:200]}
              for e in (doc.get("processingErrors") or [])]
    return rows, errors


def run_pmd() -> int:
    t0 = time.time()
    work = paths.work()
    reg = _registry()
    decomp, out = work / "decomp", work / "raw" / "pmd"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    src_dirs = sources.java_dirs(work)
    if src_dirs:
        objetivo = "fuente"
        targets = [(f"{sid}-{i}" if sum(1 for s_, _ in src_dirs if s_ == sid) > 1 else sid, d, work / "src" / sid)
                   for i, (sid, d) in enumerate(src_dirs)]
    else:
        objetivo = "descompilado"
        targets = [(d.name, d, d) for d in sorted(decomp.iterdir()) if d.is_dir()] if decomp.is_dir() else []
    if not targets:
        status.write("pmd", status.OMITIDA, started=t0, details={"nota": "sin fuente ni código descompilado"})
        return 0
    rows, errors, failed = [], [], []
    for name, w, rel_base in targets:
        rep = out / f"{name}.json"
        rc, _ = _run(pmd_cmd(w, rep), out / f"{name}.log", reg)
        if rc != 0 or not rep.is_file():
            failed.append(name)
            continue
        r, e = parse_pmd(json.loads(rep.read_text(encoding="utf-8")), rel_base.name, rel_base)
        for row in r:
            row["origen"] = objetivo
        rows += r
        errors += e
    summary = {"total": len(rows), "por_regla": dict(Counter(r["regla"] for r in rows).most_common()),
               "por_war": dict(sorted(Counter(r["war"] for r in rows).items())),
               "errores_de_proceso": len(errors), "indicativo": True, "objetivo": objetivo}
    (work / "pmd_resumen.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                                           encoding="utf-8")
    (work / "pmd_violaciones.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2) + "\n",
                                               encoding="utf-8")
    details = {"wars": len(targets), "objetivo": objetivo, "resumen": {k: summary[k] for k in ("total", "por_regla", "errores_de_proceso")},
               "fallidos": failed}
    if errors:
        log.warning("PMD: %d archivos no se pudieron analizar (%s); se continúa", len(errors), objetivo)
    if failed:
        status.write("pmd", status.FALLO, started=t0, details={**details, "error": f"PMD falló en {len(failed)} WAR"})
    else:
        status.write("pmd", status.OK, started=t0, details=details)
    log.info("pmd: %d violaciones en %d objetivos (%s, indicativo)", len(rows), len(targets), objetivo)
    return 0
