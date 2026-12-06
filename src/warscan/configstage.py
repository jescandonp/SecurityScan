"""Etapas `config`, `secrets`, `sql` y `license` (imagen warscan-core; spec v2 §5.3.5, §5.3.6).

- config: propiedades de cada WAR y de sus JAR internos → reglas CFG-* (cfgrules), filas de
  `Config_secretos` enmascaradas y registro de secretos (los literales sensibles quedan en
  /work/secrets/registry.json para que ninguna salida los muestre).
- secrets: llaves privadas, keystores y Gitleaks (`--redact`) sobre el material desempaquetado.
- sql: análisis estático de los .sql de la entrega (sentencias destructivas, reversa).
- license: licencias del SBOM (Syft) y de Trivy; AGPL/GPL/SSPL y lista de artefactos conocidos.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from . import cfgrules, findings, paths, status
from .configmask import mask_config
from .findings import Finding
from .masking import SecretRegistry
from .props import parse_config

log = logging.getLogger("warscan.config")
_CONFIG = re.compile(r"^(application|bootstrap)(-(?P<p>[\w.\-]+))?\.(properties|ya?ml)$")
_KEYSTORE_EXT = (".jks", ".p12", ".pfx", ".keystore", ".jceks", ".bks")
_PEM_EXT = (".pem", ".key", ".crt", ".cer")
_PRIVATE_KEY = re.compile(rb"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")


def _load_json(f: Path, default):
    return json.loads(f.read_text(encoding="utf-8")) if f.is_file() else default


def config_files(work: Path, war: str) -> list[tuple[Path, str]]:
    """(ruta absoluta, ruta mostrada) de los application*/bootstrap* del WAR y sus JAR internos."""
    out = []
    classes = work / "wars" / war / "WEB-INF" / "classes"
    for base in (classes, classes / "config"):
        if base.is_dir():
            out += [(p, p.relative_to(work / "wars" / war).as_posix())
                    for p in sorted(base.iterdir()) if p.is_file() and _CONFIG.match(p.name)]
    jars = work / "jars" / war
    if jars.is_dir():
        for j in sorted(d for d in jars.iterdir() if d.is_dir()):
            for base in (j, j / "config", j / "BOOT-INF" / "classes"):
                if base.is_dir():
                    out += [(p, f"{j.name}.jar!/{p.relative_to(j).as_posix()}")
                            for p in sorted(base.iterdir()) if p.is_file() and _CONFIG.match(p.name)]
    return out


def _profile(name: str) -> str:
    m = _CONFIG.match(name)
    return (m.group("p") or "default") if m else "default"


def _swagger_lib(work: Path, war: str) -> bool:
    lib = work / "wars" / war / "WEB-INF" / "lib"
    return lib.is_dir() and any(re.match(r"(springdoc-openapi|springfox-swagger|swagger-ui)", p.name)
                                for p in lib.glob("*.jar"))


def _finding_from(m: cfgrules.Merged) -> Finding:
    rule = m.rule
    sev = rule.severity
    if rule.id == "CFG-ACTUATOR" and any(
            set(h.detalle[len("expone "):].split(", ")) & cfgrules._SENSITIVE_ENDPOINTS for h in m.hits):
        sev = "media"
    evidence = [{"war": h.war, "archivo": h.archivo, "clave": h.clave, "perfil": h.perfil,
                 "detalle": h.detalle} for h in sorted(m.hits, key=lambda h: (h.war, h.archivo, h.clave))]
    return Finding(id=rule.id, category="CFG", severity_raw=sev, title=rule.title,
                   description=rule.description, components=m.wars, evidence=evidence,
                   recommendation=rule.recommendation, sources=["config"],
                   positive_control=rule.positive)


def run_config() -> int:
    t0 = time.time()
    work = paths.work()
    reg = SecretRegistry.load(paths.registry_file())
    recs = _load_json(work / "stack.json", None)
    if recs is None:
        status.write("config", status.FALLO, started=t0, details={"error": "falta stack.json (prepare)"})
        return 0
    files, rows = [], []
    for rec in recs:
        war = rec["war"]
        for p, shown in config_files(work, war):
            text = p.read_text(encoding="utf-8", errors="replace")
            try:
                masked = mask_config(p.name, text, reg)
            except Exception:  # noqa: BLE001 - YAML inválido: se anota y se sigue
                log.warning("%s/%s: configuración ilegible", war, shown)
                continue
            files.append(cfgrules.ConfigFile(war, shown, _profile(p.name), parse_config(p.name, text)))
            for mp in masked:
                pure_ref = mp.valor.startswith("ref:${") and "default" not in mp.valor
                if not mp.sensible or pure_ref or mp.longitud == 0:
                    continue
                tipo = "credencial de BD" if cfgrules._DB_CRED.search(mp.clave) else \
                    ("URL de conexión" if re.search(r"url|uri", mp.clave, re.I) else "secreto o clave")
                rows.append({"war": war, "archivo": shown, "clave": mp.clave, "tipo": tipo,
                             "valor": mp.valor_hoja, "longitud": mp.longitud})
    reg.save(paths.registry_file())
    default_profiles = {r["war"]: r.get("perfil_por_defecto") for r in recs}
    hits, pos = cfgrules.evaluate(files, default_profiles, {r["war"]: _swagger_lib(work, r["war"]) for r in recs})
    items = [_finding_from(m) for m in cfgrules.merge(hits + pos)]
    findings.write(work, "config", items)
    (work / "config_secretos.json").write_text(
        json.dumps(sorted(rows, key=lambda r: (r["war"], r["archivo"], r["clave"])), ensure_ascii=False,
                   indent=2) + "\n", encoding="utf-8")
    status.write("config", status.OK, started=t0, details={
        "archivos": len(files), "filas_config_secretos": len(rows),
        "hallazgos": {f.id: len(f.components) for f in items}})
    log.info("config: %d archivos, %d filas sensibles, %d reglas con hallazgos", len(files), len(rows), len(items))
    return 0


# ---------------------------------------------------------------- secrets

def key_material(root: Path, label: str) -> list[dict]:
    out = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        low = p.name.lower()
        rel = f"{label}/{p.relative_to(root).as_posix()}"
        if low.endswith(_KEYSTORE_EXT):
            out.append({"archivo": rel, "tipo": "keystore", "clave": "-", "valor": "(archivo binario)",
                        "longitud": p.stat().st_size})
        elif low.endswith(_PEM_EXT) or (p.stat().st_size < 200_000 and low.endswith((".txt", ".properties", ".yml"))):
            try:
                if _PRIVATE_KEY.search(p.read_bytes()[:200_000]):
                    out.append({"archivo": rel, "tipo": "llave privada", "clave": "-",
                                "valor": "<llave privada PEM redactada>", "longitud": p.stat().st_size})
            except OSError:
                pass
    return out


def gitleaks(root: Path) -> tuple[list[dict], str | None]:
    exe = shutil.which("gitleaks")
    if not exe:
        return [], "gitleaks no está en la imagen"
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "gl.json"
        cmd = [exe, "dir", str(root), "--no-banner", "--redact", "--log-level", "error",
               "--report-format", "json", "--report-path", str(report), "--exit-code", "0",
               "--max-target-megabytes", os.environ.get("GITLEAKS_MAX_MB", "20")]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0 or not report.is_file():
            return [], f"gitleaks terminó con código {res.returncode}"
        found = json.loads(report.read_text() or "[]")
    rows = []
    for f in found:
        rel = Path(f.get("File", ""))
        try:
            rel = rel.resolve().relative_to(root.resolve())
        except ValueError:
            rel = Path(rel.name)
        # Nada del secreto: ni Secret ni Match ni Line (con --redact ya vienen tapados, igual se omiten).
        rows.append({"archivo": rel.as_posix(), "tipo": f"gitleaks:{f.get('RuleID', '?')}",
                     "clave": "-", "valor": "<redactado>", "longitud": None,
                     "linea": f.get("StartLine")})
    # Gitleaks recorre en paralelo: se ordena para que dos corridas den lo mismo (AC-T3).
    rows.sort(key=lambda r: (r["archivo"], r["linea"] or 0, r["tipo"]))
    return rows, None


def git_history_blobs(repo: Path, dest: Path, max_blob: int = 2_000_000,
                      max_commits: int = 5000) -> tuple[int, str | None]:
    """Escribe en dest/<commit>/<ruta> cada versión ANTERIOR de un archivo que difiere de HEAD
    (lo que Gitleaks en modo dir no ve). Lectura pura con dulwich: sin binario git ni red."""
    try:
        from dulwich.repo import Repo
    except ImportError:
        return 0, "dulwich no está en la imagen"
    try:
        r = Repo(str(repo))
        head_blobs = set()
        try:
            head_tree = r[r.head()].tree
            for e in r.object_store.iter_tree_contents(head_tree):
                head_blobs.add(e.sha)
        except KeyError:
            pass
        refs = [sha for name, sha in r.get_refs().items() if name.startswith((b"refs/heads/", b"refs/tags/"))
                or name == b"HEAD"]
        seen, n = set(), 0
        for i, entry in enumerate(r.get_walker(include=list(set(refs)))):
            if i >= max_commits:
                break
            c = entry.commit
            for e in r.object_store.iter_tree_contents(c.tree):
                if e.mode == 0o160000 or e.sha in head_blobs or e.sha in seen:   # submódulos: sin blob
                    continue
                seen.add(e.sha)
                blob = r.object_store[e.sha]
                data = blob.as_raw_string()
                if len(data) > max_blob or b"\0" in data[:8000]:
                    continue
                path = e.path.decode("utf-8", "replace").lstrip("/")
                if ".." in Path(path).parts:
                    continue
                target = dest / c.id.decode()[:12] / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                n += 1
        return n, None
    except Exception as exc:  # noqa: BLE001 - repositorio corrupto o no estándar
        return 0, f"historial git ilegible ({exc.__class__.__name__})"


def run_secrets() -> int:
    t0 = time.time()
    work = paths.work()
    rows, errors = [], []
    for base, label in ((work / "wars", "wars"), (work / "jars", "jars")):
        if base.is_dir():
            rows += key_material(base, label)
    gl, err = gitleaks(work / "wars") if (work / "wars").is_dir() else ([], None)
    if err:
        errors.append(err)
    rows += [{**r, "archivo": f"wars/{r['archivo']}"} for r in gl]
    # Modo fuente: árbol completo y, si viene .git, el historial (un secreto borrado sigue ahí).
    src = work / "src"
    hist_rows: list[dict] = []
    if src.is_dir() and any(src.iterdir()):
        rows += key_material(src, "src")
        gl, err = gitleaks(src)
        if err:
            errors.append(err)
        rows += [{**r, "archivo": f"src/{r['archivo']}"} for r in gl if "/.git/" not in f"/{r['archivo']}"]
        for repo in sorted(d for d in src.iterdir() if (d / ".git").is_dir()):
            with tempfile.TemporaryDirectory() as tmp:
                n, herr = git_history_blobs(repo, Path(tmp))
                if herr:
                    errors.append(f"{repo.name}: {herr}")
                    continue
                gl, err = gitleaks(Path(tmp)) if n else ([], None)
                if err:
                    errors.append(err)
                hist_rows += [{**r, "archivo": f"src/{repo.name}@{r['archivo']}", "tipo": "historial:" + r["tipo"]}
                              for r in gl]
    rows += hist_rows
    for r in rows:
        parts = r["archivo"].split("/")
        r["war"] = parts[1].split("@")[0] if len(parts) > 1 else "?"
    (work / "secretos.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    items = []
    keys = [r for r in rows if r["tipo"] in ("keystore", "llave privada")]
    if keys:
        items.append(Finding(id="CFG-KEY-MATERIAL", category="CFG", severity_raw="alta",
                             title="Llaves privadas o keystores empaquetados",
                             description=f"{len(keys)} archivos con material criptográfico dentro de la entrega.",
                             components=sorted({r["war"] for r in keys}),
                             evidence=[{"war": r["war"], "archivo": r["archivo"], "tipo": r["tipo"]} for r in keys],
                             recommendation="Sacar llaves y keystores del paquete; montarlos desde el servidor "
                                            "o un gestor de secretos y rotarlos.", sources=["secrets"]))
    leaks = [r for r in rows if r["tipo"].startswith("gitleaks:")]   # el historial va aparte
    if leaks:
        items.append(Finding(id="CFG-SECRET-PATTERN", category="CFG", severity_raw="media",
                             title="Cadenas con forma de secreto en el paquete",
                             description=f"Gitleaks encontró {len(leaks)} cadenas con forma de clave/token "
                                         "(valores redactados; revisar si son reales).",
                             components=sorted({r["war"] for r in leaks}),
                             evidence=[{"war": r["war"], "archivo": r["archivo"], "tipo": r["tipo"],
                                        "linea": r.get("linea")} for r in leaks],
                             recommendation="Confirmar cada coincidencia; si es real, retirarla y rotarla.",
                             sources=["gitleaks"], needs_confirmation=True))
    if hist_rows:
        items.append(Finding(id="CFG-SECRET-HISTORY", category="CFG", severity_raw="alta",
                             title="Secretos en el historial de git del fuente",
                             description=f"{len(hist_rows)} cadenas con forma de secreto en versiones anteriores "
                                         "de archivos del repositorio entregado. Borrarlas del último commit no "
                                         "las elimina: cualquiera con el repositorio las recupera.",
                             components=sorted({r["war"] for r in hist_rows}),
                             evidence=[{"war": r["war"], "archivo": r["archivo"], "tipo": r["tipo"],
                                        "linea": r.get("linea")} for r in hist_rows],
                             recommendation="Rotar los secretos y limpiar el historial (git filter-repo) antes de "
                                            "volver a entregar el repositorio.",
                             sources=["gitleaks"], needs_confirmation=True))
    findings.write(work, "secrets", items)
    details = {"filas": len(rows), "keystores_o_llaves": len(keys), "gitleaks": len(leaks),
               "historial_git": len(hist_rows)}
    if errors:
        status.write("secrets", status.FALLO, started=t0, details={**details, "error": "; ".join(errors)})
    else:
        status.write("secrets", status.OK, started=t0, details=details)
    log.info("secrets: %d llaves/keystores, %d coincidencias de Gitleaks", len(keys), len(leaks))
    return 0


# ---------------------------------------------------------------- sql

_STMT_SPLIT = re.compile(r";\s*(?:\n|$)|^\s*/\s*$", re.M)
_COMMENT = re.compile(r"--[^\n]*|/\*.*?\*/", re.S)


def analyze_sql(text: str) -> dict:
    """v1.0 §5.4.4: cuenta sentencias y marca las destructivas. Sin ejecutar nada."""
    clean = _COMMENT.sub(" ", text)
    stmts = [s.strip() for s in _STMT_SPLIT.split(clean) if s and s.strip()]
    kinds: dict[str, int] = {}
    flags = []
    for s in stmts:
        head = re.match(r"\s*(\w+)(?:\s+(\w+))?", s)
        verb = (head.group(1) if head else "?").upper()
        kinds[verb] = kinds.get(verb, 0) + 1
        up = re.sub(r"\s+", " ", s.upper())
        if verb in ("DROP", "TRUNCATE", "GRANT", "REVOKE"):
            flags.append(verb)
        elif verb in ("DELETE", "UPDATE") and " WHERE " not in f" {up} ":
            flags.append(f"{verb} sin WHERE")
        elif verb == "DELETE":
            flags.append("DELETE")
        elif verb == "ALTER" and re.search(r"\bMODIFY\b", up):
            flags.append("ALTER MODIFY (revisar si reduce tamaño)")
    return {"sentencias": len(stmts), "por_tipo": dict(sorted(kinds.items())), "marcas": flags,
            "menciona_reversa": bool(re.search(r"rollback|reversa|undo", text, re.I))}


def run_sql() -> int:
    t0 = time.time()
    work = paths.work()
    sql_dir = work / "sql"
    files = sorted(sql_dir.glob("*.sql")) if sql_dir.is_dir() else []
    if not files:
        findings.write(work, "sql", [])
        status.write("sql", status.OMITIDA, started=t0, details={"nota": "la entrega no trae .sql"})
        return 0
    res = {f.name: analyze_sql(f.read_text(encoding="utf-8", errors="replace")) for f in files}
    rollback_file = any(re.search(r"rollback|reversa|undo", n, re.I) for n in res)
    destructive = {n: r["marcas"] for n, r in res.items() if r["marcas"]}
    sev = "media" if destructive else "informativa"
    total = sum(r["sentencias"] for r in res.values())
    desc = (f"{len(res)} scripts SQL con {total} sentencias. "
            + ("Operaciones a revisar: " + "; ".join(f"{n}: {', '.join(sorted(set(m)))}" for n, m in destructive.items())
               if destructive else "Sin operaciones destructivas.")
            + ("" if rollback_file or any(r["menciona_reversa"] for r in res.values())
               else " No se encontró script de reversa."))
    items = [Finding(id="SQL-DELTA", category="SQL", severity_raw=sev, title="Script SQL de la entrega",
                     description=desc, components=sorted(res),
                     evidence=[{"archivo": n, "sentencias": r["sentencias"], "por_tipo": r["por_tipo"]}
                               for n, r in res.items()],
                     recommendation="Revisar con el DBA las operaciones marcadas y acompañar un script de reversa.",
                     sources=["sql"])]
    findings.write(work, "sql", items)
    (work / "sql_resumen.json").write_text(json.dumps(res, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                                           encoding="utf-8")
    status.write("sql", status.OK, started=t0, details={"scripts": len(res), "sentencias": total,
                                                         "con_operaciones_a_revisar": len(destructive)})
    return 0


# ---------------------------------------------------------------- license

COPYLEFT = re.compile(r"\b(A?GPL|SSPL|LGPL|EUPL|OSL|CDDL|EPL|MPL)\b|GNU (Affero )?General Public", re.I)
STRONG = re.compile(r"\bAGPL|Affero|\bSSPL|\bGPL(?!.*(?:classpath|exception))", re.I)
KNOWN_COMMERCIAL = {  # artefacto → nota (v1.0 §5.4.5)
    "com.itextpdf": "iText 7: AGPL salvo licencia comercial",
    "com.itextpdf.html2pdf": "pdfHTML: AGPL salvo licencia comercial",
}
OLD_RELATED = {"org.apache.pdfbox:pdfbox": "2.0.30"}   # versión mínima recomendada


def sbom_licenses(path: Path) -> list[dict]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    out = []
    for c in doc.get("components") or []:
        if c.get("type") != "library":
            continue
        names = []
        for lic in c.get("licenses") or []:
            if "license" in lic:
                names.append(lic["license"].get("id") or lic["license"].get("name") or "")
            elif "expression" in lic:
                names.append(lic["expression"])
        out.append({"libreria": f"{c.get('group') + ':' if c.get('group') else ''}{c.get('name')}",
                    "version": c.get("version"), "licencias": [n for n in names if n]})
    return out


def trivy_licenses(path: Path) -> dict[str, list[str]]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    out: dict[str, list[str]] = {}
    for r in doc.get("Results") or []:
        for p in r.get("Packages") or []:
            if p.get("Licenses"):
                out.setdefault(p.get("Name", ""), [])
                out[p["Name"]] += [x for x in p["Licenses"] if x not in out[p["Name"]]]
    return out


def _vt(v: str | None) -> tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.\-]", v or "0")[:4])


def run_license() -> int:
    t0 = time.time()
    work = paths.work()
    sboms = sorted((work / "sbom").glob("*.cdx.json")) if (work / "sbom").is_dir() else []
    if not sboms:
        findings.write(work, "license", [])
        status.write("license", status.OMITIDA, started=t0, details={"nota": "sin SBOM (deps no corrió)"})
        return 0
    libs: dict[tuple[str, str], dict] = {}
    for s in sboms:
        war = s.name[:-len(".cdx.json")]
        tl = {}
        t = work / "raw" / "trivy" / f"{war}.json"
        if t.is_file():
            tl = trivy_licenses(t)
        for row in sbom_licenses(s):
            k = (row["libreria"], row["version"] or "?")
            e = libs.setdefault(k, {"libreria": k[0], "version": k[1], "licencias": set(), "wars": set()})
            e["licencias"] |= set(row["licencias"]) | set(tl.get(row["libreria"], []))
            e["wars"].add(war)
    table = [{**e, "licencias": sorted(e["licencias"]), "wars": sorted(e["wars"])} for e in libs.values()]
    flagged = []
    for e in table:
        group = e["libreria"].split(":")[0]
        note = next((n for g, n in KNOWN_COMMERCIAL.items() if group == g or group.startswith(g + ".")), None)
        strong = [lic for lic in e["licencias"] if STRONG.search(lic)]
        if note or strong:
            flagged.append({**e, "nota": note or f"licencia {', '.join(strong)}"})
        minv = OLD_RELATED.get(e["libreria"])
        if minv and _vt(e["version"]) < _vt(minv):
            flagged.append({**e, "nota": f"versión antigua (recomendado ≥ {minv})"})
    (work / "licencias.json").write_text(json.dumps(sorted(table, key=lambda e: e["libreria"]), ensure_ascii=False,
                                                    indent=2) + "\n", encoding="utf-8")
    items = []
    if flagged:
        items.append(Finding(
            id="LIC-COPYLEFT", category="LIC", severity_raw="informativa",
            title="Librerías con licencia restrictiva o comercial",
            description="; ".join(f"{f['libreria']} {f['version']}: {f['nota']}" for f in flagged),
            components=sorted({w for f in flagged for w in f["wars"]}),
            evidence=[{"libreria": f["libreria"], "version": f["version"], "nota": f["nota"]} for f in flagged],
            recommendation="Consultar a jurídica. Alternativa técnica: OpenPDF o PDFBox actualizado. "
                           "La herramienta no emite dictamen legal.", sources=["sbom", "trivy"]))
    findings.write(work, "license", items)
    status.write("license", status.OK, started=t0, details={"librerias": len(table), "marcadas": len(flagged),
                                                             "sin_licencia": sum(1 for e in table if not e["licencias"])})
    return 0

