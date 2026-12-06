"""Etapa `frontend` (imagen warscan-sast; spec v2 §5.3.4).

Por cada WAR con front: Retire.js 6.1.2 con las firmas de warscan-db (/db/retire, sin red),
source maps publicados, `unsafe-inline` en la CSP del index.html y tokens en localStorage o
sessionStorage. Además busca cabeceras de seguridad en el backend (código descompilado y
configuración). El inventario de librerías y su cruce con Trivy lo hacen prepare y deps.
"""
from __future__ import annotations

import json
import logging
import re
import shutil
import subprocess
import time
from pathlib import Path

from . import findings, paths, status
from .findings import Finding
from .masking import SecretRegistry, sanitize_text

log = logging.getLogger("warscan.front")
_TOKEN_STORE = re.compile(rb"(localStorage|sessionStorage)\s*\.\s*setItem\s*\(\s*[\"'`]([^\"'`]{0,60}?"
                          rb"(token|jwt|auth|bearer|session|credential)[^\"'`]{0,60}?)[\"'`]", re.I)
_CSP_META = re.compile(r"<meta[^>]+http-equiv\s*=\s*[\"']Content-Security-Policy[\"'][^>]*>", re.I)
_HEADER_HINTS = {
    "csp": re.compile(r"Content-Security-Policy|contentSecurityPolicy\s*\(", re.I),
    "hsts": re.compile(r"Strict-Transport-Security|httpStrictTransportSecurity\s*\(|\.hsts\s*\(", re.I),
    "frame": re.compile(r"X-Frame-Options|frameOptions\s*\(", re.I),
    "nosniff": re.compile(r"X-Content-Type-Options|contentTypeOptions\s*\(", re.I),
}
_HEADERS_OFF = re.compile(r"headers\s*\(\s*\)\s*\.\s*disable\s*\(|frameOptions\s*\(\s*\)\s*\.\s*disable\s*\(|"
                          r"headers\s*\(\s*\w+\s*->\s*\w+\s*\.\s*disable\s*\(", re.I)


def retire_cmd(path: Path, jsrepo: Path, out: Path) -> list[str]:
    return ["retire", "--path", str(path), "--jsrepo", str(jsrepo), "--outputformat", "json",
            "--outputpath", str(out), "--exitwith", "0", "--ignore", "WEB-INF,META-INF"]


def parse_retire(doc: dict, war: str) -> list[dict]:
    rows = []
    for d in doc.get("data") or []:
        for r in d.get("results") or []:
            for v in r.get("vulnerabilities") or []:
                ids = v.get("identifiers") or {}
                rows.append({"war": war, "archivo": Path(d.get("file", "")).name,
                             "componente": r.get("component"), "version": r.get("version"),
                             "severidad": v.get("severity"), "cve": sorted(ids.get("CVE") or []),
                             "resumen": (ids.get("summary") or "")[:200]})
    return rows


def scan_bundle(root: Path) -> dict:
    tokens, maps, csp = set(), 0, []
    for f in root.rglob("*"):
        if not f.is_file() or "WEB-INF" in f.parts or "META-INF" in f.parts:
            continue
        if f.name.endswith(".js.map"):
            maps += 1
        elif f.suffix == ".js":
            for m in _TOKEN_STORE.finditer(f.read_bytes()):
                tokens.add((m.group(1).decode(), m.group(2).decode()[:60], f.name))
        elif f.suffix in (".html", ".htm"):
            for m in _CSP_META.finditer(f.read_text(encoding="utf-8", errors="replace")):
                if "unsafe-inline" in m.group(0).lower() or "unsafe-eval" in m.group(0).lower():
                    csp.append(f.relative_to(root).as_posix())
    return {"tokens": sorted(tokens), "source_maps": maps, "csp_unsafe": sorted(set(csp))}


def backend_headers(work: Path) -> dict:
    found = {k: [] for k in _HEADER_HINTS}
    off = []
    roots = [work / "decomp"] + [work / "wars"]
    for root in roots:
        if not root.is_dir():
            continue
        for f in root.rglob("*"):
            if not f.is_file() or f.suffix not in (".java", ".properties", ".yml", ".yaml", ".xml"):
                continue
            text = f.read_text(encoding="utf-8", errors="replace")
            rel = f.relative_to(work).as_posix()
            for k, rx in _HEADER_HINTS.items():
                if rx.search(text):
                    found[k].append(rel)
            if f.suffix == ".java" and _HEADERS_OFF.search(text):
                off.append(rel)
    return {"presentes": {k: sorted(set(v))[:20] for k, v in found.items()}, "desactivadas": sorted(set(off))}


def run() -> int:
    t0 = time.time()
    work, db = paths.work(), paths.db()
    reg = SecretRegistry.load(paths.registry_file())
    recs = json.loads((work / "stack.json").read_text(encoding="utf-8")) if (work / "stack.json").is_file() else None
    if recs is None:
        status.write("frontend", status.FALLO, started=t0, details={"error": "falta stack.json (prepare)"})
        return 0
    fronts = [r for r in recs if r.get("front")]
    out = work / "raw" / "retire"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    items: list[Finding] = []
    retire_rows, summary, problems = [], {}, []
    jsrepo = db / "retire" / "jsrepository.json"
    for r in fronts:
        war = r["war"]
        wdir = work / "wars" / war
        if jsrepo.is_file():
            rep = out / f"{war}.json"
            res = subprocess.run(retire_cmd(wdir, jsrepo, rep), capture_output=True, text=True, timeout=1800)
            (out / f"{war}.log").write_text(sanitize_text(res.stderr or "", reg), encoding="utf-8")
            if res.returncode != 0 or not rep.is_file():
                problems.append(f"Retire.js falló en {war} (rc={res.returncode})")
            else:
                retire_rows += parse_retire(json.loads(rep.read_text(encoding="utf-8") or "{}"), war)
        summary[war] = scan_bundle(wdir)
    retire_rows.sort(key=lambda r: (r["war"], r["archivo"], r["componente"] or "", r["version"] or "", r["cve"]))
    if fronts and not jsrepo.is_file():
        problems.append("warscan-db sin firmas de Retire.js (/db/retire/jsrepository.json)")
    headers = backend_headers(work)

    maps = {w: s["source_maps"] for w, s in summary.items() if s["source_maps"]}
    if maps:
        items.append(Finding(id="FRT-SOURCEMAPS", category="FRT", severity_raw="baja",
                             title="Source maps publicados con el front",
                             description="El front incluye archivos .js.map, que exponen el código fuente original.",
                             components=sorted(maps), evidence=[{"war": w, "archivos": n} for w, n in maps.items()],
                             recommendation="No desplegar los .js.map en producción (sourceMap: false en la "
                                            "configuración de build de producción).", sources=["frontend"]))
    toks = {w: s["tokens"] for w, s in summary.items() if s["tokens"]}
    if toks:
        items.append(Finding(id="FRT-TOKEN-STORAGE", category="FRT", severity_raw="media",
                             title="Tokens de sesión en Web Storage",
                             description="El front guarda tokens en localStorage/sessionStorage; cualquier XSS los lee.",
                             components=sorted(toks),
                             evidence=[{"war": w, "almacen": t[0], "clave": t[1], "archivo": t[2]}
                                       for w, ts in toks.items() for t in ts],
                             recommendation="Preferir cookie HttpOnly + Secure + SameSite; si no, sessionStorage "
                                            "con vida corta y CSP estricta.", sources=["frontend"]))
    csp = {w: s["csp_unsafe"] for w, s in summary.items() if s["csp_unsafe"]}
    if csp:
        items.append(Finding(id="FRT-CSP", category="FRT", severity_raw="baja",
                             title="CSP con unsafe-inline/unsafe-eval",
                             description="La política de seguridad de contenido del index.html permite scripts en línea.",
                             components=sorted(csp), evidence=[{"war": w, "archivo": a} for w, ls in csp.items() for a in ls],
                             recommendation="Usar nonces o hashes en lugar de unsafe-inline.", sources=["frontend"]))
    if headers["desactivadas"]:
        items.append(Finding(id="FRT-HEADERS-OFF", category="FRT", severity_raw="baja",
                             title="Cabeceras de seguridad desactivadas en Spring Security",
                             description="El código desactiva headers() o frameOptions().",
                             components=sorted({p.split("/")[1] for p in headers["desactivadas"]}),
                             evidence=[{"archivo": p} for p in headers["desactivadas"]],
                             recommendation="Mantener las cabeceras por defecto de Spring Security.",
                             sources=["frontend"]))
    present = [k for k, v in headers["presentes"].items() if v]
    if present:
        items.append(Finding(id="FRT-HEADERS", category="FRT", severity_raw="baja",
                             title="Cabeceras de seguridad configuradas (control positivo)",
                             description="Se encontró configuración de: " + ", ".join(present) +
                                         ". Faltan: " + (", ".join(k for k in _HEADER_HINTS if k not in present) or "ninguna") + ".",
                             components=[], evidence=[{"cabecera": k, "archivos": v[:5]} for k, v in headers["presentes"].items() if v],
                             recommendation="Confirmar en el servidor que las cabeceras llegan al navegador.",
                             sources=["frontend"], positive_control=True, needs_confirmation=True))
    if retire_rows:
        comps = sorted({(r["componente"], r["version"]) for r in retire_rows})
        items.append(Finding(id="FRT-RETIRE", category="FRT", severity_raw="media",
                             title="Librerías JavaScript con vulnerabilidades conocidas (Retire.js)",
                             description="; ".join(f"{c} {v}" for c, v in comps),
                             components=sorted({r["war"] for r in retire_rows}),
                             evidence=[{k: r[k] for k in ("war", "archivo", "componente", "version", "cve")}
                                       for r in retire_rows],
                             recommendation="Actualizar las librerías señaladas.", sources=["retire"]))
    findings.write(work, "frontend", items)
    (work / "retire.json").write_text(json.dumps(retire_rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (work / "front_resumen.json").write_text(json.dumps(
        {"fronts": summary, "cabeceras_backend": headers, "retire_resultados": len(retire_rows)},
        ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    details = {"fronts": len(fronts), "retire": len(retire_rows), "hallazgos": [f.id for f in items]}
    if problems:
        status.write("frontend", status.FALLO, started=t0, details={**details, "error": "; ".join(problems)})
    elif not fronts:
        status.write("frontend", status.OK, started=t0, details={**details, "nota": "sin front; solo cabeceras del backend"})
    else:
        status.write("frontend", status.OK, started=t0, details=details)
    log.info("frontend: %d fronts, %d resultados de Retire.js, %d hallazgos", len(fronts), len(retire_rows), len(items))
    return 0
