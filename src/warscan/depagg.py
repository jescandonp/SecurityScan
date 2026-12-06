"""Agregación de dependencias (spec v2 §5.3.1, §6; v1.0 §5.6): Trivy + Grype → CVE_detalle y DEP-*.

Pasos:
1. Lee raw/trivy/<war>.json y raw/grype/<war>.json y los normaliza a filas (librería g:a,
   versión, CVE) con severidad del escáner, versiones corregidas, título, KEV, EPSS y ubicación.
2. Deduplica por (librería, versión, CVE); fuente trivy, grype o trivy+grype. Solo Grype →
   `needs_confirmation` (G-06).
3. Aplica las reglas genéricas G-01…G-08 en orden (ninguna a un CVE en KEV) y luego las
   sobreescrituras del proyecto (overrides/<PROYECTO>.yaml). Cada fila deja `regla_ajuste`.
4. Un hallazgo DEP por librería (groupId:artifactId), con todos sus WAR y versiones.

Solo biblioteca estándar + pyyaml (lo carga `overrides`, imagen warscan-core).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .findings import Finding

ORDER = {"informativa": 0, "baja": 1, "media": 2, "alta": 3, "critica": 4}
NAMES = {v: k for k, v in ORDER.items()}
UNKNOWN = "desconocida"
_SCANNER_SEV = {
    "CRITICAL": "critica", "HIGH": "alta", "MEDIUM": "media", "LOW": "baja",
    "NEGLIGIBLE": "baja", "INFO": "baja", "INFORMATIONAL": "baja",  # §5.3.1: NEGLIGIBLE/INFO → LOW
}

# G-05: frameworks núcleo (mínimo Alta). El resto de librerías en línea sin soporte: mínimo Media.
CORE_ARTIFACTS = {
    "org.springframework:spring-core", "org.springframework:spring-beans",
    "org.springframework:spring-context", "org.springframework:spring-expression",
    "org.springframework:spring-web", "org.springframework:spring-webmvc",
    "org.springframework.boot:spring-boot",
    "org.springframework.security:spring-security-core",
    "org.springframework.security:spring-security-web",
    "org.springframework.security:spring-security-config",
    "com.fasterxml.jackson.core:jackson-databind",
}
# G-05: grupo Maven → componente con datos de fin de soporte (eol.json de prepare).
EOL_COMPONENT_BY_GROUP = (
    ("org.springframework.boot", "spring-boot"),
    ("org.springframework.security", "spring-security"),
    ("org.apache.tomcat.embed", "tomcat"),
    ("org.springframework", "spring-framework"),   # después de boot/security (prefijo)
)
# G-03: prefijo de artifactId de driver JDBC → proveedor (mismo mapa que stack.DRIVERS).
DRIVERS = {
    "ojdbc": "oracle", "mysql-connector": "mysql", "postgresql": "postgresql",
    "mssql-jdbc": "sqlserver", "mariadb-java-client": "mariadb", "h2": "h2", "db2jcc": "db2",
}
# G-02: grupos Maven que WebLogic suele traer en su propio classpath (supuesto S-29; ajustable con
# `weblogic_provee` en warscan.yaml). Si el WAR no los declara en prefer-application-packages,
# el servidor podría cargar su versión y no la empaquetada.
WEBLOGIC_PROVIDED_GROUPS = (
    "com.fasterxml.jackson", "org.glassfish", "org.eclipse.persistence", "org.slf4j",
    "org.apache.commons", "commons-", "antlr", "org.antlr", "javax.", "jakarta.",
    "org.hibernate.validator", "com.oracle.database", "org.codehaus.jackson",
)
TOOLS = ("trivy", "grype", "trivy-front", "trivy-src")
# trivy-front: package-lock sintético del front (heurística). trivy-src: lockfiles reales del fuente
# (modo fuente); de ahí solo se toman paquetes que no son Maven/Gradle: las librerías Java salen
# del WAR, que es lo que se despliega (y sin red Trivy no resuelve transitivas de Maven).
FRONT_TOOLS = {"trivy-front", "trivy-src"}
_JAVA_TYPES = {"pom", "gradle", "jar", "sbt", "gradle-lockfile"}
RULE_NAMES = {
    "G-01": "ruta_no_cargada", "G-02": "servidor_prefiere_suya", "G-03": "solo_perfil_no_prod",
    "G-04": "no_referenciado", "G-05": "linea_eol_sin_parche", "G-06": "solo_grype",
    "G-07": "critico_sin_evidencia", "G-08": "desconocida",
}


# ---------------------------------------------------------------- versiones

def _vkey(v: str) -> tuple:
    """Clave de orden tolerante: números como enteros, calificadores después (RELEASE/Final = final)."""
    parts = re.split(r"[.\-+_]", v.strip())
    out = []
    for p in parts:
        if p.isdigit():
            out.append((1, int(p), ""))
        elif p.lower() in ("release", "final", "ga", ""):
            continue
        else:
            out.append((0, 0, p.lower()))
    return tuple(out)


def major(v: str | None) -> str | None:
    m = re.match(r"\s*(\d+)", v or "")
    return m.group(1) if m else None


def minor_line(v: str | None) -> str | None:
    m = re.match(r"\s*(\d+)\.(\d+)", v or "")
    return f"{m.group(1)}.{m.group(2)}" if m else None


def split_fixed(value) -> list[str]:
    if not value:
        return []
    if isinstance(value, str):
        items = re.split(r"[,\s]+", value)
    else:
        items = list(value)
    return sorted({i.strip() for i in items if i and i.strip()}, key=_vkey)


def pick_fixed(installed: str, fixed: list[str]) -> str | None:
    """v1.0 §5.6.3: candidatas de la misma mayor y ≥ instalada; preferir la misma línea menor;
    devolver la máxima. None si ninguna versión corregida está en la misma mayor."""
    maj, line, cur = major(installed), minor_line(installed), _vkey(installed)
    cands = [f for f in fixed if major(f) == maj and _vkey(f) >= cur]
    if not cands:
        return None
    same_line = [f for f in cands if minor_line(f) == line]
    return max(same_line or cands, key=_vkey)


# ---------------------------------------------------------------- normalización

def scanner_severity(value: str | None) -> str:
    return _SCANNER_SEV.get((value or "").upper(), UNKNOWN)


def _purl_key(purl: str) -> tuple[str | None, str | None]:
    """pkg:maven/<group>/<artifact>@<version>?... → (g:a, version)."""
    if not purl.startswith("pkg:maven/"):
        return None, None
    body = purl[len("pkg:maven/"):].split("?", 1)[0].split("#", 1)[0]
    path, _, version = body.partition("@")
    group, _, art = path.rpartition("/")
    if not art:
        return None, None
    from urllib.parse import unquote
    return (f"{unquote(group)}:{unquote(art)}" if group else unquote(art)), (unquote(version) or None)


@dataclass
class RawHit:
    war: str
    tool: str
    library: str
    version: str
    cve: str
    severity: str
    fixed: list[str]
    title: str = ""
    path: str = ""
    kev: bool = False
    epss: float | None = None


def parse_trivy(doc: dict, war: str) -> list[RawHit]:
    out = []
    for r in doc.get("Results") or []:
        for v in r.get("Vulnerabilities") or []:
            name = v.get("PkgName") or ""
            if not name:
                continue
            ident = v.get("PkgIdentifier") or {}
            purl = ident.get("PURL") or ""
            lib = name
            if ":" not in name and purl:
                lib = _purl_key(purl)[0] or name
            out.append(RawHit(
                war=war, tool="trivy", library=lib, version=v.get("InstalledVersion") or "?",
                cve=v.get("VulnerabilityID") or "?", severity=scanner_severity(v.get("Severity")),
                fixed=split_fixed(v.get("FixedVersion")), title=(v.get("Title") or "")[:300],
                path=v.get("PkgPath") or r.get("Target") or ""))
    return out


def _grype_cve(vuln: dict, related: list[dict]) -> str:
    """v1.0 §5.3.1: CVE = primer identificador que empiece por CVE entre id y relacionados."""
    for cand in [vuln.get("id", "")] + [x.get("id", "") for x in related]:
        if cand.upper().startswith("CVE-"):
            return cand
    return vuln.get("id") or "?"


def parse_grype(doc: dict, war: str) -> list[RawHit]:
    out = []
    for m in doc.get("matches") or []:
        vuln, art = m.get("vulnerability") or {}, m.get("artifact") or {}
        related = m.get("relatedVulnerabilities") or []
        lib, ver = _purl_key(art.get("purl") or "")
        meta = art.get("metadata") or {}
        if meta.get("pomGroupID") and meta.get("pomArtifactID"):
            lib = f"{meta['pomGroupID']}:{meta['pomArtifactID']}"
        lib = lib or art.get("name") or "?"
        ver = art.get("version") or ver or "?"
        kev = bool(vuln.get("knownExploited")) or any(x.get("knownExploited") for x in related)
        epss_vals = [e.get("epss") for src in [vuln, *related] for e in (src.get("epss") or [])
                     if isinstance(e, dict) and isinstance(e.get("epss"), (int, float))]
        locs = [loc.get("path", "") for loc in art.get("locations") or [] if isinstance(loc, dict)]
        fix = vuln.get("fix") or {}
        sev = vuln.get("severity")
        if not sev or sev.upper() == "UNKNOWN":
            sev = next((x.get("severity") for x in related
                        if x.get("severity") and x["severity"].upper() != "UNKNOWN"), sev)
        desc = vuln.get("description") or next((x.get("description") for x in related
                                                 if x.get("description")), "")
        out.append(RawHit(
            war=war, tool="grype", library=lib, version=ver, cve=_grype_cve(vuln, related),
            severity=scanner_severity(sev), fixed=split_fixed(fix.get("versions")),
            title=(desc or "").split("\n", 1)[0][:300], path=locs[0] if locs else "",
            kev=kev, epss=max(epss_vals) if epss_vals else None))
    return out


# ---------------------------------------------------------------- filas CVE×librería

@dataclass
class CveRow:
    cve: str
    library: str
    version: str
    severity_scanner: str
    severity_adjusted: str = ""
    fixed: list[str] = field(default_factory=list)
    fixed_suggested: str | None = None
    wars: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    title: str = ""
    kev: bool = False
    epss: float | None = None
    needs_confirmation: bool = False
    regla_ajuste: list[str] = field(default_factory=list)
    justificacion: list[str] = field(default_factory=list)
    provided_in: list[str] = field(default_factory=list)   # WAR donde el JAR está en lib-provided

    @property
    def source(self) -> str:
        return "+".join(s for s in TOOLS if s in self.sources)

    def as_dict(self) -> dict:
        d = asdict(self)
        d["source"] = self.source
        d["regla_ajuste"] = ",".join(self.regla_ajuste)
        return d


def merge(hits: list[RawHit]) -> list[CveRow]:
    rows: dict[tuple, CveRow] = {}
    sev_by_tool: dict[tuple, dict[str, str]] = {}
    for h in hits:
        k = (h.library, h.version, h.cve)
        r = rows.get(k)
        if r is None:
            r = rows[k] = CveRow(cve=h.cve, library=h.library, version=h.version,
                                 severity_scanner=UNKNOWN)
        sev_by_tool.setdefault(k, {}).setdefault(h.tool, h.severity)
        prev = sev_by_tool[k][h.tool]
        if ORDER.get(h.severity, -1) > ORDER.get(prev, -1):
            sev_by_tool[k][h.tool] = h.severity
        if h.war not in r.wars:
            r.wars.append(h.war)
        if h.tool not in r.sources:
            r.sources.append(h.tool)
        r.fixed = sorted(set(r.fixed) | set(h.fixed), key=_vkey)
        if h.title and (h.tool == "trivy" or not r.title):
            r.title = h.title
        r.kev = r.kev or h.kev
        if h.epss is not None:
            r.epss = max(r.epss or 0.0, h.epss)
        if "lib-provided/" in h.path.replace("\\", "/") and h.war not in r.provided_in:
            r.provided_in.append(h.war)
    for k, r in rows.items():
        sv = sev_by_tool[k]
        # Trivy manda si está; si no, Grype. UNKNOWN de una no pisa un valor conocido de la otra.
        known = [sv[t] for t in TOOLS if t in sv and sv[t] != UNKNOWN]
        r.severity_scanner = known[0] if known else UNKNOWN
        r.wars.sort()
        r.sources.sort(key=TOOLS.index)
        r.provided_in.sort()
    return sorted(rows.values(), key=lambda r: (r.library, _vkey(r.version), r.cve))


# ---------------------------------------------------------------- contexto y reglas

@dataclass
class Context:
    stack: dict[str, dict]                         # war → registro de stack.json
    eol: dict[tuple[str, str], bool]               # (war, componente) → eol
    unreferenced: dict[str, set[str]] | None = None  # G-04: war → librerías sin referencias (jdeps)
    server_groups: tuple[str, ...] = WEBLOGIC_PROVIDED_GROUPS

    @classmethod
    def load(cls, work: Path, server_groups: tuple[str, ...] | None = None) -> Context:
        st = {}
        f = work / "stack.json"
        if f.is_file():
            st = {r["war"]: r for r in json.loads(f.read_text(encoding="utf-8"))}
        eol = {}
        f = work / "eol.json"
        if f.is_file():
            for row in json.loads(f.read_text(encoding="utf-8")):
                if row.get("eol") is not None:
                    eol[(row.get("war"), row.get("componente"))] = bool(row["eol"])
        unref = None
        f = work / "raw" / "jdeps" / "no_referenciadas.json"
        if f.is_file():
            unref = {w: set(libs) for w, libs in json.loads(f.read_text(encoding="utf-8")).items()}
        return cls(st, eol, unref, server_groups or WEBLOGIC_PROVIDED_GROUPS)


def _cap(row: CveRow, cap: str) -> bool:
    if ORDER[row.severity_adjusted] > ORDER[cap]:
        row.severity_adjusted = cap
        return True
    return False


def _floor(row: CveRow, floor: str) -> bool:
    if ORDER[row.severity_adjusted] < ORDER[floor]:
        row.severity_adjusted = floor
        return True
    return False


def _note(row: CveRow, rule: str, text: str) -> None:
    row.regla_ajuste.append(rule)
    row.justificacion.append(f"{rule} {RULE_NAMES[rule]}: {text}")


def _eol_component(library: str) -> str | None:
    group = library.split(":", 1)[0]
    for g, comp in EOL_COMPONENT_BY_GROUP:
        if group == g or group.startswith(g + "."):
            return comp
    return None


def _prod_profile(rec: dict) -> str | None:
    by = rec.get("bd_por_perfil") or {}
    for cand in ("prod", "produccion", "production", rec.get("perfil_por_defecto"), "default"):
        if cand in by:
            return cand
    return None


def _g03_applies(row: CveRow, ctx: Context) -> str | None:
    art = row.library.split(":")[-1]
    vendor = next((v for p, v in DRIVERS.items() if art.startswith(p)), None)
    if vendor is None:
        return None
    for w in row.wars:
        rec = ctx.stack.get(w)
        if not rec:
            return None
        by = rec.get("bd_por_perfil") or {}
        prod = _prod_profile(rec)
        prod_vendors = set(by.get(prod, [])) | set(by.get("default", []))
        others = [p for p, vs in by.items() if vendor in vs and p not in (prod, "default")]
        if vendor in prod_vendors or not others:
            return None
    return vendor


def _in_groups(group: str, prefixes) -> bool:
    """'org.slf4j' cubre org.slf4j y org.slf4j.*; 'javax.' o 'commons-' cubren cualquier sufijo."""
    for p in prefixes:
        if p.endswith((".", "-")):
            if group.startswith(p):
                return True
        elif group == p or group.startswith(p + "."):
            return True
    return False


def _g02_applies(row: CveRow, ctx: Context) -> bool:
    group = row.library.split(":", 1)[0]
    if not _in_groups(group, ctx.server_groups):
        return False
    for w in row.wars:
        rec = ctx.stack.get(w) or {}
        wl = rec.get("weblogic") or {}
        if rec.get("execution_target") != "weblogic" or wl.get("prefer_web_inf_classes"):
            continue
        pkgs = [p.rstrip(".*") for p in wl.get("prefer_application_packages") or []]
        if not any(group == p or group.startswith(p + ".") or p.startswith(group + ".")
                            for p in pkgs):
            return True
    return False


def apply_rules(rows: list[CveRow], ctx: Context) -> None:
    """Capa 1 (§6.1), en orden. Ninguna regla se aplica a un CVE en KEV."""
    for r in rows:
        base = r.severity_scanner
        r.severity_adjusted = base if base in ORDER else "baja"
        if r.kev:
            r.justificacion.append("KEV: sin ajuste por reglas genéricas")
            continue
        # G-01: JAR en lib-provided y destino ≠ embedded/unknown en TODOS los WAR afectados.
        if r.provided_in and set(r.provided_in) == set(r.wars):
            targets = {(ctx.stack.get(w) or {}).get("execution_target", "unknown") for w in r.wars}
            if targets <= {"weblogic", "external"} and _cap(r, "media"):
                _note(r, "G-01", f"JAR en WEB-INF/lib-provided con destino {'/'.join(sorted(targets))}; "
                                 "no se carga fuera de ejecución embebida")
        # G-02: el servidor podría preferir su propia versión → solo confirmación.
        if _g02_applies(r, ctx):
            r.needs_confirmation = True
            _note(r, "G-02", "WebLogic suele traer esta librería y weblogic.xml no la declara en "
                             "prefer-application-packages; el servidor podría cargar su propia versión")
        # G-03: driver usado solo por un perfil distinto del de producción.
        vendor = _g03_applies(r, ctx)
        if vendor and _cap(r, "baja"):
            _note(r, "G-03", f"driver {vendor} solo usado por perfiles distintos del de producción")
        # G-04: sin referencias (jdeps; disponible desde la Fase 3).
        if ctx.unreferenced is not None and all(r.library in ctx.unreferenced.get(w, ()) for w in r.wars):
            lvl = max(ORDER["baja"], ORDER[r.severity_adjusted] - 1)
            if lvl < ORDER[r.severity_adjusted]:
                r.severity_adjusted = NAMES[lvl]
            r.needs_confirmation = True
            _note(r, "G-04", "ningún paquete fuera de la librería la referencia (jdeps)")
        # G-05: línea sin soporte y sin corrección en la misma mayor.
        comp = _eol_component(r.library)
        if comp and any(ctx.eol.get((w, comp)) for w in r.wars) and pick_fixed(r.version, r.fixed) is None:
            floor = "alta" if r.library in CORE_ARTIFACTS else "media"
            changed = _floor(r, floor)
            fix_txt = r.fixed[0] if r.fixed else "ninguna versión publicada"
            _note(r, "G-05", f"sin parche OSS en {major(r.version)}.x; corrección en {fix_txt}"
                             + ("" if changed else " (ya era ≥ " + floor + ")"))
        # G-06: solo Grype.
        if r.sources == ["grype"]:
            r.needs_confirmation = True
            _note(r, "G-06", "par (librería, CVE) solo reportado por Grype")
        # G-07: crítico sin KEV ni evidencia de explotabilidad en contexto.
        if r.severity_adjusted == "critica":
            r.severity_adjusted = "alta"
            _note(r, "G-07", "Crítico según escáner, ajustado a Alta (sin KEV ni evidencia de "
                             "explotabilidad en contexto)")
        # G-08: severidad desconocida.
        if base == UNKNOWN:
            _note(r, "G-08", "severidad UNKNOWN del escáner; se fija en Baja")


# ---------------------------------------------------------------- hallazgos DEP

def _fingerprint(library: str) -> str:
    return hashlib.sha256(f"DEP|{library}".encode()).hexdigest()[:16]


def is_front(r: CveRow) -> bool:
    return bool(r.sources) and set(r.sources) <= FRONT_TOOLS


def build_front_findings(rows: list[CveRow]) -> list[Finding]:
    """Librerías del front con CVE (inventario heurístico + Trivy): un hallazgo FRT por librería."""
    by: dict[str, list[CveRow]] = {}
    for r in rows:
        if is_front(r):
            by.setdefault(r.library, []).append(r)
    items = []
    for lib, rs in sorted(by.items()):
        adj = max(ORDER[r.severity_adjusted] for r in rs)
        raw = max(ORDER.get(r.severity_scanner, ORDER["baja"]) for r in rs)
        versions = sorted({r.version for r in rs}, key=_vkey)
        fixes = sorted({f for r in rs for f in r.fixed}, key=_vkey)
        real = any("trivy-src" in r.sources for r in rs)
        origin = ("package-lock del fuente" if real else "heurística front")
        how = ("se tomó del package-lock.json del fuente entregado" if real else
               "se dedujo del bundle compilado (inventario heurístico)")
        items.append(Finding(
            id=f"FRT-LIB-{lib}", category="FRT", severity_raw=NAMES[raw], severity_adjusted=NAMES[adj],
            title=f"{lib} {', '.join(versions)} en el front: {len(rs)} CVE",
            description=(f"La versión de {lib} {how} y se "
                         f"cruzó con la base de Trivy sin red: {', '.join(sorted(r.cve for r in rs))}."),
            components=sorted({w for r in rs for w in r.wars}),
            evidence=[{"war": w, "libreria": lib, "origen": origin} for w in
                      sorted({w for r in rs for w in r.wars})],
            recommendation=(f"Actualizar {lib} (corregido en {', '.join(fixes)})" if fixes else
                            f"Sin versión corregida publicada para {lib}; evaluar reemplazo."),
            sources=sorted({t for r in rs for t in r.sources}, key=TOOLS.index), needs_confirmation=not real,
            adjust_reason="; ".join(sorted({g for r in rs for g in r.regla_ajuste})) or None,
            fingerprint=hashlib.sha256(f"FRT|{lib}".encode()).hexdigest()[:16],
            cves=sorted({r.cve for r in rs}), current_version=", ".join(versions),
            fixed_version=", ".join(fixes) or None))
    return items


def build_findings(rows: list[CveRow]) -> list[Finding]:
    by_lib: dict[str, list[CveRow]] = {}
    for r in rows:
        if is_front(r):
            continue
        by_lib.setdefault(r.library, []).append(r)
    items = []
    for lib, rs in by_lib.items():
        confirmed = [r for r in rs if r.sources != ["grype"]]
        base = confirmed or rs   # G-06: lo solo-Grype no eleva el hallazgo si hay filas de Trivy
        adj = max(ORDER[r.severity_adjusted] for r in base)
        raw = max(ORDER.get(r.severity_scanner, ORDER["baja"]) for r in rs)
        versions = sorted({r.version for r in rs}, key=_vkey)
        wars = sorted({w for r in rs for w in r.wars})
        fixes = {}
        for v in versions:
            allfix = sorted({f for r in rs if r.version == v for f in r.fixed}, key=_vkey)
            fixes[v] = (pick_fixed(v, allfix), allfix)
        fixed_txt = "; ".join(
            (f"{v} → {s}" if s else f"{v}: sin parche OSS en {major(v)}.x"
             + (f"; corrección en {a[0]}" if a else "")) for v, (s, a) in fixes.items())
        rules = {}
        for r in rs:
            for g in r.regla_ajuste:
                rules[g] = rules.get(g, 0) + 1
        reason = "; ".join(f"{g} en {n} CVE" for g, n in sorted(rules.items())) or None
        kev = sorted({r.cve for r in rs if r.kev})
        f = Finding(
            id="DEP-??", category="DEP", severity_raw=NAMES[raw],
            title=f"{lib} {', '.join(versions)}: {len(rs)} CVE",
            description=(f"{lib} ({', '.join(versions)}) presenta {len(rs)} CVE "
                         f"({len({r.cve for r in rs})} distintos) en {len(wars)} WAR."
                         + (f" En KEV: {', '.join(kev)}." if kev else "")),
            components=wars,
            evidence=[{"war": w, "libreria": lib} for w in wars],
            recommendation=("Actualizar: " + fixed_txt) if fixed_txt else "",
            sources=sorted({s for r in rs for s in r.sources}, key=TOOLS.index),
            needs_confirmation=all(r.needs_confirmation for r in rs),
            severity_adjusted=NAMES[adj], adjust_reason=reason,
            fingerprint=_fingerprint(lib),
            cves=sorted({r.cve for r in rs}), current_version=", ".join(versions),
            fixed_version=fixed_txt,
        )
        items.append(f)
    items.sort(key=lambda f: (-ORDER[f.severity_adjusted], -ORDER[f.severity_raw], f.title))
    for i, f in enumerate(items, 1):
        f.id = f"DEP-{i:02d}"
    return items


def summarize(rows: list[CveRow]) -> dict:
    def count(attr):
        c = {}
        for r in rows:
            k = getattr(r, attr)
            c[k] = c.get(k, 0) + 1
        return dict(sorted(c.items()))
    return {
        "filas_cve_libreria": len(rows),
        "cve_distintos": len({r.cve for r in rows}),
        "fuentes": {"trivy": sum("trivy" in r.sources for r in rows),
                    "solo_grype": sum(r.sources == ["grype"] for r in rows),
                    "ambas": sum(r.sources == ["trivy", "grype"] for r in rows),
                    "heuristica_front": sum(r.sources == ["trivy-front"] for r in rows),
                    "fuente_lockfile": sum("trivy-src" in r.sources for r in rows)},
        "por_severidad_escaner": count("severity_scanner"),
        "por_severidad_ajustada": count("severity_adjusted"),
        "kev": sum(r.kev for r in rows),
        "needs_confirmation": sum(r.needs_confirmation for r in rows),
    }


def load_hits(work: Path) -> tuple[list[RawHit], list[str]]:
    hits, problems = [], []
    for tool, parser in (("trivy", parse_trivy), ("grype", parse_grype), ("trivy-front", parse_trivy),
                         ("trivy-src", parse_trivy)):
        d = work / "raw" / tool
        for f in sorted(d.glob("*.json")) if d.is_dir() else []:
            try:
                doc = json.loads(f.read_text(encoding="utf-8"))
                if tool == "trivy-src":
                    doc = {**doc, "Results": [r for r in doc.get("Results") or []
                                              if (r.get("Type") or "").lower() not in _JAVA_TYPES]}
                parsed = parser(doc, f.stem)
                if tool in FRONT_TOOLS:
                    for h in parsed:
                        h.tool = tool
                hits.extend(parsed)
            except (ValueError, AttributeError, TypeError) as exc:
                problems.append(f"{tool}/{f.name}: {type(exc).__name__}")
    return hits, problems


def today() -> dt.date:
    return dt.date.today()
