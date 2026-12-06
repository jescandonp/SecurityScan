"""Hallazgos de código (COD) a partir de SpotBugs+FSB y Semgrep (v1.0 §5.4.3; spec v2 AC-C1).

La revisión manual de referencia produjo COD-01…COD-09. Aquí cada familia se arma con las
reglas automáticas que la detectan; todas salen «a revisar» (needs_confirmation) con evidencia
de WAR, clase o archivo, método y línea, nunca código. Las familias sin coincidencias pasan a
la lista de verificación manual del informe, con la pista para buscarlas a mano.
Lo que no cae en ninguna familia y es de seguridad se agrupa por tipo (COD-SB-*, COD-SG-*).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from .findings import Finding


@dataclass(frozen=True)
class Family:
    id: str
    ref: str                       # ID de la revisión de referencia (v1.0 §4.3)
    severity: str
    title: str
    description: str
    recommendation: str
    spotbugs: tuple[str, ...] = ()
    semgrep: tuple[str, ...] = ()  # regex sobre el id de la regla
    hint: str = ""                 # pista para la verificación manual


FAMILIES: tuple[Family, ...] = (
    Family("COD-SQL-DINAMICO", "COD-01/COD-02", "alta", "SQL dinámico o ejecución de SQL arbitrario",
           "Sentencias SQL construidas con concatenación o formato de cadenas, o ejecución de DDL/SQL "
           "recibido desde la aplicación (herramientas o consolas SQL web).",
           "Usar PreparedStatement con parámetros; retirar del release las herramientas que ejecutan SQL "
           "arbitrario o restringirlas a un rol de administración con auditoría.",
           spotbugs=("SQL_INJECTION", "SQL_INJECTION_JDBC", "SQL_INJECTION_JPA", "SQL_INJECTION_HIBERNATE",
                     "SQL_INJECTION_SPRING_JDBC", "SQL_NONCONSTANT_STRING_PASSED_TO_EXECUTE",
                     "SQL_PREPARED_STATEMENT_GENERATED_FROM_NONCONSTANT_STRING"),
           semgrep=(r"warscan-sql-", r"\.sqli\.", r"formatted-sql-string", r"jdbc-sqli", r"tainted-sql"),
           hint="Buscar en el código descompilado `Statement.execute`, `createNativeQuery` y "
                "controladores de administración que reciban SQL."),
    Family("COD-TLS-CONFIA-TODO", "COD-03", "media", "Cliente HTTP/TLS que confía en cualquier certificado",
           "TrustManager o HostnameVerifier permisivos: el canal TLS no valida al servidor.",
           "Quitar el TrustManager/HostnameVerifier permisivo y usar un almacén de confianza con la CA "
           "requerida.",
           spotbugs=("WEAK_TRUST_MANAGER", "WEAK_HOSTNAME_VERIFIER"),
           semgrep=(r"warscan-tls-", r"insecure-trust-manager", r"insecure-hostname-verifier"),
           hint="Buscar `X509TrustManager`, `HostnameVerifier`, `TrustAllStrategy` y `NoopHostnameVerifier`."),
    Family("COD-XML-XXE", "COD-05", "media", "Parser XML/XLSX sin endurecer (XXE)",
           "Fábricas de parsers XML sin desactivar entidades externas; aplica a cargas de XLSX/DOCX.",
           "Activar FEATURE_SECURE_PROCESSING y desactivar DTD y entidades externas; mantener Apache POI "
           "en una versión corregida.",
           spotbugs=("XXE_DOCUMENT", "XXE_SAXPARSER", "XXE_XMLREADER", "XXE_XMLSTREAMREADER", "XXE_DTD_TRANSFORM_FACTORY",
                     "XXE_XSLT_TRANSFORM_FACTORY", "XXE_XPATH"),
           semgrep=(r"warscan-xml-", r"\.xxe\.", r"documentbuilderfactory-disallow-doctype"),
           hint="Revisar las cargas de archivos XLSX/XML y la versión de Apache POI."),
    Family("COD-ENTIDADES", "COD-06/COD-07", "baja", "Fuga de entidades o asignación masiva",
           "Entidades JPA expuestas o recibidas directamente en controladores.",
           "Usar DTO de entrada y salida con los campos permitidos.",
           spotbugs=("ENTITY_LEAK", "ENTITY_MASS_ASSIGNMENT"),
           semgrep=(r"mass-assignment", r"entity-leak"),
           hint="Revisar controladores REST que reciben o devuelven clases `@Entity`."),
    Family("COD-CORREO-HTML", "COD-08", "baja", "HTML de correos armado por concatenación",
           "El cuerpo HTML de correos se construye concatenando datos sin escapar.",
           "Usar plantillas con escape automático (Thymeleaf, FreeMarker con auto-escape).",
           semgrep=(r"warscan-correo-html",),
           hint="Buscar `MimeMessageHelper.setText(…, true)` con cadenas concatenadas."),
    Family("COD-TOSTRING-CRED", "COD-09", "baja", "toString de DTO con credenciales",
           "Clases con campos de credenciales cuyo toString los incluye: terminan en logs.",
           "Excluir los campos sensibles del toString (@ToString.Exclude) o enmascararlos.",
           semgrep=(r"warscan-tostring-",),
           hint="Revisar DTO con campos password/clave/token y `@Data` o `@ToString` de Lombok."),
)
# COD-04 (tokens en Web Storage) se detecta en el front: FRT-TOKEN-STORAGE.
FRONT_EQUIVALENT = {"COD-04": "FRT-TOKEN-STORAGE"}

_SB_SEVERITY = {1: "media", 2: "baja", 3: "baja"}  # prioridad de SpotBugs → severidad (S-50)
_SKIP_SG = re.compile(r"warscan-cors-|warscan-token-")  # ya cubiertas por CFG-CORS / FRT-TOKEN-STORAGE


def _load(work: Path, name: str) -> list[dict]:
    f = work / name
    return json.loads(f.read_text(encoding="utf-8")) if f.is_file() else []


def _sb_evidence(r: dict) -> dict:
    return {"war": r.get("war"), "herramienta": "spotbugs", "regla": r.get("tipo"), "clase": r.get("clase"),
            "metodo": r.get("metodo"), "linea": r.get("linea")}


def _sg_evidence(r: dict) -> dict:
    return {"war": r.get("war"), "herramienta": "semgrep", "regla": r.get("regla"), "archivo": r.get("archivo"),
            "linea": r.get("linea")}


def _sort_ev(ev: list[dict]) -> list[dict]:
    return sorted(ev, key=lambda e: (e.get("war") or "", e.get("clase") or e.get("archivo") or "",
                                     e.get("linea") or 0, e.get("regla") or ""))


def build(work: Path) -> tuple[list[Finding], list[dict]]:
    """Devuelve (hallazgos COD, lista de verificación manual)."""
    sb = [r for r in _load(work, "spotbugs_seguridad.json") if r.get("categoria", "SECURITY") == "SECURITY"]
    sg = _load(work, "semgrep_resultados.json")
    code_ran = (work / "status" / "bytecode.json").is_file() or (work / "status" / "sast.json").is_file()
    used_sb, used_sg = set(), set()
    items, checklist = [], []
    for fam in FAMILIES:
        ev = []
        for i, r in enumerate(sb):
            if r.get("tipo") in fam.spotbugs:
                ev.append(_sb_evidence(r))
                used_sb.add(i)
        for i, r in enumerate(sg):
            if any(re.search(p, r.get("regla") or "") for p in fam.semgrep):
                ev.append(_sg_evidence(r))
                used_sg.add(i)
        if ev:
            items.append(Finding(
                id=fam.id, category="COD", severity_raw=fam.severity, title=fam.title,
                description=f"{fam.description} Referencia: {fam.ref}.",
                components=sorted({e["war"] for e in ev if e.get("war")}), evidence=_sort_ev(ev),
                recommendation=fam.recommendation,
                sources=sorted({e["herramienta"] for e in ev}), needs_confirmation=True))
        else:
            checklist.append({"id": fam.id, "referencia": fam.ref, "titulo": fam.title, "pista": fam.hint,
                              "motivo": "sin coincidencias automáticas" if code_ran else
                                        "análisis de código no ejecutado"})
    # Resto de SpotBugs de seguridad, agrupado por tipo.
    rest_sb: dict[str, list[dict]] = {}
    for i, r in enumerate(sb):
        if i not in used_sb:
            rest_sb.setdefault(r.get("tipo") or "?", []).append(r)
    for tipo, rows in sorted(rest_sb.items()):
        prio = min(int(r.get("prioridad") or 3) for r in rows)
        items.append(Finding(
            id=f"COD-SB-{tipo}", category="COD", severity_raw=_SB_SEVERITY.get(prio, "baja"),
            title=f"SpotBugs/FSB: {tipo}", description=(rows[0].get("mensaje") or tipo)[:300],
            components=sorted({r["war"] for r in rows if r.get("war")}),
            evidence=_sort_ev([_sb_evidence(r) for r in rows]),
            recommendation="Revisar cada ubicación y corregir según la guía de Find Security Bugs para este tipo.",
            sources=["spotbugs"], needs_confirmation=True))
    rest_sg: dict[str, list[dict]] = {}
    for i, r in enumerate(sg):
        rule = r.get("regla") or "?"
        if i not in used_sg and not _SKIP_SG.search(rule):
            rest_sg.setdefault(rule, []).append(r)
    for rule, rows in sorted(rest_sg.items()):
        short = rule.split(".")[-1].split(":")[-1]
        sev = "baja" if any((r.get("severidad") or "").upper() == "ERROR" for r in rows) else "informativa"
        items.append(Finding(
            id=f"COD-SG-{short}", category="COD", severity_raw=sev, title=f"Semgrep: {short}",
            description=(rows[0].get("mensaje") or rule)[:300],
            components=sorted({r["war"] for r in rows if r.get("war")}),
            evidence=_sort_ev([_sg_evidence(r) for r in rows]),
            recommendation="Revisar cada ubicación; la regla es comunitaria y puede dar falsos positivos.",
            sources=["semgrep"], needs_confirmation=True))
    return items, checklist


def maintainability(work: Path) -> Finding | None:
    """MNT: ruido de calidad (SpotBugs fuera de SECURITY y PMD), informativo (v1.0 MNT-01)."""
    def load(name):
        f = work / name
        return json.loads(f.read_text(encoding="utf-8")) if f.is_file() else None
    sb, pmd = load("spotbugs_resumen.json"), load("pmd_resumen.json")
    if not sb and not pmd:
        return None
    ev, parts = [], []
    if sb:
        other = {k: v for k, v in (sb.get("por_categoria") or {}).items() if k != "SECURITY"}
        if other:
            parts.append("SpotBugs fuera de seguridad: " + ", ".join(f"{k} {v}" for k, v in sorted(other.items())))
            ev += [{"herramienta": "spotbugs", "categoria": k, "total": v} for k, v in sorted(other.items())]
    if pmd and pmd.get("total"):
        top = sorted((pmd.get("por_regla") or {}).items(), key=lambda kv: (-kv[1], kv[0]))[:10]
        parts.append(f"PMD: {pmd['total']} violaciones (" + ", ".join(f"{k} {v}" for k, v in top) + ")")
        ev += [{"herramienta": "pmd", "regla": k, "total": v} for k, v in top]
    if not parts:
        return None
    wars = sorted(set((sb or {}).get("por_war", {})) | set((pmd or {}).get("por_war", {})))
    return Finding(id="MNT-RUIDO", category="MNT", severity_raw="informativa",
                   title="Mantenibilidad: avisos de calidad de SpotBugs y PMD",
                   description="; ".join(parts) + ".", components=wars, evidence=ev,
                   recommendation="Atender en el ciclo normal de mantenimiento; no son vulnerabilidades.",
                   sources=[s for s, d in (("spotbugs", sb), ("pmd", pmd)) if d])
