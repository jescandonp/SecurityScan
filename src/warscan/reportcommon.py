"""Utilidades compartidas por los informes (MD, Excel, SARIF, HTML, PDF).

Todos leen el mismo findings.json ya saneado, así que muestran los mismos conteos (AC-P3).
"""
from __future__ import annotations

import re

SEV_LABEL = {"critica": "Crítica", "alta": "Alta", "media": "Media", "baja": "Baja",
             "informativa": "Informativa", "desconocida": "Desconocida"}
SEV_ORDER = ("critica", "alta", "media", "baja", "informativa")
CATEGORY_LABEL = {"DEP": "Dependencias", "CFG": "Configuración", "COD": "Código", "FRT": "Front",
                  "ARQ": "Arquitectura", "LIC": "Licencias", "MNT": "Mantenibilidad", "SQL": "Script SQL"}
STAGE_LABEL = {
    "prepare": "Ingesta, desempaquetado y stack", "deps": "Dependencias (Syft, Trivy, Grype)",
    "bytecode": "SpotBugs + Find Security Bugs", "decompile": "Descompilación (Vineflower) y jdeps",
    "pmd": "PMD", "sast": "Semgrep", "frontend": "Front (Retire.js y bundle)",
    "correspondence": "Correspondencia fuente / WAR", "iac": "Despliegue (Trivy config)",
    "config": "Configuración", "secrets": "Secretos (Gitleaks y llaves)", "sql": "Scripts SQL",
    "license": "Licencias", "consolidate": "Consolidación", "report": "Informes",
    "canary-check": "Control de confidencialidad",
}
# Qué pierde el informe si una etapa no corrió (RF-46).
STAGE_IMPACT = {
    "prepare": "No se analizó la entrega o parte de ella.",
    "deps": "El inventario de CVE puede estar incompleto (falta alguna base o herramienta).",
    "bytecode": "Sin hallazgos de SpotBugs: la revisión de código queda incompleta.",
    "decompile": "Sin código descompilado: Semgrep y PMD no cubren todas las clases y no se aplica G-04.",
    "pmd": "Sin métricas de mantenibilidad de PMD.",
    "sast": "Sin resultados de Semgrep.",
    "frontend": "La revisión del front (Retire.js, source maps, tokens, CSP) está incompleta.",
    "iac": "Sin revisión de Dockerfile, manifiestos k8s/Helm ni Terraform.",
    "correspondence": "No se verificó que el WAR corresponda al fuente entregado.",
    "config": "Sin revisión de configuración.",
    "secrets": "La búsqueda de secretos está incompleta.",
    "sql": "Sin revisión de scripts SQL.",
    "license": "Sin revisión de licencias.",
}
OVERALL = {"critica": ("ROJO", "Hay hallazgos críticos."), "alta": ("ROJO", "Hay hallazgos altos."),
           "media": ("AMARILLO", "Hay hallazgos medios, sin altos ni críticos."),
           "baja": ("VERDE", "Solo hallazgos bajos o informativos."),
           "informativa": ("VERDE", "Solo hallazgos informativos.")}


def base_name(doc: dict) -> str:
    rm = doc["run_meta"]
    safe = lambda s: re.sub(r"[^A-Za-z0-9._\-]+", "_", str(s or "")).strip("_") or "x"  # noqa: E731
    return f"Reporte_Seguridad_{safe(rm['proyecto'])}_{safe(rm.get('version_entrega'))}"


def active(doc: dict) -> list[dict]:
    return [f for f in doc["findings"] if not f.get("positive_control")]


def positives(doc: dict) -> list[dict]:
    return [f for f in doc["findings"] if f.get("positive_control")]


def overall(doc: dict) -> tuple[str, str]:
    for s in SEV_ORDER:
        if doc["resumen"]["por_severidad"].get(s):
            return OVERALL[s]
    return "VERDE", "Sin hallazgos."


def top(doc: dict, n: int = 10) -> list[dict]:
    return active(doc)[:n]   # findings.json ya viene ordenado por severidad ajustada


def quick_wins(doc: dict, n: int = 10) -> list[dict]:
    """Cambios de bajo esfuerzo: subir una librería a una versión corregida de su misma línea, o
    cambiar una propiedad. Las líneas sin soporte (G-05) y la arquitectura son estructurales."""
    out = []
    for f in active(doc):
        reason = f.get("adjust_reason") or ""
        if f["category"] == "DEP" and f.get("fixed_version") and "G-05" not in reason:
            out.append(f)
        elif f["category"] in ("CFG", "FRT") and f["severity_adjusted"] in ("alta", "media", "baja"):
            out.append(f)
    return out[:n]


def structural(doc: dict) -> list[dict]:
    return [f for f in active(doc) if f["category"] == "ARQ" or "G-05" in (f.get("adjust_reason") or "")]


def coverage_notes(doc: dict) -> list[str]:
    notes = []
    for stage, st in doc["run_meta"]["etapas"].items():
        res = st.get("resultado")
        if res in ("fallo", "omitida") and stage in STAGE_IMPACT:
            label = "falló" if res == "fallo" else "se omitió"
            notes.append(f"{STAGE_LABEL.get(stage, stage)} {label}. {STAGE_IMPACT[stage]}")
    if "dependency-check" not in doc["run_meta"]["etapas"]:
        notes.append("Dependency-Check no ejecutado (opcional, desactivado por defecto).")
    return notes


def evidence_text(e: dict) -> str:
    """Evidencia legible y sin valores: archivo/clase, método, línea, clave."""
    parts = []
    for k in ("war", "archivo", "clase", "metodo", "linea", "clave", "perfil", "regla", "tipo", "detalle",
              "cabecera", "libreria", "version", "nota", "categoria", "total", "componente", "almacen"):
        v = e.get(k)
        if v not in (None, "", []):
            parts.append(f"{k}: {v if not isinstance(v, list) else ', '.join(map(str, v))}")
    return "; ".join(parts)


def fmt_list(values, limit: int = 8) -> str:
    values = [str(v) for v in values or []]
    if len(values) > limit:
        return ", ".join(values[:limit]) + f" y {len(values) - limit} más"
    return ", ".join(values)


def diff_line(doc: dict) -> str:
    """Una línea para el resumen ejecutivo: cambio frente a la corrida base."""
    d = doc.get("diff")
    if not d:
        return "Sin corrida base para comparar (use --baseline con el findings.json anterior)."
    t = d["totales"]
    if d.get("sin_cambios"):
        return f"Sin cambios frente a la versión {d['base'].get('version')}."
    return (f"Frente a la versión {d['base'].get('version')}: {t['nuevos']} nuevos, {t['resueltos']} resueltos, "
            f"{t['cambio_severidad']} con cambio de severidad; CVE: {t['cve_nuevos_por_codigo']} nuevos por código, "
            f"{t['cve_nuevos_por_base']} por actualización de la base, {t['cve_resueltos']} resueltos.")
