"""Informe Markdown (RF-40): estructura equivalente al reporte de referencia."""
from __future__ import annotations

from .reportcommon import (
    CATEGORY_LABEL,
    SEV_LABEL,
    SEV_ORDER,
    STAGE_LABEL,
    active,
    base_name,
    coverage_notes,
    diff_line,
    evidence_text,
    fmt_list,
    overall,
    positives,
    quick_wins,
    structural,
    top,
)


def _cell(v) -> str:
    return str(v if v not in (None, "") else "-").replace("|", "\\|").replace("\n", " ")


def _table(head: list[str], rows: list[list]) -> str:
    out = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    out += ["| " + " | ".join(_cell(c) for c in r) + " |" for r in rows]
    return "\n".join(out) + "\n"


def render(doc: dict, files: list[str]) -> str:
    rm, res = doc["run_meta"], doc["resumen"]
    light, why = overall(doc)
    L = [f"# Reporte de seguridad: {rm['proyecto']} {rm.get('version_entrega')}", "",
         "**CONFIDENCIAL.** Análisis estático automatizado (sin ejecución de la aplicación).", "",
         f"- Generado: {rm['generado']} con warscan {rm['warscan']}.",
         f"- Tipo de entrega: {rm.get('tipo_entrega')}; bases de vulnerabilidades: "
         f"{rm['bases'].get('etiqueta') or 'sin etiqueta'}.",
         "- Huella de la entrega: " + fmt_list([f"{e['ruta']} ({(e.get('sha256') or '')[:12]})"
                                                 for e in rm["entradas"]], 5), ""]
    # 1. Resumen ejecutivo
    L += ["## 1. Resumen ejecutivo", "",
          f"Estado general: **{light}**. {why}", "", diff_line(doc), "",
          _table(["Severidad ajustada", "Hallazgos"], [[SEV_LABEL[s], res["por_severidad"].get(s, 0)]
                                                       for s in SEV_ORDER]),
          f"Hallazgos: {res['hallazgos']} ({res['a_confirmar']} requieren confirmación; "
          f"{res['manuales']} cargados de la verificación manual). Controles positivos: "
          f"{res['controles_positivos']}.", "",
          f"CVE: {res['cve_filas']} filas CVE×librería, {res['cve_distintos']} CVE distintos, "
          f"{res['cve_kev']} en KEV. Filas heurísticas del front: {res['cve_filas_heuristicas']}.", "",
          _table(["Severidad", "Filas CVE (escáner)", "Filas CVE (ajustada)", "Heurísticas front (escáner)"],
                 [[SEV_LABEL[s], res["cve_por_severidad_escaner"].get(s, 0),
                   res["cve_por_severidad_ajustada"].get(s, 0),
                   res["cve_heuristicas_por_severidad_escaner"].get(s, 0)] for s in SEV_ORDER])]
    notes = coverage_notes(doc)
    if notes:
        L += ["**Cobertura:**", ""] + [f"- {n}" for n in notes] + [""]
    # 2. Top 10
    L += ["## 2. Principales riesgos", "",
          _table(["#", "ID", "Severidad", "Hallazgo", "Componentes"],
                 [[i, f["id"], SEV_LABEL[f["severity_adjusted"]], f["title"], fmt_list(f["components"], 4)]
                  for i, f in enumerate(top(doc), 1)])]
    # 3. Ganancias rápidas
    qw, st = quick_wins(doc), structural(doc)
    L += ["## 3. Recomendaciones priorizadas", "", "### Ganancias rápidas", ""]
    L += [f"- **{f['id']}** ({SEV_LABEL[f['severity_adjusted']]}): {f['recommendation']}" for f in qw] or ["- Ninguna."]
    L += ["", "### Cambios estructurales", ""]
    L += [f"- **{f['id']}** ({SEV_LABEL[f['severity_adjusted']]}): {f['recommendation']}" for f in st] or ["- Ninguno."]
    L += [""]
    # 4. Metodología
    L += ["## 4. Metodología y herramientas", "",
          "Análisis estático sin red sobre los binarios (y el fuente si viene). Sin pruebas dinámicas (DAST).", "",
          _table(["Etapa", "Resultado", "Duración (s)"],
                 [[STAGE_LABEL.get(k, k), v.get("resultado"), v.get("duracion_s")]
                  for k, v in rm["etapas"].items()]),
          _table(["Herramienta", "Versión"], [[k, v] for k, v in rm["herramientas"].items()]),
          f"Motor SAST: {rm['sast']['motor']}; reglas comunitarias: "
          f"{'sí' if rm['sast']['reglas_comunitarias'] else 'no'}. Prefijo de paquete propio: "
          f"{rm.get('prefijo_paquete') or '-'} ({rm.get('prefijo_origen') or '-'}).", "",
          "Limitaciones: la severidad ajustada usa reglas genéricas y las del proyecto; lo marcado «a confirmar» "
          "necesita verificación humana. Reflexión y carga dinámica de clases no se ven en el análisis estático.", ""]
    # 5. Stack
    L += ["## 5. Inventario de stack", "",
          _table(["WAR", "Contexto", "Framework", "Java (class major)", "Servidor", "BD prod", "Perfiles"],
                 [[s["war"], s.get("context_root"), s.get("framework"), s.get("java_class_major"), s.get("server"),
                   s.get("prod_db"), fmt_list(s.get("profiles"))] for s in doc["stack"]])]
    eol = [e for e in doc.get("eol") or [] if e.get("eol")]
    if eol:
        L += ["Componentes sin soporte: " + fmt_list([f"{e.get('war')}: {e.get('componente')} "
                                                     f"{e.get('version') or ''}".strip() for e in eol], 15), ""]
    # 6. Hallazgos
    L += ["## 6. Hallazgos", ""]
    for sev in SEV_ORDER:
        group = [f for f in active(doc) if f["severity_adjusted"] == sev]
        if not group:
            continue
        L += [f"### {SEV_LABEL[sev]} ({len(group)})", ""]
        for f in group:
            L += [f"#### {f['id']}: {f['title']}", "",
                  f"- Categoría: {CATEGORY_LABEL.get(f['category'], f['category'])}"
                  + (f" · Referencia: {f['referencia']}" if f.get("referencia") else "")
                  + (" · **A confirmar**" if f.get("needs_confirmation") else "")
                  + (" · Origen: manual" if f.get("origen") == "manual" else ""),
                  f"- Severidad: {SEV_LABEL[f['severity_adjusted']]} (escáner: {SEV_LABEL[f['severity_raw']]})"
                  + (f". Ajuste: {f['adjust_reason']}" if f.get("adjust_reason") else ""),
                  f"- Componentes: {fmt_list(f['components'], 12) or '-'}"]
            if f.get("cves"):
                L += [f"- CVE: {fmt_list(f['cves'], 12)}"]
            if f.get("current_version") or f.get("fixed_version"):
                L += [f"- Versión actual: {f.get('current_version') or '-'} → corregida: {f.get('fixed_version') or '-'}"]
            L += [f"- Fuente: {fmt_list(f['sources'])}", "", f.get("description") or "", "",
                  f"**Recomendación:** {f.get('recommendation') or '-'}", ""]
            if f.get("evidence"):
                L += ["Evidencia:", ""] + [f"- {evidence_text(e)}" for e in f["evidence"][:15]]
                if len(f["evidence"]) > 15:
                    L += [f"- … y {len(f['evidence']) - 15} más (ver Excel)."]
                L += [""]
    # 7. Configuración y secretos
    L += ["## 7. Configuración y secretos (enmascarados)", ""]
    L += [_table(["WAR", "Archivo", "Clave", "Tipo", "Valor"],
                 [[r["war"], r["archivo"], r["clave"], r["tipo"], r["valor"]] for r in doc["config_secretos"]])
          if doc["config_secretos"] else "Sin claves sensibles con valor en la configuración.\n"]
    # 8. SQL
    L += ["## 8. Revisión de SQL", ""]
    L += [_table(["Script", "Sentencias", "Marcas"],
                 [[n, r.get("sentencias"), fmt_list(sorted(set(r.get("marcas") or [])))] for n, r in doc["sql"].items()])
          if doc.get("sql") else "La entrega no trae scripts SQL.\n"]
    # 9. Controles positivos y verificación manual
    L += ["## 9. Controles positivos", ""]
    L += [f"- **{f['id']}**: {f['title']}. " + "; ".join(evidence_text(e) for e in f["evidence"][:6])
          for f in positives(doc)] or ["- Ninguno detectado."]
    L += ["", "### Lista de verificación manual", ""]
    L += [f"- **{c['id']}** ({c['referencia']}): {c['titulo']}. {c['pista']} ({c['motivo']})"
          for c in doc["verificacion_manual"]] or ["- Nada pendiente: todas las familias tienen resultado."]
    # 10. Archivos
    L += ["", "## 10. Archivos generados", ""] + [f"- `{f}`" for f in files]
    L += ["", f"Para reproducir: misma entrega, warscan {rm['warscan']} y bases {rm['bases'].get('etiqueta')}. "
              f"Imágenes: {fmt_list([f'{k}={v[:19]}' for k, v in rm.get('imagenes', {}).items()], 6) or '-'}.", ""]
    return "\n".join(L)


def file_name(doc: dict) -> str:
    return base_name(doc) + ".md"
