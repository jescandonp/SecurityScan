"""Informe HTML autocontenido (spec v2 §13.6): sin JavaScript ni recursos externos, gráfica en SVG.

Misma estructura que el PDF: portada, resumen ejecutivo, recomendaciones, hallazgos por
severidad, inventario, configuración y secretos, controles positivos, metodología y anexos.
"""
from __future__ import annotations

from html import escape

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

COLORS = {"critica": "#7f1d1d", "alta": "#b91c1c", "media": "#b45309", "baja": "#1d4ed8", "informativa": "#4b5563"}
LIGHT = {"ROJO": "#b91c1c", "AMARILLO": "#b45309", "VERDE": "#15803d"}
CSS = """
body{font-family:Helvetica,Arial,sans-serif;font-size:13px;color:#111;max-width:1000px;margin:0 auto;padding:24px}
h1{font-size:24px}h2{font-size:18px;border-bottom:2px solid #333;padding-bottom:4px;margin-top:32px}
h3{font-size:15px;margin-top:20px}h4{font-size:13px;margin:16px 0 4px}
table{border-collapse:collapse;width:100%;margin:8px 0}th,td{border:1px solid #ccc;padding:4px 6px;
text-align:left;vertical-align:top}th{background:#eee}.conf{color:#b91c1c;font-weight:bold;letter-spacing:2px}
.sev{color:#fff;padding:1px 6px;border-radius:3px;font-size:11px}.card{border:1px solid #ddd;padding:8px 12px;
margin:10px 0;border-radius:4px}.muted{color:#555}.light{font-size:20px;font-weight:bold}
footer{margin-top:40px;font-size:11px;color:#555;border-top:1px solid #ccc;padding-top:6px}
"""


def _e(v) -> str:
    return escape(str(v if v not in (None, "") else "-"))


def _table(head, rows) -> str:
    h = "".join(f"<th>{_e(x)}</th>" for x in head)
    b = "".join("<tr>" + "".join(f"<td>{_e(c)}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{h}</tr></thead><tbody>{b}</tbody></table>"


def _badge(sev: str) -> str:
    return f'<span class="sev" style="background:{COLORS.get(sev, "#444")}">{_e(SEV_LABEL[sev])}</span>'


def bar_chart_svg(counts: dict[str, int], width: int = 460) -> str:
    """Barras horizontales por severidad (SVG puro, igual en HTML y PDF)."""
    mx = max([v for v in counts.values()] + [1])
    rows = []
    for i, s in enumerate(SEV_ORDER):
        v = counts.get(s, 0)
        w = int((width - 170) * v / mx)
        y = 8 + i * 26
        rows.append(f'<text x="0" y="{y + 14}" font-size="12">{_e(SEV_LABEL[s])}</text>'
                    f'<rect x="100" y="{y}" width="{max(w, 1)}" height="18" fill="{COLORS[s]}"/>'
                    f'<text x="{106 + w}" y="{y + 14}" font-size="12">{v}</text>')
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{16 + 26 * len(SEV_ORDER)}" '
            f'role="img" aria-label="Hallazgos por severidad">{"".join(rows)}</svg>')


def render(doc: dict) -> str:
    rm, res = doc["run_meta"], doc["resumen"]
    light, why = overall(doc)
    toc = [("resumen", "Resumen ejecutivo"), ("recomendaciones", "Recomendaciones priorizadas"),
           ("hallazgos", "Hallazgos por severidad"), ("inventario", "Inventario"),
           ("configuracion", "Configuración y secretos"), ("positivos", "Controles positivos"),
           ("metodologia", "Metodología y limitaciones"), ("anexos", "Anexos")]
    H = [f"<!DOCTYPE html><html lang='es'><head><meta charset='utf-8'><title>{_e(base_name(doc))}</title>"
         f"<style>{CSS}</style></head><body>",
         f"<p class='conf'>CONFIDENCIAL</p><h1>Reporte de seguridad: {_e(rm['proyecto'])} "
         f"{_e(rm.get('version_entrega'))}</h1>",
         f"<p>Generado {_e(rm['generado'])} · warscan {_e(rm['warscan'])} · entrega {_e(rm.get('tipo_entrega'))} · "
         f"bases {_e(rm['bases'].get('etiqueta'))}</p>",
         _table(["Archivo de la entrega", "SHA-256"], [[e["ruta"], e.get("sha256")] for e in rm["entradas"]]),
         "<h2>Contenido</h2><ol>" + "".join(f"<li><a href='#{a}'>{_e(t)}</a></li>" for a, t in toc) + "</ol>"]
    # Resumen ejecutivo
    H += ["<h2 id='resumen'>1. Resumen ejecutivo</h2>",
          f"<p class='light' style='color:{LIGHT[light]}'>Estado general: {light}</p><p>{_e(why)}</p>",
          f"<p>{_e(diff_line(doc))}</p>",
          bar_chart_svg(res["por_severidad"]),
          f"<p>{res['hallazgos']} hallazgos ({res['a_confirmar']} a confirmar, {res['manuales']} manuales) y "
          f"{res['controles_positivos']} controles positivos. CVE: {res['cve_filas']} filas, "
          f"{res['cve_distintos']} distintos, {res['cve_kev']} en KEV; {res['cve_filas_heuristicas']} filas "
          f"heurísticas del front.</p>",
          "<h3>Principales riesgos</h3>",
          _table(["#", "ID", "Severidad", "Hallazgo", "Componentes"],
                 [[i, f["id"], SEV_LABEL[f["severity_adjusted"]], f["title"], fmt_list(f["components"], 4)]
                  for i, f in enumerate(top(doc, 5), 1)])]
    notes = coverage_notes(doc)
    if notes:
        H += ["<h3>Cobertura</h3><ul>" + "".join(f"<li>{_e(n)}</li>" for n in notes) + "</ul>"]
    # Recomendaciones
    H += ["<h2 id='recomendaciones'>2. Recomendaciones priorizadas</h2><h3>Ganancias rápidas</h3><ul>"]
    H += [f"<li><b>{_e(f['id'])}</b> {_badge(f['severity_adjusted'])} {_e(f['recommendation'])}</li>"
          for f in quick_wins(doc)] or ["<li>Ninguna.</li>"]
    H += ["</ul><h3>Cambios estructurales</h3><ul>"]
    H += [f"<li><b>{_e(f['id'])}</b> {_badge(f['severity_adjusted'])} {_e(f['recommendation'])}</li>"
          for f in structural(doc)] or ["<li>Ninguno.</li>"]
    H += ["</ul>"]
    # Hallazgos
    H += ["<h2 id='hallazgos'>3. Hallazgos por severidad</h2>"]
    for sev in SEV_ORDER:
        group = [f for f in active(doc) if f["severity_adjusted"] == sev]
        if not group:
            continue
        H += [f"<h3>{_e(SEV_LABEL[sev])} ({len(group)})</h3>"]
        for f in group:
            meta = [CATEGORY_LABEL.get(f["category"], f["category"])]
            if f.get("referencia"):
                meta.append(f"referencia {f['referencia']}")
            if f.get("needs_confirmation"):
                meta.append("a confirmar")
            if f.get("origen") == "manual":
                meta.append("origen manual")
            H += [f"<div class='card'><h4>{_e(f['id'])}: {_e(f['title'])} {_badge(sev)}</h4>",
                  f"<p class='muted'>{_e(' · '.join(meta))} · escáner {_e(SEV_LABEL[f['severity_raw']])}"
                  + (f" · ajuste: {_e(f['adjust_reason'])}" if f.get("adjust_reason") else "") + "</p>",
                  f"<p>{_e(f.get('description'))}</p>",
                  f"<p><b>Componentes:</b> {_e(fmt_list(f['components'], 12))}</p>"]
            if f.get("cves"):
                H += [f"<p><b>CVE:</b> {_e(fmt_list(f['cves'], 12))}</p>"]
            if f.get("current_version") or f.get("fixed_version"):
                H += [f"<p><b>Versión:</b> {_e(f.get('current_version'))} → {_e(f.get('fixed_version'))}</p>"]
            H += [f"<p><b>Recomendación:</b> {_e(f.get('recommendation'))}</p>"]
            if f.get("evidence"):
                ev = f["evidence"][:10]
                H += ["<ul>" + "".join(f"<li>{_e(evidence_text(e))}</li>" for e in ev)
                      + (f"<li>… y {len(f['evidence']) - 10} más (ver Excel).</li>" if len(f["evidence"]) > 10 else "")
                      + "</ul>"]
            H += ["</div>"]
    # Inventario
    H += ["<h2 id='inventario'>4. Inventario</h2>",
          _table(["WAR", "Contexto", "Framework", "Java", "Servidor", "BD prod", "Perfiles"],
                 [[s["war"], s.get("context_root"), s.get("framework"), s.get("java_class_major"), s.get("server"),
                   s.get("prod_db"), fmt_list(s.get("profiles"))] for s in doc["stack"]])]
    eol = [e for e in doc.get("eol") or [] if e.get("eol")]
    if eol:
        H += ["<h3>Fin de soporte</h3>", _table(["WAR", "Componente", "Versión", "Fin de soporte"],
              [[e.get("war"), e.get("componente"), e.get("version"), e.get("eol_desde")]
               for e in eol])]
    # Configuración
    H += ["<h2 id='configuracion'>5. Configuración y secretos (enmascarados)</h2>",
          _table(["WAR", "Archivo", "Clave", "Tipo", "Valor"],
                 [[r["war"], r["archivo"], r["clave"], r["tipo"], r["valor"]] for r in doc["config_secretos"]])
          if doc["config_secretos"] else "<p>Sin claves sensibles con valor.</p>"]
    # Positivos
    H += ["<h2 id='positivos'>6. Controles positivos</h2><ul>"]
    H += [f"<li><b>{_e(f['id'])}</b>: {_e(f['title'])}. "
          + _e("; ".join(evidence_text(e) for e in f["evidence"][:6])) + "</li>" for f in positives(doc)] \
        or ["<li>Ninguno detectado.</li>"]
    H += ["</ul><h3>Lista de verificación manual</h3><ul>"]
    H += [f"<li><b>{_e(c['id'])}</b> ({_e(c['referencia'])}): {_e(c['titulo'])}. {_e(c['pista'])}</li>"
          for c in doc["verificacion_manual"]] or ["<li>Nada pendiente.</li>"]
    H += ["</ul>"]
    # Metodología
    H += ["<h2 id='metodologia'>7. Metodología y limitaciones</h2>",
          "<p>Análisis estático sin red sobre la entrega. Sin pruebas dinámicas (DAST). La severidad ajustada "
          "aplica reglas genéricas y las del proyecto; lo marcado «a confirmar» requiere verificación humana.</p>",
          _table(["Etapa", "Resultado", "Duración (s)"],
                 [[STAGE_LABEL.get(k, k), v.get("resultado"), v.get("duracion_s")] for k, v in rm["etapas"].items()]),
          _table(["Herramienta", "Versión"], [[k, v] for k, v in rm["herramientas"].items()])]
    # Anexos
    H += ["<h2 id='anexos'>8. Anexos</h2><h3>CVE (primeras 300 filas; el Excel tiene todas)</h3>",
          _table(["CVE", "Librería", "Versión", "Escáner", "Ajustada", "KEV", "WARs"],
                 [[c["cve"], c["library"], c["version"], SEV_LABEL.get(c["severity_scanner"]),
                   SEV_LABEL.get(c["severity_adjusted"]), "sí" if c.get("kev") else "no", fmt_list(c.get("wars"), 4)]
                  for c in doc["cves"][:300]]),
          "<h3>Cómo reproducir</h3>",
          f"<p>Misma entrega, warscan {_e(rm['warscan'])}, bases {_e(rm['bases'].get('etiqueta'))}. Imágenes: "
          f"{_e(fmt_list([f'{k}={v}' for k, v in rm.get('imagenes', {}).items()], 6))}.</p>",
          f"<footer>Confidencial · {_e(rm['proyecto'])} {_e(rm.get('version_entrega'))} · warscan {_e(rm['warscan'])}"
          "</footer></body></html>"]
    return "\n".join(H)


def file_name(doc: dict) -> str:
    return base_name(doc) + ".html"
