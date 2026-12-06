"""Excel (RF-41): exactamente Resumen, Hallazgos, CVE_detalle, Config_secretos,
SpotBugs_seguridad y Stack_por_WAR. Encabezados en negrita, anchos razonables y filtros."""
from __future__ import annotations

from pathlib import Path

from .reportcommon import SEV_LABEL, SEV_ORDER, active, base_name, coverage_notes, fmt_list, positives

SHEETS = ("Resumen", "Hallazgos", "CVE_detalle", "Config_secretos", "SpotBugs_seguridad", "Stack_por_WAR")
_FORMULA_START = ("=", "+", "-", "@")


def _safe(v):
    """Sin fórmulas: un texto que empieza por = + - @ se guarda como texto (inyección CSV/Excel)."""
    if isinstance(v, str):
        v = v[:32000]
        if v.startswith(_FORMULA_START):
            return "'" + v
    return v


def _sheet(wb, title: str, head: list[str], rows: list[list], widths: list[int] | None = None):
    from openpyxl.styles import Alignment, Font
    from openpyxl.utils import get_column_letter
    ws = wb.create_sheet(title)
    ws.append(head)
    for c in ws[1]:
        c.font = Font(bold=True)
    for r in rows:
        ws.append([_safe(v) for v in r])
    for i, h in enumerate(head, 1):
        w = (widths or [])[i - 1] if widths and i <= len(widths) else max(
            [len(str(h))] + [min(len(str(r[i - 1] or "")), 60) for r in rows[:500]]) + 2
        ws.column_dimensions[get_column_letter(i)].width = min(max(w, 8), 70)
    if rows:
        ws.auto_filter.ref = f"A1:{get_column_letter(len(head))}{len(rows) + 1}"
    ws.freeze_panes = "A2"
    for row in ws.iter_rows(min_row=2):
        for c in row:
            c.alignment = Alignment(vertical="top", wrap_text=isinstance(c.value, str) and len(c.value) > 60)
    return ws


def render(doc: dict, path: Path) -> Path:
    from openpyxl import Workbook
    from openpyxl.styles import Font
    rm, res = doc["run_meta"], doc["resumen"]
    wb = Workbook()
    wb.remove(wb.active)
    # Resumen
    ws = wb.create_sheet("Resumen")
    ws.append([f"Reporte de seguridad {rm['proyecto']} {rm.get('version_entrega')} · {rm['generado'][:10]} · CONFIDENCIAL"])
    ws["A1"].font = Font(bold=True, size=13)
    ws.append([])
    ws.append(["Severidad ajustada", "Hallazgos", "", "Severidad", "Filas CVE (escáner)", "CVE heurísticas front"])
    for c in ws[3]:
        c.font = Font(bold=True)
    for s in SEV_ORDER:
        ws.append([SEV_LABEL[s], res["por_severidad"].get(s, 0), "", SEV_LABEL[s],
                   res["cve_por_severidad_escaner"].get(s, 0), res["cve_heuristicas_por_severidad_escaner"].get(s, 0)])
    ws.append(["Total", res["hallazgos"], "", "Total filas CVE", res["cve_filas"], res["cve_filas_heuristicas"]])
    ws.append([])
    for label, value in (("CVE distintos", res["cve_distintos"]), ("CVE en KEV", res["cve_kev"]),
                         ("Hallazgos a confirmar", res["a_confirmar"]), ("Hallazgos manuales", res["manuales"]),
                         ("Controles positivos", res["controles_positivos"]),
                         ("Bases de vulnerabilidades", rm["bases"].get("etiqueta") or "-"),
                         ("warscan", rm["warscan"])):
        ws.append([label, _safe(value)])
    ws.append([])
    ws.append(["Notas"])
    ws.cell(ws.max_row, 1).font = Font(bold=True)
    for n in coverage_notes(doc) or ["Todas las etapas terminaron correctamente."]:
        ws.append([_safe(n)])
    for c, w in zip("ABCDEF", (28, 12, 3, 18, 20, 22), strict=True):
        ws.column_dimensions[c].width = w
    # Hallazgos (incluye controles positivos al final, marcados)
    rows = [[f["id"], SEV_LABEL[f["severity_adjusted"]], fmt_list(f["components"], 30), f["title"],
             fmt_list(f.get("cves"), 40), f.get("current_version"), f.get("fixed_version"), f.get("recommendation"),
             f.get("origen") + (" / " + ", ".join(f["sources"]) if f.get("sources") else ""),
             SEV_LABEL[f["severity_raw"]], "sí" if f.get("needs_confirmation") else "no", f.get("referencia"),
             f.get("adjust_reason")]
            for f in active(doc)]
    rows += [[f["id"], "Control positivo", fmt_list(f["components"], 30), f["title"], "", None, None,
              f.get("recommendation"), f.get("origen"), SEV_LABEL[f["severity_raw"]], "no", f.get("referencia"), None]
             for f in positives(doc)]
    _sheet(wb, "Hallazgos", ["id", "severidad", "componente/WAR", "hallazgo", "CVE", "versión actual",
                             "versión corregida", "recomendación", "origen", "severidad escáner", "a confirmar",
                             "referencia", "ajuste"], rows, [22, 14, 30, 45, 30, 14, 16, 60, 22, 14, 11, 16, 40])
    _sheet(wb, "CVE_detalle", ["CVE", "librería", "versión", "severidad escáner", "severidad ajustada",
                               "versión corregida", "WARs afectados", "fuente", "título", "KEV", "EPSS",
                               "needs_confirmation", "regla_ajuste"],
           [[c["cve"], c["library"], c["version"], SEV_LABEL.get(c["severity_scanner"], c["severity_scanner"]),
             SEV_LABEL.get(c["severity_adjusted"], c["severity_adjusted"]),
             c.get("fixed_suggested") or fmt_list(c.get("fixed"), 4), fmt_list(c.get("wars"), 30), c.get("source"),
             c.get("title"), "sí" if c.get("kev") else "no", c.get("epss"),
             "sí" if c.get("needs_confirmation") else "no", c.get("regla_ajuste")] for c in doc["cves"]],
           [18, 40, 14, 12, 12, 18, 30, 14, 60, 6, 8, 10, 14])
    _sheet(wb, "Config_secretos", ["archivo", "clave", "tipo de hallazgo", "valor (enmascarado)", "WAR", "longitud"],
           [[r["archivo"], r["clave"], r["tipo"], r["valor"], r["war"], r.get("longitud")]
            for r in doc["config_secretos"]], [50, 40, 22, 30, 24, 10])
    _sheet(wb, "SpotBugs_seguridad", ["WAR", "tipo", "prioridad", "clase", "método", "línea"],
           [[r.get("war"), r.get("tipo"), r.get("prioridad"), r.get("clase"), r.get("metodo"), r.get("linea")]
            for r in doc.get("spotbugs_seguridad") or []], [24, 36, 10, 50, 30, 8])
    _sheet(wb, "Stack_por_WAR", ["WAR", "contexto", "framework", "Java (class major)", "servidor", "BD prod",
                                 "perfiles", "destino de ejecución"],
           [[s["war"], s.get("context_root"), s.get("framework"), s.get("java_class_major"), s.get("server"),
             s.get("prod_db"), fmt_list(s.get("profiles")), s.get("execution_target")] for s in doc["stack"]])
    d = doc.get("diff")
    if d:   # hoja opcional Diff (RF-52)
        rows = [[k, f["id"], SEV_LABEL[f["severidad"]], f["titulo"], fmt_list(f.get("cves"), 20)]
                for k, lst in (("nuevo", d["hallazgos"]["nuevos"]), ("resuelto", d["hallazgos"]["resueltos"]))
                for f in lst]
        rows += [["cambio de severidad", c["id"], f"{SEV_LABEL[c['antes']]} -> {SEV_LABEL[c['ahora']]}", c["titulo"], ""]
                 for c in d["hallazgos"]["cambio_severidad"]]
        rows += [["cambio de versión", c["libreria"], "", f"{c['de']} -> {c['a']}", ""] for c in d["cve"]["cambio_version"]]
        rows += [[k, c["cve"], SEV_LABEL[c["severidad"]], f"{c['libreria']} {c['version']}", "KEV" if c["kev"] else ""]
                 for k, lst in (("CVE nuevo (código)", d["cve"]["nuevos_por_codigo"]),
                                ("CVE nuevo (base de CVE)", d["cve"]["nuevos_por_base"]),
                                ("CVE resuelto", d["cve"]["resueltos"])) for c in lst]
        _sheet(wb, "Diff", ["tipo", "id / CVE", "severidad", "detalle", "CVE / nota"], rows, [24, 26, 22, 60, 30])
    assert tuple(wb.sheetnames[:6]) == SHEETS
    # Metadatos fijos: dos corridas iguales dan el mismo contenido de celdas.
    wb.properties.creator = "warscan"
    path.parent.mkdir(parents=True, exist_ok=True)
    wb.save(path)
    return path


def file_name(doc: dict) -> str:
    return base_name(doc) + ".xlsx"
