"""Informe PDF (spec v2 §13.6) con ReportLab, sin red ni librerías del sistema (S-51).

Misma estructura y datos que el HTML. Tamaño carta por defecto (PDF_PAGE_SIZE=a4 para A4),
pie «Confidencial · <proyecto> <versión> · página X de Y · huella», índice con enlaces.
Fuentes estándar (Helvetica, WinAnsi): el texto queda legible para canary-check (AC-P2).
"""
from __future__ import annotations

import os
from html import escape
from pathlib import Path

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

_TRANSLIT = str.maketrans({"→": "->", "←": "<-", "≥": ">=", "≤": "<=", "≠": "!=", "✓": "OK", "✗": "X",
                           "“": '"', "”": '"', "‘": "'", "’": "'", "—": "-", "–": "-", " ": " "})
COLORS = {"critica": "#7f1d1d", "alta": "#b91c1c", "media": "#b45309", "baja": "#1d4ed8", "informativa": "#4b5563"}


def _t(v) -> str:
    """Texto seguro para Paragraph: escapado y limitado a cp1252 (fuentes estándar)."""
    s = str(v if v not in (None, "") else "-").translate(_TRANSLIT)
    s = s.encode("cp1252", "replace").decode("cp1252")
    return escape(s)


def render(doc: dict, path: Path) -> Path:
    from reportlab.graphics.shapes import Drawing, Rect, String
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, LETTER
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import (
        KeepTogether,
        PageBreak,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )
    from reportlab.platypus.tableofcontents import TableOfContents

    rm, res = doc["run_meta"], doc["resumen"]
    size = A4 if os.environ.get("PDF_PAGE_SIZE", "letter").lower() == "a4" else LETTER
    ss = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=ss["BodyText"], fontName="Helvetica", fontSize=9, leading=11.5)
    small = ParagraphStyle("s", parent=body, fontSize=7.5, leading=9)
    h1 = ParagraphStyle("h1", parent=ss["Heading1"], fontName="Helvetica-Bold", fontSize=15, spaceBefore=6)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontName="Helvetica-Bold", fontSize=12)
    h3 = ParagraphStyle("h3", parent=ss["Heading3"], fontName="Helvetica-Bold", fontSize=10)
    fp = (rm["entradas"][0].get("sha256") or "")[:12] if rm["entradas"] else ""
    footer = f"Confidencial · {rm['proyecto']} {rm.get('version_entrega')}"

    class Doc(SimpleDocTemplate):
        def afterFlowable(self, f):
            if isinstance(f, Paragraph) and f.style.name in ("h1",):
                key = f"s{self.seq.nextf('sec')}"
                self.canv.bookmarkPage(key)
                self.canv.addOutlineEntry(f.getPlainText(), key, 0)
                self.notify("TOCEntry", (0, f.getPlainText(), self.page, key))

    from reportlab.pdfgen import canvas as _canvas

    class NumberedCanvas(_canvas.Canvas):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self._saved = []

        def showPage(self):
            self._saved.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            n = len(self._saved)
            for st in self._saved:
                self.__dict__.update(st)
                self.setFont("Helvetica", 7.5)
                self.setFillColor(colors.HexColor("#555555"))
                self.drawString(1.8 * cm, 1.1 * cm, _plain(f"{footer} · página {self._pageNumber} de {n}"))
                self.drawRightString(size[0] - 1.8 * cm, 1.1 * cm, _plain(f"huella {fp}"))
                super().showPage()
            super().save()

    def P(text, st=body):
        return Paragraph(text, st)

    def table(head, rows, widths=None, font=7.5):
        data = [[P(f"<b>{_t(h)}</b>", small) for h in head]] + \
               [[P(_t(c), small) for c in r] for r in rows]
        t = Table(data, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#bbbbbb")),
                               ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eeeeee")),
                               ("VALIGN", (0, 0), (-1, -1), "TOP"), ("FONTSIZE", (0, 0), (-1, -1), font)]))
        return t

    def chart(counts):
        width, mx = 360, max(list(counts.values()) + [1])
        d = Drawing(width, 20 + 20 * len(SEV_ORDER))
        for i, s in enumerate(SEV_ORDER):
            y = 10 + (len(SEV_ORDER) - 1 - i) * 20
            v = counts.get(s, 0)
            w = (width - 150) * v / mx
            d.add(String(0, y + 4, _plain(SEV_LABEL[s]), fontName="Helvetica", fontSize=9))
            d.add(Rect(80, y, max(w, 1), 14, fillColor=colors.HexColor(COLORS[s]), strokeColor=None))
            d.add(String(86 + w, y + 4, str(v), fontName="Helvetica", fontSize=9))
        return d

    light, why = overall(doc)
    S = []
    # 1. Portada
    S += [Spacer(1, 3 * cm), P("<font color='#b91c1c'><b>CONFIDENCIAL</b></font>", h2),
          P(f"Reporte de seguridad: {_t(rm['proyecto'])} {_t(rm.get('version_entrega'))}",
            ParagraphStyle("t", parent=h1, fontSize=20, leading=24)), Spacer(1, 0.5 * cm),
          P(f"Fecha: {_t(rm['generado'][:10])} · warscan {_t(rm['warscan'])}"),
          P(f"Tipo de entrega: {_t(rm.get('tipo_entrega'))} · bases: {_t(rm['bases'].get('etiqueta'))}"),
          Spacer(1, 0.4 * cm),
          table(["Archivo de la entrega", "SHA-256"], [[e["ruta"], e.get("sha256")] for e in rm["entradas"][:25]],
                [6 * cm, 11 * cm]),
          PageBreak()]
    toc = TableOfContents()
    toc.levelStyles = [ParagraphStyle("toc", parent=body, fontSize=10, leading=14)]
    S += [P("Contenido", h2), toc, PageBreak()]
    # 2. Resumen ejecutivo
    S += [P("1. Resumen ejecutivo", h1),
          P(f"Estado general: <font color='{ {'ROJO': '#b91c1c', 'AMARILLO': '#b45309'}.get(light, '#15803d') }'>"
            f"<b>{light}</b></font>. {_t(why)}"), P(_t(diff_line(doc))), Spacer(1, 6), chart(res["por_severidad"]),
          Spacer(1, 6),
          P(_t(f"{res['hallazgos']} hallazgos ({res['a_confirmar']} a confirmar, {res['manuales']} manuales) y "
               f"{res['controles_positivos']} controles positivos. CVE: {res['cve_filas']} filas, "
               f"{res['cve_distintos']} distintos, {res['cve_kev']} en KEV; {res['cve_filas_heuristicas']} "
               "filas heurísticas del front.")),
          P("Principales riesgos", h3),
          table(["#", "ID", "Severidad", "Hallazgo"],
                [[i, f["id"], SEV_LABEL[f["severity_adjusted"]], f["title"]] for i, f in enumerate(top(doc, 5), 1)],
                [0.8 * cm, 4 * cm, 2.2 * cm, 10 * cm])]
    notes = coverage_notes(doc)
    if notes:
        S += [P("Cobertura", h3)] + [P("• " + _t(n)) for n in notes]
    # 3. Recomendaciones
    S += [P("2. Recomendaciones priorizadas", h1), P("Ganancias rápidas", h3)]
    S += [P(f"• <b>{_t(f['id'])}</b> ({_t(SEV_LABEL[f['severity_adjusted']])}): {_t(f['recommendation'])}")
          for f in quick_wins(doc)] or [P("Ninguna.")]
    S += [P("Cambios estructurales", h3)]
    S += [P(f"• <b>{_t(f['id'])}</b> ({_t(SEV_LABEL[f['severity_adjusted']])}): {_t(f['recommendation'])}")
          for f in structural(doc)] or [P("Ninguno.")]
    # 4. Hallazgos
    S += [PageBreak(), P("3. Hallazgos por severidad", h1)]
    for sev in SEV_ORDER:
        group = [f for f in active(doc) if f["severity_adjusted"] == sev]
        if not group:
            continue
        S += [P(f"{_t(SEV_LABEL[sev])} ({len(group)})", h2)]
        for f in group:
            meta = [CATEGORY_LABEL.get(f["category"], f["category"])]
            if f.get("referencia"):
                meta.append(f"referencia {f['referencia']}")
            if f.get("needs_confirmation"):
                meta.append("a confirmar")
            if f.get("origen") == "manual":
                meta.append("origen manual")
            card = [P(f"<font color='{COLORS[sev]}'>•</font> <b>{_t(f['id'])}</b>: {_t(f['title'])}", h3),
                    P(_t(" · ".join(meta) + f" · escáner {SEV_LABEL[f['severity_raw']]}"
                         + (f" · ajuste: {f['adjust_reason']}" if f.get("adjust_reason") else "")), small),
                    P(_t(f.get("description"))), P(f"<b>Componentes:</b> {_t(fmt_list(f['components'], 12))}")]
            if f.get("cves"):
                card.append(P(f"<b>CVE:</b> {_t(fmt_list(f['cves'], 12))}"))
            if f.get("current_version") or f.get("fixed_version"):
                card.append(P(f"<b>Versión:</b> {_t(f.get('current_version'))} -&gt; {_t(f.get('fixed_version'))}"))
            card.append(P(f"<b>Recomendación:</b> {_t(f.get('recommendation'))}"))
            for e in f.get("evidence", [])[:8]:
                card.append(P("• " + _t(evidence_text(e)), small))
            if len(f.get("evidence", [])) > 8:
                card.append(P(_t(f"… y {len(f['evidence']) - 8} más (ver Excel)."), small))
            S += [KeepTogether(card[:4]), *card[4:], Spacer(1, 6)]
    # 5. Inventario
    S += [PageBreak(), P("4. Inventario", h1),
          table(["WAR", "Contexto", "Framework", "Java", "Servidor", "BD prod", "Perfiles"],
                [[s["war"], s.get("context_root"), s.get("framework"), s.get("java_class_major"), s.get("server"),
                  s.get("prod_db"), fmt_list(s.get("profiles"))] for s in doc["stack"]])]
    eol = [e for e in doc.get("eol") or [] if e.get("eol")]
    if eol:
        S += [P("Fin de soporte", h3), table(["WAR", "Componente", "Versión", "Sin soporte desde"],
              [[e.get("war"), e.get("componente"), e.get("version"), e.get("eol_desde")] for e in eol])]
    # 6. Configuración
    S += [P("5. Configuración y secretos (enmascarados)", h1)]
    S += [table(["WAR", "Archivo", "Clave", "Tipo", "Valor"],
                [[r["war"], r["archivo"], r["clave"], r["tipo"], r["valor"]] for r in doc["config_secretos"]],
                [3 * cm, 5 * cm, 4 * cm, 2.6 * cm, 2.6 * cm])] if doc["config_secretos"] else \
        [P("Sin claves sensibles con valor.")]
    # 7. Positivos
    S += [P("6. Controles positivos", h1)]
    S += [P(f"• <b>{_t(f['id'])}</b>: {_t(f['title'])}. "
            + _t("; ".join(evidence_text(e) for e in f["evidence"][:6]))) for f in positives(doc)] \
        or [P("Ninguno detectado.")]
    S += [P("Lista de verificación manual", h3)]
    S += [P(f"• <b>{_t(c['id'])}</b> ({_t(c['referencia'])}): {_t(c['titulo'])}. {_t(c['pista'])}")
          for c in doc["verificacion_manual"]] or [P("Nada pendiente.")]
    # 8. Metodología
    S += [P("7. Metodología y limitaciones", h1),
          P("Análisis estático sin red sobre la entrega; sin pruebas dinámicas (DAST). La severidad ajustada "
            "aplica reglas genéricas y las del proyecto; lo marcado «a confirmar» requiere verificación humana."),
          table(["Etapa", "Resultado", "Duración (s)"],
                [[STAGE_LABEL.get(k, k), v.get("resultado"), v.get("duracion_s")] for k, v in rm["etapas"].items()],
                [8 * cm, 4 * cm, 4 * cm]),
          Spacer(1, 6),
          table(["Herramienta", "Versión"], [[k, v] for k, v in rm["herramientas"].items()], [8 * cm, 8 * cm])]
    # 9. Anexos
    S += [PageBreak(), P("8. Anexos", h1), P("CVE (primeras 400 filas; el Excel tiene la tabla completa)", h3),
          table(["CVE", "Librería", "Versión", "Escáner", "Ajustada", "KEV"],
                [[c["cve"], c["library"], c["version"], SEV_LABEL.get(c["severity_scanner"]),
                  SEV_LABEL.get(c["severity_adjusted"]), "sí" if c.get("kev") else "no"] for c in doc["cves"][:400]],
                [3.2 * cm, 6 * cm, 2.5 * cm, 2 * cm, 2 * cm, 1.2 * cm]),
          P("Cómo reproducir", h3),
          P(_t(f"Misma entrega, warscan {rm['warscan']}, bases {rm['bases'].get('etiqueta')}. Imágenes: "
               + (fmt_list([f"{k}={v}" for k, v in rm.get("imagenes", {}).items()], 6) or "-") + "."), small)]

    path.parent.mkdir(parents=True, exist_ok=True)
    d = Doc(str(path), pagesize=size, leftMargin=1.8 * cm, rightMargin=1.8 * cm, topMargin=1.8 * cm,
            bottomMargin=1.8 * cm, title=_plain(base_name(doc)), author="warscan", subject="Confidencial",
            invariant=1)
    d.multiBuild(S, canvasmaker=NumberedCanvas)
    return path


def _plain(s: str) -> str:
    return str(s).translate(_TRANSLIT).encode("cp1252", "replace").decode("cp1252")


def file_name(doc: dict) -> str:
    return base_name(doc) + ".pdf"
