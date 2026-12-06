"""Fase 5: hallazgos COD, modelo canónico e informes (MD, Excel, SARIF, HTML, PDF)."""
import json
import zlib

import pytest

from warscan import (
    canary,
    canonical,
    codefind,
    report_html,
    report_md,
    report_pdf,
    report_sarif,
    report_xlsx,
    validate,
)

SB = [{"war": "app", "tipo": "SQL_INJECTION_JDBC", "categoria": "SECURITY", "prioridad": 1, "clase": "co.x.Dao",
       "metodo": "buscar", "linea": 18, "mensaje": "sqli"},
      {"war": "app", "tipo": "WEAK_TRUST_MANAGER", "categoria": "SECURITY", "prioridad": 2, "clase": "co.x.Http$1",
       "metodo": "checkServerTrusted", "linea": 40, "mensaje": "tm"},
      {"war": "app", "tipo": "PREDICTABLE_RANDOM", "categoria": "SECURITY", "prioridad": 2, "clase": "co.x.T",
       "metodo": "token", "linea": 9, "mensaje": "random"}]
SG = [{"war": "app", "archivo": "classes/co/x/Mail.java", "linea": 12, "regla": "warscan-correo-html-concatenado",
       "severidad": "WARNING", "mensaje": "html"},
      {"war": "app", "archivo": "classes/co/x/Dao.java", "linea": 18, "regla": "community:java.lang.security.audit.sqli.jdbc-sqli",
       "severidad": "WARNING", "mensaje": "sqli"},
      {"war": "app", "archivo": "classes/co/x/C.java", "linea": 3, "regla": "warscan-cors-comodin", "severidad": "WARNING",
       "mensaje": "cors"},
      {"war": "app", "archivo": "classes/co/x/W.java", "linea": 5, "regla": "community:java.lang.security.audit.crypto.weak-random",
       "severidad": "ERROR", "mensaje": "weak"}]
SECRET = "Canario-PDF-77aa"


@pytest.fixture()
def work(tmp_path):
    w = tmp_path / "work"
    (w / "status").mkdir(parents=True)
    (w / "findings").mkdir()
    (w / "spotbugs_seguridad.json").write_text(json.dumps(SB))
    (w / "semgrep_resultados.json").write_text(json.dumps(SG))
    (w / "spotbugs_resumen.json").write_text(json.dumps({"por_categoria": {"SECURITY": 3, "BAD_PRACTICE": 4},
                                                         "por_war": {"app": 7}}))
    (w / "pmd_resumen.json").write_text(json.dumps({"total": 2, "por_regla": {"GodClass": 2}, "por_war": {"app": 2}}))
    (w / "status" / "bytecode.json").write_text(json.dumps({"resultado": "ok", "duracion_s": 1}))
    (w / "status" / "deps.json").write_text(json.dumps({"resultado": "fallo", "duracion_s": 1}))
    (w / "manifest.json").write_text(json.dumps({"tipo_entrega": "binario", "wars": [{"nombre": "app-2.3.1.war"}],
                                                 "entradas": [{"ruta": "app-2.3.1.war", "sha256": "a" * 64}]}))
    (w / "stack.json").write_text(json.dumps([{"war": "app", "context_root": "/app", "perfiles": ["prod"]}]))
    (w / "cve_detalle.json").write_text(json.dumps([
        {"cve": "CVE-2024-1", "library": "g:a", "version": "1.0", "severity_scanner": "critica",
         "severity_adjusted": "alta", "wars": ["app"], "source": "trivy", "kev": True, "fixed": ["1.1"]},
        {"cve": "CVE-2023-30533", "library": "xlsx", "version": "0.18.5", "severity_scanner": "alta",
         "severity_adjusted": "alta", "wars": ["front"], "source": "trivy-front"}]))
    (w / "findings" / "deps.json").write_text(json.dumps([{
        "id": "DEP-01", "category": "DEP", "severity_raw": "critica", "severity_adjusted": "alta",
        "title": f"g:a 1.0 =cmd {SECRET}", "description": "d", "components": ["app"], "evidence": [],
        "recommendation": "subir", "sources": ["trivy"], "needs_confirmation": False, "positive_control": False,
        "adjust_reason": "G-07", "fingerprint": "0123456789abcdef", "cves": ["CVE-2024-1"],
        "current_version": "1.0", "fixed_version": "1.1"}]))
    return w


def _doc(work, ov=None):
    items, checklist = codefind.build(work)
    mnt = codefind.maintainability(work)
    from warscan import findings
    findings.write(work, "code", items + [mnt])
    return canonical.build(work, work / "nodb", "demo", ov, checklist)


def test_codefind_families_and_checklist(work):
    items, checklist = codefind.build(work)
    ids = {f.id: f for f in items}
    assert {"COD-SQL-DINAMICO", "COD-TLS-CONFIA-TODO", "COD-CORREO-HTML", "COD-SB-PREDICTABLE_RANDOM",
            "COD-SG-weak-random"} == set(ids)
    sql = ids["COD-SQL-DINAMICO"]
    assert sql.severity_raw == "alta" and sql.needs_confirmation and sql.sources == ["semgrep", "spotbugs"]
    assert len(sql.evidence) == 2 and "codigo" not in json.dumps(sql.evidence)
    assert ids["COD-SB-PREDICTABLE_RANDOM"].severity_raw == "baja"
    assert {c["id"] for c in checklist} == {"COD-XML-XXE", "COD-ENTIDADES", "COD-TOSTRING-CRED"}
    assert "warscan-cors-comodin" not in json.dumps([f.evidence for f in items])   # cubierto por CFG-CORS
    mnt = codefind.maintainability(work)
    assert mnt.id == "MNT-RUIDO" and "BAD_PRACTICE 4" in mnt.description


def test_canonical_schema_and_summary(work, tmp_path):
    ov = tmp_path / "demo.yaml"
    ov.write_text("manual:\n  - id: COD-05\n    severity: media\n    title: Carga XLSX con POI antiguo\n"
                  "    components: [app]\n    author: revisor\n")
    doc = _doc(work, ov)
    assert validate.findings_errors(doc) == []
    r = doc["resumen"]
    assert r["cve_filas"] == 1 and r["cve_filas_heuristicas"] == 1 and r["cve_kev"] == 1
    assert r["cve_por_severidad_escaner"]["critica"] == 1
    assert r["manuales"] == 1
    # COD-05 cargado a mano → sale de la lista de verificación
    assert "COD-XML-XXE" not in {c["id"] for c in doc["verificacion_manual"]}
    assert doc["run_meta"]["version_entrega"] == "2.3.1"
    assert doc["findings"][0]["severity_adjusted"] == "alta"
    assert all(f["severity_adjusted"] for f in doc["findings"])
    sev = [canonical.ORDER[f["severity_adjusted"]] for f in doc["findings"] if not f["positive_control"]]
    assert sev == sorted(sev)


def test_manual_invalid(tmp_path):
    ov = tmp_path / "x.yaml"
    ov.write_text("manual:\n  - id: COD-02\n    severity: grave\n    title: t\n")
    with pytest.raises(canonical.ManualError):
        canonical.manual_findings(ov)


def test_sarif_valid_and_navigable(work):
    doc = _doc(work)
    s = report_sarif.render(doc)
    assert validate.sarif_errors(s) == []
    res = s["runs"][0]["results"]
    loc = next(r for r in res if r["ruleId"] == "COD-TLS-CONFIA-TODO")["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "app/WEB-INF/classes/co/x/Http.java"
    assert loc["region"]["startLine"] == 40
    levels = {r["ruleId"]: r["level"] for r in res}
    assert levels["DEP-01"] == "error" and levels["COD-CORREO-HTML"] == "note"
    assert len({r["id"] for r in s["runs"][0]["tool"]["driver"]["rules"]}) == len(s["runs"][0]["tool"]["driver"]["rules"])


def test_xlsx_sheets_counts_and_no_formulas(work, tmp_path):
    from openpyxl import load_workbook
    doc = _doc(work)
    p = report_xlsx.render(doc, tmp_path / report_xlsx.file_name(doc))
    wb = load_workbook(p)
    assert tuple(wb.sheetnames) == report_xlsx.SHEETS
    hall = wb["Hallazgos"]
    titles = [c.value for c in hall["D"][1:]]
    assert any(t.startswith("g:a") for t in titles)
    assert all(not isinstance(c.value, str) or not c.value.startswith("=") for row in hall.iter_rows() for c in row)
    # AC-P3: mismos conteos que findings.json
    ws = wb["Resumen"]
    by_label = {ws.cell(r, 1).value: ws.cell(r, 2).value for r in range(4, 9)}
    assert by_label["Alta"] == doc["resumen"]["por_severidad"]["alta"]
    assert wb["CVE_detalle"].max_row == 1 + len(doc["cves"])
    assert hall.auto_filter.ref


def test_md_html_pdf(work, tmp_path):
    doc = _doc(work)
    md = report_md.render(doc, ["x.pdf"])
    for title in ("## 1. Resumen ejecutivo", "## 2. Principales riesgos", "## 3. Recomendaciones priorizadas",
                  "## 4. Metodología", "## 5. Inventario", "## 6. Hallazgos", "## 7. Configuración",
                  "## 8. Revisión de SQL", "## 9. Controles positivos", "## 10. Archivos generados"):
        assert title in md
    assert "Dependencias (Syft, Trivy, Grype) falló" in md
    html = report_html.render(doc)
    assert "<script" not in html and "http://" not in html.replace('xmlns="http://www.w3.org/2000/svg"', "")
    assert "<svg" in html and "CONFIDENCIAL" in html
    pdf = report_pdf.render(doc, tmp_path / "r.pdf")
    data = pdf.read_bytes()
    assert data.startswith(b"%PDF-")
    # AC-P2: canary-check encuentra un valor sensible dentro del PDF.
    needles = canary._needles({SECRET})
    assert canary.scan_file(pdf, "r.pdf", needles), "el texto del PDF debe ser legible para canary-check"
    assert any(SECRET.encode() in b for b in canary._blobs(pdf))
    _ = zlib  # noqa: F841
