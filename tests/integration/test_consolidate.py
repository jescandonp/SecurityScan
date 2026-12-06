"""Etapa consolidate de punta a punta (sin contenedores): raw/ + stack + overrides → /work y /out."""
import json
import shutil
from pathlib import Path

import pytest

from warscan import cli

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "deps"
STACK = [{
    "war": "app", "execution_target": "weblogic", "perfil_por_defecto": "prod",
    "bd_por_perfil": {"prod": ["oracle"], "dev": ["mysql"]},
    "weblogic": {"prefer_application_packages": ["com.fasterxml.*"]},
}]


@pytest.fixture()
def env(tmp_path, monkeypatch):
    d = {k: tmp_path / k for k in ("work", "out", "overrides")}
    for p in d.values():
        p.mkdir()
    for tool in ("trivy", "grype"):
        (d["work"] / "raw" / tool).mkdir(parents=True)
        shutil.copy(FIX / f"{tool}_app.json", d["work"] / "raw" / tool / "app.json")
    (d["work"] / "stack.json").write_text(json.dumps(STACK))
    (d["work"] / "eol.json").write_text(json.dumps(
        [{"war": "app", "componente": "spring-framework", "eol": True}]))
    monkeypatch.setenv("WARSCAN_WORK", str(d["work"]))
    monkeypatch.setenv("WARSCAN_OUT", str(d["out"]))
    monkeypatch.setenv("WARSCAN_OVERRIDES", str(d["overrides"]))
    monkeypatch.setenv("WARSCAN_CANARY_GITLEAKS", "off")
    monkeypatch.setenv("PROJECT", "demo")
    return d


def _state(d, stage):
    return json.loads((d["work"] / "status" / f"{stage}.json").read_text())


def test_consolidate_and_report(env):
    (env["overrides"] / "demo.yaml").write_text(
        "rules:\n"
        "  - match: {library: 'com.mysql:mysql-connector-j'}\n"
        "    severity: info\n    reason: solo perfil dev\n    author: prueba\n    expires: 2099-01-01\n"
        "  - match: {cve: 'CVE-2025-24813'}\n"
        "    severity: low\n    reason: intento de bajar un KEV\n    expires: 2099-01-01\n"
        "  - match: {cve: 'CVE-2026-54512'}\n"
        "    severity: low\n    reason: vencida\n    expires: 2020-01-01\n")
    assert cli.main(["run-init", "consolidate", "report", "canary-check"]) == 0
    st = _state(env, "consolidate")
    assert st["resultado"] == "ok", st
    res = st["detalles"]["resumen"]
    assert res["filas_cve_libreria"] == 16 and res["fuentes"]["solo_grype"] == 3
    ov = st["detalles"]["overrides"]
    assert ov["aplicadas"] == {"P-01": 1} and ov["bloqueadas_por_kev"] == 1
    assert ov["vencidas"] == [{"regla": 3, "expires": "2020-01-01"}]

    detalle = json.loads((env["out"] / "cve_detalle.json").read_text())
    mysql = next(r for r in detalle if r["library"] == "com.mysql:mysql-connector-j")
    assert mysql["severity_adjusted"] == "informativa" and mysql["regla_ajuste"] == "G-03,P-01"
    deps = json.loads((env["out"] / "hallazgos" / "deps.json").read_text())
    assert {f["id"] for f in deps} == {f"DEP-{i:02d}" for i in range(1, 9)}
    assert (env["out"] / "raw" / "trivy" / "app.json").is_file()
    resumen = (env["out"] / "resumen.md").read_text()
    assert "Filas CVE×librería: 16" in resumen and "solo Grype 3" in resumen
    assert cli.main(["gate"]) == 0


def test_invalid_override_is_usage_error(env):
    (env["overrides"] / "demo.yaml").write_text("rules:\n  - match: {cve: X}\n    severity: low\n")
    cli.main(["run-init", "consolidate", "report", "canary-check"])
    st = _state(env, "consolidate")
    assert st["resultado"] == "fallo" and st["detalles"]["uso"]
    assert cli.main(["gate"]) == 2


def test_unreadable_tool_output_fails_stage(env):
    (env["work"] / "raw" / "grype" / "app.json").write_text("{no es json")
    cli.main(["run-init", "consolidate", "report", "canary-check"])
    assert _state(env, "consolidate")["resultado"] == "fallo"
    assert cli.main(["gate"]) == 3


def test_invalid_weblogic_provee_is_usage_error(env):
    (env["overrides"] / "warscan.yaml").write_text("weblogic_provee: org.slf4j\n")
    cli.main(["run-init", "consolidate"])
    st = _state(env, "consolidate")
    assert st["resultado"] == "fallo" and st["detalles"]["uso"]


def test_no_raw_outputs_is_empty_ok(env):
    shutil.rmtree(env["work"] / "raw")
    cli.main(["run-init", "consolidate"])
    st = _state(env, "consolidate")
    assert st["resultado"] == "ok" and st["detalles"]["resumen"]["filas_cve_libreria"] == 0


def test_report_fails_if_sanitizing_breaks_json(env, monkeypatch):
    from warscan import cli as c
    monkeypatch.setattr(c, "sanitize_text", lambda t, r=None: t.replace("{", "<", 1))
    c.main(["run-init", "consolidate", "report"])
    st = json.loads((env["work"] / "status" / "report.json").read_text())
    assert st["resultado"] == "fallo" and st["detalles"]["json_invalidos"]


def test_baseline_diff_and_gate(env, tmp_path, monkeypatch, capsys):
    """AC-T4 con la CLI: segunda corrida contra la primera → sin cambios; umbral absoluto → código 1."""
    assert cli.main(["run-init", "consolidate", "diff", "report", "canary-check"]) == 0
    assert _state(env, "diff")["resultado"] == "omitida"
    base = tmp_path / "base" / "findings.json"
    base.parent.mkdir()
    base.write_text((env["out"] / "findings.json").read_text())
    monkeypatch.setenv("WARSCAN_BASELINE", str(base))
    cli.main(["run-init", "consolidate", "diff", "report", "canary-check"])
    st = _state(env, "diff")
    assert st["resultado"] == "ok" and st["detalles"]["sin_cambios"] is True
    assert (env["out"] / "diff.json").is_file() and (env["out"] / "diff.md").is_file()
    assert "Sin cambios" in next(env["out"].glob("Reporte_*.md")).read_text()
    from openpyxl import load_workbook
    assert "Diff" in load_workbook(next(env["out"].glob("Reporte_*.xlsx"))).sheetnames
    assert cli.main(["gate"]) == 0                       # no_regression: nada nuevo
    (env["overrides"] / "warscan.yaml").write_text("gate: {mode: absolute}\n")
    assert cli.main(["gate"]) == 1
    assert "umbral" in capsys.readouterr().err
    (env["overrides"] / "warscan.yaml").write_text("gate: {mode: nada}\n")
    assert cli.main(["gate"]) == 2
    bad = tmp_path / "x.json"
    bad.write_text("{}")
    monkeypatch.setenv("WARSCAN_BASELINE", str(bad))
    cli.main(["run-init", "consolidate", "diff"])
    assert _state(env, "diff")["detalles"]["uso"] is True


def test_diff_files_command(env, tmp_path):
    cli.main(["run-init", "consolidate", "report"])
    f = env["out"] / "findings.json"
    assert cli.main(["diff-files", str(f), str(f)]) == 0
    assert (env["out"] / "diff.md").read_text().count("Sin cambios") == 1
    assert cli.main(["diff-files", str(f)]) == 2
