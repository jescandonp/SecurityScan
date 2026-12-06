"""Agregación de dependencias y reglas G-01…G-08 (spec v2 §5.3.1, §6.1).

trivy_app.json es salida real de Trivy 0.77.0 (recortada) sobre el WAR sintético de
tests/integration/synthapp.py. grype_app.json es sintético con la forma del JSON de Grype 0.122.1
(algunos IDs son ficticios a propósito: GHSA-xxxx-yyyy-zzzz, CVE-2020-0001, CVE-2026-99999).
"""
import json
from pathlib import Path

import pytest

from warscan import depagg
from warscan.depagg import Context, CveRow

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "deps"


def _hits():
    t = depagg.parse_trivy(json.loads((FIX / "trivy_app.json").read_text()), "app")
    g = depagg.parse_grype(json.loads((FIX / "grype_app.json").read_text()), "app")
    return t, g


STACK_WEBLOGIC = {
    "war": "app", "execution_target": "weblogic", "perfil_por_defecto": "prod",
    "bd_por_perfil": {"prod": ["oracle"], "dev": ["mysql"]},
    "weblogic": {"prefer_web_inf_classes": None,
                 "prefer_application_packages": ["com.fasterxml.*", "org.slf4j.*"]},
}


def _ctx(stack=None, eol=None, unref=None):
    return Context({"app": stack or STACK_WEBLOGIC}, eol or {}, unref)


def _rows(ctx=None):
    t, g = _hits()
    rows = depagg.merge(t + g)
    depagg.apply_rules(rows, ctx or _ctx())
    return {(r.library.split(":")[-1], r.cve): r for r in rows}


# ---------------------------------------------------------------- normalización

def test_parse_trivy_fields():
    t, _ = _hits()
    j = next(h for h in t if h.cve == "CVE-2026-54512")
    assert j.library == "com.fasterxml.jackson.core:jackson-databind"
    assert j.version == "2.13.5" and j.severity == "alta"
    assert j.fixed == ["2.18.8", "2.21.4", "3.1.4"]
    assert j.path == "WEB-INF/lib/jackson-databind-2.13.5.jar"


def test_parse_grype_cve_from_related_kev_epss_and_negligible():
    _, g = _hits()
    by = {h.cve: h for h in g}
    assert "CVE-2024-52316" in by                       # GHSA → primer CVE relacionado
    assert by["CVE-2024-52316"].severity == "critica"
    assert by["CVE-2025-24813"].kev and by["CVE-2025-24813"].epss == pytest.approx(0.94)
    assert by["CVE-2020-0001"].severity == "baja"       # NEGLIGIBLE → baja
    assert by["CVE-2026-99999"].severity == depagg.UNKNOWN
    assert by["CVE-2020-0001"].library == "com.oracle.database.jdbc:ojdbc8"


def test_purl_key():
    assert depagg._purl_key("pkg:maven/org.x/a-b@1.2?type=jar") == ("org.x:a-b", "1.2")
    assert depagg._purl_key("pkg:npm/x@1") == (None, None)


# ---------------------------------------------------------------- deduplicación

def test_merge_sources_and_counts():
    t, g = _hits()
    rows = depagg.merge(t + g)
    by = {(r.library.split(":")[-1], r.cve): r for r in rows}
    assert by[("jackson-databind", "CVE-2026-54512")].source == "trivy+grype"
    assert by[("tomcat-embed-core", "CVE-2024-52316")].source == "grype"
    # KEV llega desde Grype aunque Trivy también reporte el par
    assert by[("tomcat-embed-core", "CVE-2025-24813")].source == "trivy+grype"
    assert by[("tomcat-embed-core", "CVE-2025-24813")].kev
    s = depagg.summarize(rows)
    assert s["filas_cve_libreria"] == len(rows) == 13 + 3
    assert s["fuentes"] == {"trivy": 13, "solo_grype": 3, "ambas": 2, "heuristica_front": 0, "fuente_lockfile": 0}


def test_merge_same_cve_two_wars_is_one_row():
    t, _ = _hits()
    other = [depagg.RawHit(**{**h.__dict__, "war": "otro"}) for h in t]
    rows = depagg.merge(t + other)
    assert len(rows) == 13
    assert all(r.wars == ["app", "otro"] for r in rows)


def test_trivy_severity_wins_and_unknown_does_not_override():
    a = depagg.RawHit("w", "trivy", "g:a", "1.0", "CVE-1", "media", [])
    b = depagg.RawHit("w", "grype", "g:a", "1.0", "CVE-1", "alta", [])
    c = depagg.RawHit("w", "trivy", "g:b", "1.0", "CVE-2", depagg.UNKNOWN, [])
    d = depagg.RawHit("w", "grype", "g:b", "1.0", "CVE-2", "alta", [])
    rows = {r.library: r for r in depagg.merge([a, b, c, d])}
    assert rows["g:a"].severity_scanner == "media"
    assert rows["g:b"].severity_scanner == "alta"


# ---------------------------------------------------------------- reglas

def test_g01_lib_provided_weblogic_caps_media():
    r = _rows()[("tomcat-embed-core", "CVE-2024-34750")]
    assert r.severity_scanner == "alta" and r.severity_adjusted == "media"
    assert "G-01" in r.regla_ajuste


@pytest.mark.parametrize("target", ["embedded", "unknown"])
def test_g01_not_applied_when_embedded_or_unknown(target):
    r = _rows(_ctx({**STACK_WEBLOGIC, "execution_target": target}))[("tomcat-embed-core", "CVE-2024-34750")]
    assert "G-01" not in r.regla_ajuste and r.severity_adjusted == "alta"


def test_kev_rows_are_never_adjusted():
    r = _rows()[("tomcat-embed-core", "CVE-2025-24813")]
    assert r.kev and r.severity_adjusted == "critica" and r.regla_ajuste == []


def test_g02_server_provided_lib_not_preferred_needs_confirmation():
    rows = _rows()
    r = rows[("ojdbc8", "CVE-2020-0001")]           # com.oracle.database: WebLogic lo trae
    assert "G-02" in r.regla_ajuste and r.needs_confirmation
    assert r.severity_adjusted == "baja"            # G-02 no cambia la severidad
    # com.fasterxml.* está en prefer-application-packages → no aplica
    assert "G-02" not in rows[("jackson-databind", "CVE-2026-54512")].regla_ajuste
    # Spring no está en la lista de librerías del servidor → no aplica
    assert "G-02" not in rows[("spring-core", "CVE-2025-41249")].regla_ajuste


def test_g02_configurable_groups_and_prefer_web_inf_classes():
    ctx = _ctx()
    ctx.server_groups = ("org.springframework",)
    assert "G-02" in _rows(ctx)[("spring-core", "CVE-2025-41249")].regla_ajuste
    st = {**STACK_WEBLOGIC, "weblogic": {"prefer_web_inf_classes": True}}
    assert "G-02" not in _rows(_ctx(st))[("ojdbc8", "CVE-2020-0001")].regla_ajuste
    assert "G-02" not in _rows(_ctx({**STACK_WEBLOGIC, "execution_target": "external"}))[
        ("ojdbc8", "CVE-2020-0001")].regla_ajuste


@pytest.mark.parametrize("group,expected", [
    ("commons-io", True), ("org.apache.commons", True), ("com.fasterxml.jackson.core", True),
    ("org.springframework", False), ("org.slf4jx", False), ("javax.mail", True),
])
def test_in_groups(group, expected):
    assert depagg._in_groups(group, depagg.WEBLOGIC_PROVIDED_GROUPS) is expected


def test_g03_driver_only_in_non_prod_profile_caps_baja():
    r = _rows()[("mysql-connector-j", "CVE-2023-22102")]
    assert r.severity_adjusted == "baja" and "G-03" in r.regla_ajuste


def test_g03_not_applied_when_driver_used_in_prod():
    st = {**STACK_WEBLOGIC, "bd_por_perfil": {"prod": ["mysql"], "dev": ["mysql"]}}
    r = _rows(_ctx(st))[("mysql-connector-j", "CVE-2023-22102")]
    assert "G-03" not in r.regla_ajuste and r.severity_adjusted == "alta"


def test_g04_only_with_jdeps_data():
    assert "G-04" not in _rows()[("jackson-databind", "CVE-2026-54512")].regla_ajuste
    r = _rows(_ctx(unref={"app": {"com.fasterxml.jackson.core:jackson-databind"}}))[("jackson-databind", "CVE-2026-54512")]
    assert r.severity_adjusted == "media" and r.needs_confirmation and "G-04" in r.regla_ajuste
    # otro WAR sí la referencia (o no tiene datos) → no aplica
    t, _ = _hits()
    rows = depagg.merge(t + [depagg.RawHit(**{**h.__dict__, "war": "otro"}) for h in t])
    depagg.apply_rules(rows, Context({"app": STACK_WEBLOGIC, "otro": STACK_WEBLOGIC}, {},
                                     {"app": {"com.fasterxml.jackson.core:jackson-databind"}}))
    assert all("G-04" not in r.regla_ajuste for r in rows)


def test_g05_eol_line_without_patch_core_framework_min_alta():
    ctx = _ctx(eol={("app", "spring-framework"): True})
    r = _rows(ctx)[("spring-core", "CVE-2026-41848")]     # LOW, corrección solo en 6.2/7.0
    assert r.severity_scanner == "baja" and r.severity_adjusted == "alta"
    assert "G-05" in r.regla_ajuste
    assert any("sin parche OSS en 5.x; corrección en 6.2.19" in j for j in r.justificacion)


def test_g05_not_applied_when_same_major_fix_exists():
    ctx = _ctx(eol={("app", "spring-security"): True})
    r = _rows(ctx)[("spring-security-core", "CVE-2024-22257")]   # corregido en 5.7.12
    assert "G-05" not in r.regla_ajuste


def test_g05_not_applied_without_eol():
    r = _rows()[("spring-core", "CVE-2026-41848")]
    assert "G-05" not in r.regla_ajuste and r.severity_adjusted == "baja"


def test_g06_grype_only_needs_confirmation():
    r = _rows()[("ojdbc8", "CVE-2020-0001")]
    assert r.needs_confirmation and "G-06" in r.regla_ajuste


def test_g07_critical_without_kev_to_alta_after_g01():
    # tomcat crítico solo-Grype en lib-provided: G-01 lo topa en media; G-07 ya no actúa
    r = _rows()[("tomcat-embed-core", "CVE-2024-52316")]
    assert r.severity_adjusted == "media" and "G-07" not in r.regla_ajuste
    r = _rows(_ctx({**STACK_WEBLOGIC, "execution_target": "embedded"}))[("tomcat-embed-core", "CVE-2024-52316")]
    assert r.severity_adjusted == "alta" and "G-07" in r.regla_ajuste
    assert any("Crítico según escáner, ajustado a Alta" in j for j in r.justificacion)


def test_g08_unknown_to_baja():
    r = _rows()[("ejemplo-comun", "CVE-2026-99999")]
    assert r.severity_adjusted == "baja" and "G-08" in r.regla_ajuste


def test_no_critical_adjusted_without_kev():
    for st in ("weblogic", "embedded", "unknown"):
        rows = _rows(_ctx({**STACK_WEBLOGIC, "execution_target": st}))
        assert all(r.severity_adjusted != "critica" or r.kev for r in rows.values())


# ---------------------------------------------------------------- versión corregida

@pytest.mark.parametrize("installed,fixed,expected", [
    ("9.0.83", ["11.0.3", "10.1.35", "9.0.99"], "9.0.99"),
    ("5.3.31", ["6.2.11"], None),
    ("2.13.5", ["2.18.8", "2.21.4", "3.1.4"], "2.21.4"),
    ("5.7.11", ["5.7.12", "5.8.11", "6.1.8"], "5.7.12"),             # prefiere la misma línea
    ("2.7.18", ["2.7.9"], None),                                        # menor que la instalada
    ("1.2.3.RELEASE", ["1.2.10.RELEASE"], "1.2.10.RELEASE"),
])
def test_pick_fixed(installed, fixed, expected):
    assert depagg.pick_fixed(installed, fixed) == expected


# ---------------------------------------------------------------- hallazgos DEP

def test_build_findings_one_per_library_sorted():
    t, g = _hits()
    rows = depagg.merge(t + g)
    depagg.apply_rules(rows, _ctx(eol={("app", "spring-framework"): True}))
    items = depagg.build_findings(rows)
    libs = [f.title.split(" ")[0] for f in items]
    assert len(libs) == len(set(libs)) == 8
    assert [f.id for f in items] == [f"DEP-{i:02d}" for i in range(1, 9)]
    sev = [depagg.ORDER[f.severity_adjusted] for f in items]
    assert sev == sorted(sev, reverse=True)
    tomcat = next(f for f in items if "tomcat-embed-core" in f.title)
    assert tomcat.severity_adjusted == "critica"           # por la fila KEV
    assert "CVE-2025-24813" in tomcat.description
    assert tomcat.fixed_version == "9.0.83 → 9.0.104"   # la máxima de la línea cubre todos los CVE
    core = next(f for f in items if "spring-core" in f.title)
    assert core.fixed_version.startswith("5.3.31: sin parche OSS en 5.x")
    ojdbc = next(f for f in items if "ojdbc8" in f.title)
    assert ojdbc.needs_confirmation and ojdbc.sources == ["grype"]
    # huella estable: no depende del número DEP-nn ni de la versión
    assert tomcat.fingerprint == depagg._fingerprint("org.apache.tomcat.embed:tomcat-embed-core")


def test_grype_only_does_not_raise_finding():
    rows = [CveRow("CVE-1", "g:a", "1.0", "media", sources=["trivy"], wars=["w"]),
            CveRow("CVE-2", "g:a", "1.0", "alta", sources=["grype"], wars=["w"])]
    depagg.apply_rules(rows, Context({}, {}))
    (f,) = depagg.build_findings(rows)
    assert f.severity_adjusted == "media" and f.severity_raw == "alta"
    assert not f.needs_confirmation
