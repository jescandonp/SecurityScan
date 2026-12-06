"""Fase 6: diff entre corridas (AC-T4) y umbrales de la compuerta (AC-T5)."""
import copy
import datetime as dt

import pytest

from warscan import diff, gate
from warscan.findings import Finding, stable_component


def F(id_, sev, cat="CFG", comps=("app-1.0",), cves=(), fp=None):
    f = Finding(id=id_, category=cat, severity_raw=sev, title=id_, description="", components=list(comps),
                cves=list(cves), fingerprint=fp or "")
    return {**f.__dict__, "severity_adjusted": sev, "origen": "automatico"}


def C(cve, lib, ver, sev="alta", kev=False):
    return {"cve": cve, "library": lib, "version": ver, "severity_scanner": sev, "severity_adjusted": sev,
            "wars": ["app"], "source": "trivy", "kev": kev}


def doc(findings, cves, version="1.0"):
    return {"schema_version": "1.0", "findings": findings, "cves": cves,
            "run_meta": {"proyecto": "p", "version_entrega": version, "generado": "x", "bases": {"etiqueta": "b"}}}


BASE = doc([F("CFG-CORS", "baja"), F("DEP-01", "alta", "DEP", cves=["CVE-1"], fp="aaaaaaaaaaaaaaaa"),
            F("COD-SQL-DINAMICO", "alta", "COD")],
           [C("CVE-1", "g:spring", "5.3.1"), C("CVE-2", "g:old", "1.0")])


def test_same_input_is_no_change():
    d = diff.compare(BASE, copy.deepcopy(BASE))
    assert d["sin_cambios"] and d["totales"]["persistentes"] == 3
    assert "Sin cambios" in diff.render_md(d)


def test_classification():
    new = doc([F("CFG-CORS", "media"), F("DEP-07", "alta", "DEP", cves=["CVE-1", "CVE-3"], fp="aaaaaaaaaaaaaaaa"),
               F("CFG-TLS", "media")],
              [C("CVE-1", "g:spring", "5.3.39"), C("CVE-3", "g:spring", "5.3.39"), C("CVE-9", "g:x", "2.0"),
               C("CVE-4", "g:old", "1.0")], version="1.1")
    d = diff.compare(BASE, new)
    t = d["totales"]
    assert [f["id"] for f in d["hallazgos"]["nuevos"]] == ["CFG-TLS"]
    assert [f["id"] for f in d["hallazgos"]["resueltos"]] == ["COD-SQL-DINAMICO"]
    # DEP-01 → DEP-07 es el mismo hallazgo (huella por librería)
    assert t["persistentes"] == 2
    assert d["hallazgos"]["cambio_severidad"][0]["id"] == "CFG-CORS"
    assert d["cve"]["cambio_version"] == [{"libreria": "g:spring", "de": "5.3.1", "a": "5.3.39"}]
    assert {c["cve"] for c in d["cve"]["nuevos_por_base"]} == {"CVE-4"}        # misma librería y versión
    assert {c["cve"] for c in d["cve"]["nuevos_por_codigo"]} == {"CVE-3", "CVE-9"}
    assert {c["cve"] for c in d["cve"]["resueltos"]} == {"CVE-2"}
    assert not d["sin_cambios"]


def test_fingerprint_stable_across_releases():
    a = Finding(id="CFG-CORS", category="CFG", severity_raw="baja", title="t", description="",
                components=["app-modulo-1.9.23"])
    b = Finding(id="CFG-CORS", category="CFG", severity_raw="baja", title="t", description="",
                components=["app-modulo-1.9.24"])
    assert a.fingerprint == b.fingerprint
    assert stable_component("x-2.0.1-SNAPSHOT") == "x"


POL = gate.policy({})


def test_policy_defaults_and_errors():
    assert POL == {"mode": "no_regression", "fail_on": ["critica", "alta"], "fail_on_kev": True}
    assert gate.policy({"gate": {"fail_on": ["high"], "mode": "absolute"}})["fail_on"] == ["alta"]
    with pytest.raises(gate.PolicyError):
        gate.policy({"gate": {"mode": "x"}})
    with pytest.raises(gate.PolicyError):
        gate.policy({"gate": {"fail_on": ["grave"]}})


def test_no_regression_only_new():
    new = copy.deepcopy(BASE)
    new["findings"].append(F("CFG-SEC-OFF", "alta"))
    d = diff.compare(BASE, new)
    hit, why = gate.evaluate_thresholds(new, d, POL, [])
    assert hit and "CFG-SEC-OFF" in why[0] and "COD-SQL-DINAMICO" not in why[0]
    # misma corrida: nada nuevo
    assert gate.evaluate_thresholds(BASE, diff.compare(BASE, BASE), POL, []) == (False, [])
    # sin corrida base: no se evalúa
    hit, why = gate.evaluate_thresholds(BASE, None, POL, [])
    assert not hit and "sin corrida base" in why[0]


def test_absolute_kev_and_suppressions():
    pol = gate.policy({"gate": {"mode": "absolute"}})
    kev_doc = doc([F("CFG-CORS", "baja")], [C("CVE-7", "g:a", "1", "media", kev=True)])
    hit, why = gate.evaluate_thresholds(kev_doc, None, pol, [])
    assert hit and "KEV" in why[0]
    assert gate.evaluate_thresholds(kev_doc, None, pol, [{"cve": "CVE-7"}])[0] is False
    hit, _ = gate.evaluate_thresholds(BASE, None, pol, [])
    assert hit
    sup = [{"id": "COD-SQL-DINAMICO"}, {"fingerprint": "aaaaaaaaaaaaaaaa"}]
    assert gate.evaluate_thresholds(BASE, None, pol, sup)[0] is False


def test_suppressions_expiry_and_validation():
    today = dt.date(2027, 1, 10)
    active, expired = gate.suppressions({"suppress": [
        {"id": "A", "reason": "r", "expires": "2027-06-01"},
        {"cve": "CVE-1", "reason": "r", "expires": dt.date(2026, 12, 31)}]}, today)
    assert [s["id"] for s in active] == ["A"] and expired[0]["cve"] == "CVE-1"
    with pytest.raises(gate.PolicyError):
        gate.suppressions({"suppress": [{"id": "A", "expires": "2027-01-01"}]}, today)
    with pytest.raises(gate.PolicyError):
        gate.suppressions({"suppress": [{"reason": "r", "expires": "2027-01-01"}]}, today)


def test_precedence_with_threshold():
    st = {"canary-check": {"resultado": "ok"}, "frontend": {"resultado": "fallo", "obligatoria": False}}
    assert gate.decide(st, threshold_breached=True)[0] == 1          # 1 gana a 4
    st["deps"] = {"resultado": "fallo", "obligatoria": True}
    assert gate.decide(st, threshold_breached=True)[0] == 3          # 3 gana a 1
    st["canary-check"] = {"resultado": "violacion"}
    assert gate.decide(st, threshold_breached=True, usage_error=True)[0] == 5
