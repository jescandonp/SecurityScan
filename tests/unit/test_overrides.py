import datetime as dt

import pytest

from warscan import overrides
from warscan.depagg import CveRow

TODAY = dt.date(2026, 12, 6)


def _row(lib="org.springframework:spring-core", ver="5.3.31", cve="CVE-1", sev="baja", kev=False):
    r = CveRow(cve, lib, ver, sev, sources=["trivy"], wars=["w"], kev=kev)
    r.severity_adjusted = sev
    return r


def _rules(*rules):
    return overrides.parse({"rules": list(rules)})


def test_library_group_and_line():
    rules = _rules({"match": {"library_group": "org.springframework", "line": "5.3"},
                    "severity": "high", "reason": "línea sin soporte", "expires": "2027-06-30"})
    a, b, c = _row(), _row(ver="6.2.1"), _row(lib="org.springframework.boot:spring-boot", ver="5.3.0")
    res = overrides.apply([a, b, c], rules, TODAY)
    assert a.severity_adjusted == "alta" and a.regla_ajuste == ["P-01"]
    assert b.severity_adjusted == "baja"               # otra línea
    assert c.severity_adjusted == "alta"               # subgrupo org.springframework.boot
    assert res["aplicadas"] == {"P-01": 2}


def test_line_does_not_match_prefix_of_longer_minor():
    rules = _rules({"match": {"library_group": "org.x", "line": "5.3"}, "severity": "high", "reason": "r"})
    r = _row(lib="org.x:a", ver="5.30.1")
    overrides.apply([r], rules, TODAY)
    assert r.severity_adjusted == "baja"


def test_library_exact_or_artifact_and_cve():
    rules = _rules({"match": {"library": "snakeyaml"}, "severity": "medium", "reason": "r"},
                   {"match": {"cve": "cve-2016-1000027"}, "severity": "low", "reason": "r2"})
    a = _row(lib="org.yaml:snakeyaml", sev="critica")
    b = _row(cve="CVE-2016-1000027", sev="alta")
    overrides.apply([a, b], rules, TODAY)
    assert a.severity_adjusted == "media" and b.severity_adjusted == "baja"


def test_first_match_wins():
    rules = _rules({"match": {"cve": "CVE-1"}, "severity": "low", "reason": "a"},
                   {"match": {"library": "org.springframework:spring-core"}, "severity": "high", "reason": "b"})
    r = _row(sev="media")
    overrides.apply([r], rules, TODAY)
    assert r.severity_adjusted == "baja" and r.regla_ajuste == ["P-01"]


def test_expired_is_ignored():
    rules = _rules({"match": {"cve": "CVE-1"}, "severity": "low", "reason": "a", "expires": "2026-01-01"})
    r = _row(sev="alta")
    res = overrides.apply([r], rules, TODAY)
    assert r.severity_adjusted == "alta"
    assert res["vencidas"] == [{"regla": 1, "expires": "2026-01-01"}]


def test_kev_never_lowered_but_can_be_raised():
    rules = _rules({"match": {"cve": "CVE-1"}, "severity": "low", "reason": "a"})
    r = _row(sev="critica", kev=True)
    res = overrides.apply([r], rules, TODAY)
    assert r.severity_adjusted == "critica" and res["bloqueadas_por_kev"] == 1
    rules = _rules({"match": {"cve": "CVE-1"}, "severity": "critical", "reason": "a"})
    r = _row(sev="alta", kev=True)
    overrides.apply([r], rules, TODAY)
    assert r.severity_adjusted == "critica"


@pytest.mark.parametrize("rule,msg", [
    ({"match": {"cve": "CVE-1"}, "severity": "low"}, "reason"),
    ({"match": {"cve": "CVE-1"}, "severity": "grave", "reason": "x"}, "severity"),
    ({"match": {"foo": "bar"}, "severity": "low", "reason": "x"}, "match"),
    ({"match": {"line": "5.3"}, "severity": "low", "reason": "x"}, "line"),
    ({"match": {"cve": "CVE-1"}, "severity": "low", "reason": "x", "expires": "30/06/2027"}, "expires"),
])
def test_invalid_rules(rule, msg):
    with pytest.raises(overrides.OverrideError, match=msg):
        overrides.parse({"rules": [rule]})


def test_load_by_project_name(tmp_path):
    (tmp_path / "sicobertura.yaml").write_text(
        "project: SICobertura\nrules:\n  - match: {library: 'org.yaml:snakeyaml'}\n"
        "    severity: medium\n    reason: solo YAML no confiable\n    expires: 2027-06-30\n")
    rules, f = overrides.load(tmp_path, "SICobertura")
    assert f.name == "sicobertura.yaml" and rules[0].expires == dt.date(2027, 6, 30)
    assert overrides.load(tmp_path, "otro") == ([], None)
    with pytest.raises(overrides.OverrideError):
        overrides.load(tmp_path, "../etc")
