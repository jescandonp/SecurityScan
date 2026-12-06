"""Parsers de SpotBugs, PMD, jdeps y Semgrep, y armado de comandos (Fase 3).

Los fixtures de tests/fixtures/jvm son salidas reales de SpotBugs 4.10.5 + FSB 1.14.0, PMD 7.30.0
y Semgrep 1.188.0 (reglas comunitarias del commit fijado) sobre tests/fixtures/java/.
"""
import json
from pathlib import Path

import pytest

from warscan import jvm, sast

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "jvm"


def test_parse_spotbugs_counts_and_fields():
    rows, errs = jvm.parse_spotbugs(FIX / "spotbugs_app.xml", "app")
    assert len(rows) == 11
    sec = [r for r in rows if r["categoria"] == "SECURITY"]
    assert len(sec) == 9
    assert {r["tipo"] for r in sec} >= {"SQL_INJECTION_JDBC", "XXE_DOCUMENT", "WEAK_TRUST_MANAGER",
                                         "WEAK_HOSTNAME_VERIFIER", "COMMAND_INJECTION", "PREDICTABLE_RANDOM"}
    sqli = next(r for r in rows if r["tipo"] == "SQL_INJECTION_JDBC")
    assert sqli["clase"] == "co.ejemplo.app.Vulnerable" and sqli["metodo"] == "buscar"
    assert sqli["linea"] == 18 and sqli["war"] == "app"
    assert errs == {"errores": 0, "clases_faltantes": 0, "detalle": []}


def test_parse_spotbugs_detector_errors(tmp_path):
    x = tmp_path / "e.xml"
    x.write_text('<BugCollection><Errors errors="1" missingClasses="2"><Error><ErrorMessage>'
                 'Exception analyzing x using detector CorsRegistryCORSDetector</ErrorMessage>'
                 '<Exception>java.lang.NullPointerException</Exception></Error></Errors></BugCollection>')
    rows, errs = jvm.parse_spotbugs(x, "w")
    assert rows == [] and errs["errores"] == 1 and errs["clases_faltantes"] == 2
    assert "CorsRegistryCORSDetector" in errs["detalle"][0]


def test_spotbugs_cmd_has_verified_flags(tmp_path):
    cmd = jvm.spotbugs_cmd("w", [tmp_path / "classes"], tmp_path / "aux.txt", tmp_path, "co.ejemplo", 2048)
    s = " ".join(cmd)
    for flag in ("-textui", "-effort:max", "-medium", "-xml:withMessages=", "-sarif=",
                 "-auxclasspathFromFile", "-onlyAnalyze co.ejemplo.-", "-maxHeap 2048", "-pluginList"):
        assert flag in s
    assert "-onlyAnalyze" not in jvm.spotbugs_cmd("w", [], tmp_path / "a", tmp_path, None, 1)


def test_parse_pmd():
    doc = json.loads((FIX / "pmd_app.json").read_text())
    rows, errors = jvm.parse_pmd(doc, "app", Path("decomp"))
    assert {r["regla"] for r in rows} == {"CloseResource", "ReturnEmptyCollectionRatherThanNull"}
    assert rows[0]["archivo"] == "co/ejemplo/app/Vulnerable.java" and errors == []


def test_jdeps_summary_unreferenced():
    text = ("classes -> spring-web-5.3.31.jar\nclasses -> java.base\n"
            "spring-web-5.3.31.jar -> spring-core-5.3.31.jar\n"
            "spring-core-5.3.31.jar -> spring-core-5.3.31.jar\n"
            "mysql-connector-j-8.0.33.jar -> java.sql\nbasura\n")
    edges = jvm.parse_jdeps_summary(text)
    assert ("classes", "spring-web-5.3.31.jar") in edges and len(edges) == 5
    names = ["spring-web-5.3.31.jar", "spring-core-5.3.31.jar", "mysql-connector-j-8.0.33.jar"]
    # la autorreferencia no cuenta; mysql solo se carga por nombre de clase → no referenciado
    assert jvm.unreferenced_jars(edges, names) == ["mysql-connector-j-8.0.33.jar"]


def test_vineflower_and_pmd_cmds(tmp_path):
    v = jvm.vineflower_cmd(tmp_path / "c", tmp_path / "d")
    assert "--bytecode-source-mapping=1" in v and "--dump-code-lines=1" in v and "-s" not in v
    p = jvm.pmd_cmd(tmp_path, tmp_path / "r.json")
    assert "--no-fail-on-violation" in p and "--no-cache" in p and p[p.index("-f") + 1] == "json"


# ---------------------------------------------------------------- Semgrep

def test_semgrep_parse_and_rule_ids():
    doc = json.loads((FIX / "semgrep.json").read_text())
    rows, errors, scanned = sast.parse(doc, Path("decomp"))
    assert len(rows) == 7 and errors == [] and scanned == 1
    assert "community:java.lang.security.audit.sqli.jdbc-sqli" in {r["regla"] for r in rows}
    assert all("lines" not in r for r in rows)     # el código coincidente no se guarda
    assert sast.normalize_rule_id("opt.warscan.rules.custom.warscan-cors-comodin") == "warscan-cors-comodin"


def test_semgrep_cmd_is_local_only(tmp_path):
    cmd = sast.semgrep_cmd([Path("/opt/warscan/rules/custom")], tmp_path, tmp_path / "o.json")
    s = " ".join(cmd)
    assert "--metrics=off" in s and "--disable-version-check" in s and "--oss-only" in s
    assert "auto" not in cmd and not any(c.startswith("p/") or c.startswith("r/") for c in cmd)
    assert all(Path(cmd[i + 1]).is_absolute() for i, c in enumerate(cmd) if c == "--config")


def test_rule_dirs_validation(tmp_path):
    (tmp_path / "custom").mkdir()
    with pytest.raises(sast.UsageError):
        sast.rule_dirs(tmp_path, community=False)           # sin .yaml
    (tmp_path / "custom" / "a.yaml").write_text("rules: []\n")
    assert sast.rule_dirs(tmp_path, community=False) == [tmp_path / "custom"]
    with pytest.raises(sast.UsageError):
        sast.rule_dirs(tmp_path, community=True)            # falta community/java


def test_repo_rules_present():
    root = Path(__file__).resolve().parents[2] / "rules"
    assert len([p for p in (root / "community" / "java").rglob("*") if p.suffix in (".yaml", ".yml")]) == 124
    assert len(list((root / "custom").glob("*.yaml"))) == 7
    assert (root / "pmd" / "warscan-pmd.xml").is_file()


def test_community_rules_match_checksums():
    import hashlib
    root = Path(__file__).resolve().parents[2] / "rules" / "community"
    for line in (root / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        assert hashlib.sha256((root / name).read_bytes()).hexdigest() == digest, name
