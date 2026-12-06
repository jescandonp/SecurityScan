"""Fase 9: objetivo de Semgrep/PMD en modo fuente y bandeja (analizar.sh con un warscan.sh falso)."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

from warscan import sast, sources

ROOT = Path(__file__).resolve().parents[2]


def test_java_dirs(tmp_path):
    assert sources.java_dirs(tmp_path) == []
    a = tmp_path / "src" / "repo" / "modulo-a" / "src" / "main" / "java" / "x"
    a.mkdir(parents=True)
    (a / "A.java").write_text("class A {}")
    vacio = tmp_path / "src" / "repo" / "modulo-b" / "src" / "main" / "java"
    vacio.mkdir(parents=True)
    oculto = tmp_path / "src" / "repo" / ".git" / "src" / "main" / "java"
    oculto.mkdir(parents=True)
    (oculto / "B.java").write_text("class B {}")
    got = sources.java_dirs(tmp_path)
    assert got == [("repo", tmp_path / "src" / "repo" / "modulo-a" / "src" / "main" / "java")]


def test_semgrep_varios_objetivos(tmp_path):
    cmd = sast.semgrep_cmd([tmp_path / "r"], [tmp_path / "a", tmp_path / "b"], tmp_path / "o.json")
    assert cmd[-2:] == [str(tmp_path / "a"), str(tmp_path / "b")]
    rows, _, _ = sast.parse({"results": [{"path": str(tmp_path / "src/repo/m/src/main/java/x/A.java"),
                                          "start": {"line": 3}, "check_id": "c", "extra": {}}]},
                            tmp_path / "src")
    assert rows[0]["war"] == "repo" and rows[0]["archivo"] == "m/src/main/java/x/A.java" and rows[0]["linea"] == 3


def _fake(tmp_path) -> Path:
    f = tmp_path / "fake.sh"
    f.write_text('#!/bin/sh\necho "$*" >> "$(dirname "$0")/llamadas"\nout=""\n'
                 'while [ $# -gt 0 ]; do [ "$1" = "--out" ] && out=$2; shift; done\n'
                 'echo "{}" > "$out/findings.json"; exit 1\n')
    f.chmod(0o755)
    return f


def test_bandeja(tmp_path):
    home = tmp_path / "home"
    script = ROOT / "bandeja" / "analizar.sh"
    subprocess.run([str(script), "init", str(home)], check=True, capture_output=True)
    env = {**os.environ, "WARSCAN_HOME": str(home), "WARSCAN_SH": str(_fake(tmp_path)),
           "WARSCAN_ABRIR_PDF": "0", "WARSCAN_ESTABLE_S": "0"}
    for v in ("1.9.23", "1.9.24"):
        d = home / "bandeja" / f"SICobertura-{v}"
        d.mkdir()
        (d / "app.war").write_text("x")
        (d / "LISTO").touch()
        r = subprocess.run([str(home / "analizar.sh")], env=env, capture_output=True, text=True,
                           stdin=subprocess.DEVNULL)
        assert r.returncode == 0, r.stderr
    calls = (tmp_path / "llamadas").read_text().splitlines()
    assert len(calls) == 2
    assert "--project SICobertura --delivery-version 1.9.23" in calls[0] and "--baseline" not in calls[0]
    assert "--delivery-version 1.9.24" in calls[1] and "1.9.23_" in calls[1].split("--baseline")[1]
    assert sorted(p.name for p in (home / "procesadas").iterdir()) == ["SICobertura-1.9.23", "SICobertura-1.9.24"]
    assert not any((home / "bandeja").iterdir()) and not any((home / "en-proceso").iterdir())
    codes = sorted((home / "informes" / "SICobertura").glob("*/codigo_salida.txt"))
    assert [c.read_text().strip() for c in codes] == ["1", "1"]
    assert not (home / ".estado" / "ejecutor.lock").exists()


def test_iac_parse_y_hallazgos():
    from warscan import iac
    doc = {"Results": [
        {"Target": "000/Dockerfile", "Type": "dockerfile", "Misconfigurations": [
            {"ID": "DS-0002", "Severity": "HIGH", "Title": "Imagen corre como root", "Message": "USER root",
             "Status": "FAIL", "CauseMetadata": {"StartLine": 2, "Code": {"Lines": [{"Content": "ENV P=x"}]}}},
            {"ID": "DS-0005", "Severity": "LOW", "Status": "PASS"}]},
        {"Target": "001/dep.yaml", "Type": "kubernetes", "Misconfigurations": [
            {"ID": "DS-0002", "Severity": "HIGH", "Title": "t", "Status": "FAIL", "CauseMetadata": {}}]}]}
    rows = iac.parse(doc, {"000/Dockerfile": "app/Dockerfile"})
    assert [r["archivo"] for r in rows] == ["001/dep.yaml", "app/Dockerfile"]
    assert "ENV P=x" not in str(rows)
    items = iac.build(rows)
    assert len(items) == 1 and items[0].id == "CFG-IAC-DS-0002" and items[0].severity_raw == "alta"
    assert len(items[0].evidence) == 2


def test_trivy_src_solo_no_maven(tmp_path):
    import json

    from warscan import depagg
    d = tmp_path / "raw" / "trivy-src"
    d.mkdir(parents=True)
    vuln = lambda name, purl: {"PkgName": name, "InstalledVersion": "1.0", "VulnerabilityID": "CVE-1",  # noqa: E731
                               "Severity": "HIGH", "PkgIdentifier": {"PURL": purl}}
    (d / "repo.json").write_text(json.dumps({"Results": [
        {"Target": "pom.xml", "Type": "pom", "Vulnerabilities": [vuln("g:a", "pkg:maven/g/a@1.0")]},
        {"Target": "web/package-lock.json", "Type": "npm",
         "Vulnerabilities": [vuln("jquery", "pkg:npm/jquery@1.0")]}]}))
    hits, problems = depagg.load_hits(tmp_path)
    assert not problems and [(h.library, h.tool) for h in hits] == [("jquery", "trivy-src")]
    rows = depagg.merge(hits)
    rows[0].severity_adjusted = rows[0].severity_scanner
    assert depagg.is_front(rows[0])
    fr = depagg.build_front_findings(rows)
    assert fr[0].needs_confirmation is False and fr[0].evidence[0]["origen"] == "package-lock del fuente"
    assert depagg.build_findings(rows) == []
