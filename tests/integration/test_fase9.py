"""Fase 9, modo fuente sin contenedores: entrega mixta (repositorio git + WAR del "mismo" commit).

- El WAR trae una clase que no está en el fuente → ARQ-CORRESPONDENCIA.
- Un secreto borrado en el último commit sigue en el historial → CFG-SECRET-HISTORY.
  Gitleaks no está en el host: se sustituye por un detector mínimo con la misma salida.
- El literal nunca llega a /out.
"""
from __future__ import annotations

import json
import logging
import re
import subprocess
from pathlib import Path

import pytest

from warscan import cli, configstage

from .synthapp import ORG, backend_war, eol_db

HIST_SECRET = "Hist0ric0-S3creto-9f8e7d6c5b"


@pytest.fixture()
def env(tmp_path, monkeypatch):
    dirs = {k: tmp_path / k for k in ("input", "work", "out", "db", "overrides")}
    for d in dirs.values():
        d.mkdir()
    for k in ("input", "work", "out", "db", "overrides"):
        monkeypatch.setenv(f"WARSCAN_{k.upper()}", str(dirs[k]))
    monkeypatch.setenv("WARSCAN_CANARY_GITLEAKS", "off")
    monkeypatch.delenv("INPUT_ONLY", raising=False)
    yield dirs
    logging.getLogger().handlers.clear()


def _fake_gitleaks(root: Path):
    rows = []
    for p in sorted(root.rglob("*")):
        if p.is_file() and ".git" not in p.relative_to(root).parts:
            for i, ln in enumerate(p.read_text(errors="replace").splitlines(), 1):
                if re.search(r"password\s*=\s*[^$\s]", ln):
                    rows.append({"archivo": p.relative_to(root).as_posix(), "tipo": "gitleaks:generic-api-key",
                                 "linea": i})
    return rows, None


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True,
                   capture_output=True)


def _repo(root: Path) -> Path:
    root.mkdir(parents=True)
    (root / "pom.xml").write_text("""<project xmlns="http://maven.apache.org/POM/4.0.0">
  <artifactId>app-ejemplo</artifactId>
  <dependencies><dependency><artifactId>ejemplo-comun</artifactId></dependency></dependencies>
</project>""")
    java = root / "src" / "main" / "java" / ORG
    for i in range(5):
        (java / "servicio").mkdir(parents=True, exist_ok=True)
        (java / "servicio" / f"Clase{i}.java").write_text(
            f"package {ORG.replace('/', '.')}.servicio;\npublic class Clase{i} {{}}\n")
    (java / "Inicio.java").write_text(f"package {ORG.replace('/', '.')};\npublic class Inicio {{}}\n")
    res = root / "src" / "main" / "resources"
    res.mkdir(parents=True)
    (res / "application.properties").write_text(f"spring.datasource.password={HIST_SECRET}\n")
    _git(root, "init", "-q")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "inicial")
    (res / "application.properties").write_text("spring.datasource.password=${DB_PASSWORD}\n")
    _git(root, "commit", "-qam", "quita la clave")
    return root


def test_fuente_y_war(env, monkeypatch):
    monkeypatch.setattr(configstage, "gitleaks", _fake_gitleaks)
    _repo(env["input"] / "app-ejemplo")
    # El WAR trae además otra/libreria/Util.class, que no está en el fuente.
    backend_war(env["input"] / "app-ejemplo-1.0.war")
    eol_db(env["db"])
    work, out = env["work"], env["out"]

    assert cli.main(["run-init", "prepare", "correspondence", "secrets", "consolidate", "report"]) == 0
    fuentes = json.loads((work / "fuentes.json").read_text())
    assert [f["id"] for f in fuentes] == ["app-ejemplo"] and fuentes[0]["git"] is True
    assert (work / "src" / "app-ejemplo" / ".git").is_dir()

    st = json.loads((work / "status" / "correspondence.json").read_text())
    assert st["resultado"] == "ok", st
    corr = {f["id"]: f for f in json.loads((work / "findings" / "correspondence.json").read_text())}
    ev = corr["ARQ-CORRESPONDENCIA"]["evidence"]
    assert {e.get("clase") for e in ev if e.get("clase")} == {"otra.libreria.Util"}
    # ejemplo-comun está declarado en el pom: no es "librería no declarada".
    assert not [e for e in ev if e.get("archivo")]

    sec = {f["id"]: f for f in json.loads((work / "findings" / "secrets.json").read_text())}
    hist = sec["CFG-SECRET-HISTORY"]
    assert hist["severity_raw"] == "alta"
    assert all("@" in e["archivo"] and e["tipo"].startswith("historial:") for e in hist["evidence"])
    # El archivo actual ya no tiene la clave: no hay CFG-SECRET-PATTERN por el fuente.
    assert "CFG-SECRET-PATTERN" not in sec

    doc = json.loads((out / "findings.json").read_text())
    ids = {f["id"] for f in doc["findings"]}
    assert {"ARQ-CORRESPONDENCIA", "CFG-SECRET-HISTORY"} <= ids
    for p in out.rglob("*"):
        if p.is_file():
            assert HIST_SECRET.encode() not in p.read_bytes(), p


def test_sin_fuente_correspondencia_omitida(env):
    backend_war(env["input"] / "app-ejemplo-1.0.war")
    eol_db(env["db"])
    assert cli.main(["run-init", "prepare", "correspondence"]) == 0
    st = json.loads((env["work"] / "status" / "correspondence.json").read_text())
    assert st["resultado"] == "omitida"
