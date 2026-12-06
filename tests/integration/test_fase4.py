"""Fase 4 de punta a punta sin contenedores: prepare → config, secrets, sql, license, frontend → report.

Sin Gitleaks ni Retire.js en el host: secrets y frontend deben quedar en FALLO (no en OK vacío),
y aun así el literal secreto nunca puede aparecer en /out.
"""
from __future__ import annotations

import json
import logging
import zipfile

import pytest

from warscan import cli

from .synthapp import SECRET_LITERAL, config_war, eol_db, front_war


@pytest.fixture()
def env(tmp_path, monkeypatch):
    dirs = {k: tmp_path / k for k in ("input", "work", "out", "db", "overrides")}
    for d in dirs.values():
        d.mkdir()
    for k in ("input", "work", "out", "db", "overrides"):
        monkeypatch.setenv(f"WARSCAN_{k.upper()}", str(dirs[k]))
    monkeypatch.setenv("WARSCAN_CANARY_GITLEAKS", "off")
    monkeypatch.setenv("PATH", "/usr/bin:/bin")       # sin gitleaks/retire aunque el host los tenga
    monkeypatch.delenv("INPUT_ONLY", raising=False)
    yield dirs
    logging.getLogger().handlers.clear()


def _st(work, stage):
    return json.loads((work / "status" / f"{stage}.json").read_text())


def _findings(work, stage):
    return {f["id"]: f for f in json.loads((work / "findings" / f"{stage}.json").read_text())}


def test_fase4_stages(env):
    build = env["input"].parent / "build"
    c = config_war(build / "app-config-1.0.war")
    f = front_war(build / "app-front-1.0.war", extras=True)
    with zipfile.ZipFile(env["input"] / "entrega.zip", "w") as zf:
        zf.write(c, c.name)
        zf.write(f, f.name)
        zf.writestr("delta/01_cambios.sql", "DELETE FROM auditoria;\nDROP TABLE tmp_x;\n")
    eol_db(env["db"])
    work, out = env["work"], env["out"]

    assert cli.main(["run-init", "prepare", "config", "secrets", "sql", "license", "frontend"]) == 0
    assert _st(work, "prepare")["resultado"] == "ok"

    # config
    st = _st(work, "config")
    assert st["resultado"] == "ok", st
    cfg = _findings(work, "config")
    assert {"CFG-SEC-OFF", "CFG-CORS", "CFG-CRED-LITERAL", "CFG-PROFILES", "CFG-SWAGGER",
            "CFG-LOGGING", "CFG-TLS", "CFG-PROD-DEFAULTS"} <= set(cfg)
    assert cfg["CFG-SEC-OFF"]["severity_raw"] == "alta"
    sec_rows = json.loads((work / "config_secretos.json").read_text())
    assert any(r["clave"] == "spring.datasource.password" and r["archivo"].endswith("application-local.properties")
               for r in sec_rows)
    # Referencia pura ${DB_PASSWORD} no es fila.
    assert not any(r["archivo"].endswith("/application.properties") and r["clave"] == "spring.datasource.password"
                   for r in sec_rows)

    # secrets: llaves sí, Gitleaks ausente → FALLO visible
    st = _st(work, "secrets")
    assert st["resultado"] == "fallo" and "gitleaks" in st["detalles"]["error"]
    sf = _findings(work, "secrets")
    assert sf["CFG-KEY-MATERIAL"]["severity_raw"] == "alta"
    tipos = {e["tipo"] for e in sf["CFG-KEY-MATERIAL"]["evidence"]}
    assert tipos == {"keystore", "llave privada"}

    # sql
    assert _st(work, "sql")["resultado"] == "ok"
    sq = _findings(work, "sql")["SQL-DELTA"]
    assert sq["severity_raw"] == "media" and "DELETE sin WHERE" in sq["description"]
    assert "No se encontró script de reversa" in sq["description"]

    # license sin SBOM → omitida
    assert _st(work, "license")["resultado"] == "omitida"

    # frontend: hallazgos de bundle aun sin Retire; DB sin firmas → FALLO
    st = _st(work, "frontend")
    assert st["resultado"] == "fallo" and "Retire" in st["detalles"]["error"]
    fr = _findings(work, "frontend")
    assert {"FRT-SOURCEMAPS", "FRT-TOKEN-STORAGE", "FRT-CSP"} <= set(fr)

    # inventario del front y lock sintético
    inv = json.loads((work / "front_inventario.json").read_text())
    war_inv = next(v for k, v in inv.items() if "front" in k)
    assert war_inv["versiones"]["xlsx"] == "0.18.5"
    assert list((work / "front_synth").glob("*/package-lock.json"))

    cli.main(["consolidate", "report", "canary-check"])
    assert _st(work, "consolidate")["resultado"] == "ok", _st(work, "consolidate")
    rep = _st(work, "report")
    assert rep["resultado"] == "ok", rep
    names = rep["detalles"]["informes"]
    assert {"findings.json", "findings.sarif"} <= set(names)
    assert {n.rsplit(".", 1)[1] for n in names} == {"json", "sarif", "xlsx", "html", "pdf", "md"}
    for p in out.rglob("*"):
        if p.is_file():
            data = p.read_bytes()
            assert SECRET_LITERAL.encode() not in data, p
            assert b"BEGIN PRIVATE KEY" not in data, p
            if p.suffix == ".json":
                json.loads(data)
    assert (out / "config_secretos.json").is_file() and (out / "secretos.json").is_file()
    assert cli.main(["gate"]) == 3
