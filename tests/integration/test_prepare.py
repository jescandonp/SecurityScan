"""Fase 1: prepare de punta a punta sobre entregas sintéticas (AC-A1/A2 a escala, ARQ-01)."""
from __future__ import annotations

import json
import logging
import zipfile

import pytest

from warscan import cli

from .synthapp import backend_war, bomb, eol_db, front_war, zipslip


@pytest.fixture()
def env(tmp_path, monkeypatch):
    dirs = {k: tmp_path / k for k in ("input", "work", "out", "db", "overrides")}
    for d in dirs.values():
        d.mkdir()
    monkeypatch.setenv("WARSCAN_INPUT", str(dirs["input"]))
    monkeypatch.setenv("WARSCAN_WORK", str(dirs["work"]))
    monkeypatch.setenv("WARSCAN_OUT", str(dirs["out"]))
    monkeypatch.setenv("WARSCAN_DB", str(dirs["db"]))
    monkeypatch.setenv("WARSCAN_OVERRIDES", str(dirs["overrides"]))
    monkeypatch.setenv("WARSCAN_CANARY_GITLEAKS", "off")
    monkeypatch.delenv("INPUT_ONLY", raising=False)
    yield dirs
    logging.getLogger().handlers.clear()


def _load(work, name):
    return json.loads((work / name).read_text())


def _status(work):
    return json.loads((work / "status" / "prepare.json").read_text())


def test_mixed_delivery_container_zip(env):
    """Zip contenedor con 2 WAR backend + 1 front + SQL + README, y fuente en carpeta aparte."""
    tmp = env["input"].parent / "build"
    a = backend_war(tmp / "app-modulo-a-1.9.24.war")
    b = backend_war(tmp / "app-modulo-b-1.9.24.war", weblogic=False, major=61, boot="3.5.6",
                    snapshot_lib=False)
    f = front_war(tmp / "app-front-1.9.24.war")
    with zipfile.ZipFile(env["input"] / "entrega.zip", "w") as zf:
        for p in (a, b, f):
            zf.write(p, f"binarios/{p.name}")
        zf.writestr("delta/01_alter.sql", "ALTER TABLE x MODIFY y VARCHAR2(10);")
        zf.writestr("README.txt", "notas")
    src = env["input"] / "fuente" / "backend"
    src.mkdir(parents=True)
    (src / "pom.xml").write_text("<project/>")
    eol_db(env["db"])

    assert cli.main(["prepare"]) == 0
    st = _status(env["work"])
    assert st["resultado"] == "ok", st
    man = _load(env["work"], "manifest.json")
    assert man["tipo_entrega"] == "mixta"
    assert [w["estado"] for w in man["wars"]] == ["desempaquetado"] * 3
    assert all(len(w["sha256"]) == 64 for w in man["wars"])
    assert man["entradas"][0]["ruta"] == "entrega.zip" and len(man["entradas"][0]["sha256"]) == 64
    assert man["sql"][0]["ruta"].endswith("delta/01_alter.sql")
    assert man["fuentes"] == [{"raiz": "fuente/backend", "tipo": "fuente-java"}]
    assert man["org_prefix"] == "org.ejemplo.app"

    stack = {r["war"]: r for r in _load(env["work"], "stack.json")}
    a_ = stack["app-modulo-a-1.9.24"]
    assert a_["framework"] == "Spring Boot 2.7.18"
    assert (a_["java_class_major"], a_["java"]) == (52, "8")
    assert a_["servidor"] == "weblogic" and a_["execution_target"] == "weblogic"
    assert a_["context_root"] == "/app-ejemplo"
    assert a_["weblogic"]["prefer_application_packages"] == ["com.fasterxml.*", "org.slf4j.*"]
    assert a_["weblogic"]["jndi"] == ["jdbc/EjemploDS"]
    assert a_["perfil_por_defecto"] == "prod"
    assert a_["perfiles"] == ["dev", "prod"]
    assert a_["bd_prod"] == "oracle" and a_["bd_por_perfil"]["dev"] == ["mysql"]
    assert a_["drivers"] == ["mysql", "oracle"]
    assert a_["componentes"]["tomcat"] == "9.0.83"
    assert a_["librerias_propias"][0]["version"] == "1.4.0-SNAPSHOT"
    assert (env["work"] / "jars" / "app-modulo-a-1.9.24" / "ejemplo-comun-1.4.0-SNAPSHOT"
            / "application-comun.properties").is_file()
    b_ = stack["app-modulo-b-1.9.24"]
    assert b_["java"] == "17" and b_["servidor"] == "embebido"
    fr = stack["app-front-1.9.24"]
    assert fr["tipo"] == "front" and fr["framework"] == "Angular 17.3.12"
    assert fr["front"]["source_maps"] == 1 and fr["front"]["primeng"] is True

    found = {f["id"]: f for f in _load(env["work"], "findings/prepare.json")}
    # Java por defecto contra Temurin (decisión del propietario): 8 y 17 con soporte vigente
    assert not any(k.startswith("ARQ-EOL-java") for k in found)
    assert "ARQ-EOL-spring-boot-2.7" in found and "ARQ-EOL-angular-17" in found
    assert "ARQ-EOL-tomcat-9.0" not in found
    assert found["ARQ-SNAPSHOT"]["components"] == ["app-modulo-a-1.9.24"]
    # el valor de la URL de BD nunca aparece, solo el proveedor
    assert "servidor-bd" not in (env["work"] / "stack.json").read_text()

    assert cli.main(["report", "canary-check"]) == 0
    assert (env["out"] / "stack.json").is_file() and (env["out"] / "hallazgos" / "prepare.json").is_file()
    assert cli.main(["gate"]) == 0


def test_deterministic(env):
    backend_war(env["input"] / "x-1.0.war")
    eol_db(env["db"])
    cli.main(["prepare"])
    first = (env["work"] / "stack.json").read_text(), (env["work"] / "findings" / "prepare.json").read_text()
    cli.main(["run-init", "prepare"])
    assert ((env["work"] / "stack.json").read_text(),
            (env["work"] / "findings" / "prepare.json").read_text()) == first


@pytest.mark.parametrize("maker,reason", [(zipslip, "zip-slip"), (bomb, "bomba-compresion")])
def test_malicious_war_rejected(env, maker, reason):
    backend_war(env["input"] / "bueno-1.0.war")
    maker(env["input"] / "malo-1.0.war")
    assert cli.main(["prepare"]) == 0
    st = _status(env["work"])
    assert st["resultado"] == "fallo"
    man = _load(env["work"], "manifest.json")
    estados = {w["nombre"]: (w["estado"], w["motivo"]) for w in man["wars"]}
    assert estados["malo-1.0.war"] == ("rechazado", reason)
    assert estados["bueno-1.0.war"][0] == "desempaquetado"
    assert not (env["work"] / "wars" / "malo-1.0").exists()
    found = {f["id"] for f in _load(env["work"], "findings/prepare.json")}
    assert "ARQ-ARCHIVO-RECHAZADO" in found
    cli.main(["report", "canary-check"])
    assert cli.main(["gate"]) == 3


def test_input_only_and_no_eol(env, monkeypatch):
    backend_war(env["input"] / "elegido-1.0.war")
    backend_war(env["input"] / "ignorado-1.0.war")
    monkeypatch.setenv("INPUT_ONLY", "elegido-1.0.war")
    cli.main(["prepare"])
    man = _load(env["work"], "manifest.json")
    assert [w["nombre"] for w in man["wars"]] == ["elegido-1.0.war"]
    assert any("endoflife" in n for n in man["notas"])
    assert _status(env["work"])["resultado"] == "ok"


def test_empty_delivery_is_usage_error(env):
    (env["input"] / "nota.txt").write_text("nada")
    cli.main(["prepare"])
    assert _status(env["work"])["detalles"]["uso"] is True
    cli.main(["report", "canary-check"])
    assert cli.main(["gate"]) == 2


def test_config_overrides(env):
    backend_war(env["input"] / "x-1.0.war")
    (env["overrides"] / "warscan.yaml").write_text(
        "org_prefix: otra.libreria\nexecution_target: embedded\njava_eol_product: eclipse-temurin\n")
    cli.main(["prepare"])
    rec = _load(env["work"], "stack.json")[0]
    assert rec["execution_target"] == "embedded"
    assert _load(env["work"], "manifest.json")["org_prefix"] == "otra.libreria"
    # con oracle-jdk (soporte Premier) Java 8 sí queda sin soporte
    eol_db(env["db"])
    (env["overrides"] / "warscan.yaml").write_text("java_eol_product: oracle-jdk\n")
    cli.main(["run-init", "prepare"])
    found = {f["id"]: f for f in _load(env["work"], "findings/prepare.json")}
    assert found["ARQ-EOL-java-8"]["components"] == ["x-1.0"]
    assert "2030-12-31" in found["ARQ-EOL-java-8"]["description"]
    (env["overrides"] / "warscan.yaml").write_text("execution_target: marte\n")
    cli.main(["run-init", "prepare"])
    assert _status(env["work"])["detalles"]["uso"] is True
