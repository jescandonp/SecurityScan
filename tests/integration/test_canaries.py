"""Prueba de canarios (spec v2 §10 Fase 0, AC-T1): ningún valor sensible sale de /work.

Simula la cadena real sin Docker: enmascarado de configuración del WAR sintético → reportes
(JSON, Markdown, Excel) y logs deliberadamente imprudentes → report → canary-check → gate.
La versión dentro de contenedores la corre scripts/canary-docker.sh.
"""
from __future__ import annotations

import json
import logging
import zipfile

import pytest

from warscan import cli, logfilter, paths
from warscan.configmask import mask_config
from warscan.masking import SecretRegistry

from .synthwar import build_war, make_canaries


@pytest.fixture()
def env(tmp_path, monkeypatch):
    work, out = tmp_path / "work", tmp_path / "out"
    work.mkdir()
    out.mkdir()
    monkeypatch.setenv("WARSCAN_WORK", str(work))
    monkeypatch.setenv("WARSCAN_OUT", str(out))
    monkeypatch.setenv("WARSCAN_CANARY_GITLEAKS", "off")  # gitleaks se prueba en Docker
    yield work, out
    logging.getLogger().handlers.clear()


def _simulate_config_stage(war, work, out):
    reg = SecretRegistry()
    rows = []
    with zipfile.ZipFile(war) as zf:
        for name in zf.namelist():
            if name.endswith((".properties", ".yml", ".yaml")):
                rows += mask_config(name, zf.read(name).decode(), reg)
    reg.save(paths.registry_file())
    # Etapa imprudente a propósito: intenta registrar valores crudos y una excepción con secreto.
    log = logfilter.setup("config", reg)
    with zipfile.ZipFile(war) as zf:
        for name in zf.namelist():
            log.info("leyendo %s: %s", name, zf.read(name).decode())
    try:
        raise RuntimeError(f"fallo conectando con {sorted(reg.values)}")
    except RuntimeError:
        log.exception("error simulado")
    data = [r.as_dict() for r in rows]
    (out / "config_masked.json").write_text(json.dumps(data, ensure_ascii=False, indent=2))
    md = "\n".join(f"| {r.archivo} | {r.clave} | {r.valor} |" for r in rows)
    (out / "config.md").write_text(md, encoding="utf-8")
    import openpyxl
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Config_secretos"
    ws.append(["Archivo", "Clave", "Valor", "Longitud"])
    for r in rows:
        ws.append([r.archivo, r.clave, r.valor_hoja, r.longitud])
    wb.save(out / "reporte.xlsx")
    return rows


def _all_bytes(out):
    for p in out.rglob("*"):
        if p.is_file():
            data = p.read_bytes()
            yield p, data
            if data[:2] == b"PK":
                with zipfile.ZipFile(p) as zf:
                    for n in zf.namelist():
                        yield p, zf.read(n)


def test_no_canary_reaches_out(env, tmp_path):
    work, out = env
    c = make_canaries()
    war = build_war(tmp_path / "input" / "app.war", c)
    rows = _simulate_config_stage(war, work, out)
    assert any(r.sensible for r in rows)

    assert cli.main(["report", "canary-check"]) == 0
    st = json.loads((out / "estado" / "canary-check.json").read_text())
    assert st["resultado"] == "ok", st["detalles"]

    # Comprobación independiente del detector: ningún canario en ningún byte de /out.
    for p, blob in _all_bytes(out):
        for name, val in c.items():
            for enc in ("utf-8", "utf-16-le"):
                assert val.encode(enc) not in blob, f"{name} filtrado en {p.name}"
    assert (out / "run.log").stat().st_size > 0
    assert cli.main(["gate"]) == 0

    # La forma enmascarada sí está y es útil: clave + longitud.
    masked = json.loads((out / "config_masked.json").read_text())
    pw = next(r for r in masked if r["clave"] == "spring.datasource.password")
    assert pw["valor"] == f"<literal len={len(c['db_password'])}>"
    url = next(r for r in masked if r["clave"] == "spring.datasource.url")
    assert url["valor_hoja"] == "jdbc:oracle:thin:@***"


@pytest.mark.parametrize("kind", ["texto", "utf16", "xlsx", "jwt-sin-registrar", "ip-privada"])
def test_leak_is_detected_deleted_and_gated_5(env, tmp_path, kind):
    work, out = env
    c = make_canaries()
    war = build_war(tmp_path / "input" / "app.war", c)
    _simulate_config_stage(war, work, out)
    leak = out / "fuga.dat"
    if kind == "texto":
        leak.write_text(f"password={c['db_password']}")
    elif kind == "utf16":
        leak.write_bytes(c["default_secret"].encode("utf-16-le"))
    elif kind == "xlsx":
        import openpyxl
        wb = openpyxl.Workbook()
        wb.active.append([c["yaml_api_key"]])
        leak = out / "fuga.xlsx"
        wb.save(leak)
    elif kind == "jwt-sin-registrar":
        leak.write_text(c["jwt_token"])
    else:
        leak.write_text(f"host {c['db_host']}")
    assert cli.main(["report", "canary-check"]) == 0
    st = json.loads((out / "estado" / "canary-check.json").read_text())
    assert st["resultado"] == "violacion"
    assert leak.name in st["detalles"]["archivos_borrados"]
    assert not leak.exists()
    # el estado nunca contiene el valor filtrado
    for val in c.values():
        assert val not in json.dumps(st)
    assert cli.main(["gate"]) == 5
