"""Fase 10: consola web local (cola por archivos, supresiones, seguridad HTTP)."""
import datetime as dt
import json
import re

import pytest
import yaml

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from warscan import gate  # noqa: E402
from warscan.findings import Finding  # noqa: E402
from warscan.ui.app import create_app  # noqa: E402
from warscan.ui.home import Home, UiError, split_name  # noqa: E402

LOCAL = "http://127.0.0.1:8088"


def F(id_, sev, cat="CFG", comps=("app-1.0",), cves=()):
    f = Finding(id=id_, category=cat, severity_raw=sev, title=f"Título {id_}", description="desc",
                components=list(comps), cves=list(cves), evidence=[{"archivo": "WEB-INF/web.xml", "linea": 3}])
    return {**f.__dict__, "severity_adjusted": sev, "origen": "automatico"}


def doc(findings, version):
    by = {s: sum(1 for f in findings if f["severity_adjusted"] == s)
          for s in ("critica", "alta", "media", "baja", "informativa")}
    return {"schema_version": "1.0", "findings": findings, "cves": [],
            "resumen": {"hallazgos": len(findings), "por_severidad": by, "cve_distintos": 0, "cve_kev": 0},
            "run_meta": {"proyecto": "App", "version_entrega": version, "generado": "x", "warscan": "0.10.0",
                         "tipo_entrega": "mixta", "bases": {"etiqueta": "2026-12-01"},
                         "herramientas": {"trivy": "0.77.0"}}}


@pytest.fixture
def env(tmp_path):
    h = tmp_path / "home"
    for d in ("bandeja", "informes", "cola", "config", ".estado"):
        (h / d).mkdir(parents=True)
    e = h / "bandeja" / "App-1.1"
    (e / "binarios").mkdir(parents=True)
    (e / "binarios" / "app-1.1.war").write_bytes(b"PK" + b"0" * 100)
    (e / "fuente").mkdir()
    (e / "fuente" / "pom.xml").write_text("<project/>")
    (e / "LISTO").write_text("")
    (h / "bandeja" / "mal nombre;rm").mkdir()
    old = h / "informes" / "App" / "1.0_2026-12-01_1000"
    new = h / "informes" / "App" / "1.1_2026-12-08_1000"
    for d, fs, v in ((old, [F("CFG-CORS", "baja"), F("COD-SQL-DINAMICO", "alta", "COD")], "1.0"),
                     (new, [F("CFG-CORS", "media"), F("CFG-TLS", "alta"),
                            F("DEP-01", "critica", "DEP", cves=["CVE-2022-22965"])], "1.1")):
        d.mkdir(parents=True)
        (d / "findings.json").write_text(json.dumps(doc(fs, v)))
        (d / "codigo_salida.txt").write_text("1\n")
        (d / "Reporte_Seguridad_App.pdf").write_bytes(b"%PDF-1.4")
        (d / "Informe.html").write_text("<html><script>alert(1)</script></html>")
    import os
    os.utime(old, (1, 1))
    w = tmp_path / "work"
    (w / "status").mkdir(parents=True)
    (w / "logs").mkdir()
    (w / "status" / "prepare.json").write_text(json.dumps({"etapa": "prepare", "resultado": "ok", "duracion_s": 12}))
    (w / "logs" / "deps.log").write_text(json.dumps({"ts": "2026-12-09T10:00:00Z", "nivel": "INFO", "etapa": "deps",
                                                     "msg": "conexión jdbc:oracle:thin:scott/tiger@db password=Sup3rSecreta"}) + "\n")
    db = tmp_path / "db"
    db.mkdir()
    (db / "db-manifest.json").write_text(json.dumps({"tag": "2026-11-01", "bases": {"trivy-db": {}}}))
    home = Home(root=h, work=w, db=db)
    client = TestClient(create_app(home), base_url=LOCAL)
    return home, client


def token(client, home):
    # El token está en cualquier formulario; se garantiza uno poniendo un trabajo en cola.
    page = client.get("/analizar", params={"entrega": "App-1.1"}).text
    return re.search(r'name="csrf" value="([^"]+)"', page).group(1)


def test_split_name():
    assert split_name("SICobertura-1.9.24") == ("SICobertura", "1.9.24")
    assert split_name("app-web-2.0.1-RC1.war") == ("app-web", "2.0.1-RC1")
    assert split_name("sinversion") == ("sinversion", "")


def test_pages_render(env):
    home, c = env
    for url in ("/bandeja", "/parcial/bandeja", "/en-curso", "/parcial/en-curso", "/historial",
                "/historial?proyecto=App", "/estado", "/analizar?entrega=App-1.1",
                "/corrida?p=App&r=1.1_2026-12-08_1000", "/corrida?p=App&r=1.1_2026-12-08_1000&sev=alta",
                "/comparar?p=App&r=1.1_2026-12-08_1000",
                "/hallazgo?p=App&r=1.1_2026-12-08_1000&id=DEP-01"):
        r = c.get(url)
        assert r.status_code == 200, url
        assert "script-src 'self'" in r.headers["content-security-policy"]
        assert r.headers["x-frame-options"] == "DENY"
    b = c.get("/bandeja").text
    assert "App-1.1" in b and "mixta" in b and "renombre" in b      # nombre inseguro: sin botón Analizar
    assert "El ejecutor no está activo" in b
    cmp_ = c.get("/comparar?p=App&r=1.1_2026-12-08_1000").text
    assert "CFG-TLS" in cmp_ and "COD-SQL-DINAMICO" in cmp_
    est = c.get("/estado").text
    assert "más de 7 días" in est and "trivy" in est


def test_no_openapi_and_bad_host(env):
    _, c = env
    assert c.get("/docs").status_code == 404 and c.get("/openapi.json").status_code == 404
    r = c.get("/bandeja", headers={"host": "atacante.example:8088"})
    assert r.status_code == 421
    assert c.get("/bandeja", headers={"host": "localhost:8088"}).status_code == 200


def test_queue_job(env):
    home, c = env
    t = token(c, home)
    r = c.post("/cola", data={"csrf": t, "entrega": "App-1.1", "proyecto": "App", "version": "1.1",
                              "db_tag": "2026-12-01", "execution_target": "weblogic", "base": "auto", "forzar": "1"},
               follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/en-curso"
    jobs = list((home.cola).glob("*.trabajo"))
    assert len(jobs) == 1
    assert jobs[0].read_text().splitlines() == ["entrega=App-1.1", "proyecto=App", "version=1.1", "base=auto",
                                               "forzar=1", "db_tag=2026-12-01", "execution_target=weblogic"]
    assert "en cola" in c.get("/bandeja").text
    # no se encola dos veces
    r = c.post("/cola", data={"csrf": t, "entrega": "App-1.1", "proyecto": "App", "version": "1.1"})
    assert r.status_code == 400
    # cancelar
    jid = jobs[0].stem
    r = c.post("/cola/cancelar", data={"csrf": t, "id": jid}, follow_redirects=False)
    assert r.status_code == 303 and not list(home.cola.glob("*.trabajo"))


@pytest.mark.parametrize("field,value", [
    ("entrega", "../informes"), ("entrega", "App-1.1/../../x"), ("entrega", "no-existe-1.0"),
    ("proyecto", "App;rm -rf"), ("version", "1.0\nentrega=otra"), ("version", ""),
    ("db_tag", "x y"), ("execution_target", "tomcat"), ("base", "../../etc"),
])
def test_queue_rejects_bad_input(env, field, value):
    home, c = env
    t = token(c, home)
    data = {"csrf": t, "entrega": "App-1.1", "proyecto": "App", "version": "1.1", "base": "auto"}
    data[field] = value
    assert c.post("/cola", data=data).status_code == 400
    assert not list(home.cola.glob("*"))


def test_csrf_and_origin(env):
    home, c = env
    data = {"entrega": "App-1.1", "proyecto": "App", "version": "1.1"}
    assert c.post("/cola", data=data).status_code == 403
    assert c.post("/cola", data={**data, "csrf": "x" * 43}).status_code == 403
    t = token(c, home)
    r = c.post("/cola", data={**data, "csrf": t}, headers={"origin": "https://atacante.example"})
    assert r.status_code == 403
    r = c.post("/cola", data={**data, "csrf": t}, headers={"origin": "null"})
    assert r.status_code == 403
    assert not list(home.cola.glob("*"))
    r = c.post("/cola", data={**data, "csrf": t}, headers={"origin": LOCAL}, follow_redirects=False)
    assert r.status_code == 303


def test_downloads(env):
    _, c = env
    r = c.get("/archivo", params={"p": "App", "r": "1.1_2026-12-08_1000", "f": "Reporte_Seguridad_App.pdf"})
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf"
    r = c.get("/archivo", params={"p": "App", "r": "1.1_2026-12-08_1000", "f": "Informe.html"})
    assert r.status_code == 200 and "sandbox" in r.headers["content-security-policy"]
    for p, run, f in (("App", "1.1_2026-12-08_1000", "../../../cola/x"), ("..", "App", "findings.json"),
                      ("App", "..", "findings.json"), ("App", "1.1_2026-12-08_1000", "codigo_salida.txt"),
                      ("App", "1.1_2026-12-08_1000", ".oculto.json")):
        assert c.get("/archivo", params={"p": p, "r": run, "f": f}).status_code == 400


def test_in_progress_and_sanitized_log(env):
    home, c = env
    (home.estado / "en_curso.txt").write_text("entrega=App-1.1\nproyecto=App\nversion=1.1\ninicio=1\norigen=consola\n")
    page = c.get("/parcial/en-curso").text
    assert "App-1.1" in page and "prepare" in page and "en espera" in page
    assert "Sup3rSecreta" not in page and "tiger" not in page


def test_suppress_roundtrip_and_gate(env):
    home, c = env
    t = token(c, home)
    run = "1.1_2026-12-08_1000"
    exp = (dt.date.today() + dt.timedelta(days=30)).isoformat()
    base = {"csrf": t, "p": "App", "r": run, "id": "CFG-TLS", "expires": exp}
    assert c.post("/suprimir", data={**base, "reason": "corta"}).status_code == 400
    assert c.post("/suprimir", data={**base, "reason": "x" * 20, "expires": "2020-01-01"}).status_code == 400
    far = (dt.date.today() + dt.timedelta(days=400)).isoformat()
    assert c.post("/suprimir", data={**base, "reason": "x" * 20, "expires": far}).status_code == 400
    assert c.post("/suprimir", data={**base, "id": "NO-EXISTE", "reason": "x" * 20}).status_code == 400
    assert c.post("/suprimir", data={**base, "reason": "x" * 20, "cve": "CVE-2099-0001"}).status_code == 400
    r = c.post("/suprimir", data={**base, "reason": "Mitigado por el WAF corporativo; aprobó seguridad"},
               follow_redirects=False)
    assert r.status_code == 303
    r = c.post("/suprimir", data={**base, "id": "DEP-01", "cve": "CVE-2022-22965",
                                  "reason": "Sin uso de data binding; confirmado por el equipo"}, follow_redirects=False)
    assert r.status_code == 303
    f = home.config / "App.supresiones.yaml"
    sdoc = yaml.safe_load(f.read_text())
    assert [s.get("cve") or s.get("fingerprint") for s in sdoc["suppress"]][1] == "CVE-2022-22965"
    # la compuerta las entiende y las aplica
    sup, expired = gate.suppressions(gate.merge_suppress({"suppress": []}, sdoc), dt.date.today())
    assert len(sup) == 2 and not expired
    findings = home.findings("App", run)
    pol = gate.policy({"gate": {"mode": "absolute", "fail_on": ["alta"]}})
    breached, why = gate.evaluate_thresholds(findings, None, pol, sup)
    assert not breached, why
    assert "suprimido" in c.get("/corrida", params={"p": "App", "r": run}).text
    # quitar
    r = c.post("/supresiones/quitar", data={"csrf": t, "p": "App", "indice": "0", "volver": "//evil.example"},
               follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/historial")
    assert len(yaml.safe_load(f.read_text())["suppress"]) == 1


def test_merge_suppress_rejects_garbage():
    with pytest.raises(gate.PolicyError):
        gate.merge_suppress(None, ["no", "es", "mapa"])


def test_executor_heartbeat(env):
    import time
    home, c = env
    (home.estado / "ejecutor.txt").write_text(
        f"latido={int(time.time())}\nmodo=consola\npausa=10\ndb_tag=2026-12-01\ndb_tags=2026-12-01 2026-11-01 ma$l\n")
    ej = home.ejecutor()
    assert ej["activo"] and ej["db_tags_lista"] == ["2026-12-01", "2026-11-01"]
    page = c.get("/analizar", params={"entrega": "App-1.1"}).text
    assert "2026-11-01" in page and "no está activo" not in page


def test_home_rejects_symlinked_run(env, tmp_path):
    home, _ = env
    outside = tmp_path / "fuera"
    outside.mkdir()
    (outside / "findings.json").write_text("{}")
    (home.informes / "App" / "enlace").symlink_to(outside)
    with pytest.raises(UiError):
        home.run_dir("App", "enlace")
