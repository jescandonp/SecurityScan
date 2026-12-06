"""Fase 4: inventario del front, Retire.js, bundle, SQL y licencias (sin herramientas externas)."""
import json

from warscan import configstage, front, frontinv


def _bundle(root):
    root.mkdir(parents=True, exist_ok=True)
    (root / "chunk-1.js").write_bytes(b'/*! xlsx.js (C) 2013-present SheetJS */var XLSX={};XLSX.version="0.18.5";'
                                      b'localStorage.setItem("access_token",t);sessionStorage.setItem("idioma","es")')
    (root / "vendor.js").write_bytes(b"/*! jQuery v3.4.1 | (c) OpenJS */ /*! lodash v4.17.15 */")
    (root / "main.js.map").write_text(json.dumps({"sources": ["webpack:///node_modules/moment/moment.js",
                                                             "webpack:///node_modules/@ngx-translate/core/x.js"]}))
    (root / "3rdpartylicenses.txt").write_text("@angular/core\nMIT\n\nPackage: rxjs\nApache-2.0\n")
    (root / "index.html").write_text('<meta http-equiv="Content-Security-Policy" '
                                     "content=\"script-src 'self' 'unsafe-inline'\">")
    (root / "WEB-INF").mkdir(exist_ok=True)
    (root / "WEB-INF" / "x.js").write_bytes(b"localStorage.setItem('token',1)")
    return root


def test_inventory_and_synthetic_lock(tmp_path):
    root = _bundle(tmp_path / "w")
    inv = frontinv.inventory(root, "17.3.12")
    assert inv["versiones"] == {"@angular/core": "17.3.12", "jquery": "3.4.1", "lodash": "4.17.15",
                                "xlsx": "0.18.5"}
    assert {"moment", "@ngx-translate/core", "rxjs"} <= set(inv["sin_version"])
    dest = frontinv.write_synthetic(tmp_path / "s", "App-Front", inv["versiones"])
    lock = json.loads((dest / "package-lock.json").read_text())
    assert lock["lockfileVersion"] == 3
    assert lock["packages"]["node_modules/xlsx"] == {"version": "0.18.5"}
    assert frontinv.write_synthetic(tmp_path / "t", "x", {}) is None


def test_scan_bundle(tmp_path):
    s = front.scan_bundle(_bundle(tmp_path / "w"))
    assert s["tokens"] == [["localStorage", "access_token", "chunk-1.js"]] or \
        s["tokens"] == [("localStorage", "access_token", "chunk-1.js")]
    assert s["source_maps"] == 1 and s["csp_unsafe"] == ["index.html"]


def test_parse_retire():
    doc = {"data": [{"file": "/work/wars/f/vendor.js", "results": [{
        "component": "jquery", "version": "3.4.1",
        "vulnerabilities": [{"severity": "medium", "identifiers": {"CVE": ["CVE-2020-11023", "CVE-2020-11022"],
                                                                     "summary": "XSS"}}]}]}]}
    rows = front.parse_retire(doc, "f")
    assert rows == [{"war": "f", "archivo": "vendor.js", "componente": "jquery", "version": "3.4.1",
                     "severidad": "medium", "cve": ["CVE-2020-11022", "CVE-2020-11023"], "resumen": "XSS"}]
    assert front.parse_retire({}, "f") == []


def test_backend_headers(tmp_path):
    d = tmp_path / "decomp" / "app" / "co"
    d.mkdir(parents=True)
    (d / "Sec.java").write_text("http.headers().frameOptions().disable(); http.headers().hsts();")
    h = front.backend_headers(tmp_path)
    assert h["desactivadas"] == ["decomp/app/co/Sec.java"]
    assert h["presentes"]["frame"] and h["presentes"]["hsts"] and not h["presentes"]["csp"]


def test_analyze_sql():
    r = configstage.analyze_sql("-- DROP TABLE no\nCREATE TABLE a(x int);\nDELETE FROM a;\n"
                                "UPDATE a SET x=1 WHERE x=2;\nALTER TABLE a MODIFY x VARCHAR2(5);\n"
                                "/* TRUNCATE b; */\nDROP INDEX i;\n")
    assert r["sentencias"] == 5
    assert r["por_tipo"] == {"ALTER": 1, "CREATE": 1, "DELETE": 1, "DROP": 1, "UPDATE": 1}
    assert r["marcas"] == ["DELETE sin WHERE", "ALTER MODIFY (revisar si reduce tamaño)", "DROP"]
    assert not r["menciona_reversa"]


def test_key_material(tmp_path):
    (tmp_path / "a.p12").write_bytes(b"\x30\x82")
    (tmp_path / "k.pem").write_text("-----BEGIN RSA PRIVATE KEY-----\nAAA\n-----END RSA PRIVATE KEY-----\n")
    (tmp_path / "c.crt").write_text("-----BEGIN CERTIFICATE-----\nAAA\n")
    rows = configstage.key_material(tmp_path, "wars")
    assert [(r["archivo"], r["tipo"]) for r in rows] == [("wars/a.p12", "keystore"), ("wars/k.pem", "llave privada")]
    assert "AAA" not in json.dumps(rows)


def test_sbom_licenses(tmp_path):
    p = tmp_path / "s.json"
    p.write_text(json.dumps({"components": [
        {"type": "library", "group": "com.itextpdf", "name": "kernel", "version": "7.2.5",
         "licenses": [{"license": {"id": "AGPL-3.0-only"}}]},
        {"type": "library", "name": "x", "version": "1", "licenses": [{"expression": "MIT OR Apache-2.0"}]},
        {"type": "file", "name": "y"}]}))
    rows = configstage.sbom_licenses(p)
    assert rows == [{"libreria": "com.itextpdf:kernel", "version": "7.2.5", "licencias": ["AGPL-3.0-only"]},
                    {"libreria": "x", "version": "1", "licencias": ["MIT OR Apache-2.0"]}]
    assert configstage.STRONG.search("AGPL-3.0-only") and not configstage.STRONG.search("LGPL-2.1")
    assert not configstage.STRONG.search("GPL-2.0-with-classpath-exception")
