#!/usr/bin/env python3
"""Descarga de fuentes de datos para warscan-db y generación de db-manifest.json.

--out DIR --eol-products FILE : descarga firmas Retire.js (jsrepository-v5) y el snapshot de
                                endoflife.date (API v1) para cada producto.
--manifest DIR --tag AAAA-MM-DD : escribe DIR/db-manifest.json con fecha y SHA-256 de cada
                                archivo, y metadatos de Trivy y Grype si existen.
Solo biblioteca estándar. Corre únicamente al construir la imagen de bases.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

RETIRE_URL = "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v5.json"
EOL_URL = "https://endoflife.date/api/v1/products/{p}"


def _get(url: str) -> bytes:
    ctx = ssl.create_default_context()
    ca = os.environ.get("WARSCAN_BUILD_CA")
    if ca and Path(ca).is_file():
        ctx.load_verify_locations(cafile=ca)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(url, headers={"User-Agent": "warscan-db-build/1"})
    with opener.open(req, timeout=120) as r:
        return r.read()


def feeds(out: Path, products_file: Path) -> None:
    (out / "retire").mkdir(parents=True, exist_ok=True)
    data = _get(RETIRE_URL)
    json.loads(data)  # debe ser JSON válido
    (out / "retire" / "jsrepository.json").write_bytes(data)
    (out / "eol").mkdir(parents=True, exist_ok=True)
    missing = []
    for line in products_file.read_text().splitlines():
        p = line.strip()
        if not p or p.startswith("#"):
            continue
        try:
            body = _get(EOL_URL.format(p=p))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                missing.append(p)
                continue
            raise
        json.loads(body)
        (out / "eol" / f"{p}.json").write_bytes(body)
    (out / "eol" / "no-disponibles.json").write_text(json.dumps(sorted(missing)))
    print(f"db_feeds: retire OK, eol {len(missing)} productos no disponibles: {missing}")


def _sha(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def manifest(db: Path, tag: str) -> None:
    files = {}
    for p in sorted(db.rglob("*")):
        if p.is_file() and p.name != "db-manifest.json":
            files[str(p.relative_to(db))] = {"sha256": _sha(p), "bytes": p.stat().st_size}
    bases = {}
    tmeta = db / "trivy" / "db" / "metadata.json"
    if tmeta.is_file():
        bases["trivy-db"] = json.loads(tmeta.read_text())
    jmeta = db / "trivy" / "java-db" / "metadata.json"
    if jmeta.is_file():
        bases["trivy-java-db"] = json.loads(jmeta.read_text())
    gstat = db / "grype" / "status.json"
    if gstat.is_file():
        bases["grype-db"] = json.loads(gstat.read_text())
    if (db / "retire" / "jsrepository.json").is_file():
        bases["retire"] = {"url": RETIRE_URL}
    if (db / "eol").is_dir():
        bases["endoflife"] = {"productos": sorted(p.stem for p in (db / "eol").glob("*.json")
                                                  if p.stem != "no-disponibles")}
    doc = {"tag": tag, "construida_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "bases": bases, "archivos": files}
    (db / "db-manifest.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    print(f"db_feeds: manifiesto con {len(files)} archivos, tag {tag}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path)
    ap.add_argument("--eol-products", type=Path)
    ap.add_argument("--manifest", type=Path)
    ap.add_argument("--tag")
    a = ap.parse_args()
    if a.manifest:
        if not a.tag:
            ap.error("--tag es obligatorio con --manifest")
        manifest(a.manifest, a.tag)
    elif a.out and a.eol_products:
        feeds(a.out, a.eol_products)
    else:
        ap.error("use --out/--eol-products o --manifest/--tag")
    return 0


if __name__ == "__main__":
    sys.exit(main())
