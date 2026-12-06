"""Etapa `iac` (imagen warscan-deps, spec v2 §13.3): `trivy config` sobre los archivos de despliegue
(Dockerfile, manifiestos k8s/Helm, Terraform) que `prepare` copió a /work/despliegue.

Sin red: `--skip-check-update` usa las reglas embebidas en el binario de Trivy (fijado por hash).
Un hallazgo CFG-IAC-<regla> por regla de Trivy; la evidencia es archivo + línea, nunca el código
(un Dockerfile puede traer ENV PASSWORD=...).
"""
from __future__ import annotations

import json
import logging
import os
import subprocess
import time
from collections import Counter

from . import findings, paths, status
from .findings import Finding
from .masking import SecretRegistry, sanitize_text

log = logging.getLogger("warscan.iac")
TIMEOUT = int(os.environ.get("IAC_TIMEOUT_S", "900"))
SEV = {"CRITICAL": "critica", "HIGH": "alta", "MEDIUM": "media", "LOW": "baja", "UNKNOWN": "baja"}


def command(target, report, cache) -> list[str]:
    return ["trivy", "config", "--cache-dir", str(cache), "--skip-check-update", "--disable-telemetry",
            "--skip-version-check", "--format", "json", "--output", str(report), "-q", str(target)]


def parse(doc: dict, index: dict[str, str]) -> list[dict]:
    rows = []
    for r in doc.get("Results") or []:
        target = r.get("Target") or ""
        for m in r.get("Misconfigurations") or []:
            if (m.get("Status") or "FAIL") != "FAIL":
                continue
            cm = m.get("CauseMetadata") or {}
            rows.append({"archivo": index.get(target, target), "tipo": r.get("Type"),
                         "regla": m.get("ID") or m.get("AVDID") or "?", "severidad": SEV.get(m.get("Severity"), "baja"),
                         "titulo": (m.get("Title") or "")[:200], "mensaje": (m.get("Message") or "")[:300],
                         "linea": cm.get("StartLine"), "resolucion": (m.get("Resolution") or "")[:300]})
    rows.sort(key=lambda x: (x["regla"], x["archivo"], x["linea"] or 0))
    return rows


def build(rows: list[dict]) -> list[Finding]:
    by: dict[str, list[dict]] = {}
    for r in rows:
        by.setdefault(r["regla"], []).append(r)
    items = []
    for rule, rs in sorted(by.items()):
        first = rs[0]
        items.append(Finding(
            id=f"CFG-IAC-{rule}", category="CFG", severity_raw=first["severidad"],
            title=f"Despliegue: {first['titulo'] or rule}",
            description=f"{first['mensaje'] or first['titulo']} ({len(rs)} ocurrencias, Trivy {rule}).",
            components=sorted({r["archivo"].split("/")[0] for r in rs}),
            evidence=[{"archivo": r["archivo"], "linea": r["linea"], "tipo": r["tipo"]} for r in rs],
            recommendation=first["resolucion"] or "Corregir la configuración de despliegue.",
            sources=["trivy-config"]))
    return items


def run() -> int:
    t0 = time.time()
    work = paths.work()
    reg = SecretRegistry.load(paths.registry_file())
    deploy = work / "despliegue"
    out = work / "raw" / "trivy-config"
    out.mkdir(parents=True, exist_ok=True)
    for f in out.iterdir():
        f.unlink()
    if not deploy.is_dir() or not any(deploy.rglob("*")):
        findings.write(work, "iac", [])
        status.write("iac", status.OMITIDA, started=t0, details={"nota": "la entrega no trae archivos de despliegue"})
        return 0
    index_file = work / "despliegue_indice.json"
    index = json.loads(index_file.read_text(encoding="utf-8")) if index_file.is_file() else {}
    report = out / "trivy-config.json"
    try:
        res = subprocess.run(command(deploy, report, "/tmp/warscan-trivy-config"), capture_output=True,
                             text=True, timeout=TIMEOUT)
        rc, err = res.returncode, res.stderr or ""
    except subprocess.TimeoutExpired:
        rc, err = -1, f"tiempo agotado ({TIMEOUT} s)"
    except OSError as exc:
        rc, err = -2, f"no ejecuta: {exc}"
    (out / "trivy-config.log").write_text(sanitize_text(err, reg), encoding="utf-8")
    if rc != 0 or not report.is_file():
        findings.write(work, "iac", [])
        status.write("iac", status.FALLO, started=t0, details={"error": f"trivy config terminó con código {rc}"})
        return 0
    rows = parse(json.loads(report.read_text(encoding="utf-8")), index)
    items = build(rows)
    findings.write(work, "iac", items)
    (work / "iac.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    details = {"archivos": len(index) or None, "ocurrencias": len(rows), "reglas": len(items),
               "por_severidad": dict(sorted(Counter(r["severidad"] for r in rows).items()))}
    status.write("iac", status.OK, started=t0, details=details)
    log.info("iac: %d ocurrencias de %d reglas", len(rows), len(items))
    return 0
