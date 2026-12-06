"""SARIF 2.1.0 consolidado (RF-43; H-15): una regla por hallazgo, resultados con ubicación cuando
la evidencia trae archivo o clase y línea. Se genera desde findings.json, sin valores secretos."""
from __future__ import annotations

from .reportcommon import SEV_LABEL, active, evidence_text

LEVEL = {"critica": "error", "alta": "error", "media": "warning", "baja": "note", "informativa": "note"}
SECURITY_SEVERITY = {"critica": "9.5", "alta": "8.0", "media": "5.5", "baja": "3.0", "informativa": "0.0"}
INFO_URI = "https://github.com/jescandonp/SecurityScan"


def _location(f: dict, e: dict) -> dict | None:
    """Ruta relativa a la entrega. Clase Java → ruta del fuente (com/x/Y.java); archivo → tal cual."""
    uri = None
    if e.get("archivo"):
        uri = str(e["archivo"])
        if e.get("war") and not uri.startswith(e["war"] + "/") and not uri.startswith(("wars/", "jars/")):
            uri = f"{e['war']}/{uri}"
    elif e.get("clase"):
        cls = str(e["clase"]).split("$")[0]
        uri = f"{e.get('war') or 'war'}/WEB-INF/classes/{cls.replace('.', '/')}.java"
    if not uri:
        return None
    loc = {"physicalLocation": {"artifactLocation": {"uri": uri.replace("\\", "/"), "uriBaseId": "ENTREGA"}}}
    line = e.get("linea")
    if isinstance(line, int) and line > 0:
        loc["physicalLocation"]["region"] = {"startLine": line}
    if e.get("metodo"):
        loc["logicalLocations"] = [{"name": str(e["metodo"]), "fullyQualifiedName":
                                    f"{e.get('clase')}.{e['metodo']}", "kind": "function"}]
    return loc


def render(doc: dict) -> dict:
    rm = doc["run_meta"]
    findings = active(doc)
    rules, results, seen = [], [], set()
    for idx, f in enumerate(findings):
        sev = f["severity_adjusted"]
        rid = f["id"] if f["id"] not in seen else f"{f['id']}-{idx}"
        seen.add(rid)
        rules.append({
            "id": rid, "name": f["id"].replace("-", ""),
            "shortDescription": {"text": f["title"][:1000]},
            "fullDescription": {"text": (f.get("description") or f["title"])[:3000]},
            "help": {"text": f.get("recommendation") or "-"},
            "defaultConfiguration": {"level": LEVEL[sev]},
            "properties": {"tags": ["security", f["category"]], "security-severity": SECURITY_SEVERITY[sev],
                           "warscan-severity": SEV_LABEL[sev]},
        })
        base = {"ruleId": rid, "ruleIndex": idx, "level": LEVEL[sev],
                "partialFingerprints": {"warscanFingerprint/v1": f["fingerprint"]},
                "properties": {"severity_raw": f["severity_raw"], "severity_adjusted": sev,
                               "needs_confirmation": bool(f.get("needs_confirmation")),
                               "components": f.get("components") or [], "cves": f.get("cves") or [],
                               "origen": f.get("origen"), "referencia": f.get("referencia")}}
        locs = [loc for e in f.get("evidence") or [] if (loc := _location(f, e))]
        msg = f["title"] + (f" ({', '.join(f['cves'][:5])}{'…' if len(f['cves']) > 5 else ''})" if f.get("cves") else "")
        if not locs:
            text = msg + (". " + evidence_text(f["evidence"][0]) if f.get("evidence") else "")
            results.append({**base, "message": {"text": text[:3000]}})
            continue
        # Un resultado por ubicación (navegable en el IDE), como máximo 200 por hallazgo.
        for loc in locs[:200]:
            results.append({**base, "message": {"text": msg[:3000]}, "locations": [loc]})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "warscan", "version": rm["warscan"], "informationUri": INFO_URI,
                                "rules": rules}},
            "originalUriBaseIds": {"ENTREGA": {"description": {"text": "Raíz de la entrega desempaquetada"}}},
            "results": results,
            "properties": {"proyecto": rm["proyecto"], "version_entrega": rm.get("version_entrega"),
                           "bases": rm["bases"].get("etiqueta")},
        }],
    }


FILE_NAME = "findings.sarif"
