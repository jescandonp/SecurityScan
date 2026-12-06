"""Validación sin red de findings.json (esquema propio 1.0) y del SARIF 2.1.0 (esquema OASIS
vendorizado, errata 01, en schemas/)."""
from __future__ import annotations

import json
from functools import cache
from pathlib import Path

SCHEMAS = Path(__file__).resolve().parent / "schemas"


@cache
def _validator(name: str):
    import jsonschema
    schema = json.loads((SCHEMAS / name).read_text(encoding="utf-8"))
    cls = jsonschema.validators.validator_for(schema)
    return cls(schema)


def errors(doc: dict, schema: str, limit: int = 20) -> list[str]:
    out = []
    for e in sorted(_validator(schema).iter_errors(doc), key=lambda e: list(e.absolute_path)):
        out.append(f"{'/'.join(str(p) for p in e.absolute_path) or '(raíz)'}: {e.message[:200]}")
        if len(out) >= limit:
            break
    return out


def findings_errors(doc: dict) -> list[str]:
    return errors(doc, "findings.schema.json")


def sarif_errors(doc: dict) -> list[str]:
    return errors(doc, "sarif-schema-2.1.0.json")
