"""Compuerta: decide el código de salida final a partir de los estados (spec v2 §5.5).

Precedencia: 5 (confidencialidad) > 3 (etapa obligatoria) > 2 (uso/config) > 1 (umbral)
> 4 (etapa opcional) > 0. Los umbrales de hallazgos llegan en la Fase 6.
"""
from __future__ import annotations

from typing import Any

from .status import FALLO, VIOLACION

# Etapas cuya ausencia invalida la corrida.
REQUIRED_PRESENT = ("canary-check",)


def decide(states: dict[str, dict[str, Any]], usage_error: bool = False,
           threshold_breached: bool = False) -> tuple[int, list[str]]:
    reasons: list[str] = []
    codes: set[int] = set()
    for name, st in sorted(states.items()):
        res = st.get("resultado")
        if res == VIOLACION:
            codes.add(5)
            reasons.append(f"{name}: violación de confidencialidad")
        elif res == FALLO:
            if (st.get("detalles") or {}).get("uso"):
                codes.add(2)
                reasons.append(f"{name}: error de uso o configuración")
            elif st.get("obligatoria", True):
                codes.add(3)
                reasons.append(f"{name}: falló (obligatoria)")
            else:
                codes.add(4)
                reasons.append(f"{name}: falló (opcional)")
    for name in REQUIRED_PRESENT:
        if name not in states:
            codes.add(3)
            reasons.append(f"{name}: no se ejecutó")
    if usage_error:
        codes.add(2)
    if threshold_breached:
        codes.add(1)
    for code in (5, 3, 2, 1, 4):
        if code in codes:
            return code, reasons
    return 0, reasons
