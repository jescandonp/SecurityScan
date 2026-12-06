"""Verifica la configuración efectiva de compose (`docker compose config --format json`).

AC-T2 y principios de §7.1: todo servicio sin red, sin socket de Docker, endurecido.
"""
from __future__ import annotations

from typing import Any

ROOT_ALLOWED = {"seed-db"}  # único servicio con root: solo copia la imagen de bases


def check(cfg: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    services = cfg.get("services", {})
    if not services:
        return ["la configuración no tiene servicios"]
    for name, svc in sorted(services.items()):
        if svc.get("network_mode") != "none":
            errors.append(f"{name}: network_mode={svc.get('network_mode')!r}, se exige 'none'")
        if svc.get("networks"):
            errors.append(f"{name}: declara redes")
        for vol in svc.get("volumes", []) or []:
            src = str(vol.get("source", "")) if isinstance(vol, dict) else str(vol)
            if "docker.sock" in src:
                errors.append(f"{name}: monta el socket de Docker")
        if svc.get("privileged"):
            errors.append(f"{name}: privileged")
        if name in ROOT_ALLOWED:
            continue
        if not svc.get("read_only"):
            errors.append(f"{name}: raíz no es de solo lectura")
        user = str(svc.get("user", ""))
        if not user or user.split(":")[0] in ("0", "root"):
            errors.append(f"{name}: corre como root")
        if "ALL" not in (svc.get("cap_drop") or []):
            errors.append(f"{name}: no descarta todas las capacidades")
        if "no-new-privileges:true" not in (svc.get("security_opt") or []):
            errors.append(f"{name}: falta no-new-privileges")
        for vol in svc.get("volumes", []) or []:
            if isinstance(vol, dict) and vol.get("target") in ("/input", "/db") and not vol.get("read_only"):
                errors.append(f"{name}: {vol.get('target')} debe montarse de solo lectura")
    return errors
