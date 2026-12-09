"""Verifica la configuración efectiva de compose (`docker compose config --format json`).

AC-T2 y principios de §7.1: todo servicio sin red, sin socket de Docker, endurecido.
"""
from __future__ import annotations

from typing import Any

ROOT_ALLOWED = {"seed-db"}  # único servicio con root: solo copia la imagen de bases
# Consola web (Fase 10): única con red, para publicar el puerto en 127.0.0.1 del host.
UI_SERVICES = {"ui"}
UI_NETWORK = "ui"
UI_WRITABLE = {"/warscan_home/cola", "/warscan_home/config"}


def _check_ui(name: str, svc: dict[str, Any], cfg: dict[str, Any]) -> list[str]:
    errors = []
    nets = svc.get("networks") or {}
    if set(nets) != {UI_NETWORK}:
        errors.append(f"{name}: debe usar solo la red '{UI_NETWORK}'")
    net = (cfg.get("networks") or {}).get(UI_NETWORK) or {}
    if str((net.get("driver_opts") or {}).get("com.docker.network.bridge.enable_ip_masquerade")).lower() != "false":
        errors.append(f"{name}: la red '{UI_NETWORK}' debe tener salida cerrada (enable_ip_masquerade=false)")
    if net.get("external"):
        errors.append(f"{name}: la red '{UI_NETWORK}' no puede ser externa")
    for port in svc.get("ports") or []:
        host_ip = port.get("host_ip") if isinstance(port, dict) else None
        if host_ip != "127.0.0.1":
            errors.append(f"{name}: publica el puerto en {host_ip or 'todas las interfaces'}, se exige 127.0.0.1")
    for vol in svc.get("volumes") or []:
        if not isinstance(vol, dict):
            continue
        tgt = str(vol.get("target", ""))
        if tgt == "/input" or tgt.startswith("/work") and not vol.get("read_only"):
            errors.append(f"{name}: no puede montar {tgt} con escritura")
        if not vol.get("read_only") and tgt not in UI_WRITABLE:
            errors.append(f"{name}: {tgt} debe ser de solo lectura (solo cola/ y config/ admiten escritura)")
        if vol.get("type") == "volume" and str(vol.get("source")) == "work" and \
                (vol.get("volume") or {}).get("subpath") not in ("status", "logs"):
            errors.append(f"{name}: del volumen work solo puede ver status/ y logs/")
    return errors


def check(cfg: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    services = cfg.get("services", {})
    if not services:
        return ["la configuración no tiene servicios"]
    for name, svc in sorted(services.items()):
        if name in UI_SERVICES:
            errors += _check_ui(name, svc, cfg)
        elif svc.get("network_mode") != "none":
            errors.append(f"{name}: network_mode={svc.get('network_mode')!r}, se exige 'none'")
        if svc.get("networks") and name not in UI_SERVICES:
            errors.append(f"{name}: declara redes")
        if svc.get("ports") and name not in UI_SERVICES:
            errors.append(f"{name}: publica puertos")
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
