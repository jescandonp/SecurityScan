"""Rutas fijas dentro de los contenedores (sobreescribibles por entorno para pruebas)."""
from __future__ import annotations

import os
from pathlib import Path


def _p(env: str, default: str) -> Path:
    return Path(os.environ.get(env, default))


def work() -> Path:
    return _p("WARSCAN_WORK", "/work")


def out() -> Path:
    return _p("WARSCAN_OUT", "/out")


def db() -> Path:
    return _p("WARSCAN_DB", "/db")


def opt() -> Path:
    return _p("WARSCAN_OPT", "/opt/warscan")


def status_dir() -> Path:
    return work() / "status"


def registry_file() -> Path:
    return work() / "secrets" / "registry.json"


def logs_dir() -> Path:
    return work() / "logs"
