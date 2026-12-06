"""Comprueba que las herramientas de esta imagen sean exactamente las de versions.lock."""
from __future__ import annotations

import os
import subprocess
import tomllib
from pathlib import Path


def check(lock_path: Path, tools: list[str]) -> list[tuple[str, str, bool, str]]:
    lock = tomllib.loads(lock_path.read_text())
    rows = []
    env = dict(os.environ, SEMGREP_ENABLE_VERSION_CHECK="0", SEMGREP_SEND_METRICS="off")
    for tool in tools:
        spec = lock["tools"].get(tool)
        if spec is None:
            rows.append((tool, "?", False, "no está en versions.lock"))
            continue
        want = spec["version"]
        cmd = spec.get("version_cmd")
        if not cmd:
            rows.append((tool, want, True, "sin comando de versión (solo hash)"))
            continue
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=120, env=env)
            text = (res.stdout or "") + (res.stderr or "")
        except (OSError, subprocess.TimeoutExpired) as exc:
            rows.append((tool, want, False, f"no ejecuta: {exc.__class__.__name__}"))
            continue
        ok = want in text
        first = next((ln.strip() for ln in text.splitlines() if want in ln), "")
        if not ok:
            first = (text.strip().splitlines() or ["(sin salida)"])[0][:120]
        rows.append((tool, want, ok, first))
    return rows
