# Fase 7: resultados (6-dic-2026)

Criterio de la spec (§10): `bundle`, prueba sin internet y Windows; aceptación AC-T2, AC-T3, AC-T6,
AC-T7 y AC-T8.

| Criterio | Resultado | Evidencia |
|---|---|---|
| AC-T2: todos los servicios con `network_mode: none` | **OK** | `doctor` → `check-compose`: 8 servicios sin red y endurecidos |
| AC-T3: dos corridas → mismo `findings.json` salvo metadatos | **OK** | `scripts/check-determinism.sh`: idéntico (29 hallazgos). Se corrigió el orden no determinista de Gitleaks |
| AC-T7: paquete en equipo sin internet | **OK (simulado)** | Con la 0.7.0: `bundle` (imágenes 0,68 GB y bases de prueba 1,2 GB en gzip); se borraron las imágenes locales, `load` verificó hashes e IDs (los ID se conservan con save/load), `doctor` en verde y `scan` completo desde la carpeta extraída. Falta la prueba en una máquina realmente desconectada |
| AC-T8: `doctor`/`scan` rechazan una imagen alterada | **OK** | Con otra imagen etiquetada como core 0.8.0, `scan` se niega a correr (código 2) y `doctor` lo marca |
| AC-T6: mismo `findings.json` en Linux y Windows | **Pendiente** | Necesita el equipo Windows del propietario: `.\warscan.ps1 load`, `doctor`, `scan` y comparar con la corrida Linux usando `warscan.sh diff` (debe dar «sin cambios») |

Pruebas: 179 (`pytest`) + 9 de reglas Semgrep, `ruff` limpio.

## Qué debe correr el propietario

1. En Linux/WSL: `WARSCAN_BUNDLE_ZIP=gz ./warscan.sh bundle --out D:\paquete` con la `warscan-db` real.
2. En Windows sin internet: extraer el compose, `.\warscan.ps1 load D:\paquete`, `doctor`, `scan`.
3. Comparar con la corrida Linux de la misma entrega: `./warscan.sh diff linux/findings.json windows/findings.json`.

`warscan.ps1` sigue sin probarse en Windows (no hay PowerShell en este entorno).

## Pendiente de confirmar

- S-62 a S-64 (docs/SUPUESTOS.md).
