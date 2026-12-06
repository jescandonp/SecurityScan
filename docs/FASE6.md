# Fase 6: resultados (6-dic-2026)

Criterio de la spec (§10): `diff`, `gate`, plantillas de CI propias; aceptación AC-T4 y AC-T5.

| Criterio | Resultado | Evidencia |
|---|---|---|
| AC-T4: misma entrada → «sin cambios» | **OK** | En contenedores: segunda corrida con `--baseline` → `sin_cambios: true`, 28 persistentes |
| AC-T4: entrada modificada clasifica | **OK** | Quitando un WAR: 11 resueltos, 17 persistentes. Pruebas de nuevos, resueltos, cambio de severidad, cambio de versión y CVE por base/código |
| RF-52: `diff.md` y hoja Diff | **OK** | Y línea «cambio frente a la versión anterior» en MD, HTML y PDF |
| RF-53: umbral solo sobre nuevos | **OK** | `no_regression` por defecto; `absolute` y `off` disponibles; KEV; supresiones con vencimiento |
| AC-T5: códigos y precedencia | **OK** | Pruebas dirigidas: 5 > 3 > 2 > 1 > 4 > 0, con umbral incluido |
| Plantillas CI propias | **OK** | `ci/github-actions-self-hosted.yml`, `ci/azure-pipelines-self-hosted.yml` (sin publicar informes fuera) |
| `doctor`, canarios, reglas | **OK** | En verde con 0.7.0 |

Pruebas: 179 (`pytest`) + 9 de reglas Semgrep, `ruff` limpio.

## Pendiente de confirmar

- S-57 a S-61 (docs/SUPUESTOS.md). En especial S-57: sin corrida base no se aplica umbral.
