# Fase 4: resultados (6-dic-2026)

Criterio de la spec (§10): etapas `config`, `secrets`, `sql`, `license`, `frontend`; aceptación
AC-A7, AC-B2 y AC-T1.

| Criterio | Resultado | Evidencia |
|---|---|---|
| `config`: reglas CFG sobre application*/bootstrap* (WAR y JAR internos) | **OK** | Entrega sintética: CFG-SEC-OFF (alta, por defecto de variable), CFG-CRED-LITERAL, CFG-CORS, CFG-PROFILES, CFG-SWAGGER, CFG-LOGGING, CFG-TLS, CFG-ACTUATOR y controles positivos CFG-PROD-DEFAULTS |
| `Config_secretos` sin valores | **OK** | `config_secretos.json`: clave, tipo, valor enmascarado y longitud; una referencia pura `${VAR}` no es fila |
| `secrets`: llaves y Gitleaks | **OK** | `.p12` y PEM → CFG-KEY-MATERIAL (alta); Gitleaks con `--redact` → CFG-SECRET-PATTERN (a confirmar). Sin Gitleaks la etapa falla, no queda «ok vacío» |
| `sql` | **OK** | `DELETE` sin `WHERE` y `DROP` marcados; aviso si no hay script de reversa |
| `license` | **OK** | Licencias del SBOM + Trivy; iText (AGPL) y PDFBox antiguo marcados como LIC-COPYLEFT informativo |
| AC-A7: Retire 0 y SheetJS 0.18.5 → 2 CVE | **OK (sintético)** | Inventario del front → lock sintético → Trivy: FRT-LIB-xlsx con CVE-2023-30533 y CVE-2024-22363. Retire solo ve el jQuery que se le puso a propósito |
| `frontend`: source maps, tokens, CSP, cabeceras | **OK** | FRT-SOURCEMAPS, FRT-TOKEN-STORAGE, FRT-CSP, FRT-RETIRE en contenedor |
| AC-T1: canarios | **OK** | `scripts/canary-docker.sh` corre ya con las 5 etapas nuevas; el literal secreto de la entrega de prueba no aparece en `/out` (prueba de integración) |
| AC-B2 (11 filas; CFG-01…06, FRT-01/02…) | **Pendiente**: regresión de oro | Necesita SICobertura 1.9.23 en el equipo del propietario. La numeración v1.0 se arma en el informe (Fase 5, S-43) |
| `doctor`, reglas Semgrep | **OK** | En verde con 0.5.0; 9/9 |

Corrida en contenedores (WAR compilado + WAR de configuración + front + SQL): todas las etapas
ok salvo `deps` (falta la base de Grype en este entorno, código 3 esperado).

Pruebas: 163 (`pytest`) + 9 de reglas Semgrep, `ruff` limpio.

## Correcciones de fases anteriores

- El saneador enmascaraba números en los estados cuando la clave contenía una palabra sensible
  («filas_config_secretos», «heurística» contiene «uri»). Ahora un número, booleano o `null`
  de JSON no se enmascara; en properties sí (S-42).

## Qué debe correr el propietario

1. Construir `warscan-db` completa (incluye firmas de Retire.js).
2. `./warscan.sh scan <entrega SICobertura> --out <salida> --project sicobertura`.
3. Comparar con AC-A7 y AC-B2: filas de `config_secretos.json`, hallazgos CFG/FRT/LIC/SQL.

## Pendiente de confirmar

- S-42 a S-49 (docs/SUPUESTOS.md).
