# Fase 2: resultados (6-dic-2026)

Criterio de la spec (§10): `deps`, comparación de inventarios, agregación y reglas G-01…G-08 con
pruebas unitarias; aceptación AC-A3 (203 filas CVE×librería / 197 IDs; fuentes 166 / 35 / 2).

| Criterio | Resultado | Evidencia |
|---|---|---|
| `deps` sin red con bases de solo lectura | **OK** (Syft y Trivy) | Corrida en contenedores sobre la entrega sintética: SBOM por WAR, Trivy con 59 CVE, `inventory_diff` sin diferencias (8 componentes comunes) |
| Grype | **Pendiente en el equipo del propietario** | Aquí `grype.anchore.io` está bloqueado: sin base la etapa falla con código 3 (probado). Lector del JSON cubierto con un fixture con la forma de Grype 0.122.1 |
| Agregación y deduplicación | **OK** | `test_depagg.py`: fuentes trivy / grype / trivy+grype, mismo CVE en dos WAR = una fila, severidad de Trivy manda, UNKNOWN no pisa |
| Reglas G-01…G-08 | **OK** (G-04 queda lista para la Fase 3) | Una o más pruebas por regla, incluidas las que NO deben aplicar (embedded/unknown, KEV, driver usado en prod, corrección en la misma mayor) |
| Sobreescrituras por proyecto | **OK** | `test_overrides.py` y `test_consolidate.py`: grupo + línea, librería, CVE, primera gana, vencidas, KEV nunca baja, archivo inválido → código 2 |
| Hallazgos DEP | **OK** | Uno por librería, DEP-nn ordenados por severidad ajustada, cruda y nombre; huella estable sin versión |
| AC-A3 exacto | **Pendiente**: regresión de oro | Necesita el zip de SICobertura 1.9.23 y `warscan-db` con Grype; corre en el equipo del propietario |
| Determinismo | **OK** | Mismas entradas → mismos `cve_detalle.json` y `deps.json` (orden y claves estables) |
| Prueba de canarios | **OK** | Sigue en verde en Python y en contenedores |
| `doctor` | **OK** | Imágenes 0.3.0 contra `images.lock`, versiones, red y compose en verde |

Pruebas: 131 (`pytest`), `ruff` limpio.

## Resultado sobre la entrega sintética (sin Grype)

| Hallazgo | Cruda | Ajustada | Reglas |
|---|---|---|---|
| jackson-databind 2.13.5 (11 CVE) | Alta | Alta | — (sin dato de fin de soporte; S-28) |
| spring-boot 2.7.18 (2) | Alta | Alta | G-05: sin parche OSS en 2.x; corrección en 3.3.11 |
| spring-security-core 5.7.11 (3) | Alta | Alta | G-05 en 1 CVE |
| spring-core 5.3.31 (2) | Alta | Alta | G-05: sin parche OSS en 5.x; corrección en 6.2.11 |
| tomcat-embed-core 9.0.83 en lib-provided (40) | Crítica | Media | G-01 en 26 CVE (WebLogic) |
| mysql-connector-j 8.0.33 (1) | Alta | Baja | G-03 (driver solo del perfil dev; prod = Oracle) |

## Qué debe correr el propietario

1. Construir la base completa: `DB_DATE=AAAA-MM-DD scripts/build.sh db` (necesita red a
   `grype.anchore.io`, `mirror.gcr.io` y `endoflife.date`).
2. `./warscan.sh scan <entrega SICobertura> --out <salida> --project sicobertura` con
   `overrides/sicobertura.yaml` (tabla 5.5 de la v1.0).
3. Comparar `cve_resumen.json` con AC-A3 y anotar cualquier diferencia con su causa (base,
   flag o versión) sin tocar código para forzarla (spec §9).

## Pendiente de confirmar

- S-26 a S-34 (docs/SUPUESTOS.md).
- Validar el formato real de KEV/EPSS en el JSON de Grype 0.122.1 con una base real.
