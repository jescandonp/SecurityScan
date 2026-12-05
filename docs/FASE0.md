# Fase 0: resultados (5-dic-2026)

Criterio de la spec (§10): imágenes construidas desde cero con hashes verificados; `doctor` en
verde; prueba de canarios del enmascarador; medición de tamaño del paquete.

| Criterio | Resultado | Evidencia |
|---|---|---|
| Imágenes de herramientas desde cero | **OK** (core, deps, jvm, sast) | `fetch-verify: … sha256 OK, firma OK` para Trivy, Grype y Syft; SHA-256 para el resto |
| Fallo cerrado ante TLS no confiable | **OK** | Sin `BUILD_CA` detrás de un proxy con inspección, la construcción se detiene |
| Imagen de bases `warscan-db` | **Parcial** | Trivy DB y Java DB descargan bien. Grype DB (`grype.anchore.io`) y endoflife.date no son accesibles desde el entorno de construcción usado; debe construirse en un equipo con salida a esos dominios |
| `doctor` | **OK** | Versiones exactas en las 4 imágenes, IDs = `images.lock`, `netcheck` sin red, compose con 8 servicios sin red y endurecidos |
| `doctor` rechaza imagen alterada (base de AC-T8) | **OK** | Con un ID distinto en `images.lock` termina en código 2 |
| `netcheck` detecta red | **OK** | Con `--network host` devuelve 5 |
| `docker save` / `load` conserva el ID | **OK** | Mismo `.Id` antes y después |
| Prueba de canarios (Python) | **OK** | 63 pruebas; corrida limpia sin canarios; 5 tipos de fuga detectados, borrados y `gate` = 5 |
| Prueba de canarios (contenedores) | **OK** | `scripts/canary-docker.sh`: limpia → 0; fugas en texto, UTF-16, xlsx, JWT y PEM → borradas, archivo legítimo intacto, `gate` = 5; Gitleaks también las ve |
| Corrida de humo `scan` | **OK** | Cadena completa de 8 servicios en ~5 s (etapas pendientes), código 0 |

## Tamaños

| Imagen | Tamaño en disco |
|---|---|
| base común (python 3.12 slim) | 185 MB |
| warscan-core | 224 MB |
| warscan-deps | 668 MB |
| warscan-sast | 868 MB |
| warscan-jvm | 1 053 MB |

Paquete de las 4 imágenes de herramientas con `docker save | gzip -1`: **670 MB** (las capas
base se comparten). Falta sumar `warscan-db` (se estima del orden de 1 GB por la Java DB de
Trivy); la estimación de la spec de 2–3 GB en total se mantiene.

## Pendiente para cerrar la Fase 0 en el equipo del propietario

1. `DB_DATE=AAAA-MM-DD scripts/build.sh db` con salida a `grype.anchore.io`, `endoflife.date`,
   `raw.githubusercontent.com` y `mirror.gcr.io`; medir su tamaño.
2. `warscan.ps1 doctor` en Windows (no se ha ejecutado aún).
