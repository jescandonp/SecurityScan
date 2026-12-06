# Flags validados por versión fijada

Regla de la spec (§12): cada flag se valida contra `--help` de la versión fijada antes de
usarse. Se completa etapa por etapa.

## Retire.js 6.1.2 (validado en Fase 0 leyendo `lib/cli.js`)

- `--jsrepo <ruta>`: sin este flag usa `'central'` =
  `https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v5.json`.
  En análisis se pasa siempre `--jsrepo /db/retire/jsrepository.json` (formato **v5**).
- `--includeOsv` y la consulta a deps.dev (`lib/depsdev.js`) hacen llamadas de red:
  **prohibidos**. Con `network_mode: none` fallarían de todos modos.

## Grype 0.122.1

- Variables: `GRYPE_DB_AUTO_UPDATE=false`, `GRYPE_DB_VALIDATE_AGE=false` (modo congelado),
  `GRYPE_CHECK_FOR_APP_UPDATE=false`. La descarga de la base consulta
  `https://grype.anchore.io/databases/v6/latest.json` (esquema v6).
- Escaneo (Fase 2): `grype sbom:/work/sbom/<war>.cdx.json --by-cve -q -o json=/work/raw/grype/<war>.json`
  con `GRYPE_DB_CACHE_DIR` apuntando a una vista de enlaces en `/tmp` sobre `/db/grype` (solo
  lectura). `--by-cve` convierte GHSA a CVE cuando hay equivalencia; aun así el agregador toma el
  primer `CVE-*` entre `id` y `relatedVulnerabilities` (v1.0 §5.3.1).
- **Pendiente de validar en el equipo del propietario**: el entorno de construcción no alcanza
  `grype.anchore.io`, así que aquí solo se probó que sin base Grype termina con rc=1 y la etapa
  queda en fallo. El lector del JSON (`depagg.parse_grype`) es defensivo: `matches[].vulnerability`
  (`id`, `severity`, `fix.versions`, `knownExploited`, `epss`), `relatedVulnerabilities`,
  `artifact` (`purl`, `version`, `locations`, `metadata.pomGroupID/pomArtifactID`).

## Trivy 0.77.0

- Construcción de bases: `trivy image --download-db-only` y `--download-java-db-only` con
  `--cache-dir`. Descargan de `mirror.gcr.io/aquasec/trivy-db:2` y `trivy-java-db:1`
  (verificado el 5-dic-2026).
- Escaneo (validado en Fase 2, 6-dic-2026, sin red y con `/db` de solo lectura):
  `trivy rootfs --cache-dir /tmp/warscan-trivy-cache --offline-scan --skip-db-update
  --skip-java-db-update --disable-telemetry --skip-version-check --scanners vuln,license
  --list-all-pkgs --format json --output /work/raw/trivy/<war>.json -q /work/wars/<war>`.
  Trivy exige una caché escribible: se arma en `/tmp` con enlaces simbólicos a `/db/trivy/db` y
  `/db/trivy/java-db`, creada una sola vez antes de lanzar los hilos. `--disable-telemetry` es
  obligatorio en 0.77 (sin él intenta un envío al terminar). Rutas en `PkgPath` relativas al WAR
  (`WEB-INF/lib/...`, `WEB-INF/lib-provided/...`), que alimentan la regla G-01.

## Syft 1.57.2

- `syft scan dir:/work/wars/<war> --source-name <war> -q -o cyclonedx-json=/work/sbom/<war>.cdx.json`
  con `SYFT_CHECK_FOR_APP_UPDATE=false` y `SYFT_JAVA_USE_NETWORK=false` (no consulta Maven
  Central para completar groupId). Componentes `type: library` con `purl` Maven y la ruta en la
  propiedad `syft:location:0:path`. Es el inventario oficial del reporte; `raw/inventory_diff.json`
  lo compara con el de Trivy.

## Semgrep 1.188.0

- `SEMGREP_SEND_METRICS=off`, `SEMGREP_ENABLE_VERSION_CHECK=0`; `--version` no usa red.
- Pendiente Fase 3: `--metrics=off`, `--disable-version-check`, reglas locales.

## SpotBugs 4.10.5, PMD 7.30.0, Vineflower 1.12.0, Dependency-Check 12.1.0

- `spotbugs -version`, `pmd --version`, `dependency-check.sh --version` verificados sin red.
- Pendiente Fases 3 y 8: flags de análisis.
