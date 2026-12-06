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

## Trivy 0.77.0

- Construcción de bases: `trivy image --download-db-only` y `--download-java-db-only` con
  `--cache-dir`. Descargan de `mirror.gcr.io/aquasec/trivy-db:2` y `trivy-java-db:1`
  (verificado el 5-dic-2026).
- Pendiente Fase 2: `rootfs`, `--offline-scan`, `--skip-db-update`, `--skip-java-db-update` y
  cómo usar una caché en `/db` montado de solo lectura.

## Semgrep 1.188.0

- `SEMGREP_SEND_METRICS=off`, `SEMGREP_ENABLE_VERSION_CHECK=0`; `--version` no usa red.
- Pendiente Fase 3: `--metrics=off`, `--disable-version-check`, reglas locales.

## SpotBugs 4.10.5, PMD 7.30.0, Vineflower 1.12.0, Dependency-Check 12.1.0

- `spotbugs -version`, `pmd --version`, `dependency-check.sh --version` verificados sin red.
- Pendiente Fases 3 y 8: flags de análisis.
