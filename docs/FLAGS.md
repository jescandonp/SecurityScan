# Flags validados por versión fijada

Regla de la spec (§12): cada flag se valida contra `--help` de la versión fijada antes de
usarse. Se completa etapa por etapa.

## Retire.js 6.1.2 (validado en Fase 0 leyendo `lib/cli.js`)

- `--jsrepo <ruta>`: sin este flag usa `'central'` =
  `https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v5.json`.
  En análisis se pasa siempre `--jsrepo /db/retire/jsrepository.json` (formato **v5**).
- `--includeOsv` y la consulta a deps.dev (`lib/depsdev.js`) hacen llamadas de red:
  **prohibidos**. Con `network_mode: none` fallarían de todos modos.
- Fase 4 (validado 6-dic-2026 en contenedor, sin red): `retire --path <war> --jsrepo
  /db/retire/jsrepository.json --outputformat json --outputpath <f> --exitwith 0 --ignore
  WEB-INF,META-INF`. Detecta jQuery 3.4.1 por banner (CVE-2020-11022/11023). **No** detecta
  SheetJS por el banner del bundle: esa versión la encuentra el inventario del front + Trivy.

## Gitleaks 8.30.0 (Fase 4)

- `gitleaks dir <ruta> --no-banner --redact --log-level error --report-format json
  --report-path <f> --exit-code 0 --max-target-megabytes $GITLEAKS_MAX_MB`. Del reporte solo se
  guardan archivo, regla y línea; `Secret`, `Match` y `Line` se descartan aunque vengan redactados.

## Trivy sobre el front (Fase 4)

- `trivy fs --scanners vuln --offline-scan --skip-db-update` sobre `/work/front_synth/<war>/`
  (package-lock v3 sintético). Las filas salen marcadas `heuristica_front`.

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

## Semgrep 1.188.0 (validado en Fase 3, 6-dic-2026, sin red)

- `semgrep scan --metrics=off --disable-version-check --no-git-ignore --oss-only --json
  --output /work/raw/semgrep/semgrep.json -q --jobs N --timeout 30 --max-memory 0
  --config /opt/warscan/rules/custom --config /opt/warscan/rules/community/java /work/decomp`.
- Variables `SEMGREP_SEND_METRICS=off` y `SEMGREP_ENABLE_VERSION_CHECK=0`.
- **Trampa encontrada**: una ruta RELATIVA que empieza por `r/` (p. ej. `--config r/regla.yaml`)
  Semgrep la toma como regla del registro y trata de descargarla de `semgrep.dev`. Sin red falla
  (correcto), pero por eso la etapa solo acepta rutas absolutas a carpetas que existen y, si
  Semgrep termina con error y el log menciona descarga o registro, lo reporta como «intentó
  resolver reglas remotas».
- Reglas comunitarias: `semgrep/semgrep-rules`, carpeta `java`, commit
  `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2` (10-nov-2026): es el último commit anterior a la
  revisión manual del 3-dic (el siguiente cambio en `java/` es del 5-dic), así que es el mismo
  conjunto que pudo usar la revisión (AC-A6). 124 archivos, con `SHA256SUMS` y prueba unitaria.
- `semgrep --test` sobre reglas propias + `tests/semgrep/`: 9/9 en verde (`scripts/test-rules.sh`).

## SpotBugs 4.10.5 + Find Security Bugs 1.14.0 (validado en Fase 3)

- `spotbugs -textui -maxHeap <MB> -pluginList /opt/warscan/lib/fsb.jar -effort:max -medium
  -xml:withMessages=<war>.xml -sarif=<war>.sarif -auxclasspathFromFile <lista> -onlyAnalyze
  '<prefijo>.-' <WEB-INF/classes> <JAR internos extraídos>`. XML y SARIF salen de la MISMA corrida.
- `-auxclasspathFromFile` evita el límite de longitud de la línea de comandos con muchos JAR.
- Sin red, log4j de SpotBugs imprime `UnknownHostException` al arrancar (no puede resolver el
  nombre del contenedor). Es ruido: se filtra del log y no afecta el resultado.
- Los errores de detector quedan en `<Errors errors="N">` del XML; se registran como advertencia y
  la etapa sigue (spec: «NPE de detector como WARN»).

## Vineflower 1.12.0 (validado en Fase 3)

- `java -jar vineflower.jar --bytecode-source-mapping=1 --dump-code-lines=1 --log-level=warn
  --thread-count=N <clases> <destino>`.
- `-s`/`--silent` delante de otras opciones hace que estas se tomen como rutas («missing …,
  ignored»); por eso no se usa.

## jdeps (JDK 21.0.13)

- `jdeps --multi-release 21 --ignore-missing-deps -summary -cp <lib/*.jar> <clases propias>
  <lib/*.jar>` → aristas `archivo -> archivo`. Un JAR sin aristas entrantes de otro archivo se
  marca «no referenciado» (regla G-04).

## PMD 7.30.0 (validado en Fase 3)

- `pmd check --no-cache --no-progress --no-fail-on-violation --threads N
  -R /opt/warscan/rules/pmd/warscan-pmd.xml -d /work/decomp/<war> -f json -r <war>.json`.
- `AvoidLosingExceptionInformation` está marcada para retiro en PMD 8; se conserva en 7.30.0 para
  reproducir el ruleset de la revisión (solo imprime una advertencia).

## Dependency-Check 12.1.0

- `dependency-check.sh --version` verificado sin red. Pendiente Fase 8: flags de análisis.

## ReportLab 5.1.3 (Fase 5)

- `SimpleDocTemplate(..., invariant=1)` y `multiBuild` (índice con números de página). Fuentes
  estándar Helvetica (WinAnsi): los caracteres fuera de cp1252 se transliteran (`→` a `->`).
- Los flujos salen como `/Filter [/ASCII85Decode /FlateDecode]` y sin salto de línea antes de
  `endstream`; `canary-check` decodifica ese formato (antes solo leía Flate puro).

## Modo fuente (Fase 9)

- Lockfiles del fuente: `trivy fs --offline-scan --skip-db-update --skip-java-db-update --scanners vuln
  --skip-dirs "**/.git"` sobre `/work/src/<id>/` → `raw/trivy-src/<id>.json`. Se descartan los
  resultados de tipo pom/gradle/jar (S-67).
- `iac`: `trivy config --skip-check-update --disable-telemetry --skip-version-check --format json`
  sobre `/work/despliegue/`. Verificado sin red (`network_mode: none`) con Trivy de la imagen deps:
  las reglas embebidas cubren Dockerfile y Kubernetes.
- Semgrep: varios objetivos en una llamada (`semgrep scan … <dir1> <dir2>`), uno por `src/main/java`.
- PMD: una llamada por `src/main/java`.
- Historial git: dulwich 1.2.22 (`Repo.get_walker`, `object_store.iter_tree_contents`); luego
  Gitleaks en modo `dir` sobre las versiones anteriores extraídas a un temporal.
