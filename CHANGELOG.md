# Cambios

## 0.10.0 (Fase 10, 9-dic-2026)

- Consola web local `warscan-ui` (FastAPI + Jinja2 + htmx local) como servicio `ui` del compose,
  publicada solo en `127.0.0.1:8088`: Bandeja (tipo, tamaño, **Analizar** con proyecto, versión,
  base de CVE, `execution_target` y corrida base), En curso (etapas, tiempo, log saneado, cola),
  Historial (conteos por severidad, PDF/Excel, **Comparar** con cualquier corrida), Hallazgo
  (evidencia sin código, **Suprimir** con justificación y vencimiento) y Estado (versiones, edad de
  la base de CVE con alerta > 7 días, espacio libre, ejecutor).
- Sin socket de Docker: la consola escribe trabajos en `WARSCAN_HOME/cola/` y los ejecuta el
  script del host (`analizar.sh --consola` / `analizar.ps1 -Consola`); `consola.sh` / `Consola.cmd`
  levantan ambos con un clic. `--vigilar` también atiende la cola.
- `warscan.sh ui [up|down|logs]` (y `warscan.ps1 ui`); `scan --db-tag` y `--execution-target`.
- Compuerta: une `suppress:` del YAML del proyecto con `config/<proyecto>.supresiones.yaml`.
- `check-compose`: la consola es el único servicio con red, solo en 127.0.0.1, red sin salida, sin
  escritura fuera de `cola/` y `config/`, y del volumen `work` solo `status/` y `logs/`.
- Saneador: oculta credenciales en línea de JDBC Oracle (`jdbc:oracle:thin:usuario/clave@host`).

## 0.9.0 (Fase 9, 6-dic-2026)

- Modo fuente: `prepare` copia el fuente a `/work/src` (con `.git`); Semgrep y PMD corren sobre el
  fuente real (ruta y línea reales en la evidencia); `trivy fs` lee los lockfiles del fuente.
- Etapa `correspondence`: clases y librerías propias del WAR sin fuente → ARQ-CORRESPONDENCIA.
- `secrets` revisa el árbol del fuente y su historial git → CFG-SECRET-HISTORY.
- Etapa `iac`: `trivy config` sin red sobre Dockerfile, k8s/Helm y Terraform → CFG-IAC-*.
- Bandeja: `bandeja/analizar.sh` (Linux/WSL) y `Analizar.cmd` + `analizar.ps1` (Windows), con
  `--vigilar`, versión por nombre de carpeta y comparación automática con la corrida anterior.
- `scan --delivery-version` y `--overrides`; `doctor` solo revisa las imágenes de la versión en uso.

## 0.8.0 (Fase 7, 6-dic-2026)

- `warscan.sh bundle` y `load` (también `warscan.ps1 load`): paquete para equipos sin internet con
  imágenes, bases, compose y `SHA256SUMS`; en destino se verifican hashes e IDs de imagen.
- `scan` se niega a correr si una imagen no coincide con `images.lock` (AC-T8).
- Salidas de Gitleaks y Retire.js ordenadas: dos corridas iguales dan el mismo `findings.json`
  salvo metadatos (AC-T3, `scripts/check-determinism.sh`).

## 0.7.0 (Fase 6, 6-dic-2026)

- Etapa `diff` y `--baseline <findings.json>` en `warscan.sh` / `warscan.ps1`: nuevos, resueltos,
  persistentes, cambio de severidad, cambio de versión y CVE nuevos por código o por actualización
  de la base (`diff.json`, `diff.md`, hoja `Diff`, línea en el resumen ejecutivo).
- Comando `warscan.sh diff <base> <actual>` para comparar dos corridas ya hechas.
- `gate`: política `gate:` en `warscan.yaml` (no_regression por defecto, fail_on alta/crítica,
  KEV) y supresiones con vencimiento en el YAML del proyecto; código 1 si se incumple.
- Huella de hallazgos estable entre releases (sin la versión del WAR).
- Plantillas de CI para agentes propios (`ci/`).

## 0.6.0 (Fase 5, 6-dic-2026)

- `consolidate`: hallazgos de código por familia (COD-01…09 de la referencia) desde SpotBugs y
  Semgrep, MNT-RUIDO, lista de verificación manual y `findings.json` canónico (esquema 1.0 con
  RunMeta: herramientas, imágenes, bases, SAST, etapas y huellas de la entrega).
- Hallazgos manuales del proyecto (`manual:` en `overrides/<PROYECTO>.yaml`).
- `report`: informe Markdown, Excel con las 6 hojas, SARIF 2.1.0 validado contra el esquema OASIS,
  HTML autocontenido y PDF tamaño carta (ReportLab), todos desde el mismo `findings.json` saneado.
- `canary-check` ahora lee flujos PDF en ASCII85+Flate y sin salto de línea antes de `endstream`.
- `warscan.sh` / `warscan.ps1` pasan el ID de cada imagen a RunMeta.

## 0.5.0 (Fase 4, 6-dic-2026)

- `config`: reglas CFG sobre application*/bootstrap* (WAR y JAR internos), fusionadas entre WAR,
  con controles positivos; `config_secretos.json` con valores enmascarados.
- `secrets`: keystores y llaves PEM empaquetados + Gitleaks 8.30.0 con `--redact` → `secretos.json`.
- `sql`: análisis estático de los `.sql` de la entrega → `sql_resumen.json` y SQL-DELTA.
- `license`: licencias del SBOM y de Trivy → `licencias.json` y LIC-COPYLEFT.
- `frontend` (imagen sast): Retire.js con firmas locales, source maps, tokens en Web Storage,
  CSP con unsafe-inline y cabeceras de seguridad del backend.
- Inventario del front (`front_inventario.json`) y lock sintético que `deps` pasa por Trivy sin red
  → hallazgos FRT-LIB-* (SheetJS 0.18.5 → 2 CVE).
- Saneador: no enmascara números ni booleanos de JSON.

## 0.4.0 (Fase 3, 6-dic-2026)

- `bytecode`: SpotBugs 4.10.5 + Find Security Bugs 1.14.0 sobre las clases propias (XML y
  SARIF en una corrida, classpath auxiliar desde archivo, errores de detector como advertencia)
  → `spotbugs_seguridad.json` y `spotbugs_resumen.json`.
- `decompile`: Vineflower 1.12.0 con mapeo de líneas → `/work/decomp`; `jdeps` → JAR no
  referenciados (`raw/jdeps/no_referenciadas.json`), que activan la regla G-04.
- `pmd` (nueva etapa en la imagen jvm): ruleset de la revisión (`rules/pmd/warscan-pmd.xml`).
- `sast`: Semgrep CE solo con reglas locales: 7 reglas propias con pruebas (`tests/semgrep`) y
  124 reglas comunitarias Java fijadas al commit del 10-nov-2026.
- Saneador: no rompe JSON; `report` falla si un JSON publicado queda inválido.

## 0.3.0 (Fase 2, 6-dic-2026)

- Etapa `deps` (imagen warscan-deps): SBOM CycloneDX con Syft, Trivy `rootfs` y Grype sobre el
  SBOM, todo sin red y con `/db` de solo lectura; comparación de inventarios Syft/Trivy en
  `raw/inventory_diff.json`. Falla (código 3) si falta alguna base.
- Etapa `consolidate`: filas CVE×librería deduplicadas por (librería, versión, CVE) con fuente
  trivy / grype / trivy+grype, KEV y EPSS de Grype; reglas genéricas G-01…G-08 con
  `regla_ajuste` y justificación por fila; sobreescrituras por proyecto
  (`overrides/<PROJECT>.yaml`); un hallazgo DEP por librería con versión corregida sugerida.
- `report` publica SBOM, salidas crudas saneadas, `cve_detalle.json`, `cve_resumen.json` y un
  resumen de dependencias en `resumen.md`.
- `warscan.yaml`: clave `weblogic_provee` para la regla G-02.
- La prueba de canarios en contenedores acepta que `deps` falle solo por bases faltantes.

## 0.2.0 (Fase 1, 6-dic-2026)

- Etapa `prepare`: inventario de la entrega con SHA-256 (zip contenedor, carpeta o WAR suelto),
  clasificación binario / fuente / mixta, SQL, README, historial git y archivos de despliegue.
- Desempaquetado seguro (`safezip.py`): zip-slip, enlaces, bombas de compresión medidas con bytes
  reales, límites configurables y verificación de espacio libre (RF-07).
- Stack por WAR: bytecode propio, Spring Boot/Framework/Security, Tomcat, Jackson, drivers,
  perfiles y BD por perfil (solo proveedor), weblogic.xml (context-root, JNDI,
  prefer-application-packages), destino de ejecución, front Angular, prefijo de paquete propio
  y JAR internos extraídos a `work/jars`.
- Fin de soporte desde el snapshot de endoflife.date de `warscan-db` → hallazgos ARQ-EOL-*;
  ARQ-SNAPSHOT; ARQ-ARCHIVO-RECHAZADO.
- `overrides/warscan.yaml` (docs/CONFIG.md), `INPUT_ONLY` para analizar un solo archivo,
  `gate` devuelve 2 ante errores de uso.

## 0.1.0 (Fase 0, 5-dic-2026)

- Estructura del repositorio, `versions.lock` con 14 herramientas y `fetch_verify.py`
  (SHA-256 obligatorio + firma sigstore para Trivy, Grype y Syft).
- Dockerfiles de `warscan-core`, `-deps`, `-jvm`, `-sast` y `-db`; `compose.yaml` sin red;
  `scripts/build.sh` con `images.lock`.
- `warscan.sh` / `warscan.ps1`: `scan`, `doctor`, `db-info`, `clean`.
- Enmascarador central (`masking.py`), filtro de saneamiento de logs, `canary-check`
  (registro de secretos, UTF-8/UTF-16, xlsx, PDF, patrones y Gitleaks) y `gate` con la
  precedencia de códigos de la spec.
- Prueba de canarios en Python y en contenedores.
