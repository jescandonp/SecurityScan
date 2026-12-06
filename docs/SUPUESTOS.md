# Supuestos y decisiones de construcción

Regla de la spec (§12): ante un «por confirmar» se documenta aquí y se pregunta.
Estado: **D** = decidido por el propietario, **P** = propuesta del constructor, pendiente de visto bueno.

| ID | Tema | Decisión | Estado |
|---|---|---|---|
| S-01 | Claves `url`/`uri` | Siempre sensibles (la v1.0 dice «url/uri de BD»). Más conservador: ninguna URL completa sale en reportes. | P |
| S-02 | Mezcla parcial `pre-${X:def}-post` | Además de ocultar el default (v1.0), los fragmentos literales se muestran como `<literal len=N>`. Un literal puede ser secreto. | P |
| S-03 | Registro de secretos | Valores de menos de 4 caracteres no se registran para redacción de texto libre (evita redactar «1», «dev»…). Siguen enmascarados en los reportes por `mask_value`. | P |
| S-04 | IP en `canary-check` | Es violación una IP privada (RFC 1918) en `/out`. El saneador de texto oculta toda IPv4/IPv6, incluidas cadenas de versión con forma de IP (p. ej. `1.2.3.4`). | P |
| S-05 | Node | 24.23.0 LTS («Krypton», soporte hasta abr-2028). Node 26 exige `libatomic1` del sistema y obligaría a usar `apt` en la imagen. | P |
| S-06 | Syft y Gitleaks | Syft 1.57.2 y Gitleaks 8.30.0: últimas versiones con release descargable y verificable el 5-dic-2026. La spec las dejaba «a fijar en Fase 0». | P |
| S-07 | JDK (Anexo A #6) | Temurin 21.0.13+9 (JDK completo, por `jdeps`). La revisión manual usó 21.0.13.1+2; ese build no está en Temurin. | P |
| S-08 | Imagen base | `python:3.12-slim-bookworm` fijada por digest del índice multi-arquitectura. `warscan-db` usa la misma base (no busybox): comparte capas y elimina una imagen de terceros. | P |
| S-09 | `images.lock` | Guarda el `.Id` de Docker. Con el almacén containerd (Docker 29) es el digest del índice; verificado que se conserva tras `docker save` / `docker load`. | P |
| S-10 | Permisos de `OUT_DIR` (Linux) | El wrapper deja el directorio con `2770` y pasa su GID a los contenedores (`group_add`); las etapas usan `umask 007`. Sin acceso para «otros». | P |
| S-11 | `seed-db` | Único servicio con root, sin red, con solo `CHOWN`, `DAC_OVERRIDE` y `FOWNER`; copia las bases solo si cambió `db-manifest.json`. | P |
| S-12 | Firmas | Trivy, Grype y Syft: firma sigstore verificada. Gitleaks, JDK, SpotBugs, PMD, Dependency-Check, Node y cosign: solo SHA-256 (no publican firma sigstore del checksum en esa versión). JAR de Maven Central: SHA-1 publicado cotejado y SHA-256 calculado. | P |
| S-13 | `trusted_root.json` de Sigstore | Copia fijada por hash en `docker/sigstore/`, para verificar sin consultar TUF en red durante la construcción. Revisar cuando Sigstore rote raíces. | P |
| S-14 | `canary-check` sin Gitleaks | Si Gitleaks no puede ejecutarse, la etapa **falla** (código 3), no se da por limpia. | P |
| S-15 | Corrida nueva | `run-init` (al inicio de `prepare`) borra estados, logs y registro de secretos de la corrida anterior; no toca el material desempaquetado. | P |
| S-19 | Java EOL | Producto `eclipse-temurin`: Java 8 con soporte hasta 31-dic-2032, así que ARQ-01 («Java 8 sin soporte») ya no sale automático y pasa a la lista de verificación manual (nivel C). `oracle-jdk` sigue disponible con `java_eol_product`. | D (6-dic-2026) |
| S-20 | Severidad de ARQ automáticos | Fin de soporte → Media; librería interna SNAPSHOT → Baja; archivo rechazado → Alta. La referencia no publica la severidad de ARQ-01/02. | P |
| S-21 | Fecha de referencia EOL | La etiqueta AAAA-MM-DD de `warscan-db`, no el reloj, para que dos corridas con las mismas bases den lo mismo (AC-T3). Con bases sin fecha se usa el día de ejecución y se avisa. | P |
| S-22 | Archivo rechazado | Un WAR o zip con zip-slip, bomba, enlaces o corrupto no se desempaqueta; el resto sigue, se genera ARQ-ARCHIVO-RECHAZADO y `prepare` queda en fallo (código 3) para que nadie dé por analizada una entrega incompleta. | P |
| S-23 | Destino de ejecución | weblogic.xml → weblogic; jboss-web.xml → external; Main-Class de Spring Boot + lib-provided → embedded; SpringBootServletInitializer o web.xml → external; si no, unknown. | P |
| S-24 | Carpetas omitidas en la ingesta | `node_modules`, `target`, `build`, `dist`, `.angular`, `.idea`, `.vscode` (dependencias y compilados del proveedor). `.git` se registra, no se recorre. | P |
| S-26 | Severidad de una fila CVE | Si Trivy y Grype reportan el par, manda la de Trivy; un `UNKNOWN` de una herramienta no pisa un valor conocido de la otra. `NEGLIGIBLE`/`INFO` → Baja. | P |
| S-27 | Clave de deduplicación | (librería g:a, versión, CVE), como v1.0 §5.6.2. Un mismo CVE en dos WAR con la misma versión es una sola fila con ambos WAR. | P |
| S-28 | G-05 | Solo se aplica con dato de fin de soporte (`eol.json`): Spring Framework, Boot, Security y Tomcat. Jackson databind no tiene producto en endoflife.date, así que su ajuste queda en los overrides del proyecto. «Núcleo» (mínimo Alta) = spring-core/-beans/-context/-expression/-web/-webmvc, spring-boot, spring-security-core/-web/-config y jackson-databind; el resto, mínimo Media. | P |
| S-29 | G-02 | Solo para librerías que WebLogic suele traer (lista `WEBLOGIC_PROVIDED_GROUPS`: Jackson, Glassfish, EclipseLink, SLF4J, Apache Commons, ANTLR, `javax.`/`jakarta.`, Hibernate Validator, drivers Oracle) y que el WAR no declara en `prefer-application-packages` (ni `prefer-web-inf-classes=true`). Aplicarla a toda librería marcaba casi todo como «a confirmar». Ajustable con `weblogic_provee` en `warscan.yaml`. | P |
| S-30 | G-07 | «Ajustado a X» = Alta. Se evalúa después de G-01…G-06, así que un crítico ya topado por G-01 no vuelve a ajustarse. | P |
| S-31 | Hallazgo DEP | Severidad ajustada = máxima de sus filas, sin contar las solo-Grype si hay filas de Trivy (G-06). Cruda = máxima de todas. `needs_confirmation` solo si todas sus filas lo tienen. Versión sugerida por versión instalada: la máxima de la misma mayor (preferente misma menor) entre las corregidas de todos sus CVE. | P |
| S-32 | Overrides del proyecto | Archivo `overrides/<PROJECT>.yaml` (también en minúsculas). Gana la primera regla que coincide; `reason` y `severity` obligatorias; `expires` se compara con la fecha real (no con la de las bases); una regla vencida se ignora con advertencia; una regla puede subir un KEV pero nunca bajarlo. Un archivo inválido es error de uso (código 2). | P |
| S-33 | Fuente de KEV y EPSS | Solo Grype los trae; Trivy no. Si la base de Grype falta, la columna KEV queda en «no» para todo y la etapa `deps` falla (código 3), así que nadie recibe un informe sin KEV como si estuviera completo. | P |
| S-34 | Publicación en `/out` | Se publican SBOM, salidas crudas de Trivy/Grype, logs de herramientas, `inventory_diff.json`, `cve_detalle.json` y `cve_resumen.json`, todos pasados por el saneador. | P |
| S-35 | Reglas comunitarias | Se versionan dentro del repositorio privado (`rules/community/java`, commit del 10-nov-2026 con `SHA256SUMS`) en lugar de descargarse al construir: la construcción queda reproducible sin red y el repositorio y la imagen no salen del equipo (licencia de uso interno, S-16). | P |
| S-36 | Objetivo de SAST | Semgrep y PMD analizan el código descompilado de las clases propias, como la revisión manual. Con fuente en la entrega, el análisis sobre el fuente real llega con el modo fuente (spec §13, fase posterior). | P |
| S-37 | Etapa `pmd` | PMD corre en la imagen jvm como etapa propia (`bytecode → decompile → pmd`), porque la imagen sast no tiene Java. `sast` queda solo para Semgrep. | P |
| S-38 | Clases inválidas | Si SpotBugs o Vineflower no pueden leer las clases de un WAR, la etapa falla (código 3): un análisis de código incompleto no se da por bueno. Los errores de detector sueltos sí son solo advertencia. | P |
| S-39 | G-04 con jdeps | A nivel de JAR, no de paquete afectado: un JAR sin referencias entrantes de las clases propias ni de otros JAR del WAR. Se aplica solo si no hay referencias en TODOS los WAR afectados. Limitación declarada: reflexión y carga por nombre de clase (p. ej. drivers JDBC) no se ven; por eso siempre lleva `needs_confirmation`. | P |
| S-40 | Crudos no publicados | `raw/semgrep` y `raw/pmd` no se copian a `/out` (Semgrep guarda el código coincidente). Se publican sus versiones procesadas: `semgrep_resultados.json`, `pmd_violaciones.json` y resúmenes. | P |
| S-41 | Saneado de JSON | El saneador ya no rompe JSON (respeta `{`/`[`, escapes y valores sin comillas) y `report` falla si un JSON publicado deja de ser válido tras sanear. «security» y «passed» dejan de contar como claves sensibles (contenían «uri» y «pass»). | P |
| S-42 | Escalares JSON en el saneador | Un número, booleano o `null` de JSON no se enmascara aunque la clave suene sensible (eran conteos de estado). En properties y YAML un valor numérico bajo clave sensible sigue enmascarado. | P |
| S-43 | IDs de hallazgos de configuración | IDs descriptivos (CFG-SEC-OFF, CFG-CRED-LITERAL, FRT-TOKEN-STORAGE…) en lugar de la numeración de la revisión (CFG-01…). La tabla de equivalencias se pone en el informe de la Fase 5. | P |
| S-44 | Filas de `Config_secretos` | Una fila por clave sensible con valor literal o con valor por defecto en `${VAR:def}`. Una referencia pura `${VAR}` o un valor vacío no es fila. Columnas: WAR, archivo, clave, tipo (credencial de BD, URL de conexión, secreto o clave), valor enmascarado y longitud. | P |
| S-45 | Perfiles | Perfiles «no productivos»: dev, desa, desarrollo, local, test, qa, pruebas, debug (y variantes con sufijo). Swagger y logging solo cuentan en default y prod/produccion/production/prd. | P |
| S-46 | Controles positivos | CFG-PROD-DEFAULTS (perfil por defecto productivo, Swagger apagado, sin SQL/DEBUG, Actuator limitado) y FRT-HEADERS (cabeceras configuradas en el backend, a confirmar en el servidor) salen como informativos. | P |
| S-47 | Inventario del front | Se reconstruye de `3rdpartylicenses.txt`, source maps y sondas de versión (xlsx, lodash, moment, jquery, bootstrap, chart.js, crypto-js, banners). Solo las versiones conocidas van al lock sintético; sus CVE salen como FRT-LIB-<librería> marcados heurísticos. | P |
| S-48 | SQL | Se marcan DROP, TRUNCATE, GRANT, REVOKE, DELETE/UPDATE sin WHERE, DELETE y ALTER … MODIFY. Severidad media si hay marcas, informativa si no. Nunca se ejecuta nada. | P |
| S-49 | Licencias | Se marcan AGPL, SSPL y GPL sin excepción de classpath, iText (licencia comercial) y PDFBox anterior a 2.0.30. Siempre informativo: la herramienta no emite dictamen legal. | P |
| S-25 | Versión de Angular | Se lee de `main*.js` (constructor `Version("x.y.z")` junto a la cadena `ng-version`). Si no se encuentra, «desconocida». El inventario completo del front es de la Fase 4. | P |
| S-16 | Uso interno | Semgrep CE + reglas comunitarias; `warscan-sast` solo en registro privado. | D (5-dic-2026) |
| S-17 | Entrada | Fuente + WAR del mismo commit, sin compilar. | D (5-dic-2026) |
| S-18 | PDF | Sin logo ni contraseña; tamaño carta. | D (5-dic-2026) |
