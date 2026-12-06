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
| S-19 | Java EOL (ARQ-01) | Producto por defecto `oracle-jdk` y fecha de fin del soporte «Premier»: Java 8 queda sin soporte (coincide con ARQ-01 de la referencia). Efecto colateral: Java 17 también aparece sin soporte desde el 30-sep-2026. Configurable con `java_eol_product`. | P |
| S-20 | Severidad de ARQ automáticos | Fin de soporte → Media; librería interna SNAPSHOT → Baja; archivo rechazado → Alta. La referencia no publica la severidad de ARQ-01/02. | P |
| S-21 | Fecha de referencia EOL | La etiqueta AAAA-MM-DD de `warscan-db`, no el reloj, para que dos corridas con las mismas bases den lo mismo (AC-T3). Con bases sin fecha se usa el día de ejecución y se avisa. | P |
| S-22 | Archivo rechazado | Un WAR o zip con zip-slip, bomba, enlaces o corrupto no se desempaqueta; el resto sigue, se genera ARQ-ARCHIVO-RECHAZADO y `prepare` queda en fallo (código 3) para que nadie dé por analizada una entrega incompleta. | P |
| S-23 | Destino de ejecución | weblogic.xml → weblogic; jboss-web.xml → external; Main-Class de Spring Boot + lib-provided → embedded; SpringBootServletInitializer o web.xml → external; si no, unknown. | P |
| S-24 | Carpetas omitidas en la ingesta | `node_modules`, `target`, `build`, `dist`, `.angular`, `.idea`, `.vscode` (dependencias y compilados del proveedor). `.git` se registra, no se recorre. | P |
| S-25 | Versión de Angular | Se lee de `main*.js` (constructor `Version("x.y.z")` junto a la cadena `ng-version`). Si no se encuentra, «desconocida». El inventario completo del front es de la Fase 4. | P |
| S-16 | Uso interno | Semgrep CE + reglas comunitarias; `warscan-sast` solo en registro privado. | D (5-dic-2026) |
| S-17 | Entrada | Fuente + WAR del mismo commit, sin compilar. | D (5-dic-2026) |
| S-18 | PDF | Sin logo ni contraseña; tamaño carta. | D (5-dic-2026) |
