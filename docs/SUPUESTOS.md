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
| S-16 | Uso interno | Semgrep CE + reglas comunitarias; `warscan-sast` solo en registro privado. | D (5-dic-2026) |
| S-17 | Entrada | Fuente + WAR del mismo commit, sin compilar. | D (5-dic-2026) |
| S-18 | PDF | Sin logo ni contraseña; tamaño carta. | D (5-dic-2026) |
