# Cambios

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
