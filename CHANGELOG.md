# Cambios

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
