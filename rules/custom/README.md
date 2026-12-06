# Reglas Semgrep propias (spec v2 §5.3.3)

Genéricas, sin datos de ningún proyecto. Cada archivo tiene su prueba en `tests/semgrep/`
(anotaciones `ruleid:` / `ok:`), que corre `scripts/test-rules.sh` dentro de `warscan-sast`.

| Archivo | Qué detecta | Prefijo sugerido |
|---|---|---|
| `cors-comodin.yaml` | CORS con origen `*` (`@CrossOrigin`, `allowedOrigins`, cabecera) | CFG |
| `tls-confia-en-todo.yaml` | TrustManager vacío, HostnameVerifier que devuelve `true`, `TrustAllStrategy`, `NoopHostnameVerifier` | COD |
| `sql-dinamico.yaml` | SQL no literal ejecutado (JDBC, JdbcTemplate, JPA) y DDL desde la aplicación | COD / SQL |
| `xml-sin-endurecer.yaml` | Fábricas XML sin `setFeature`/`setProperty`/`setAttribute` (XXE) | COD |
| `correo-html-concatenado.yaml` | Cuerpo HTML de correo armado con `+` | COD |
| `tostring-credenciales.yaml` | `toString()` o Lombok `@Data`/`@ToString` con campos de credenciales | COD |
| `token-en-localstorage.yaml` | Tokens guardados en `localStorage` (front) | FRT |
