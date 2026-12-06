# Configuración por proyecto: `overrides/warscan.yaml`

Archivo opcional, montado de solo lectura en `/overrides`. Todas las claves son opcionales.

```yaml
# Prefijo de paquete propio (RF-06). Si falta, se infiere: el prefijo de hasta 3 segmentos
# con más clases en WEB-INF/classes de todos los WAR.
org_prefix: co.gov.entidad.sistema

# Fuerza el destino de ejecución de todos los WAR (alimenta la regla G-01 de la Fase 2).
# weblogic | external | embedded | unknown. Si falta, se detecta por WAR.
execution_target: weblogic

# Producto de endoflife.date para juzgar la versión de Java del bytecode propio.
# Por defecto eclipse-temurin (decisión del propietario, 6-dic-2026): Java 8 con soporte hasta
# 2032, Java 17 hasta 2029. Con oracle-jdk (fin del soporte "Premier") Java 8 y 17 salen sin soporte.
java_eol_product: eclipse-temurin

# Paralelismo de desempaquetado (también por la variable PARALLELISM).
parallelism: 2

# Límites del desempaquetado seguro (RF-03). Valores por defecto:
limits:
  max_entries: 500000
  max_total_bytes: 21474836480     # 20 GiB por archivo
  max_entry_bytes: 4294967296      # 4 GiB por entrada
  max_ratio: 200                   # proporción máxima de compresión...
  ratio_min_bytes: 1048576         # ...para entradas de más de 1 MiB
```
