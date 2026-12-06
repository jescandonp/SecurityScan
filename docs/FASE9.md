# Fase 9: modo fuente y bandeja (6-dic-2026)

Criterio de la spec (§13.7): detección del tipo de entrega, etapas `iac` y `correspondence`, SAST
sobre el fuente, secretos en el historial git, bandeja con `Analizar.cmd` y modo `--vigilar`.
Aceptación: una entrega mixta sintética (fuente + WAR, con una clase extra solo en el WAR y un
secreto en el historial git) produce ambos hallazgos.

| Criterio | Resultado | Evidencia |
|---|---|---|
| Entrega mixta → ARQ-CORRESPONDENCIA y CFG-SECRET-HISTORY | **OK** | En contenedores, sobre `vulnerable-1.0.war` + su repositorio git: `PuertaTrasera` (solo en el WAR) sale en ARQ-CORRESPONDENCIA (alta); la clave borrada en el 2.º commit sale en CFG-SECRET-HISTORY con `src/vulnerable@<commit>/…:1`. El literal no aparece en `/out`. Prueba sin contenedores: `tests/integration/test_fase9.py` |
| SAST sobre el fuente | **OK** | Semgrep y PMD apuntan a `src/main/java` del fuente cuando existe; la evidencia de COD-SQL-DINAMICO trae `src/main/java/co/ejemplo/app/Vulnerable.java:18` (ruta y línea reales). Sin fuente siguen sobre el descompilado |
| `deps` sobre el fuente | **OK** | `trivy fs` sobre `/work/src`: jQuery 3.4.1 del `package-lock.json` sale como FRT-LIB-jquery **sin** `needs_confirmation` (versión real, no heurística). Las librerías Java siguen saliendo del WAR (S-67) |
| Etapa `iac` | **OK** | `trivy config --skip-check-update` sin red usa las reglas embebidas: Dockerfile (`USER root`, `:latest`) y Deployment k8s (`privileged`) → CFG-IAC-DS-0002, CFG-IAC-KSV-0017, etc. |
| Bandeja | **OK (Linux)** | `bandeja/analizar.sh init /tmp/wh`, dos entregas `Vulnerable-1.0` y `Vulnerable-1.1` con `LISTO`: informes en `informes/Vulnerable/<versión>_<fecha>/`, la 1.1 compara sola contra la 1.0 (`diff.md`), originales en `procesadas/`. `Analizar.cmd` / `analizar.ps1` escritos pero **sin probar** (no hay Windows aquí) |
| AC-T3 determinismo con fuente | **OK** | `scripts/check-determinism.sh /tmp/entrega9`: idéntico (33 hallazgos) |

Pruebas: 186 (`pytest`) + 9 de reglas Semgrep, `ruff` limpio. `doctor` y prueba de canarios en
contenedores en verde con 0.9.0. `deps` sigue en FALLO aquí porque la base de Grype no se puede
descargar en este entorno (código 3 esperado).

## Cómo se usa la bandeja

```sh
bandeja/analizar.sh init ~/warscan     # crea bandeja/, en-proceso/, informes/, procesadas/, config/
cp -r /ruta/SICobertura-1.9.24 ~/warscan/bandeja/ && touch ~/warscan/bandeja/SICobertura-1.9.24/LISTO
~/warscan/analizar.sh                  # una pasada; abre el PDF al terminar
~/warscan/analizar.sh --vigilar        # queda escuchando la bandeja
```

En Windows: `.\bandeja\analizar.ps1 init -HomeDir C:\warscan` deja `C:\warscan\Analizar.cmd`
(doble clic). Para el modo continuo, una tarea programada al iniciar sesión con
`C:\warscan\Analizar.cmd -Vigilar`.

El nombre de la carpeta da proyecto y versión (`<proyecto>-<versión>`, la versión empieza por
dígito). Si no se puede leer y hay consola, se pregunta; en `--vigilar` se usa el nombre completo y
`sin-version`. `config/` se monta como `/overrides` (warscan.yaml, `<proyecto>.yaml`).

## Qué debe correr el propietario

1. Una entrega real de fuente + WAR del mismo commit por la bandeja, con la `warscan-db` completa.
2. En Windows: `analizar.ps1 init`, doble clic en `Analizar.cmd` y el modo `-Vigilar` (junto con
   AC-T6 de la Fase 7).

## Pendiente de confirmar

- S-65 a S-72 (docs/SUPUESTOS.md).
