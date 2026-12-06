@echo off
rem Bandeja de warscan (Windows). Doble clic: analiza cada entrega lista de bandeja\ y abre el PDF.
rem   Analizar.cmd            una pasada
rem   Analizar.cmd -Vigilar   queda escuchando la bandeja (para una tarea programada al iniciar sesion)
rem 'analizar.ps1 init' copia este archivo a WARSCAN_HOME con la ruta de warscan ya puesta.
setlocal
if "%WARSCAN_DIR%"=="" set "WARSCAN_DIR=%~dp0.."
powershell -NoProfile -ExecutionPolicy Bypass -File "%WARSCAN_DIR%\bandeja\analizar.ps1" %*
set RC=%ERRORLEVEL%
if "%1"=="" pause
exit /b %RC%
