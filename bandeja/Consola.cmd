@echo off
rem Consola web local de warscan (Windows). Doble clic: levanta la consola en http://127.0.0.1:8088,
rem la abre en el navegador y deja esta ventana como ejecutor de los analisis que se lancen desde ella.
rem Cerrar la ventana detiene el ejecutor; la consola sigue arriba hasta 'warscan.ps1 ui down'.
rem 'analizar.ps1 init' copia este archivo a WARSCAN_HOME con la ruta de warscan ya puesta.
setlocal
if "%WARSCAN_DIR%"=="" set "WARSCAN_DIR=%~dp0.."
if "%UI_PORT%"=="" set "UI_PORT=8088"
powershell -NoProfile -ExecutionPolicy Bypass -File "%WARSCAN_DIR%\warscan.ps1" ui up
if errorlevel 1 ( pause & exit /b 3 )
start "" "http://127.0.0.1:%UI_PORT%/"
powershell -NoProfile -ExecutionPolicy Bypass -File "%WARSCAN_DIR%\bandeja\analizar.ps1" -Consola
pause
