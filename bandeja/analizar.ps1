# Bandeja de entrada de warscan (Windows). Equivalente de bandeja/analizar.sh.
#
#   .\bandeja\analizar.ps1 init [-HomeDir C:\warscan]   crea la estructura y el acceso directo Analizar.cmd
#   .\bandeja\analizar.ps1 [-Vigilar]                    analiza cada entrega lista de bandeja\ (y la cola)
#   .\bandeja\analizar.ps1 -Consola                      ejecutor de la consola web: solo toma trabajos de cola\
#
# WARSCAN_HOME (por defecto %USERPROFILE%\warscan): bandeja\, en-proceso\, informes\<proyecto>\<version>_<fecha>\,
# procesadas\, config\ (se monta en /overrides), cola\ (trabajos de la consola web, Fase 10).
# Lista = archivo LISTO o sin cambios en 60 s.
# NOTA: escrito sin poder ejecutarse en Windows (igual que warscan.ps1, pendiente de AC-T6).
[CmdletBinding()]
param(
  [Parameter(Position = 0)][string]$Command = "",
  [string]$HomeDir = "",
  [switch]$Vigilar,
  [switch]$Consola
)
$ErrorActionPreference = "Stop"
$WarscanDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Warscan = Join-Path $WarscanDir "warscan.ps1"
$EstableS = if ($env:WARSCAN_ESTABLE_S) { [int]$env:WARSCAN_ESTABLE_S } else { 60 }
$PausaS = if ($env:WARSCAN_PAUSA_S) { [int]$env:WARSCAN_PAUSA_S } else { 30 }
if ($Command -eq "-Vigilar" -or $Command -eq "--vigilar") { $Vigilar = $true; $Command = "" }
if ($Command -eq "-Consola" -or $Command -eq "--consola") { $Consola = $true; $Command = "" }
if ($Consola) { $Vigilar = $true; $PausaS = if ($env:WARSCAN_PAUSA_S) { [int]$env:WARSCAN_PAUSA_S } else { 5 } }
$Modo = if ($Consola) { "consola" } elseif ($Vigilar) { "vigilar" } else { "pasada" }
$Safe = '^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$'
# J_* = opciones de un trabajo de la consola (vacias en el flujo de bandeja).
$script:J = @{}

function Say([string]$m) { Write-Host "analizar: $m" }
function Fail([string]$m) { Write-Error "analizar: $m"; exit 2 }

function New-Layout([string]$h) {
  foreach ($d in "bandeja", "en-proceso", "informes", "procesadas", "config", "cola", ".estado") {
    New-Item -Force -ItemType Directory (Join-Path $h $d) | Out-Null
  }
}

if ($Command -eq "init") {
  $h = if ($HomeDir) { $HomeDir } elseif ($env:WARSCAN_HOME) { $env:WARSCAN_HOME } else { Join-Path $env:USERPROFILE "warscan" }
  New-Layout $h
  $h = (Resolve-Path $h).Path
  $cmd = "@echo off`r`nset `"WARSCAN_HOME=$h`"`r`nset `"WARSCAN_DIR=$WarscanDir`"`r`ncall `"$WarscanDir\bandeja\Analizar.cmd`" %*`r`n"
  [IO.File]::WriteAllText((Join-Path $h "Analizar.cmd"), $cmd, [Text.Encoding]::ASCII)
  $con = "@echo off`r`nset `"WARSCAN_HOME=$h`"`r`nset `"WARSCAN_DIR=$WarscanDir`"`r`ncall `"$WarscanDir\bandeja\Consola.cmd`" %*`r`n"
  [IO.File]::WriteAllText((Join-Path $h "Consola.cmd"), $con, [Text.Encoding]::ASCII)
  Say "consola web: doble clic en $h\Consola.cmd (http://127.0.0.1:8088)"
  Say "listo: deje cada entrega en $h\bandeja\ y haga doble clic en $h\Analizar.cmd"
  Say "modo continuo: tarea programada al iniciar sesion que ejecute '$h\Analizar.cmd -Vigilar'"
  exit 0
}

$HomeDir = if ($HomeDir) { $HomeDir } elseif ($env:WARSCAN_HOME) { $env:WARSCAN_HOME } else { Join-Path $env:USERPROFILE "warscan" }
if (-not (Test-Path (Join-Path $HomeDir "bandeja"))) { Fail "no existe $HomeDir\bandeja (ejecute: analizar.ps1 init)" }
$HomeDir = (Resolve-Path $HomeDir).Path
New-Layout $HomeDir

function Get-Firma([string]$p) {
  $files = @(Get-ChildItem -LiteralPath $p -Recurse -File -Force -ErrorAction SilentlyContinue)
  $bytes = ($files | Measure-Object -Property Length -Sum).Sum
  $last = ($files | Measure-Object -Property LastWriteTimeUtc -Maximum).Maximum
  return "$($files.Count):$($bytes):$($last.Ticks)"
}

function Test-Lista([string]$e) {
  if (Test-Path -LiteralPath (Join-Path $e "LISTO")) { return $true }
  $name = Split-Path $e -Leaf
  $st = Join-Path $HomeDir ".estado\$name.firma"
  $f = Get-Firma $e
  $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
  if (Test-Path -LiteralPath $st) {
    $old = (Get-Content -LiteralPath $st -Raw).Trim() -split " "
    if ($old[0] -eq $f) { return (($now - [long]$old[1]) -ge $EstableS) }
  }
  Set-Content -LiteralPath $st -Value "$f $now" -Encoding ASCII
  return $false
}

function Get-Safe([string]$s) { return (($s -replace '[^A-Za-z0-9._-]', '_').TrimEnd('_')) }

# Archivo clave=valor atomico en .estado\ (la consola lo lee; nadie lo evalua).
function Write-Kv([string]$path, [string[]]$lines) {
  $tmp = "$path.tmp"
  [IO.File]::WriteAllText($tmp, (($lines -join "`n") + "`n"), (New-Object Text.UTF8Encoding($false)))
  Move-Item -Force -LiteralPath $tmp -Destination $path
}

function Get-EnvValue([string]$k) {
  $f = Join-Path $WarscanDir ".env"
  if (-not (Test-Path $f)) { return "" }
  $m = Get-Content $f | Where-Object { $_ -match "^$k=([A-Za-z0-9._:/-]*)\s*$" } | Select-Object -Last 1
  if ($m -and $m -match "^$k=([A-Za-z0-9._:/-]*)") { return $Matches[1] } else { return "" }
}

function Write-Latido {
  $reg = Get-EnvValue "REGISTRY"; if (-not $reg) { $reg = "local" }
  $tags = (docker image ls --format '{{.Tag}}' "$reg/warscan-db" 2>$null | Where-Object { $_ -ne "<none>" }) -join " "
  Write-Kv (Join-Path $HomeDir ".estado\ejecutor.txt") @("latido=$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())",
    "modo=$Modo", "pausa=$PausaS", "db_tag=$(Get-EnvValue 'DB_TAG')", "db_tags=$tags",
    "warscan=$(Get-EnvValue 'WARSCAN_VERSION')")
}

function Invoke-Entrega([string]$e) {
  $name = Split-Path $e -Leaf
  $stem = $name -replace '\.(war|zip)$', ''
  $proyecto = $stem; $version = ""
  if ($stem -match '^(.+)-([0-9][0-9A-Za-z._-]*)$') { $proyecto = $Matches[1]; $version = $Matches[2] }
  if ($script:J.proyecto) { $proyecto = $script:J.proyecto }
  if ($script:J.version) { $version = $script:J.version }
  if (-not $version -and -not $Vigilar -and [Environment]::UserInteractive) {
    Say "no se pudo leer proyecto-version de `"$name`"."
    $p = Read-Host "  Proyecto [$proyecto]"; if ($p) { $proyecto = $p }
    $version = Read-Host "  Version"
  }
  if (-not $version) { $version = "sin-version" }
  $proyecto = Get-Safe $proyecto; $version = Get-Safe $version
  $stamp = Get-Date -Format "yyyy-MM-dd_HHmm"
  $trabajo = Join-Path $HomeDir "en-proceso\$name"
  Move-Item -LiteralPath $e -Destination $trabajo
  Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $HomeDir ".estado\$name.firma")
  $out = Join-Path $HomeDir "informes\$proyecto\$($version)_$stamp"
  $base = if ($script:J.base) { $script:J.base } else { "auto" }
  $prev = $null
  if ($base -eq "auto") {
    $prev = Get-ChildItem -Path (Join-Path $HomeDir "informes\$proyecto") -Recurse -Filter findings.json -File `
              -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
  } elseif ($base -ne "ninguna") {
    $p = Join-Path $HomeDir "informes\$proyecto\$base\findings.json"
    if (Test-Path -LiteralPath $p) { $prev = Get-Item -LiteralPath $p }
  }
  New-Item -Force -ItemType Directory $out | Out-Null
  $args_ = @("scan", $trabajo, "-Out", $out, "-Project", $proyecto, "-DeliveryVersion", $version,
             "-Overrides", (Join-Path $HomeDir "config"))
  if ($prev) { $args_ += @("-Baseline", $prev.FullName); Say "$name -> proyecto=$proyecto version=$version base=$($prev.Directory.Name)" }
  else { Say "$name -> proyecto=$proyecto version=$version" }
  if ($script:J.db_tag) { $args_ += @("-DbTag", $script:J.db_tag) }
  if ($script:J.execution_target) { $args_ += @("-ExecutionTarget", $script:J.execution_target) }
  $origen = if ($script:J.proyecto) { "consola" } else { "bandeja" }
  Write-Kv (Join-Path $HomeDir ".estado\en_curso.txt") @("entrega=$name", "proyecto=$proyecto", "version=$version",
    "salida=informes/$proyecto/$($version)_$stamp", "inicio=$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())", "origen=$origen")
  # Toda la salida va a la consola de Windows; a ejecutor.log solo las lineas de warscan y de la compuerta.
  $log = Join-Path $out "ejecutor.log"
  & powershell -NoProfile -ExecutionPolicy Bypass -File $Warscan @args_ 2>&1 | ForEach-Object {
    $l = "$_"; Write-Host $l
    if ($l -match '^(warscan|gate): ') { Add-Content -LiteralPath $log -Value $l -Encoding UTF8 }
  }
  $rc = $LASTEXITCODE
  Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $HomeDir ".estado\en_curso.txt")
  Set-Content -LiteralPath (Join-Path $out "codigo_salida.txt") -Value $rc -Encoding ASCII
  if ($env:WARSCAN_BORRAR_PROCESADAS -eq "1") { Remove-Item -Recurse -Force -LiteralPath $trabajo }
  else {
    $dest = Join-Path $HomeDir "procesadas\$name"
    if (Test-Path -LiteralPath $dest) { $dest = "$($dest)_$stamp" }
    Move-Item -LiteralPath $trabajo -Destination $dest
  }
  switch ($rc) {
    0 { Say "$($name): correcto" }
    1 { Say "$($name): supera el umbral de la politica (codigo 1)" }
    4 { Say "$($name): fallo una etapa opcional (codigo 4); el informe lo indica" }
    5 { Say "$($name): control de confidencialidad bloqueo la publicacion (codigo 5)" }
    default { Say "$($name): la corrida no termino bien (codigo $rc); ver $out\run.log" }
  }
  $pdf = Get-ChildItem -LiteralPath $out -Filter *.pdf -File -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($pdf) {
    Say "informe: $($pdf.FullName)"
    if (-not $Vigilar -and $env:WARSCAN_ABRIR_PDF -ne "0") { Start-Process $pdf.FullName }
  }
}

# Trabajos de la consola: cola\<id>.trabajo con lineas clave=valor, validadas con el mismo alfabeto
# que usa la consola. Nunca se evaluan.
function Invoke-Cola {
  foreach ($t in @(Get-ChildItem -LiteralPath (Join-Path $HomeDir "cola") -Filter *.trabajo -File -ErrorAction SilentlyContinue)) {
    $job = @{}; $malo = ""
    foreach ($ln in Get-Content -LiteralPath $t.FullName) {
      if (-not $ln) { continue }
      $k, $v = $ln -split '=', 2
      if ($k -notin "entrega", "proyecto", "version", "db_tag", "execution_target", "base", "forzar" -or $v -notmatch $Safe) { $malo = $k }
      $job[$k] = $v
    }
    $e = if ($job.entrega) { Join-Path $HomeDir "bandeja\$($job.entrega)" } else { "" }
    if ($malo -or -not $job.entrega -or -not $job.proyecto -or -not $job.version -or -not (Test-Path -LiteralPath $e) -or
        ((Get-Item -LiteralPath $e -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
      Say "trabajo $($t.Name) descartado (campo '$malo' invalido o la entrega ya no esta)"
      Move-Item -Force -LiteralPath $t.FullName -Destination (Join-Path $HomeDir ".estado\$($t.Name).descartado")
      continue
    }
    $item = Get-Item -LiteralPath $e
    if (-not $item.PSIsContainer) {
      $d = Join-Path $item.DirectoryName $item.BaseName
      if (Test-Path -LiteralPath $d) { Say "trabajo $($t.Name): ya existe $d"; Remove-Item -Force -LiteralPath $t.FullName; continue }
      New-Item -ItemType Directory $d | Out-Null
      Move-Item -LiteralPath $e -Destination $d
      $e = $d
    }
    if ($job.forzar -ne "1" -and -not (Test-Lista $e)) { Say "$($job.entrega): esperando a que termine de copiarse (trabajo en cola)"; continue }
    Remove-Item -Force -LiteralPath $t.FullName
    $script:J = $job
    try { Invoke-Entrega $e } finally { $script:J = @{} }
    Write-Latido
  }
}

function Invoke-Pasada {
  $pend = 0
  foreach ($item in @(Get-ChildItem -LiteralPath (Join-Path $HomeDir "bandeja") -Force)) {
    if ($item.Name.StartsWith(".") -or $item.Name -eq "LISTO") { continue }
    $e = $item.FullName
    if (-not $item.PSIsContainer) {
      if ($item.Extension -notin ".war", ".zip") { continue }
      $d = Join-Path $item.DirectoryName $item.BaseName
      if (Test-Path -LiteralPath $d) { continue }
      New-Item -ItemType Directory $d | Out-Null
      Move-Item -LiteralPath $e -Destination $d
      $e = $d
    }
    if (Test-Lista $e) { Invoke-Entrega $e }
    else { $pend++; Say "$(Split-Path $e -Leaf): esperando a que termine de copiarse (o cree un archivo LISTO)" }
  }
  return $pend
}

$lock = Join-Path $HomeDir ".estado\ejecutor.lock"
try { New-Item -ItemType Directory $lock -ErrorAction Stop | Out-Null }
catch { Fail "ya hay un analisis en curso ($lock); si no es asi, borre esa carpeta" }
Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $HomeDir ".estado\en_curso.txt")
try {
  if ($Consola) {
    Say "ejecutor de la consola: tomando trabajos de $HomeDir\cola (cada $PausaS s; Ctrl+C para salir)"
    while ($true) { Write-Latido; Invoke-Cola; Start-Sleep -Seconds $PausaS }
  }
  if ($Vigilar) {
    Say "vigilando $HomeDir\bandeja y cola\ (cada $PausaS s; Ctrl+C para salir)"
    while ($true) { Write-Latido; Invoke-Cola; Invoke-Pasada | Out-Null; Start-Sleep -Seconds $PausaS }
  }
  while ((Invoke-Pasada) -gt 0) { Start-Sleep -Seconds 10 }
} finally {
  Remove-Item -Force -Recurse -ErrorAction SilentlyContinue $lock
  Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $HomeDir ".estado\ejecutor.txt"), (Join-Path $HomeDir ".estado\en_curso.txt")
}
