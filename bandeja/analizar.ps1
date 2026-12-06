# Bandeja de entrada de warscan (Windows). Equivalente de bandeja/analizar.sh.
#
#   .\bandeja\analizar.ps1 init [-HomeDir C:\warscan]   crea la estructura y el acceso directo Analizar.cmd
#   .\bandeja\analizar.ps1 [-Vigilar]                    analiza cada entrega lista de bandeja\
#
# WARSCAN_HOME (por defecto %USERPROFILE%\warscan): bandeja\, en-proceso\, informes\<proyecto>\<version>_<fecha>\,
# procesadas\, config\ (se monta en /overrides). Lista = archivo LISTO o sin cambios en 60 s.
# NOTA: escrito sin poder ejecutarse en Windows (igual que warscan.ps1, pendiente de AC-T6).
[CmdletBinding()]
param(
  [Parameter(Position = 0)][string]$Command = "",
  [string]$HomeDir = "",
  [switch]$Vigilar
)
$ErrorActionPreference = "Stop"
$WarscanDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Warscan = Join-Path $WarscanDir "warscan.ps1"
$EstableS = if ($env:WARSCAN_ESTABLE_S) { [int]$env:WARSCAN_ESTABLE_S } else { 60 }
$PausaS = if ($env:WARSCAN_PAUSA_S) { [int]$env:WARSCAN_PAUSA_S } else { 30 }
if ($Command -eq "-Vigilar" -or $Command -eq "--vigilar") { $Vigilar = $true; $Command = "" }

function Say([string]$m) { Write-Host "analizar: $m" }
function Fail([string]$m) { Write-Error "analizar: $m"; exit 2 }

function New-Layout([string]$h) {
  foreach ($d in "bandeja", "en-proceso", "informes", "procesadas", "config", ".estado") {
    New-Item -Force -ItemType Directory (Join-Path $h $d) | Out-Null
  }
}

if ($Command -eq "init") {
  $h = if ($HomeDir) { $HomeDir } elseif ($env:WARSCAN_HOME) { $env:WARSCAN_HOME } else { Join-Path $env:USERPROFILE "warscan" }
  New-Layout $h
  $h = (Resolve-Path $h).Path
  $cmd = "@echo off`r`nset `"WARSCAN_HOME=$h`"`r`nset `"WARSCAN_DIR=$WarscanDir`"`r`ncall `"$WarscanDir\bandeja\Analizar.cmd`" %*`r`n"
  [IO.File]::WriteAllText((Join-Path $h "Analizar.cmd"), $cmd, [Text.Encoding]::ASCII)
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

function Invoke-Entrega([string]$e) {
  $name = Split-Path $e -Leaf
  $stem = $name -replace '\.(war|zip)$', ''
  $proyecto = $stem; $version = ""
  if ($stem -match '^(.+)-([0-9][0-9A-Za-z._-]*)$') { $proyecto = $Matches[1]; $version = $Matches[2] }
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
  $prev = Get-ChildItem -Path (Join-Path $HomeDir "informes\$proyecto") -Recurse -Filter findings.json -File `
            -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
  New-Item -Force -ItemType Directory $out | Out-Null
  $args_ = @("scan", $trabajo, "-Out", $out, "-Project", $proyecto, "-DeliveryVersion", $version,
             "-Overrides", (Join-Path $HomeDir "config"))
  if ($prev) { $args_ += @("-Baseline", $prev.FullName); Say "$name -> proyecto=$proyecto version=$version base=$($prev.Directory.Name)" }
  else { Say "$name -> proyecto=$proyecto version=$version" }
  & powershell -NoProfile -ExecutionPolicy Bypass -File $Warscan @args_ | Out-Host
  $rc = $LASTEXITCODE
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
try {
  if ($Vigilar) {
    Say "vigilando $HomeDir\bandeja (cada $PausaS s; Ctrl+C para salir)"
    while ($true) { Invoke-Pasada | Out-Null; Start-Sleep -Seconds $PausaS }
  }
  while ((Invoke-Pasada) -gt 0) { Start-Sleep -Seconds 10 }
} finally {
  Remove-Item -Force -Recurse -ErrorAction SilentlyContinue $lock
}
