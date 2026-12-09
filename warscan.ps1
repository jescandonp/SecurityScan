# warscan (Windows, Docker Desktop + WSL2). Equivalente de warscan.sh.
#
#   .\warscan.ps1 scan <entrada> [-Out DIR] [-Project NOMBRE] [-DeliveryVersion V] [-Baseline findings.json] [-Overrides DIR]
#                      [-DbTag AAAA-MM-DD] [-ExecutionTarget weblogic|external|embedded|unknown]
#   .\warscan.ps1 ui [up|down|logs] [-HomeDir C:\warscan]   consola web local en http://127.0.0.1:8088
#   .\warscan.ps1 diff <base\findings.json> -Actual <actual\findings.json> [-Out DIR]
#   .\warscan.ps1 doctor | db-info | clean
#   .\warscan.ps1 load <carpeta del paquete>   (paquete hecho con WARSCAN_BUNDLE_ZIP=gz)
#
# Códigos de salida (spec v2 §5.5): 5 confidencialidad · 3 etapa obligatoria · 2 uso
# · 1 umbral · 4 etapa opcional · 0 correcto.
# NOTA Fase 0: este script no se ha ejecutado aún en Windows (pendiente de AC-T6 en Fase 7).
[CmdletBinding()]
param(
  [Parameter(Position = 0)][string]$Command,
  [Parameter(Position = 1)][string]$InputPath,
  [string]$Out = ".\out",
  [string]$Project = "default",
  [string]$Baseline = "",
  [string]$DeliveryVersion = "",
  [string]$Overrides = "",
  [string]$Actual = "",
  [string]$DbTag = "",
  [string]$ExecutionTarget = "",
  [string]$HomeDir = ""
)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

function Fail([string]$msg) { Write-Error "warscan: $msg"; exit 2 }

if (-not (Test-Path .env)) { Fail "falta .env (copie .env.example)" }
Get-Content .env | Where-Object { $_ -match '^\s*[^#].*=' } | ForEach-Object {
  $k, $v = $_ -split '=', 2
  Set-Item -Path "Env:$($k.Trim())" -Value $v.Trim()
}
if (-not $env:REGISTRY) { $env:REGISTRY = "local" }
if (-not $env:WARSCAN_VERSION) { $env:WARSCAN_VERSION = "0.10.0" }
$Core = "$($env:REGISTRY)/warscan-core:$($env:WARSCAN_VERSION)"

function Test-Compose {
  docker compose version *> $null
  if ($LASTEXITCODE -ne 0) { Fail "Docker Compose v2 no disponible" }
  $help = docker compose up --help 2>$null | Out-String
  if ($help -notmatch '--abort-on-container-failure') {
    Fail "su Docker Compose no soporta --abort-on-container-failure; actualice a >= 2.30"
  }
}

function Invoke-Scan {
  if (-not $InputPath) { Fail "uso: warscan.ps1 scan <entrada> [-Out DIR] [-Project NOMBRE]" }
  if (-not (Test-Path $InputPath)) { Fail "no existe la entrada: $InputPath" }
  Test-Compose
  Test-Images
  $item = Get-Item (Resolve-Path $InputPath)
  $env:INPUT_DIR = if ($item.PSIsContainer) { $item.FullName } else { $item.DirectoryName }
  $env:INPUT_ONLY = if ($item.PSIsContainer) { "" } else { $item.Name }
  $env:OUT_DIR = (New-Item -Force -ItemType Directory $Out).FullName
  $env:OUT_GID = "10001"   # Docker Desktop no aplica permisos POSIX a los bind mounts
  $env:PROJECT = $Project
  $env:DELIVERY_VERSION = $DeliveryVersion
  if ($DbTag) {
    if ($DbTag -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$') { Fail "etiqueta de bases invalida: $DbTag" }
    docker image inspect "$($env:REGISTRY)/warscan-db`:$DbTag" *> $null
    if ($LASTEXITCODE -ne 0) { Fail "no existe $($env:REGISTRY)/warscan-db`:$DbTag" }
    $env:DB_TAG = $DbTag
  }
  $env:EXECUTION_TARGET = ""
  if ($ExecutionTarget) {
    if ($ExecutionTarget -notin "weblogic", "external", "embedded", "unknown") { Fail "execution-target invalido: $ExecutionTarget" }
    $env:EXECUTION_TARGET = $ExecutionTarget
  }
  if ($Overrides) {
    if (-not (Test-Path $Overrides -PathType Container)) { Fail "no existe la carpeta de overrides: $Overrides" }
    $env:OVERRIDES_DIR = (Resolve-Path $Overrides).Path
  }
  $env:BASELINE_DIR = ".\overrides"; $env:WARSCAN_BASELINE = ""
  if ($Baseline) {
    if (-not (Test-Path $Baseline -PathType Leaf)) { Fail "no existe la corrida base: $Baseline" }
    $b = Get-Item (Resolve-Path $Baseline)
    $env:BASELINE_DIR = $b.DirectoryName; $env:WARSCAN_BASELINE = "/baseline/$($b.Name)"
  }
  $ids = foreach ($img in "core","deps","jvm","sast") {
    $id = docker image inspect -f "{{.Id}}" "$($env:REGISTRY)/warscan-$img`:$($env:WARSCAN_VERSION)" 2>$null
    "$img=$(if ($id) { $id } else { "ausente" })"
  }
  $dbid = docker image inspect -f "{{.Id}}" "$($env:REGISTRY)/warscan-db`:$($env:DB_TAG)" 2>$null
  $env:WARSCAN_IMAGE_IDS = (($ids + "db=$(if ($dbid) { $dbid } else { "ausente" })") -join ";")
  Write-Host "warscan: entrada=$($env:INPUT_DIR) salida=$($env:OUT_DIR) proyecto=$Project bases=$($env:DB_TAG)"
  docker compose up --abort-on-container-failure --remove-orphans report
  $rc = $LASTEXITCODE
  $failed = docker compose ps -a --format '{{.Service}} {{.ExitCode}}' |
    Where-Object { ($_ -split ' ')[1] -ne '0' } | ForEach-Object { ($_ -split ' ')[0] }
  docker compose rm -f -s *> $null
  if ($rc -ne 0 -or $failed) { Write-Error "warscan: fallo de infraestructura en: $failed"; exit 3 }
  docker compose --profile gate run --rm gate
  exit $LASTEXITCODE
}

function Invoke-Doctor {
  Test-Compose
  $bad = $false
  Write-Host "== Imágenes vs images.lock"
  if (-not (Test-Path images.lock)) { Write-Host "  [XX] falta images.lock"; $bad = $true }
  else {
    foreach ($line in Get-Content images.lock) {
      if (-not $line.Trim()) { continue }
      $ref, $id = $line -split ' ', 2
      if (-not ($ref.EndsWith(":$($env:WARSCAN_VERSION)") -or $ref.EndsWith("/warscan-db:$($env:DB_TAG)"))) { continue }
      $have = docker image inspect -f '{{.Id}}' $ref 2>$null
      if ($have -eq $id) { Write-Host "  [OK] $ref" }
      else { Write-Host "  [XX] $ref`: esperado $id, encontrado $have"; $bad = $true }
    }
  }
  Write-Host "== Versiones de herramientas (sin red)"
  foreach ($img in "core", "deps", "jvm", "sast") {
    docker run --rm --network none "$($env:REGISTRY)/warscan-$img`:$($env:WARSCAN_VERSION)" version
    if ($LASTEXITCODE -ne 0) { $bad = $true }
  }
  Write-Host "== Aislamiento de red"
  docker run --rm --network none $Core netcheck
  if ($LASTEXITCODE -ne 0) { $bad = $true }
  Write-Host "== compose.yaml efectivo"
  $env:INPUT_DIR = "C:\nonexistent"; $env:OUT_DIR = "C:\nonexistent"
  docker compose --profile gate --profile ui config --format json | docker run --rm -i --network none $Core check-compose
  if ($LASTEXITCODE -ne 0) { $bad = $true }
  if ($bad) { Write-Error "doctor: HAY PROBLEMAS; no ejecute análisis"; exit 2 }
  Write-Host "doctor: todo en verde"
}

# Consola web local (Fase 10): servicio `ui` del compose, publicado solo en 127.0.0.1. No lanza
# analisis: los deja en WARSCAN_HOME\cola y los toma el ejecutor (analizar.ps1 -Consola).
function Invoke-Ui {
  $action = if ($InputPath) { $InputPath } else { "up" }
  $env:INPUT_DIR = "C:\nonexistent"; $env:OUT_DIR = "C:\nonexistent"
  switch ($action) {
    "up" {
      $h = if ($HomeDir) { $HomeDir } elseif ($env:WARSCAN_HOME) { $env:WARSCAN_HOME } else { Join-Path $env:USERPROFILE "warscan" }
      if (-not (Test-Path (Join-Path $h "bandeja"))) { Fail "no existe $h\bandeja (ejecute: bandeja\analizar.ps1 init)" }
      $h = (Resolve-Path $h).Path
      foreach ($d in "cola", "config", ".estado", "informes") { New-Item -Force -ItemType Directory (Join-Path $h $d) | Out-Null }
      $ref = "$($env:REGISTRY)/warscan-ui`:$($env:WARSCAN_VERSION)"
      $have = docker image inspect -f '{{.Id}}' $ref 2>$null
      if (-not $have) { Fail "no existe $ref (cargue un paquete que la traiga)" }
      if (Test-Path images.lock) {
        $want = (Get-Content images.lock | Where-Object { $_ -like "$ref *" } | ForEach-Object { ($_ -split ' ', 2)[1] })
        if ($want -and $want -ne $have) { Fail "$ref no coincide con images.lock; ejecute doctor" }
      }
      $env:WARSCAN_HOME = $h -replace '\\', '/'   # Docker Desktop acepta C:/ruta en bind mounts
      $env:HOME_GID = "10001"
      docker compose --profile ui up -d ui
      if ($LASTEXITCODE -ne 0) { exit 3 }
      $port = if ($env:UI_PORT) { $env:UI_PORT } else { "8088" }
      Write-Host "consola: http://127.0.0.1:$port  (WARSCAN_HOME=$h)"
    }
    "down" { docker compose --profile ui rm -f -s ui ui-init }
    "logs" { docker compose --profile ui logs --tail 200 ui }
    default { Fail "uso: warscan.ps1 ui [up|down|logs]" }
  }
}

function Test-Images {
  # AC-T8: se niega a correr si una imagen no coincide con images.lock.
  if (-not (Test-Path images.lock)) { Fail "falta images.lock: cargue un paquete (load)" }
  $lock = @{}; Get-Content images.lock | ForEach-Object { $r, $i = $_ -split ' ', 2; if ($r) { $lock[$r] = $i } }
  foreach ($img in "core", "deps", "jvm", "sast") {
    $ref = "$($env:REGISTRY)/warscan-$img`:$($env:WARSCAN_VERSION)"
    $have = docker image inspect -f "{{.Id}}" $ref 2>$null
    if (-not $lock.ContainsKey($ref) -or $lock[$ref] -ne $have) { Fail "$ref no coincide con images.lock; ejecute doctor" }
  }
}

function Invoke-Load {
  if (-not $InputPath -or -not (Test-Path (Join-Path $InputPath "SHA256SUMS"))) { Fail "uso: warscan.ps1 load <carpeta con SHA256SUMS>" }
  $dir = (Resolve-Path $InputPath).Path
  foreach ($line in Get-Content (Join-Path $dir "SHA256SUMS")) {
    $want, $name = $line -split '\s+', 2
    $have = (Get-FileHash -Algorithm SHA256 (Join-Path $dir $name)).Hash.ToLower()
    if ($have -ne $want) { Fail "SHA256SUMS no coincide en $name" }
  }
  foreach ($f in Get-ChildItem $dir -Filter "*.tar.gz" | Where-Object { $_.Name -notlike "*-compose.tar.gz" }) {
    if ($f.Name -like "*.zst") { Fail "paquete .zst: genérelo con WARSCAN_BUNDLE_ZIP=gz" }
    $tmp = Join-Path $env:TEMP ($f.BaseName)
    $in = [IO.File]::OpenRead($f.FullName); $out = [IO.File]::Create($tmp)
    $gz = New-Object IO.Compression.GZipStream($in, [IO.Compression.CompressionMode]::Decompress)
    $gz.CopyTo($out); $gz.Dispose(); $out.Dispose(); $in.Dispose()
    docker load -q -i $tmp; Remove-Item $tmp
  }
  foreach ($l in Get-Content images.lock) {
    $ref, $id = $l -split ' ', 2
    if ($ref -and (docker image inspect -f "{{.Id}}" $ref 2>$null) -ne $id) { Fail "$ref no coincide con images.lock" }
    if ($ref) { Write-Host "  [OK] $ref" }
  }
  Write-Host "load: imágenes verificadas. Siguiente paso: .\warscan.ps1 doctor"
}

function Invoke-Diff {
  if (-not $InputPath -or -not $Actual) { Fail "uso: warscan.ps1 diff <base\findings.json> -Actual <actual\findings.json> [-Out DIR]" }
  $a = Get-Item (Resolve-Path $InputPath); $b = Get-Item (Resolve-Path $Actual)
  $o = (New-Item -Force -ItemType Directory $Out).FullName
  docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true `
    -v "$($a.FullName):/in/base.json:ro" -v "$($b.FullName):/in/actual.json:ro" -v "$($o):/out" `
    $Core diff-files /in/base.json /in/actual.json
  exit $LASTEXITCODE
}

switch ($Command) {
  "scan" { Invoke-Scan }
  "diff" { Invoke-Diff }
  "load" { Invoke-Load }
  "doctor" { Invoke-Doctor }
  "ui" { Invoke-Ui }
  "db-info" { docker run --rm --network none "$($env:REGISTRY)/warscan-db:$($env:DB_TAG)"; exit $LASTEXITCODE }
  "clean" {
    $a = Read-Host "Esto borra los volúmenes work y db de warscan (material confidencial). ¿Continuar? [s/N]"
    $env:INPUT_DIR = "C:\nonexistent"; $env:OUT_DIR = "C:\nonexistent"
    if ($a -match '^(s|si|sí)$') { docker compose --profile gate --profile ui down -v --remove-orphans } else { "cancelado" }
  }
  default { Get-Content $PSCommandPath -TotalCount 11 | Select-Object -Skip 1; exit 2 }
}
