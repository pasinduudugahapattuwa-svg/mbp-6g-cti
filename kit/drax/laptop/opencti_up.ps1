# OpenCTI on Windows (Docker Desktop, WSL2 backend) for the MBP pipeline - Windows version of the kit's 06_opencti_up.sh.
#   powershell -ExecutionPolicy Bypass -File .\opencti_up.ps1 [-Dir $HOME\opencti-docker] [-ElasticMemory 2G] [-Reset]
# Safe to run again: it reuses an existing checkout and .env, and only starts the containers.
# -Reset: delete the containers, their data volumes and .env first (a clean install; images are kept).
# Secrets (admin password, token) are generated here and stay in <Dir>\.env and $HOME\mbp_opencti_env.ps1 (your user only).
param([string]$Dir = "$HOME\opencti-docker", [string]$ElasticMemory = "", [switch]$Reset)

function Say($m) { Write-Host "== $m" -ForegroundColor Cyan }
function Warn($m) { Write-Host "!! $m" -ForegroundColor Yellow }
function Rand([int]$n = 24) {
    $b = New-Object byte[] $n; [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    ([Convert]::ToBase64String($b)) -replace '[/+=]', ''
}
function Guid() { [guid]::NewGuid().ToString() }
function B64([int]$n = 32) {
    $b = New-Object byte[] $n; [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [Convert]::ToBase64String($b)
}

Say "Checks"
$ramGB = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)
Write-Host "RAM: $ramGB GB"
if ($ramGB -lt 16) { Warn "OpenCTI needs about 12-16 GB for its containers; with $ramGB GB it may be slow or fail." }
if (-not $ElasticMemory) { $ElasticMemory = if ($ramGB -ge 32) { "4G" } else { "2G" } }
foreach ($c in "docker", "git") {
    if (-not (Get-Command $c -ErrorAction SilentlyContinue)) {
        throw "$c not found. Install: winget install -e --id Docker.DockerDesktop ; winget install -e --id Git.Git  (then reopen PowerShell)"
    }
}
docker info *> $null
if ($LASTEXITCODE -ne 0) { throw "Docker is not running: start Docker Desktop, wait until it says 'Engine running', then run this again." }

Say "Elasticsearch kernel setting (vm.max_map_count) in Docker's WSL VM"
wsl -d docker-desktop -u root sysctl -w vm.max_map_count=1048575 2>$null
if ($LASTEXITCODE -ne 0) {
    Warn "could not set it directly. If Elasticsearch keeps restarting, add to $HOME\.wslconfig:"
    Warn "  [wsl2]`n  kernelCommandLine = `"sysctl.vm.max_map_count=1048575`""
    Warn "then run 'wsl --shutdown', restart Docker Desktop and run this script again."
}

Say "OpenCTI docker repository -> $Dir"
if (-not (Test-Path "$Dir\.git")) { git clone https://github.com/OpenCTI-Platform/docker.git $Dir; if ($LASTEXITCODE) { throw "git clone failed" } }
Set-Location $Dir

$envFile = Join-Path $Dir ".env"
if ($Reset) {
    Say "Reset: remove containers, data volumes and .env (images are kept)"
    docker compose down -v --remove-orphans
    Remove-Item $envFile -ErrorAction SilentlyContinue
}
if (-not (Test-Path $envFile)) {
    Say "Create .env (secrets generated here; kept only on this machine)"
    $fixed = @{
        "OPENCTI_ADMIN_EMAIL" = "admin@opencti.io"; "XTM_ONE_ADMIN_EMAIL" = "admin@opencti.io"
        "OPENCTI_ADMIN_TOKEN" = (Guid); "OPENCTI_ENCRYPTION_KEY" = (B64 32)
        "PLATFORM_REGISTRATION_TOKEN" = (Rand 32); "XTM_ONE_SECRET_KEY" = (Rand 32)
        "ELASTIC_MEMORY_SIZE" = $ElasticMemory; "OPENCTI_BASE_URL" = "http://localhost:8080"
    }
    $sample = Join-Path $Dir ".env.sample"
    if (Test-Path $sample) {
        # start from the repository's own sample, so every service gets the values it expects
        $lines = foreach ($l in Get-Content $sample) {
            if ($l -match '^\s*([A-Z0-9_]+)=(.*)$') {
                $k = $Matches[1]; $v = ($Matches[2] -replace '\s+#.*$', '').Trim()
                if ($fixed.ContainsKey($k)) { $v = $fixed[$k] }
                elseif ($v -match '(?i)change_?me') { $v = if ($k -match 'TOKEN$') { Guid } else { Rand 24 } }
                "$k=$v"
            } elseif ($l -match '^\s*#' -or $l -match '^\s*$') { $l }
        }
        foreach ($k in $fixed.Keys) { if (-not ($lines -match "^$k=")) { $lines += "$k=$($fixed[$k])" } }
    } else {
        $lines = @(
            "OPENCTI_ADMIN_EMAIL=admin@opencti.io", "OPENCTI_ADMIN_PASSWORD=$(Rand 18)", "OPENCTI_ADMIN_TOKEN=$(Guid)",
            "OPENCTI_HOST=localhost", "OPENCTI_PORT=8080", "OPENCTI_EXTERNAL_SCHEME=http", "OPENCTI_BASE_URL=http://localhost:8080",
            "OPENCTI_HEALTHCHECK_ACCESS_KEY=$(Guid)", "OPENCTI_ENCRYPTION_KEY=$(B64 32)",
            "MINIO_ROOT_USER=$(Guid)", "MINIO_ROOT_PASSWORD=$(Guid)", "RABBITMQ_DEFAULT_USER=opencti", "RABBITMQ_DEFAULT_PASS=$(Rand 18)",
            "SMTP_HOSTNAME=localhost", "OPENSEARCH_ADMIN_PASSWORD=$(Rand 18)", "ELASTIC_MEMORY_SIZE=$ElasticMemory",
            "XTM_COMPOSER_ID=$(Guid)", "COMPOSE_PROJECT_NAME=xtm"
        )
    }
    Set-Content -Path $envFile -Value $lines -Encoding ascii
}
# every variable the compose file uses but .env lacks gets a generated value (newer checkouts add variables)
$have = @{}; Get-Content $envFile | ForEach-Object { if ($_ -match '^([A-Z0-9_]+)=') { $have[$Matches[1]] = 1 } }
$used = Select-String -Path (Join-Path $Dir "docker-compose.yml") -Pattern '\$\{([A-Z0-9_]+)' -AllMatches |
        ForEach-Object { $_.Matches } | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
foreach ($v in $used) {
    if ($have.ContainsKey($v)) { continue }
    $val = switch -Regex ($v) {
        'LICENSE|^CONNECTOR_.*_TOKEN$' { ""; break }
        'LOG_LEVEL' { "info"; break }
        'LOG_FORMAT' { "json"; break }
        'BUCKET' { "xtm-one-files"; break }
        'ENCRYPTION' { B64 32; break }
        'PASSWORD|PASS$|SECRET|_KEY$' { Rand 24; break }
        'TOKEN|_ID$' { Guid; break }
        'EMAIL' { "admin@opencti.io"; break }
        'SCHEME' { "http"; break }
        'HOST' { "localhost"; break }
        'USER' { "opencti"; break }
        'MEMORY' { $ElasticMemory; break }
        'PORT' { $l = [System.Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0); $l.Start(); $p = $l.LocalEndpoint.Port; $l.Stop(); $p; break }
        default { Guid }
    }
    Add-Content -Path $envFile -Value "$v=$val" -Encoding ascii; Warn "added $v to .env (generated value)"
}

Say "Start OpenCTI (first start: 5-15 min while images download and indexes are created)"
docker compose up -d
if ($LASTEXITCODE) {
    # an optional service (e.g. XTM One) failing its health check stops 'up' early, but OpenCTI itself may still come up
    Warn "docker compose up reported a problem (see above); waiting for OpenCTI anyway"
    docker compose up -d --no-deps opencti worker 2>$null
}

$token = ((Get-Content $envFile | Where-Object { $_ -like 'OPENCTI_ADMIN_TOKEN=*' }) -split '=', 2)[1]
$url = "http://localhost:8080"
$body = '{"query":"{ about { version } }"}'
$hdr = @{ Authorization = "Bearer $token" }
$deadline = (Get-Date).AddMinutes(20); $ver = $null
while ((Get-Date) -lt $deadline) {
    try { $ver = (Invoke-RestMethod -Uri "$url/graphql" -Method Post -Headers $hdr -ContentType 'application/json' -Body $body -TimeoutSec 10).data.about.version } catch {}
    if ($ver) { break }
    Write-Host -NoNewline "."; Start-Sleep 15
}
Write-Host ""
if (-not $ver) { throw "OpenCTI did not answer within 20 min. Check: docker compose ps ; docker compose logs opencti --tail 50" }
$bad = docker compose ps --format "{{.Service}} {{.Status}}" | Select-String -Pattern 'unhealthy|Restarting|Exited'
if ($bad) { Warn "not healthy (OpenCTI works without these if they are xtm-one*/connector-*):"; $bad | ForEach-Object { Warn "  $_" } }

$envPs = "$HOME\mbp_opencti_env.ps1"
Set-Content -Path $envPs -Encoding ascii -Value @("`$env:OPENCTI_URL = '$url'", "`$env:OPENCTI_TOKEN = '$token'")
Set-Content -Path "$HOME\mbp_opencti_version.txt" -Value $ver -Encoding ascii
Write-Host "OpenCTI $ver is up at $url" -ForegroundColor Green
Write-Host "Login: admin@opencti.io ; password: OPENCTI_ADMIN_PASSWORD in $envFile"
Write-Host "For the pipeline, in each new PowerShell window run:  . $envPs"
Write-Host "Install the matching client:  pip install pycti==$ver"
