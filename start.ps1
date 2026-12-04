$ErrorActionPreference = 'Stop'

$dockerCommand = Get-Command docker -ErrorAction SilentlyContinue
if ($dockerCommand) {
    $docker = $dockerCommand.Source
} else {
    # Docker Desktop may not yet be in PATH in a shell opened before installation.
    $dockerCandidates = @(
        (Join-Path $env:LOCALAPPDATA 'Programs\DockerDesktop\resources\bin\docker.exe'),
        (Join-Path $env:ProgramFiles 'Docker\Docker\resources\bin\docker.exe')
    )
    $docker = $dockerCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $docker) {
        throw 'Docker CLI was not found. Close PowerShell, reopen it, and try again. If it still fails, send me the result of: Test-Path "$env:LOCALAPPDATA\Programs\DockerDesktop\resources\bin\docker.exe"'
    }
}
$previousErrorActionPreference = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    & $docker info *> $null
    $dockerInfoExitCode = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $previousErrorActionPreference
}
if ($dockerInfoExitCode -ne 0) {
    throw 'Docker Desktop is not running. Start Docker Desktop, wait until it is ready, then retry.'
}

if (-not (Test-Path -LiteralPath '.env')) {
    $secretBytes = [byte[]]::new(32)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($secretBytes) } finally { $rng.Dispose() }
    $password = [BitConverter]::ToString($secretBytes).Replace('-', '')
    $content = Get-Content -LiteralPath '.env.example' -Raw
    $content = $content -replace 'change-this-to-a-long-random-password', $password
    Set-Content -LiteralPath '.env' -Value $content -Encoding ascii
    Write-Host 'Created .env with a random local password. Keep it private.'
}

$envContent = Get-Content -LiteralPath '.env' -Raw
if ($envContent -notmatch '(?m)^INGEST_API_KEY=.+$') {
    $ingestTokenBytes = [byte[]]::new(32)
    $ingestRng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $ingestRng.GetBytes($ingestTokenBytes) } finally { $ingestRng.Dispose() }
    $ingestToken = [Convert]::ToBase64String($ingestTokenBytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    $envContent = $envContent.TrimEnd() + "`r`nINGEST_API_KEY=$ingestToken`r`n"
    Set-Content -LiteralPath '.env' -Value $envContent -Encoding ascii
    Write-Host 'Added a private API key for compatible telemetry adapters.'
}

& $docker compose up --build -d elasticsearch setup kibana detector web
if ($LASTEXITCODE -ne 0) { throw 'Docker Compose could not start the services. See the README troubleshooting section.' }
Write-Host 'Services are starting. GUI and live telemetry simulator: http://localhost:8080 | Kibana: http://localhost:5601 (login: elastic; password is in .env).'
