# Build the test images (sa-test-ubuntu, sa-test-alpine) used by the Docker
# harness; PowerShell counterpart of build-images.sh. Extra args are forwarded
# to `docker build` (e.g. .\infra\dev\build-images.ps1 --pull).

$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path (Join-Path $PSScriptRoot "..") "..")).Path

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Error "docker CLI not found; see docs/dev-setup.md"
}
docker version --format '{{.Server.Version}}' *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Error "Docker daemon not reachable; is Docker Desktop running?"
}

foreach ($image in @("sa-test-ubuntu", "sa-test-alpine")) {
    Write-Host "==> Building ${image}:latest"
    docker build @args --tag "${image}:latest" (Join-Path $repoRoot "infra\images\$image")
    if ($LASTEXITCODE -ne 0) {
        Write-Error "docker build failed for $image"
    }
}

Write-Host "==> Done:"
docker images --format "{{.Repository}}:{{.Tag}} ({{.Size}})" "sa-test-*"
