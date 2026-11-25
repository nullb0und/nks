# Run from Windows PowerShell at the repository root. Uses existing local images.
param(
    [Parameter(Mandatory = $true)][string]$AgentBinary,
    [Parameter(Mandatory = $true)][ValidatePattern('^sha256:[0-9a-f]{64}$')][string]$ImageId,
    [ValidateRange(1024, 65535)][int]$PreflightPort = 18765,
    [string]$LanHost,
    [string]$EvidenceDir = ".tools/desktop-egress-evidence"
)
$ErrorActionPreference = "Stop"
$AgentBinary = (Resolve-Path -LiteralPath $AgentBinary).Path
New-Item -ItemType Directory -Force -Path $EvidenceDir | Out-Null
$EvidenceDir = (Resolve-Path -LiteralPath $EvidenceDir).Path
$env:SA_AGENT_BINARY = $AgentBinary
$env:SA_NETWORK_TEST_DESKTOP = "1"
$env:SA_NETWORK_TEST_ONLINE = "1"
$env:SA_EGRESS_PREFLIGHT_PORT = "$PreflightPort"
$env:SA_EGRESS_TEST_IMAGE = "sa-egress:1.0.0"
$env:SA_EGRESS_TEST_IMAGE_ID = $ImageId
$env:SA_NETWORK_TEST_LAN_HOST = $LanHost

& {
    Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber
    wsl --version
    wsl --list --verbose
    $desktop = Join-Path $env:ProgramFiles "Docker\Docker\Docker Desktop.exe"
    if (Test-Path -LiteralPath $desktop) {
        "Desktop version: " + (Get-Item -LiteralPath $desktop).VersionInfo.ProductVersion
    } else {
        "Record Docker Desktop version from Settings/About."
    }
    docker version
    docker context show
} | Out-String | Tee-Object -FilePath (Join-Path $EvidenceDir "versions.txt")
$engine = docker info --format '{{.OSType}}'
if ($LASTEXITCODE -ne 0 -or $engine -ne "linux") {
    throw "Switch Docker Desktop to Linux containers on the WSL2 backend."
}

$cases = @(
    "test_sa31_managed_acceptance_matrix",
    "test_sa30_managed_cached_admission_latency",
    "test_sa30_managed_runtime_tools[ubuntu-python]",
    "test_sa30_managed_runtime_tools[node]",
    "test_managed_proxy_docker_path[online]",
    "test_package_managers_through_managed_proxy[pip-ubuntu-python-hosts0]",
    "test_package_managers_through_managed_proxy[npm-node-hosts1]",
    "test_package_managers_through_managed_proxy[apt-ubuntu-python-hosts2]",
    "test_package_managers_through_managed_proxy[apt-build-tools-hosts3]",
    "test_package_managers_through_managed_proxy[apt-node-hosts4]"
)
$failures = @()
foreach ($case in $cases) {
    $run = "sa-desktop-" + ([guid]::NewGuid().ToString("N").Substring(0, 10))
    $env:SA_NETWORK_TEST_RUN_ID = $run
    $base = Join-Path $env:TEMP $run
    $log = Join-Path $EvidenceDir "$run.txt"
    "Running $case (scope $run, directory $base)" | Tee-Object -FilePath $log
    uv run --no-sync pytest -q -s -rs -m docker --basetemp $base "tests/e2e/test_session_network_lifecycle.py::$case" |
        Tee-Object -FilePath $log -Append
    if ($LASTEXITCODE -ne 0) { $failures += $case }
    $containers = @(docker ps -aq --filter "label=sa.test=$run" --filter "label=sa.managed=1")
    if ($LASTEXITCODE -ne 0) { throw "Unable to list containers for $run" }
    $networks = @(docker network ls -q --filter "label=sa.test=$run" --filter "label=sa.managed=1")
    if ($LASTEXITCODE -ne 0) { throw "Unable to list networks for $run" }
    $volumes = @(docker volume ls -q --filter "label=sa.test=$run" --filter "label=sa.managed=1")
    if ($LASTEXITCODE -ne 0) { throw "Unable to list volumes for $run" }
    $credentials = @(
        if (Test-Path -LiteralPath $base) {
            Get-ChildItem -LiteralPath $base -Recurse -Force | Where-Object {
                $_.Name -in @("t", "e", "token", "config.json", "c") -or
                ($_.PSIsContainer -and $_.Parent.Name -eq "eg")
            }
        }
    )
    if ($containers.Count -or $networks.Count -or $volumes.Count -or $credentials.Count) {
        "Scoped leftovers for $run: $containers $networks $volumes $credentials" |
            Tee-Object -FilePath $log -Append
        throw "Stop and inspect scoped leftovers before starting another run."
    }
    "No scoped Docker or credential leftovers ($run)" | Tee-Object -FilePath $log -Append
}
docker network ls --filter name=sa-egress-out
if ($failures.Count) { throw ("Failed cases: " + ($failures -join ", ")) }
