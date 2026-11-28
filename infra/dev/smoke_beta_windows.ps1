param(
    [Parameter(Mandatory)][string]$Installer,
    [Parameter(Mandatory)][string]$Version
)
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:RUNNER_TEMP ('saw-beta-' + [guid]::NewGuid().ToString('N'))
$env:SAW_STATE_DIR = Join-Path $root 'state'
$install = Join-Path $root 'app'
$uninstaller = Join-Path $install 'uninstall.exe'
$process = $null
try {
    $setup = Start-Process -FilePath $Installer -ArgumentList @('/S', "/D=$install") -Wait -PassThru -WindowStyle Hidden
    if ($setup.ExitCode -ne 0) { throw "Installer exited with $($setup.ExitCode)" }
    if (!(Test-Path $uninstaller)) { throw 'The installer did not register an uninstaller' }
    foreach ($extension in @('linux', 'windows')) {
        if (-not (Test-Path (Join-Path $install "extensions/saw-claude-$extension-x86_64.mcpb"))) {
            throw "Missing $extension extension"
        }
    }
    $supervisor = Join-Path $install 'supervisor.exe'
    if ((& $supervisor --version) -ne $Version -or $LASTEXITCODE -ne 0) {
        throw 'Installed supervisor version mismatch'
    }
    & $supervisor mcp --selftest
    if ($LASTEXITCODE -ne 0) { throw 'Installed MCP self-test failed' }

    # This is the foreground desktop launch under test. It must expose a window.
    $process = Start-Process -FilePath (Join-Path $install 'saw.exe') -PassThru
    if (-not $process.WaitForInputIdle(30000)) { throw 'App did not start its UI' }
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    do {
        Start-Sleep -Milliseconds 200
        $process.Refresh()
    } while (!$process.HasExited -and $process.MainWindowHandle -eq 0 -and [DateTime]::UtcNow -lt $deadline)
    if ($process.HasExited -or $process.MainWindowHandle -eq 0) { throw 'App window did not open' }
    if (!$process.CloseMainWindow() -or !$process.WaitForExit(15000)) {
        throw 'App did not close cleanly'
    }
} finally {
    if ($null -ne $process -and !$process.HasExited) { $process.Kill(); $process.WaitForExit() }
    if (Test-Path $uninstaller) {
        $removed = Start-Process -FilePath $uninstaller -ArgumentList '/S' -Wait -PassThru -WindowStyle Hidden
        if ($removed.ExitCode -ne 0 -or (Test-Path (Join-Path $install 'saw.exe')) -or
            (Test-Path (Join-Path $install 'supervisor.exe')) -or
            (Test-Path (Join-Path $install 'beta-release.json'))) {
            throw 'Uninstall left app files behind'
        }
    }
}
