# SA-6: Tauri + Python sidecar

Runnable spike; findings and measured evidence:
[docs/spikes/spike-ui-sidecar.md](../../docs/spikes/spike-ui-sidecar.md).
The React app and Tauri v2 shell live in `ui/`; Python packaging and process
tests live here. These scripts are isolated from the production Python workspace.

Prerequisites: Node >=20, pnpm 12.8.1, uv, stable Rust, and the
[Tauri v2 native prerequisites](https://v2.tauri.app/start/prerequisites/).
Windows needs MSVC C++ build tools and WebView2. Ubuntu 24.04 needs:

```bash
sudo apt-get install build-essential pkg-config libwebkit2gtk-4.1-dev \
  libayatana-appindicator3-dev librsvg2-dev patchelf
```

From the repository root (both platforms):

```bash
uv sync --project spikes/sidecar --python 3.12 --locked
uv run --project spikes/sidecar --locked python spikes/sidecar/build.py
pnpm --dir ui install --frozen-lockfile
pnpm --dir ui tauri dev
```

Build an installer on its native OS:

```bash
# Windows
pnpm --dir ui tauri build --bundles nsis -- --locked
# Linux
pnpm --dir ui tauri build --bundles deb -- --locked
```

Outputs are under `ui/src-tauri/target/release/bundle/`. Run the release app
directly from `ui/src-tauri/target/release/` with the sibling `supervisor`
executable, or install its bundle. End users do not need Python or Node.
Do not copy only the Tauri executable: the supervisor is a separate bundled file.
PyInstaller must run on each target OS/architecture; this script does not
cross-compile or relabel foreign binaries.

The build creates `ui/src-tauri/binaries/supervisor-<native-target-triple>[.exe]`.
These generated executables, environments, build products, and installers are
ignored by Git. `uv.lock` and `ui/src-tauri/Cargo.lock` are committed source inputs.

Source process tests:

```bash
uv run --project spikes/sidecar --locked pytest -q -o addopts= spikes/sidecar/test_sidecar.py
```

Frozen process tests and measurements on PowerShell:

```powershell
$env:SIDECAR_EXECUTABLE = (Resolve-Path ui/src-tauri/binaries/supervisor-x86_64-pc-windows-msvc.exe).Path
uv run --project spikes/sidecar --locked pytest -q -o addopts= spikes/sidecar/test_sidecar.py
uv run --project spikes/sidecar --locked python spikes/sidecar/measure.py --installer 'ui/src-tauri/target/release/bundle/nsis/SAW Sidecar Spike_0.1.0_x64-setup.exe' --output measurements.json
```

On Linux:

```bash
export SIDECAR_EXECUTABLE="$PWD/ui/src-tauri/binaries/supervisor-x86_64-unknown-linux-gnu"
uv run --project spikes/sidecar --locked pytest -q -o addopts= spikes/sidecar/test_sidecar.py
uv run --project spikes/sidecar --locked python spikes/sidecar/measure.py \
  --installer 'ui/src-tauri/target/release/bundle/deb/SAW Sidecar Spike_0.1.0_amd64.deb' \
  --output measurements.json
```

On Windows, native tests launch the app with a temporary WebView2 profile and
a loopback debugging port, then attach `msedgedriver.exe` to that running app.
This avoids EdgeDriver's WebView2 launch timeout on Windows CI. Use a driver
matching the installed WebView2 version, passed as `--native-driver <absolute-path>`.
Build the Windows test executable after the regular installer:

```bash
cargo build --manifest-path ui/src-tauri/Cargo.toml --release --locked --features native-test,tauri/custom-protocol
```

The `native-test` feature passes the debugging port and isolated profile through
Tauri's native API. Elevated runners ignore the usual `WEBVIEW2_*` environment
overrides in recent runtimes. Normal installers are built without this feature.
The harness supplies `SA6_TEST_DEBUG_PORT` and `SA6_TEST_PROFILE` only to its child
app. No machine policy changes or runtime downgrades are needed. Session creation
has a separate 120-second deadline; regular driver commands use 15 seconds.

Linux native tests require `cargo install tauri-driver --version 2.1.0 --locked`, `xvfb` and
`webkit2gtk-driver` (Ubuntu 26.04 calls the latter `webkitgtk-webdriver`).

```powershell
uv run --project spikes/sidecar --locked python spikes/sidecar/native_test.py --application ui/src-tauri/target/release/saw-sidecar-spike.exe --native-driver C:/path/to/msedgedriver.exe --output native-results.json
```

```bash
dbus-run-session -- xvfb-run -a uv run --project spikes/sidecar --locked python \
  spikes/sidecar/native_test.py --application ui/src-tauri/target/release/saw-sidecar-spike \
  --output native-results.json
```

Do not have another copy of the demo open during native tests; the intentional
single-instance lock would route the test's launch to that existing window.
The harness tests the real shell plugin, scope, CSP, WebSocket, repeated starts,
second app launch, explicit stop, missing heartbeats, native close, and abrupt
host death. It writes JSON evidence, a screenshot, and driver diagnostics. A
failure records its current stage in JSON and prints driver log tails to the CI
console. Profiles and owned processes are cleaned up after both success and failure.
The nine driver-setup regression tests can run without a native app or driver:

```bash
uv run --project spikes/sidecar --locked pytest -q -o addopts= spikes/sidecar/test_native_driver.py
```

The harness retries a disconnected driver connection at most twice for UI-state
reads and HTTP GETs. It never replays button clicks, session creation, or window
commands. Persistent disconnects and WebDriver errors still fail the test; the
Stop check must observe the stopped UI state and verify the full sidecar tree exits.

If PyInstaller is flagged, build the already-wired alternative and rerun the
same frozen-process tests and native app tests after rebuilding the installer:

```bash
uv sync --project spikes/sidecar --python 3.12 --locked --group nuitka
uv run --project spikes/sidecar --locked --group nuitka python spikes/sidecar/build.py --backend nuitka
```

This replaces the generated sidecar in `binaries/`. It does not change the UI
or `externalBin` contract. Nuitka requires a native C compiler. Never disable
Defender or add exclusions to make a build pass. Keep unsigned demo installers
separate from signed distribution tests.
