# SA-6: Tauri v2 and a bundled Python supervisor

Date: 2026-10-17. Branch: `core/sa-6`. Status: working spike on Windows 11
and Linux under WSL2; unsigned distribution reputation remains unverified.

## Answer and recommendation

**Yes. Tauri v2 can bundle, launch, authenticate to, and stop a Python supervisor
on Windows and Linux without a Python installation on the target machine.**
Use Tauri for the workbench, with a native PyInstaller build per target. Keep
the small Rust shell, the shell plugin's process-tree option, and an independent
Python heartbeat lease. PyInstaller's launcher is a separate process: managing
only its PID is insufficient. Keep Electron as the fallback if maintaining Rust
and system-webview compatibility becomes more expensive than shipping Chromium.

This is a packaging/lifecycle feasibility decision. It does not approve a signed
production release. Defender passed locally; SmartScreen reputation needs a
downloaded-installer test on a clean Windows machine. No Electron implementation
was benchmarked, and the comparison below labels its estimates accordingly.

## Demo and implementation

The app was generated with `create-tauri-app` 4.7.5 (`react-ts`, pnpm), then its
Tauri v2 shell was integrated into the existing React/TypeScript/Vite `ui/`.
There is no second maintained frontend. Resolved versions include Tauri 2.12.4,
CLI 2.12.3, shell plugin 2.5.0, Python 3.12.15, FastAPI 0.143.3, Uvicorn 0.54.0,
websockets 16.1.1, and PyInstaller 6.22.3. Lockfiles pin all three dependency trees.

- `spikes/sidecar/stub.py`: FastAPI WebSocket service on IPv4 loopback.
- `spikes/sidecar/build.py`: PyInstaller one-file build, optional Nuitka backend,
  native target naming and copy into Tauri's binaries directory.
- `ui/src-tauri/`: desktop shell, single-instance plugin, scoped shell permission,
  CSP and `bundle.externalBin = ["binaries/supervisor"]`.
- `ui/src/sidecar.ts`: serialized start/stop controller and WebSocket client,
  independent of React mount/unmount cycles.
- `spikes/sidecar/test_sidecar.py`, `native_test.py`, `measure.py`: real-process
  protocol tests, native WebDriver lifecycle tests, reproducible measurements.
- `.github/workflows/sidecar-spike.yml`: Windows/Ubuntu build, tests, installers
  and evidence uploads, available on matching PRs or manual dispatch.

The supervisor binds **one socket to port zero**, passes that same socket to
Uvicorn, and emits exactly one flushed stdout line after the listener starts:

```text
READY {"port": 51234, "token": "<random 256-bit URL-safe token>"}
```

The illustrative port is not fixed. Logs go to stderr. The UI uses
`Command.sidecar('binaries/supervisor', [], { processGroup: true })`, validates
the READY payload, then opens `ws://127.0.0.1:<port>/ws`. The first JSON envelope
authenticates; every subsequent heartbeat, ping and shutdown also carries the
token. Tokens are neither rendered nor placed in URLs or measurement output.
An untrusted browser Origin, bad token or malformed envelope is rejected.
This spike wire protocol is intentionally separate from the production schemas.

PyInstaller runs in console mode even on Windows: `--windowed` would remove the
stdout channel. The Tauri plugin suppresses its console window. `--noupx` avoids
an extra executable packer. Packaging is native, not cross-compilation:

```text
ui/src-tauri/binaries/supervisor-x86_64-pc-windows-msvc.exe
ui/src-tauri/binaries/supervisor-x86_64-unknown-linux-gnu
```

Tauri bundles the matching executable as a sibling named `supervisor[.exe]`.
The installed app needs its sibling binary; copying only the shell executable
is insufficient. Generated binaries are ignored, not committed to Git.

## Lifecycle and failure behavior

| Trigger | Behavior |
| --- | --- |
| Start / automatic startup | Read READY, authenticate, send heartbeat every 2 s, send an initial ping |
| Repeated Start, including queued clicks | One controller serializes operations; an already connected child is reused |
| Launch app twice | Single-instance plugin runs before webview initialization; second app exits and focuses the first |
| Stop / window close | Authenticated shutdown; wait up to 1.5 s, then shell `kill()` for the complete process tree if necessary |
| Normal application exit | Shell plugin also kills its tracked child processes |
| Renderer freezes, disconnects or crashes | Python checks a monotonic lease every 100 ms; after 10 s without a valid heartbeat, initiates shutdown |
| Abrupt native host death | Same independent heartbeat lease; it does not depend on a renderer unload hook |
| Bad startup output / timeout / connection failure | UI reports failure and kills the process tree; no token is exposed |

The 10 seconds is the inactivity threshold. Uvicorn has a one-second graceful
shutdown allowance, and OS scheduling/bootloader cleanup adds a small delay.
The UI's crash-test button pauses heartbeats while leaving the WebSocket open,
so the watchdog must work independently of socket disconnect detection.

The shell capability permits only the bundled supervisor, with no command-line
arguments; there is no arbitrary shell execution permission. CSP permits only
the required loopback WebSocket destinations. This is still a local bearer-token
demo, not protection against malware already running as the same OS user.

## Measured results

Measured on the same machine on 2026-10-17 local time: Windows 11 build 26200,
and Ubuntu 26.04 under WSL2, Linux kernel 6.18.54.1, glibc 2.43. Rust 1.99.1,
x86-64 builds. Five fresh sidecar processes per platform; the OS file cache was
warm. These are process cold starts, not reboot/disk-cache-cold measurements.

| Measurement | Windows x86-64 | Linux x86-64 (WSL2) |
| --- | ---: | ---: |
| Installer | NSIS: 17.02 MiB | Debian: 20.89 MiB |
| Frozen supervisor file | 15.37 MiB | 18.13 MiB |
| Median spawn → READY | 936.42 ms | 481.83 ms |
| Five-sample range | 909.12–992.63 ms | 471.66–531.83 ms |
| Median supervisor process-tree RSS at READY | 72.72 MiB | 54.28 MiB |
| WebSocket ping range | 0.268–0.367 ms | 0.315–0.451 ms |

RSS sums the PyInstaller launcher and its descendants. It is not private memory
and can count shared pages more than once. Native-app RSS is also captured in
the native JSON reports; it includes the system webview and test instrumentation,
so it should not be presented as a controlled Tauri-versus-Electron memory result.
Installer sizes exclude an offline WebView2 installer on Windows and Linux system
libraries; the NSIS default can bootstrap WebView2 on machines where it is missing.

Raw evidence, including individual samples and SHA-256 hashes:

- [Windows sidecar measurements](measurements/sa6-windows-sidecar.json)
- [Linux sidecar measurements](measurements/sa6-linux-sidecar.json)
- [Windows native app checks](measurements/sa6-windows-native.json)
- [Linux native app checks](measurements/sa6-linux-native.json)
- [Windows security evidence](measurements/sa6-windows-security.json)
- [Windows screenshot](measurements/sa6-windows-native.png)
- [Linux screenshot](measurements/sa6-linux-native.png)

## Validation

The frozen supervisor passed all **10 process tests on each OS**, covering auth,
ping, explicit shutdown, token enforcement, browser-origin rejection, malformed
authentication, no initial heartbeat, an idle authenticated socket, continued
heartbeats beyond ten seconds followed by expiry, and concurrent port/token
isolation. Windows source-mode tests also passed all 10 cases.

Native WebDriver checks use the release Tauri app, actual shell plugin, CSP and
scoped permissions, and actual bundled supervisor. They cover startup and pong,
repeated Start, second application launch, explicit Stop, paused-heartbeat expiry,
an actual WebView2/WebKit renderer crash, window close and abrupt application death.
All eight native scenarios passed on each OS. Full results and elapsed shutdown
times are in the linked JSON reports. The harness also checks descendant PIDs,
not just the initial PyInstaller launcher. The initial measurements were local
runs. A subsequent Windows CI failure and test-harness correction are recorded
below; hosted CI results must be confirmed separately from local results.

Frontend TypeScript/Vite build, ESLint, Prettier and Vitest pass. Windows shell
Cargo format, Clippy (`-D warnings`) and Cargo test also pass; the Rust shell has
no unit tests, so the native lifecycle suite supplies behavioral coverage.
These checks are included in the new workflow for both platforms. The original
runtime workspace remains independent; adding the Tauri shell does not require
GTK libraries to build the agent runtime. Spike Python code has its own lockfile
and does not add FastAPI/PyInstaller to the production supervisor workspace.

The local Linux test validates Linux binaries and a GTK/WebKit native window
under WSL2/Xvfb, not a separate physical Linux desktop. Build distributions on
the oldest supported distro: the locally generated Ubuntu 26.04 binary does not
establish compatibility with older glibc versions. CI targets Ubuntu 24.04.

## Defender, SmartScreen and Nuitka

Microsoft Defender was enabled with real-time protection on. A custom scan of
the PyInstaller executable returned exit code 0 and **no threats found** using
signature version 1.461.53.0. Repeated launches and native tests also succeeded.
The evidence file pins the executable hash; this is a result for that build and
signature set, not a guarantee about future antivirus engines or builds.

**SmartScreen is unverified.** A locally built unsigned executable is not a
browser-downloaded signed installer with production reputation. Neither a clean
Defender scan nor successful local execution answers that distribution question.
Before release, download the signed installer on a clean Windows VM, retain its
Mark of the Web, launch it normally and record the warning text/screenshots,
Defender protection history, certificate identity and artifact hashes. Sign both
the supervisor and app/installer before computing final update hashes. Do not
disable protections or add exclusions to obtain a pass.

No PyInstaller detection was observed, so the conditional Nuitka comparison was
not triggered. `build.py --backend nuitka` provides the alternative packaging
path. If a detection occurs, build with the locked `nuitka` dependency group,
repeat the same protocol/native tests and scans, and compare size, startup and
RSS using `measure.py`. Nuitka is not asserted to eliminate reputation warnings.

## Tauri versus Electron score

Scores are engineering judgments (1 poor, 5 strong), with equal weights. Electron
size/startup entries are architectural expectations, not measured competitor
benchmarks. Team skills are inferred from this repository's Rust/React/Python
stack; no developer survey was conducted.

| Criterion | Tauri | Electron | Reason |
| --- | ---: | ---: | --- |
| Distribution size | 5 | 2 | Tauri reuses the OS webview; this demo's complete installers are 17–21 MiB. Electron ships Chromium and Node as well as the same Python bundle. |
| Startup | 4 | 3 | Tauri adds no Node runtime; Python extraction/import is the measured ~0.5–0.9 s baseline here. End-to-end Electron timing remains unmeasured. |
| Sidecar handling | 4 | 4 | Tauri externalBin/scopes/process groups work, with a Python lease still required. Electron can spawn Python from its main process but also needs packaging and tree/heartbeat cleanup. |
| Team skills | 3 | 4 | Both reuse React/TypeScript and Python. Tauri adds Rust/native toolchains; Electron keeps most shell logic in JavaScript. Existing Rust code reduces Tauri's learning cost. |
| Signing / auto-update support | 4 | 4 | Both support signed Windows delivery. Tauri has a signed updater for Windows/Linux; Electron's built-in autoUpdater lacks Linux support, requiring package-manager or other update tooling. Neither signs Python automatically by virtue of bundling it. |
| **Total / 25** | **20** | **17** | **Choose Tauri, subject to release reputation and distro-compatibility checks.** |

The small-installer advantage is observed for Tauri. The exact difference from
Electron needs an equivalent Electron prototype before attaching a numeric size,
memory or startup advantage to this recommendation. Updating/signing support is
evaluated from official documentation; updater configuration and signing keys
are deliberately outside this unsigned spike.

## Reproduce and next gate

Complete build/run/test/measurement commands, including the Nuitka alternative,
are in [the spike README](../../spikes/sidecar/README.md). Build the Python sidecar
before `pnpm --dir ui tauri dev` or `tauri build`. `pnpm --dir ui dev` alone shows
the frontend with an instruction to open the native app.

The remaining release gates are the downloaded signed-installer SmartScreen test,
an oldest-supported-Linux-distro build/install smoke test, and a real update from
one signed release to the next. They do not change the demonstrated ability to
bundle and manage Python on both OS families.

## Windows CI follow-up (2026-10-20)

The reported hosted failure was a 40-second HTTP timeout during the first
WebDriver `POST /session`, before any lifecycle assertions. This is consistent
with the WebView2 launch regression discussed in
[runner-images #14738](https://github.com/actions/runner-images/issues/14738).
The traceback alone does not establish the lower-level WebView2 error.

The Windows harness now starts the unchanged release app itself with a temporary
WebView2 profile and an ephemeral loopback debugging endpoint. It attaches the
matching EdgeDriver to that running instance, following
[Microsoft's attach-mode documentation](https://learn.microsoft.com/en-us/microsoft-edge/webview2/how-to/webdriver#step-4b-attaching-microsoft-edge-webdriver-to-a-running-webview2-app).
Linux retains `tauri-driver`. No WebView2 downgrade, runner-image downgrade,
security exclusions, product changes or skipped lifecycle scenarios are needed.
The debugging endpoint exists only for test-owned app instances; cleanup kills
owned processes and removes the temporary profiles.

Session startup has a separate 120-second deadline; ordinary driver commands use
15 seconds. Failures write their stage and completed checks to JSON and print
driver diagnostics in the CI console. The workflow also prints runtime/driver
versions and selects the same WebView2 installation as its downloaded driver.

All eight native scenarios passed locally with Windows attach mode; see
[the follow-up evidence](measurements/sa6-windows-native-attach.json).
Driver-setup regression tests cover both capability formats, slow session
creation, operation-specific timeout errors and upstream session errors. They
run alongside the ten frozen-supervisor tests in both CI matrix entries.
A hosted rerun is still required to verify the runner-specific failure is resolved.

## Linux CI follow-up (2026-10-20)

The [hosted Ubuntu job](https://github.com/nullb0und/nks/actions/runs/39333674448/job/118337739755?pr=76)
passed all 15 process/driver tests, then passed the first four native scenarios.
Its first UI-state read after Stop lost the HTTP response: `RemoteDisconnected`,
with a connection reset reported between the Tauri proxy and WebKit driver.
The log does not establish whether WebKit closed a stale connection or its
native driver failed; it contains no failed supervisor assertion at that point.

UI-state getters and HTTP GETs now retry connection-close/reset failures at most
twice. Actions are never replayed: clicks, session creation and window commands
still fail on a lost reply. Timeouts, application/session errors, and persistent
disconnects also remain failures. Regression tests reproduce the dropped reply,
verify a read recovers, verify a click executes only once, and verify repeated
disconnects/upstream errors still fail. There are now nine driver tests in total.
The stopped-state and process-tree assertions are unchanged.
The hosted Ubuntu job in [run 39335499544](https://github.com/nullb0und/nks/actions/runs/39335499544)
subsequently passed with this correction.

## Elevated Windows runner follow-up (2026-10-20)

Windows endpoint correction: WebView2 150+ ignores environment overrides in
elevated hosts, as explained by [Microsoft](https://github.com/MicrosoftEdge/WebView2Feedback/issues/5645).
The Windows CI harness now uses a separate `native-test` feature build that
passes the loopback debugging port and temporary data directory through Tauri's
native API. Regular installers are built first, without that feature. This
addresses the endpoint-not-opening failure rather than extending its deadline.
Hosted verification of this correction remains pending.

## Primary references

- [Tauri external binaries](https://v2.tauri.app/develop/sidecar/): target suffixes,
  externalBin registration and JavaScript launch contract.
- [Tauri shell plugin](https://v2.tauri.app/plugin/shell/) and
  [shell API](https://v2.tauri.app/reference/javascript/shell/): permissions and process groups.
- [Tauri single-instance plugin](https://v2.tauri.app/plugin/single-instance/).
- [Tauri signed updater](https://v2.tauri.app/plugin/updater/).
- [PyInstaller operating modes](https://pyinstaller.org/en/stable/operating-mode.html):
  one-file extraction and bootloader behavior.
- [Electron process model](https://www.electronjs.org/docs/latest/tutorial/process-model),
  [code signing](https://www.electronjs.org/docs/latest/tutorial/code-signing), and
  [updates](https://www.electronjs.org/docs/latest/tutorial/updates).
