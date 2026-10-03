# Dev setup: Docker and the test harness

New-developer path from zero to a running Docker test harness in about 30
minutes. Everything outside Docker (`just`, `uv`, Rust, Node/pnpm,
pre-commit) is covered by [docs/runbooks/dev-environment.md](runbooks/dev-environment.md);
if the toolchain is not set up yet, budget an extra ~15 minutes there first —
this page only adds the Docker layer.

What you end up with:

- two minimal test images: `sa-test-ubuntu` (Ubuntu 24.04, glibc) and
  `sa-test-alpine` (Alpine, musl) from `infra/images/`;
- `infra/dev/run-hardened.sh` — starts a container with the hardened flag set
  the sandbox stories (SA-3/SA-4) build on;
- `just test-docker` — pytest smoke tests that start, exercise, and remove
  labelled containers (fixture: `tests/harness/docker_fixture.py`).

## Linux

### 1. Install Docker Engine (~10 min)

From the official apt repository (full instructions:
[docs.docker.com/engine/install/ubuntu](https://docs.docker.com/engine/install/ubuntu/)):

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] \
  https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
  | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
```

### 2. Run Docker as yourself (~2 min)

```bash
sudo usermod -aG docker "$USER"
# log out and back in (or `newgrp docker` in the current shell), then:
docker run --rm hello-world
```

### 3. Check the kernel (~1 min)

```bash
uname -r   # must be 5.9 or newer
```

5.9 is the floor because the sandbox's syscall layer (SA-4) needs the complete
seccomp user-notify API: the notifier itself landed in kernel 5.0, but the
remaining pieces (`SECCOMP_IOCTL_NOTIF_ADDFD` and friends) only in 5.9. Any
currently supported distro kernel qualifies (Ubuntu 24.04 ships 6.8), so only
worry about this on long-lived servers or custom kernels.

## Windows: Docker Desktop with WSL2

Containers run in a Linux VM inside WSL2, so the same hardened flags and
seccomp behavior apply (README §10). Develop inside an Ubuntu WSL distro —
the recipes in the justfile run through `sh`, and the Docker harness
scripts are bash.

### 1. WSL2 + Ubuntu distro (~10 min)

Admin PowerShell:

```powershell
wsl --install -d Ubuntu
# reboot when prompted, then pick a username/password in the Ubuntu window
wsl -l -v   # Ubuntu listed with VERSION 2 (`wsl --set-version Ubuntu 2` if not)
```

### 2. Docker Desktop (~10 min)

Install from [docker.com/products/docker-desktop](https://www.docker.com/products/docker-desktop/) —
the WSL2 backend is the default engine. Then enable it for the distro:
**Settings → Resources → WSL Integration → Ubuntu**. Verify inside the distro:

```bash
wsl -d Ubuntu
docker run --rm hello-world
```

### 3. Clone inside the distro (~1 min)

Keep the repo on the Linux filesystem (e.g. `~/repos/projectone`), **not**
under `/mnt/c/...`: file I/O across the Windows/WSL boundary is an order of
magnitude slower, and Docker bind mounts from `/mnt/c` crawl.

## Wire up the harness (all platforms, ~5 min)

From the repo root:

```bash
uv sync                            # installs the docker SDK (dev dependency)
bash infra/dev/build-images.sh     # Windows PowerShell: .\infra\dev\build-images.ps1
bash infra/dev/run-hardened.sh     # hardened shell; run `id` → uid=10001(sa); exit
just test-docker                   # rebuilds images if needed, runs the smoke tests
```

`just test-docker` starts containers from both test images with the hardened
flags and asserts: processes run as the fixed agent uid 10001, the root
filesystem is read-only with a writable `/tmp`, and every container labelled
`sa.test=1` is removed again. On a machine without `just`, run the recipe body
by hand:

```bash
bash infra/dev/build-images.sh
uv run pytest tests/harness -m docker
```

## Container cleanup contract

`tests/harness/docker_fixture.py` labels every container it starts — and
`run-hardened.sh` labels yours — with `sa.test=1`. A pytest session removes
all labelled containers when it starts (orphans left by aborted runs) and
again when it ends. Consequence: anything carrying that label, including an
interactive container you opened with `run-hardened.sh`, is fair game the
next time the suite runs. Don't keep state in labelled containers.

## Troubleshooting

- **`permission denied ... /var/run/docker.sock`** — the `docker` group
  membership hasn't reached your session yet; log out/in or `newgrp docker`
  and retry.
- **`Cannot connect to the Docker daemon`** (Docker Desktop) — Desktop is not
  running, or WSL integration for your distro is off (Settings → Resources →
  WSL Integration).
- **`error: image 'sa-test-ubuntu' not found`** — run
  `bash infra/dev/build-images.sh` (or let `just test-docker` do it).
- **Kernel older than 5.9** — `just test-docker` still passes, but SA-4's
  seccomp-notify work needs a newer kernel (distro update or mainline).
- **Git Bash on Windows: `invalid mount path` from `--tmpfs /tmp`** — MSYS
  rewrites POSIX-looking arguments into Windows paths; `run-hardened.sh`
  disables this for its own `docker run`. If you call `docker run` with
  POSIX paths directly from Git Bash, prefix it with `MSYS_NO_PATHCONV=1`.
- **Git Bash on Windows fails to attach a TTY to `run-hardened.sh`** — the
  classic winpty/mintty limitation; run it from the WSL distro instead, or
  drive containers through the pytest fixture (the docker SDK is unaffected).
