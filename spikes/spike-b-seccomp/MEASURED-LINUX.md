# Spike B — native Docker Engine on Kali Linux VM

UTC: 2026-10-14T20:12:23.513608+00:00

Docker: 28.5.2+dfsg4; OS: Kali GNU/Linux Rolling; kernel: 6.19.14+kali-amd64.
Static binary SHA-256: `4748ebb7782acd6bef6948d43ebf03b1ebc974a16f485399bc9aa51c317efdd2`.

| Image | Scenario | Result | Exit |
| --- | --- | --- | --- |
| sa-test-ubuntu | baseline | PASS | 0 |
| sa-test-ubuntu | split | PASS | 0 |
| sa-test-ubuntu | remote | PASS | 0 |
| sa-test-ubuntu | full-drop | PASS | 0 |
| sa-test-ubuntu | no-ptrace | PASS | 125 |
| sa-test-ubuntu | addfd-separate | PASS | 0 |
| sa-test-ubuntu | listener-loss | PASS | 0 |
| sa-test-ubuntu | sentinel-death | PASS | 137 |
| sa-test-ubuntu | supervisor-timeout | PASS | 124 |
| sa-test-ubuntu | supervisor-disconnect | PASS | 124 |
| sa-test-ubuntu | supervisor-malformed | PASS | 124 |
| sa-test-ubuntu | bad-token | PASS | 124 |
| sa-test-alpine | baseline | PASS | 0 |
| sa-test-alpine | split | PASS | 0 |
| sa-test-alpine | remote | PASS | 0 |
| sa-test-alpine | full-drop | PASS | 0 |
| sa-test-alpine | no-ptrace | PASS | 125 |
| sa-test-alpine | addfd-separate | PASS | 0 |
| sa-test-alpine | listener-loss | PASS | 0 |
| sa-test-alpine | sentinel-death | PASS | 137 |
| sa-test-alpine | supervisor-timeout | PASS | 124 |
| sa-test-alpine | supervisor-disconnect | PASS | 124 |
| sa-test-alpine | supervisor-malformed | PASS | 124 |
| sa-test-alpine | bad-token | PASS | 124 |

All timings are microseconds for the getppid syscall; one sample set per case.

| Image | Policy path | Samples | Mean | p50 | p95 | p99 |
| --- | --- | --- | --- | --- | --- | --- |
| sa-test-ubuntu | baseline | 500 | 0.23 | 0.24 | 0.28 | 0.43 |
| sa-test-ubuntu | split | 500 | 269.15 | 240.40 | 424.80 | 613.68 |
| sa-test-ubuntu | remote | 500 | 1097.74 | 1040.82 | 1544.17 | 2422.20 |
| sa-test-ubuntu | full-drop | 500 | 264.57 | 243.43 | 389.97 | 525.07 |
| sa-test-ubuntu | addfd-separate | 500 | 218.31 | 247.66 | 395.55 | 499.57 |
| sa-test-alpine | baseline | 500 | 0.26 | 0.26 | 0.29 | 0.42 |
| sa-test-alpine | split | 500 | 272.67 | 241.26 | 404.76 | 576.10 |
| sa-test-alpine | remote | 500 | 1108.27 | 1055.33 | 1547.61 | 1819.44 |
| sa-test-alpine | full-drop | 500 | 272.33 | 239.90 | 441.55 | 569.04 |
| sa-test-alpine | addfd-separate | 500 | 269.28 | 240.50 | 405.48 | 617.74 |

Raw observations, supervisor events, and inspected hardening flags are in `results/native-linux/results.json` (generated, ignored by Git).
This run covers a native Linux Docker Engine inside a VirtualBox VM. It does not measure bare-metal Linux performance. The separate WSL2 report is [MEASURED.md](MEASURED.md).

## Environment verification

- OS: Kali 2026.2; runner kernel equals engine kernel: `6.19.14+kali-amd64`.
- Docker endpoint: `unix:///var/run/docker.sock`; engine 28.5.2+dfsg4.
- VM: Oracle VirtualBox 7.2.16, 4 vCPUs, 8192 MiB RAM; `systemd-detect-virt` returned `oracle`.
- Runner Python: 3.13.12.
- Standard Docker seccomp and AppArmor were active. Container rootfs/read-only mount, capabilities, NNP and resource limits were inspected by the runner.
- The exact WSL2 static binary was reused, with the SHA-256 above. Nine transferred source/Dockerfile files also passed checksum verification.
- Supervisor bind: `172.17.0.1`; container destination: `host.docker.internal`. No firewall changes were made.
- All containers created by this run were removed; no `sa.spike=b` containers remained.

Test images were built from the unchanged repository Dockerfiles on Kali; their contents/IDs can differ from the earlier Windows builds:

- `sa-test-ubuntu:latest`: `sha256:d65e35f7ba3175900a9b86d6ffecfda35da140e23bc65fa00bf3a23fcd0e8a4c`
- `sa-test-alpine:latest`: `sha256:342724960dcb7605575cb671683f31b7baa1424ba899934d879a0bdc12c81000`

## Successful suite checks

| Image | Profile | Passed | Failed |
| --- | --- | --- | --- |
| sa-test-ubuntu | split | 33 | 0 |
| sa-test-ubuntu | full-drop | 33 | 0 |
| sa-test-ubuntu | addfd-separate | 33 | 0 |
| sa-test-alpine | split | 33 | 0 |
| sa-test-alpine | full-drop | 33 | 0 |
| sa-test-alpine | addfd-separate | 33 | 0 |

## Reproduce

From the repository root in this Linux environment, after placing the same binary in `artifacts/spike-b`:

```sh
python3 spikes/spike-b-seccomp/run.py --skip-build --iterations 500 --output spikes/spike-b-seccomp/results/native-linux
```

The standalone VM staging directory is recorded in the ignored `results/native-linux/remote-stage.json`; the source and raw reports remain there for inspection. No SSH credentials were copied into the VM staging directory or included in the Docker mounts.
