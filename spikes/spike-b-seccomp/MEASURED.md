# Spike B measured run

UTC: 2026-10-14T19:38:25.377365+00:00

Docker: 29.8.2; OS: Docker Desktop; kernel: 6.6.114.1-microsoft-standard-WSL2.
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
| sa-test-ubuntu | baseline | 500 | 0.26 | 0.24 | 0.31 | 0.36 |
| sa-test-ubuntu | split | 500 | 52.04 | 51.86 | 64.70 | 80.03 |
| sa-test-ubuntu | remote | 500 | 1172.85 | 1145.60 | 1510.80 | 1882.82 |
| sa-test-ubuntu | full-drop | 500 | 53.91 | 53.66 | 66.69 | 73.18 |
| sa-test-ubuntu | addfd-separate | 500 | 49.43 | 49.73 | 64.11 | 76.81 |
| sa-test-alpine | baseline | 500 | 0.33 | 0.29 | 0.40 | 0.65 |
| sa-test-alpine | split | 500 | 53.69 | 50.56 | 71.50 | 126.07 |
| sa-test-alpine | remote | 500 | 1133.30 | 1113.27 | 1402.69 | 1553.13 |
| sa-test-alpine | full-drop | 500 | 53.71 | 52.11 | 66.84 | 85.36 |
| sa-test-alpine | addfd-separate | 500 | 55.30 | 53.35 | 67.13 | 82.49 |

Raw observations, supervisor events, and inspected hardening flags are in `results/results.json` (generated, ignored by Git).
This report covers only Docker Desktop / WSL2. The separate Linux Engine run is saved in [MEASURED-LINUX.md](MEASURED-LINUX.md).

Successful suite checks per image/profile:

| Image | Profile | Checks passed | Failed |
| --- | --- | --- | --- |
| sa-test-ubuntu | split | 33 | 0 |
| sa-test-ubuntu | full-drop | 33 | 0 |
| sa-test-ubuntu | addfd-separate | 33 | 0 |
| sa-test-alpine | split | 33 | 0 |
| sa-test-alpine | full-drop | 33 | 0 |
| sa-test-alpine | addfd-separate | 33 | 0 |

Test image IDs read after the matrix (tags were unchanged during the run):

- `sa-test-ubuntu:latest`: `sha256:a063e86e33d95e60ee2762edb81bd0fb019fb2c840790cb4bbfc8a8c2d7ffa2f`
- `sa-test-alpine:latest`: `sha256:755ed8d6a556f22c30171a2edf191e7500b55755067ffb591ba164e08f95bec0`
