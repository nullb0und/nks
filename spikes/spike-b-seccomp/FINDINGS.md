# Spike B findings (completed)

The canonical findings are in
[docs/design/spike-b-seccomp.md](../../docs/design/spike-b-seccomp.md).

The experiment is complete: 24/24 scenarios passed on Windows Docker
Desktop/WSL2 and 24/24 on a Kali Linux VirtualBox VM running its own Docker
Engine, using the same static binary. The code in this directory is archived
for reproduction and is no longer maintained.

- [WSL2 measurements](MEASURED.md).
- [Linux Engine measurements](MEASURED-LINUX.md).
- [Run instructions and implementation](README.md).

The design note records the required sentinel capabilities, ADDFD behavior,
failure handling, host channel results, latency, and the remaining production
limits of pointer-based CONTINUE and the restricted fixture broker.
