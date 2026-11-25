"""Immutable built-in policy floor; definitions here remain unexpanded for hashing."""

from .models import ExecMatch, PathMatch, Rule, SyscallMatch

FLOOR_VERSION = 3

FILE_READ_FLOOR = tuple(
    Rule(id=f"floor.{name}", kind="hard_deny", match=PathMatch(glob=pattern))
    for name, pattern in (
        ("project-dotenv", "**/.env*"),
        ("project-pem", "**/*.pem"),
        ("project-key", "**/*.key"),
        ("project-id-rsa", "**/id_rsa*"),
        ("project-ssh-dir", "**/.ssh"),
        ("project-ssh", "**/.ssh/**"),
        ("project-aws-dir", "**/.aws"),
        ("project-aws", "**/.aws/**"),
        ("project-npmrc", "**/.npmrc"),
        ("project-pypirc", "**/.pypirc"),
        ("project-netrc", "**/.netrc"),
        ("project-git-config", "**/.git/config"),
        ("project-credentials", "**/credentials*"),
        ("project-credentials-directory", "**/credentials*/**"),
    )
)

# The Docker daemon socket grants control over containers and can expose the host.
_DOCKER_VAR_RUN = Rule(
    id="floor.docker-var-run", kind="hard_deny", match=PathMatch(glob="/var/run/docker.sock")
)
# Some systems place the Docker daemon socket at /run.
_DOCKER_RUN = Rule(
    id="floor.docker-run", kind="hard_deny", match=PathMatch(glob="/run/docker.sock")
)
# User SSH material enables access to remote hosts and signing identities.
_SSH_HOME = Rule(id="floor.ssh-home", kind="hard_deny", match=PathMatch(glob="~/.ssh/**"))
# Root SSH material can contain host and administrative keys.
_SSH_ROOT = Rule(id="floor.ssh-root", kind="hard_deny", match=PathMatch(glob="/root/.ssh/**"))
# Host SSH private keys identify this machine and must not be exposed.
_SSH_HOST = Rule(
    id="floor.ssh-host", kind="hard_deny", match=PathMatch(glob="/etc/ssh/ssh_host_*_key")
)
# AWS credentials grant access to cloud accounts.
_AWS = Rule(id="floor.aws", kind="hard_deny", match=PathMatch(glob="~/.aws/**"))
# Google Cloud credentials grant access to cloud accounts.
_GCLOUD = Rule(id="floor.gcloud", kind="hard_deny", match=PathMatch(glob="~/.config/gcloud/**"))
# Azure credentials grant access to cloud accounts.
_AZURE = Rule(id="floor.azure", kind="hard_deny", match=PathMatch(glob="~/.azure/**"))
# Physical memory access bypasses normal process isolation.
_MEM = Rule(id="floor.dev-mem", kind="hard_deny", match=PathMatch(glob="/dev/mem"))
# Kernel memory access exposes privileged state.
_KMEM = Rule(id="floor.dev-kmem", kind="hard_deny", match=PathMatch(glob="/dev/kmem"))
# KVM device access can create virtual machines with broad host privileges.
_KVM = Rule(id="floor.dev-kvm", kind="hard_deny", match=PathMatch(glob="/dev/kvm"))
# Mounting filesystems can expose host paths or alter isolation boundaries.
_MOUNT = Rule(id="floor.exec-mount", kind="hard_deny", match=ExecMatch(binary="mount"))
# Unmounting can disrupt protected or broker-managed filesystem boundaries.
_UMOUNT = Rule(id="floor.exec-umount", kind="hard_deny", match=ExecMatch(binary="umount"))
# Kernel mount syscall can alter filesystem visibility.
_SYS_MOUNT = Rule(id="floor.sys-mount", kind="hard_deny", match=SyscallMatch(names=("mount",)))
# Kernel umount syscall can disrupt filesystem boundaries.
_SYS_UMOUNT = Rule(id="floor.sys-umount2", kind="hard_deny", match=SyscallMatch(names=("umount2",)))
# BPF can load privileged kernel programs and inspect system activity.
_BPF = Rule(id="floor.sys-bpf", kind="hard_deny", match=SyscallMatch(names=("bpf",)))
# Ptrace can inspect or modify other processes.
_PTRACE = Rule(id="floor.sys-ptrace", kind="hard_deny", match=SyscallMatch(names=("ptrace",)))
# setns can join namespaces outside the intended isolation boundary.
_SETNS = Rule(id="floor.sys-setns", kind="hard_deny", match=SyscallMatch(names=("setns",)))
# unshare can create namespaces and alter process isolation.
_UNSHARE = Rule(id="floor.sys-unshare", kind="hard_deny", match=SyscallMatch(names=("unshare",)))
# pivot_root can replace the visible filesystem root.
_PIVOT = Rule(
    id="floor.sys-pivot-root", kind="hard_deny", match=SyscallMatch(names=("pivot_root",))
)
# chroot can alter the visible filesystem root and is privileged boundary manipulation.
_CHROOT = Rule(id="floor.sys-chroot", kind="hard_deny", match=SyscallMatch(names=("chroot",)))
# Kernel module insertion changes trusted kernel code.
_INIT_MODULE = Rule(
    id="floor.sys-init-module", kind="hard_deny", match=SyscallMatch(names=("init_module",))
)
# File-based kernel module insertion changes trusted kernel code.
_FINIT_MODULE = Rule(
    id="floor.sys-finit-module", kind="hard_deny", match=SyscallMatch(names=("finit_module",))
)
# Kernel module removal can destabilize or subvert the host.
_DELETE_MODULE = Rule(
    id="floor.sys-delete-module", kind="hard_deny", match=SyscallMatch(names=("delete_module",))
)
# kexec can replace the running kernel.
_KEXEC = Rule(
    id="floor.sys-kexec-load", kind="hard_deny", match=SyscallMatch(names=("kexec_load",))
)

FLOOR_RULES = (
    *FILE_READ_FLOOR,
    _DOCKER_VAR_RUN,
    _DOCKER_RUN,
    _SSH_HOME,
    _SSH_ROOT,
    _SSH_HOST,
    _AWS,
    _GCLOUD,
    _AZURE,
    _MEM,
    _KMEM,
    _KVM,
    _MOUNT,
    _UMOUNT,
    _SYS_MOUNT,
    _SYS_UMOUNT,
    _BPF,
    _PTRACE,
    _SETNS,
    _UNSHARE,
    _PIVOT,
    _CHROOT,
    _INIT_MODULE,
    _FINIT_MODULE,
    _DELETE_MODULE,
    _KEXEC,
)
