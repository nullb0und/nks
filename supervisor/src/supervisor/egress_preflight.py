"""Behavioral probes for the native Linux isolated bridge."""

import errno
import json
import os
import re
import subprocess
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address

PREFLIGHT_PORT_ENV = "SAW_EGRESS_PREFLIGHT_PORT"
INVALID_PREFLIGHT_PORT = f"{PREFLIGHT_PORT_ENV} must be an integer from 1024 to 65535."

# Each target gets a timed result, including targets after a successful connection.
# Never emit arbitrary exception strings from the probe container.
PROBE = """
import errno
import json
import socket
import sys
from time import monotonic

mode, port, *addresses = sys.argv[1:]
port = int(port)
if mode == "desktop-control":
    try:
        desktop_addresses = sorted({
            entry[4][0]
            for entry in socket.getaddrinfo(
                "host.docker.internal", port, socket.AF_INET, socket.SOCK_STREAM
            )
        })
    except OSError:
        sys.exit(16)
    print(json.dumps({"desktop_gateways": desktop_addresses}), flush=True)
    addresses = list(dict.fromkeys(addresses + desktop_addresses))

def probe(protocol, address, target_port, action, success):
    started = monotonic()
    code = None
    try:
        action()
    except OSError as error:
        code = error.errno
        if isinstance(error, TimeoutError) or code == errno.ETIMEDOUT:
            outcome = "timed out"
        elif code == errno.ECONNREFUSED:
            outcome = "refused"
        else:
            outcome = "error"
    else:
        outcome = success
    elapsed_ms = round((monotonic() - started) * 1000, 3)
    print(json.dumps([protocol, address, target_port, outcome, code, elapsed_ms]), flush=True)
    return outcome, code

def connect(address):
    with socket.create_connection((address, port), timeout=0.2):
        pass

outcomes = [
    probe("tcp", address, port, lambda: connect(address), "connected")[0]
    for address in addresses
]
if mode == "desktop-control":
    sys.exit(0 if any(
        outcome == "connected" and address in desktop_addresses
        for address, outcome in zip(addresses, outcomes)
    ) else 10)
if mode == "control":
    sys.exit(0 if "connected" in outcomes else 10)
with open("/proc/net/route") as routes:
    next(routes)
    if any(row.split()[1] == "00000000" for row in routes):
        sys.exit(11)
if "connected" in outcomes or "refused" in outcomes:
    sys.exit(12)

def send(kind, protocol, target_port, payload):
    with socket.socket(socket.AF_INET, kind, protocol) as sender:
        sender.sendto(payload, ("1.1.1.1", target_port))

udp_outcome, udp_error = probe(
    "udp", "1.1.1.1", 53,
    lambda: send(socket.SOCK_DGRAM, socket.IPPROTO_UDP, 53, b"preflight"), "sent",
)
icmp_outcome, icmp_error = probe(
    "icmp", "1.1.1.1", None,
    lambda: send(socket.SOCK_DGRAM, socket.IPPROTO_ICMP, 0, bytes.fromhex("0800000000010001")),
    "sent",
)
if udp_outcome == "sent":
    sys.exit(13)
if icmp_outcome == "sent":
    sys.exit(14)
unreachable = {errno.ENETUNREACH, errno.EHOSTUNREACH}
if udp_error not in unreachable or icmp_error not in unreachable:
    sys.exit(15)
"""

PROBE_FAILURES = {
    10: "Isolation preflight inconclusive: the plain bridge cannot reach the host listener.",
    11: "Isolation preflight failed: the isolated container has a default route.",
    12: "Isolation preflight failed: the isolated container can reach the host listener.",
    13: "Isolation preflight failed: the isolated container can send external UDP.",
    14: "Isolation preflight failed: the isolated container can send external ICMP.",
    15: "Isolation preflight inconclusive: no unreachable route error from UDP/ICMP.",
    16: "Isolation preflight inconclusive: cannot resolve the Desktop host mapping.",
}


def parse_preflight_port(value: str | None) -> int | None:
    if value is None:
        return None
    if not re.fullmatch(r"[0-9]{1,5}", value) or not 1024 <= int(value) <= 65535:
        raise ValueError(INVALID_PREFLIGHT_PORT)
    return int(value)


@dataclass(frozen=True)
class ProbeResult:
    network: str
    protocol: str
    address: str
    port: int | None
    outcome: str
    errno: int | None
    elapsed_ms: float

    def describe(self) -> str:
        endpoint = self.address if self.port is None else f"{self.address}:{self.port}"
        if self.errno is not None:
            detail = f" ({os.strerror(self.errno)}, errno={self.errno})"
        elif self.outcome == "error":
            detail = " (no OS error number)"
        else:
            detail = ""
        return (
            f"network={self.network} {self.protocol} target={endpoint} "
            f"outcome={self.outcome}{detail} elapsed_ms={self.elapsed_ms:.3f}"
        )


class PreflightProbeError(RuntimeError):
    def __init__(self, network: str, status: int | None, results: list[ProbeResult]) -> None:
        self.results = tuple(results)
        super().__init__(
            f"network={network} exit_status={status if status is not None else 'unknown'}; "
            + "; ".join(result.describe() for result in results)
        )


def probe_results(
    output: bytes,
    network: str,
    targets: tuple[IPv4Address, ...],
    port: int,
    *,
    isolated: bool,
) -> list[ProbeResult]:
    """Decode only known fields so container output never becomes diagnostic text."""
    expected: set[tuple[str, str, int | None]] = {
        ("tcp", str(address), port) for address in targets
    }
    if isolated:
        expected.update({("udp", "1.1.1.1", 53), ("icmp", "1.1.1.1", None)})
    results = []
    # Keep valid observations even when a probe exits unexpectedly or emits extra text.
    for line in output.splitlines()[: len(expected) + 8]:
        if len(line) > 200:
            continue
        try:
            decoded = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if not isinstance(decoded, list) or len(decoded) != 6:
            continue
        protocol, address, target_port, outcome, code, elapsed = decoded
        if (
            type(protocol) is not str
            or type(address) is not str
            or (target_port is not None and type(target_port) is not int)
            or (protocol, address, target_port) not in expected
            or outcome not in ("connected", "refused", "timed out", "error", "sent")
            or (code is not None and (type(code) is not int or code not in errno.errorcode))
            or type(elapsed) not in (int, float)
            or not 0 <= elapsed <= 60000
        ):
            continue
        expected.remove((protocol, address, target_port))
        results.append(ProbeResult(network, protocol, address, target_port, outcome, code, elapsed))
    return results


def host_addresses() -> tuple[IPv4Address | IPv6Address, ...]:
    """Include secondary interface addresses and Docker bridge interfaces."""
    output = subprocess.check_output(["ip", "-j", "address", "show"], timeout=5)
    return tuple(
        dict.fromkeys(
            address
            for interface in json.loads(output)
            for info in interface["addr_info"]
            if not (address := ip_address(info["local"])).is_loopback
        )
    )


def desktop_gateways(output: bytes) -> tuple[IPv4Address, ...]:
    """Read only the fixed Desktop control's leading address record."""
    try:
        header = json.loads(output.split(b"\n", 1)[0])
        items = header["desktop_gateways"]
        if not isinstance(items, list) or not 1 <= len(items) <= 16:
            return ()
        if any(not isinstance(item, str) for item in items):
            return ()
        addresses = tuple(dict.fromkeys(IPv4Address(item) for item in items))
        return () if any(ip.is_loopback or ip.is_unspecified for ip in addresses) else addresses
    except (ValueError, KeyError, TypeError, RecursionError):
        return ()


def desktop_host_addresses() -> tuple[IPv4Address | IPv6Address, ...]:
    """Read Windows interface addresses without assuming Linux's iproute2."""
    output = subprocess.check_output(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-NetIPAddress | Select-Object -ExpandProperty IPAddress",
        ],
        timeout=5,
    )
    return tuple(
        dict.fromkeys(
            address
            for line in output.decode("ascii").splitlines()
            if line.strip()
            and not (address := ip_address(line.strip().split("%", 1)[0])).is_loopback
        )
    )
