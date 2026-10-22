"""Run on a second machine; require a reachable control to rule out a broken route."""

import argparse
import ipaddress
import json
import socket


def reachable(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="Supervisor machine's LAN IP")
    parser.add_argument("--port", required=True, type=int, help="Session runtime port")
    parser.add_argument(
        "--control-port", required=True, type=int, help="Temporary LAN test listener"
    )
    parser.add_argument("--timeout", type=float, default=2)
    args = parser.parse_args()
    host = ipaddress.ip_address(args.host)
    if host.is_loopback or host.is_unspecified or args.timeout <= 0:
        parser.error("Use a LAN address and a positive timeout")
    if not all(0 < port <= 65535 for port in (args.port, args.control_port)):
        parser.error("Ports must be between 1 and 65535")
    if args.port == args.control_port:
        parser.error("The session and control ports must differ")
    control = reachable(str(host), args.control_port, args.timeout)
    exposed = reachable(str(host), args.port, args.timeout)
    print(json.dumps({"control_reachable": control, "session_reachable": exposed}))
    if not control:
        raise SystemExit("Inconclusive: the LAN control listener is unreachable")
    if exposed:
        raise SystemExit("Failed: the runtime port is reachable from the LAN")


if __name__ == "__main__":
    main()
