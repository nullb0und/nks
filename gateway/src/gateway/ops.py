"""Bounded staging health/rollback commands; API credentials come from environment."""

import argparse
import os
import re
from urllib.parse import urlsplit

from httpx2 import Client, Timeout


def check_uptime(url: str) -> None:
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("A public HTTPS staging URL is required")
    if parsed.query or parsed.fragment or parsed.path not in {"", "/"}:
        raise ValueError("Expected an HTTPS origin")
    # Free Render instances can take 50+ seconds to wake after inactivity.
    with Client(timeout=Timeout(75, connect=5), follow_redirects=False, trust_env=False) as client:
        for path, state in (("/healthz", "ok"), ("/readyz", "ready")):
            response = client.get(url.rstrip("/") + path)
            if (
                response.status_code != 200
                or not response.headers.get("Strict-Transport-Security")
                or response.json() != {"status": state}
            ):
                raise RuntimeError("Staging health or HSTS check failed")


def rollback(service_id: str, deploy_id: str, api_key: str) -> None:
    if not re.fullmatch(r"srv-[a-z0-9]+", service_id) or not re.fullmatch(
        r"dep-[a-z0-9]+", deploy_id
    ):
        raise ValueError("Invalid Render service/deployment ID")
    url = f"https://api.render.com/v1/services/{service_id}"
    with Client(
        timeout=30,
        follow_redirects=False,
        trust_env=False,
        headers={"Authorization": f"Bearer {api_key}"},
    ) as client:
        # Render's rollback endpoint alone does not stop the next auto-deploy.
        if client.patch(url, json={"autoDeployTrigger": "off"}).status_code != 200:
            raise RuntimeError("Could not pause automatic deployments")
        response = client.post(url + "/rollback", json={"deployId": deploy_id})
        if response.status_code not in {200, 201, 202}:
            raise RuntimeError("Render rollback was rejected")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    health = commands.add_parser("check-uptime")
    health.add_argument("--url", default=os.environ.get("GATEWAY_STAGING_URL"))
    revert = commands.add_parser("rollback")
    revert.add_argument("deploy_id")
    args = parser.parse_args()
    try:
        if args.command == "check-uptime":
            check_uptime(args.url or "")
        else:
            rollback(os.environ["RENDER_SERVICE_ID"], args.deploy_id, os.environ["RENDER_API_KEY"])
    except Exception:
        # HTTP exceptions can contain URLs/headers; never print their details.
        parser.exit(1, "Staging operation failed; check configuration and platform status.\n")
    print("Staging operation succeeded.")


if __name__ == "__main__":
    main()
