"""Uvicorn entry point with body-free logs and explicit proxy trust."""

import uvicorn
from alembic import command
from alembic.config import Config

from gateway.api.app import create_app
from gateway.config import Settings
from gateway.observability import configure_logging, log


def main() -> None:
    configure_logging()
    try:
        settings = Settings()
        if settings.migrate_on_start:
            command.upgrade(Config(str(settings.alembic_config)), "head")
        app = create_app(settings)
    except Exception:
        log.error("configuration_invalid")
        raise SystemExit(1) from None
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=settings.port,
        workers=1,
        access_log=False,
        log_config=None,
        proxy_headers=True,
        forwarded_allow_ips=settings.forwarded_allow_ips,
        server_header=False,
        timeout_keep_alive=5,
    )


if __name__ == "__main__":
    main()
