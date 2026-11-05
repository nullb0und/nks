"""Alembic reads its URL only from the gateway's environment/secret configuration."""

from alembic import context
from gateway.auth import models as auth_models  # noqa: F401
from gateway.config import Settings
from gateway.db import Base
from sqlalchemy import create_engine, pool


def run() -> None:
    settings = Settings()
    if context.is_offline_mode():
        context.configure(
            url=settings.sqlalchemy_url,
            target_metadata=Base.metadata,
            literal_binds=True,
            dialect_opts={"paramstyle": "named"},
        )
        with context.begin_transaction():
            context.run_migrations()
    else:
        engine = create_engine(
            settings.sqlalchemy_url,
            poolclass=pool.NullPool,
            hide_parameters=True,
            connect_args={
                "connect_timeout": max(1, int(settings.database_timeout_seconds)),
                "options": "-c lock_timeout=10000 -c statement_timeout=30000",
            },
        )
        with engine.connect() as connection:
            # A deployment overlap cannot run two migration sequences concurrently.
            connection.exec_driver_sql("SELECT pg_advisory_lock(170017)")
            connection.commit()
            try:
                context.configure(connection=connection, target_metadata=Base.metadata)
                with context.begin_transaction():
                    context.run_migrations()
            finally:
                connection.exec_driver_sql("SELECT pg_advisory_unlock(170017)")
                connection.commit()
        engine.dispose()


run()
