"""Bounded Postgres readiness and connection lifecycle; never log SQL inputs."""

import asyncio

from sqlalchemy import create_engine, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from gateway.config import Settings

SCHEMA_REVISION = "0001_gateway"


class Base(DeclarativeBase):
    pass


class ServiceState(Base):
    __tablename__ = "gateway_service_state"
    id: Mapped[int] = mapped_column(primary_key=True)


class Database:
    def __init__(self, settings: Settings) -> None:
        self.timeout = settings.database_timeout_seconds
        self.engine = create_engine(
            settings.sqlalchemy_url,
            echo=False,
            hide_parameters=True,
            pool_size=5,
            max_overflow=5,
            pool_timeout=self.timeout,
            connect_args={
                "connect_timeout": max(1, int(self.timeout)),
                "options": f"-c statement_timeout={int(self.timeout * 1000)}",
            },
        )

    async def ready(self) -> bool:
        try:
            async with asyncio.timeout(self.timeout):
                return await asyncio.to_thread(self._ping)
        except Exception:
            return False

    def _ping(self) -> bool:
        with self.engine.connect() as connection:
            connection.execute(text("SELECT 1"))
            result = connection.execute(text("SELECT version_num FROM alembic_version"))
            return result.scalars().all() == [SCHEMA_REVISION]

    async def close(self) -> None:
        await asyncio.to_thread(self.engine.dispose)
