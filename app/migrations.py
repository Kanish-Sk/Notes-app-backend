"""Tiny SQL migration runner.

Applies backend/migrations/*.sql in filename order, once each, recording them in
`schema_migrations`. Runs at startup under a Postgres advisory lock so two
instances starting together cannot apply the same file twice.
"""
from pathlib import Path

from .logger import get_logger

logger = get_logger(__name__)

MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations"
_LOCK_KEY = 726_351_001  # arbitrary, fixed id for pg_advisory_lock


async def run_migrations(pool) -> None:
    files = sorted(MIGRATIONS_DIR.glob("*.sql"))
    if not files:
        return

    async with pool.acquire() as conn:
        await conn.execute("SELECT pg_advisory_lock($1)", _LOCK_KEY)
        try:
            await conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    name text PRIMARY KEY,
                    applied_at timestamptz NOT NULL DEFAULT now()
                )
                """
            )
            applied = {r["name"] for r in await conn.fetch("SELECT name FROM schema_migrations")}
            for f in files:
                if f.name in applied:
                    continue
                logger.info(f"🗄️ Applying migration {f.name}")
                async with conn.transaction():
                    await conn.execute(f.read_text())
                    await conn.execute("INSERT INTO schema_migrations (name) VALUES ($1)", f.name)
                logger.info(f"✅ Migration {f.name} applied")
        finally:
            await conn.execute("SELECT pg_advisory_unlock($1)", _LOCK_KEY)
