"""THREATNEX Alembic environment configuration.

Configures Alembic to use the application's SQLAlchemy metadata so that
`alembic revision --autogenerate` produces migrations matching the documented
schema, and `alembic upgrade head` applies them to PostgreSQL.
"""

from logging.config import fileConfig

from sqlalchemy import engine_from_config, pool

from alembic import context

# Import the application's Base metadata so autogeneration can inspect all models.
from app.models.base import Base  # noqa: F401
import app.models  # noqa: F401  ensure all model modules are imported

# Alembic Config object, provides access to values in alembic.ini.
config = context.config

# Interpret the config file for Python logging.
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# Override the sqlalchemy.url with the application database URL when available.
# A DATABASE_URL environment variable takes precedence (useful when running
# outside Docker, where the Docker service name "db" is not resolvable).
import os

try:
    from app.config import settings  # noqa: F401

    section = config.get_section(config.config_ini_section)
    if section:
        section["sqlalchemy.url"] = (
            os.environ.get("DATABASE_URL") or settings.database_url
        )
except Exception:
    # Fall back to the URL in alembic.ini / environment.
    pass

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode.

    This configures the context with just a URL and not an Engine, though an
    Engine is acceptable here as well.  By skipping the Engine creation we don't
    even need a DBAPI to be available.
    """
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode.

    In this scenario we need to create an Engine and associate a connection
    with the context.
    """
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
        future=True,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
