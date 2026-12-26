"""THREATNEX SQLAlchemy declarative base and naming conventions.

All models inherit from `Base`. Index and constraint naming follows the
documented convention (`<table>_<column>_fk` for foreign keys, `<table>_<...>_idx`
for indexes) to keep the schema predictable and inspectable.
"""

from sqlalchemy import MetaData
from sqlalchemy.orm import DeclarativeBase

naming_convention = {
    "ix": "ix_%(table_name)s_%(column_0_name)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

metadata = MetaData(naming_convention=naming_convention)


class Base(DeclarativeBase):
    metadata = metadata
