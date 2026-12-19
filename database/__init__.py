"""
database  --  Sentinel AI persistence layer (SQLite).

OWNER: Person 10 (Database / Persistence Engineer).

    from database import Database, SentinelRepository

    db = Database.from_config()            # or Database(":memory:") in tests
    repo = SentinelRepository(db)
    repo.save_state(state)                 # store a whole pipeline run (atomic)
    repo.list_incidents(severity="critical")

Dependency direction (project_structure.md section 3): database -> core, config.  Nothing here imports
an agent, Flask or the orchestrator.  Standard library only (sqlite3).
"""
from .db import (
    Database, DatabaseError, DuplicateRecordError, IntegrityViolationError, RecordNotFoundError,
    get_database, reset_database,
)
from .models import DB_SCHEMA_VERSION, AlertRecord, Completeness, IncidentRecord, TriageStatus
from .repository import SentinelRepository

__all__ = [
    "Database", "SentinelRepository", "get_database", "reset_database",
    "DatabaseError", "DuplicateRecordError", "IntegrityViolationError", "RecordNotFoundError",
    "AlertRecord", "IncidentRecord", "TriageStatus", "Completeness", "DB_SCHEMA_VERSION",
]
