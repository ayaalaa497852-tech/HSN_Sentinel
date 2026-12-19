"""
database/db.py  --  SQLite connection, initialization, transactions.

OWNER: Person 10 (Database / Persistence Engineer).

Usage
    from database import Database, SentinelRepository
    db = Database.from_config()              # path + timeout come from config.py (cfg.database_path())
    repo = SentinelRepository(db)

    db = Database(":memory:")                # tests / throw-away runs
    with db.transaction():                   # atomic block (nested blocks become SAVEPOINTs)
        ...

Behaviour
    * One shared connection guarded by an RLock (check_same_thread=False).  This is the simplest model that
      also works for ":memory:" (every new connection to ":memory:" would be a different, empty database)
      and for Flask's threaded dev server.  SQLite serializes writers anyway.
    * PRAGMA foreign_keys=ON on every connection (SQLite has it OFF by default!).
    * File databases use WAL + synchronous=NORMAL so readers do not block the writer.
    * Autocommit mode (isolation_level=None) + explicit BEGIN/COMMIT: transactions are fully predictable.
    * sqlite3 errors are translated to Sentinel exceptions (SentinelError family) so callers never need
      to import sqlite3.
    * The layout version is stored in PRAGMA user_version; MIGRATIONS lets a later version upgrade
      an existing file in place.

Dependencies: Python >= 3.10 standard library + core.shared_state + models.py.
"""
from __future__ import annotations

import re
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Union

from core.shared_state import SCHEMA_VERSION, SentinelError, utc_now_iso

from .models import DB_SCHEMA_VERSION, INDEX_STATEMENTS, SCHEMA_STATEMENTS, TABLE_NAMES

MEMORY = ":memory:"

# user_version N -> statements that upgrade the file from N-1 to N.  Empty for v1 (the first layout).
MIGRATIONS: Dict[int, Sequence[str]] = {}


# --------------------------------------------------------------------------- #
# Exceptions
# --------------------------------------------------------------------------- #
class DatabaseError(SentinelError):
    """Any persistence problem (I/O, SQL error, wrong database version ...)."""


class DuplicateRecordError(DatabaseError):
    """A row with the same primary/unique key already exists."""


class IntegrityViolationError(DatabaseError):
    """A foreign key, CHECK or NOT NULL rule was violated (e.g. an alert for an unknown detection)."""


class RecordNotFoundError(DatabaseError, LookupError):
    """update_* was asked to change a row that does not exist."""


_TABLE_RE = re.compile(r"^\s*(?:INSERT(?:\s+OR\s+\w+)?\s+INTO|UPDATE|DELETE\s+FROM)\s+(\w+)", re.IGNORECASE)


def _translate(exc: sqlite3.Error, sql: str) -> DatabaseError:
    m = _TABLE_RE.match(sql)
    where = f" (table '{m.group(1)}')" if m else ""
    text = f"{exc}{where}"
    if isinstance(exc, sqlite3.IntegrityError):
        if str(exc).startswith("UNIQUE constraint failed"):
            return DuplicateRecordError(f"duplicate record: {text}")
        return IntegrityViolationError(f"integrity violation: {text}")
    return DatabaseError(f"database error: {text}")


# --------------------------------------------------------------------------- #
# Database
# --------------------------------------------------------------------------- #
class Database:
    """Owns the SQLite connection. Everything else (repository, tests, UI) goes through it."""

    def __init__(self, path: Union[str, Path] = MEMORY, *, timeout_seconds: float = 10.0,
                 auto_initialize: bool = True) -> None:
        self.path = str(path)
        self.timeout_seconds = float(timeout_seconds)
        self._lock = threading.RLock()
        self._depth = 0
        self._conn: Optional[sqlite3.Connection] = None
        self._connect()
        if auto_initialize:
            try:
                self.initialize()
            except BaseException:
                self.close()
                raise

    # ---- construction ------------------------------------------------------ #
    @classmethod
    def from_config(cls, config: Any = None, **kwargs: Any) -> "Database":
        """Build from config.py: cfg.database_path() and cfg.database.timeout_seconds."""
        if config is None:
            from config import get_config
            config = get_config()
        kwargs.setdefault("timeout_seconds", config.database.timeout_seconds)
        return cls(config.database_path(), **kwargs)

    @property
    def is_memory(self) -> bool:
        return self.path == MEMORY

    def _connect(self) -> None:
        if not self.is_memory:
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        try:
            conn = sqlite3.connect(self.path, timeout=self.timeout_seconds, isolation_level=None,
                                   check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute(f"PRAGMA busy_timeout = {int(self.timeout_seconds * 1000)}")
            if not self.is_memory:
                conn.execute("PRAGMA journal_mode = WAL")
                conn.execute("PRAGMA synchronous = NORMAL")
        except sqlite3.Error as exc:
            raise DatabaseError(f"cannot open database {self.path!r}: {exc}") from exc
        self._conn = conn

    def _require(self) -> sqlite3.Connection:
        if self._conn is None:
            raise DatabaseError("database is closed")
        return self._conn

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __enter__(self) -> "Database":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    # ---- initialization / versioning --------------------------------------- #
    def initialize(self) -> None:
        """Create every table and index (idempotent) and record the layout version."""
        with self._lock:
            conn = self._require()
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version > DB_SCHEMA_VERSION:
                raise DatabaseError(
                    f"database layout v{version} is newer than this code (v{DB_SCHEMA_VERSION}); upgrade Sentinel AI")
            with self.transaction():
                for stmt in SCHEMA_STATEMENTS:
                    self.execute(stmt)
                if 0 < version < DB_SCHEMA_VERSION:
                    for target in range(version + 1, DB_SCHEMA_VERSION + 1):
                        for stmt in MIGRATIONS.get(target, ()):
                            self.execute(stmt)
                for stmt in INDEX_STATEMENTS:
                    self.execute(stmt)
                meta = {"db_schema_version": str(DB_SCHEMA_VERSION),
                        "shared_schema_version": SCHEMA_VERSION}
                for key, value in meta.items():
                    self.execute("INSERT INTO schema_meta(key, value) VALUES (?, ?) "
                                 "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))
                self.execute("INSERT OR IGNORE INTO schema_meta(key, value) VALUES ('created_at', ?)",
                             (utc_now_iso(),))
            conn.execute(f"PRAGMA user_version = {int(DB_SCHEMA_VERSION)}")

    def schema_version(self) -> int:
        return int(self.scalar("PRAGMA user_version") or 0)

    def drop_all(self) -> None:
        """Delete every Sentinel table (development / tests only). The caller must call initialize() again."""
        with self._lock:
            conn = self._require()
            conn.execute("PRAGMA foreign_keys = OFF")
            try:
                with self.transaction():
                    for name in reversed(TABLE_NAMES):
                        self.execute(f"DROP TABLE IF EXISTS {name}")
                conn.execute("PRAGMA user_version = 0")
            finally:
                conn.execute("PRAGMA foreign_keys = ON")

    # ---- transactions ------------------------------------------------------ #
    @contextmanager
    def transaction(self) -> Iterator["Database"]:
        """Atomic block. Commits on success, rolls back on any exception. Nested use = SAVEPOINT."""
        with self._lock:
            conn = self._require()
            savepoint: Optional[str] = None
            try:
                if self._depth == 0:
                    conn.execute("BEGIN IMMEDIATE")
                else:
                    savepoint = f"sp_{self._depth}"
                    conn.execute(f"SAVEPOINT {savepoint}")
            except sqlite3.Error as exc:
                raise DatabaseError(f"cannot start transaction: {exc}") from exc
            self._depth += 1
            try:
                yield self
            except BaseException:
                self._depth -= 1
                if savepoint:
                    conn.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
                    conn.execute(f"RELEASE SAVEPOINT {savepoint}")
                else:
                    conn.execute("ROLLBACK")
                raise
            else:
                self._depth -= 1
                try:
                    conn.execute(f"RELEASE SAVEPOINT {savepoint}" if savepoint else "COMMIT")
                except sqlite3.Error as exc:
                    if not savepoint:
                        conn.execute("ROLLBACK")
                    raise DatabaseError(f"commit failed: {exc}") from exc

    # ---- statements --------------------------------------------------------- #
    def execute(self, sql: str, params: Union[Sequence[Any], Dict[str, Any]] = ()) -> int:
        """Run one write statement; returns the number of affected rows."""
        with self._lock:
            try:
                return self._require().execute(sql, params).rowcount
            except sqlite3.Error as exc:
                raise _translate(exc, sql) from exc

    def executemany(self, sql: str, rows: Iterable[Union[Sequence[Any], Dict[str, Any]]]) -> int:
        with self._lock:
            try:
                return self._require().executemany(sql, rows).rowcount
            except sqlite3.Error as exc:
                raise _translate(exc, sql) from exc

    def query_all(self, sql: str, params: Union[Sequence[Any], Dict[str, Any]] = ()) -> List[sqlite3.Row]:
        with self._lock:
            try:
                return self._require().execute(sql, params).fetchall()
            except sqlite3.Error as exc:
                raise _translate(exc, sql) from exc

    def query_one(self, sql: str, params: Union[Sequence[Any], Dict[str, Any]] = ()) -> Optional[sqlite3.Row]:
        with self._lock:
            try:
                return self._require().execute(sql, params).fetchone()
            except sqlite3.Error as exc:
                raise _translate(exc, sql) from exc

    def scalar(self, sql: str, params: Union[Sequence[Any], Dict[str, Any]] = ()) -> Any:
        row = self.query_one(sql, params)
        return None if row is None else row[0]

    # ---- health ------------------------------------------------------------- #
    def table_counts(self) -> Dict[str, int]:
        return {name: int(self.scalar(f"SELECT COUNT(*) FROM {name}")) for name in TABLE_NAMES}

    def integrity_problems(self) -> List[str]:
        """Empty list == healthy (file integrity + every foreign key)."""
        problems = [r[0] for r in self.query_all("PRAGMA integrity_check") if r[0] != "ok"]
        for r in self.query_all("PRAGMA foreign_key_check"):
            problems.append(f"foreign key violation in {r['table']} rowid={r['rowid']} -> {r['parent']}")
        return problems


# --------------------------------------------------------------------------- #
# Process-wide default instance (what app/ and the orchestrator should call)
# --------------------------------------------------------------------------- #
_DEFAULT: Optional[Database] = None


def get_database(reload: bool = False) -> Database:
    """Cached Database built from config.py (analogous to config.get_config)."""
    global _DEFAULT
    if _DEFAULT is None or reload:
        if _DEFAULT is not None:
            _DEFAULT.close()
        _DEFAULT = Database.from_config()
    return _DEFAULT


def reset_database() -> None:
    """Close and forget the cached Database (used by tests)."""
    global _DEFAULT
    if _DEFAULT is not None:
        _DEFAULT.close()
    _DEFAULT = None
