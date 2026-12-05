"""SQLite database manager with WAL mode, foreign keys, and parameterized queries."""

from contextlib import contextmanager
from pathlib import Path
import sqlite3
from typing import Any, Iterator

_SCHEMA_FILE = Path(__file__).with_name("schema.sql")
_EXPECTED_CORE_TABLES = (
    "policy_versions",
    "calls",
    "audit_runs",
    "audit_findings",
    "idempotency_records",
    "invariant_verifications",
    "audit_jobs",
)


class DatabaseManager:
    """Manages SQLite connections, PRAGMA enforcement, schema init, and transactions."""

    def __init__(self, database_path: Path | str, busy_timeout_ms: int = 5000) -> None:
        self._database_path = Path(database_path) if str(database_path) != ":memory:" else database_path
        self._busy_timeout_ms = int(busy_timeout_ms)

    @property
    def database_path(self) -> str:
        """Return string representation of the configured database path."""
        return str(self._database_path)

    def _apply_connection_pragmas(self, conn: sqlite3.Connection) -> None:
        conn.execute(f"PRAGMA busy_timeout = {self._busy_timeout_ms};")
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA synchronous = NORMAL;")

    def _connect(self) -> sqlite3.Connection:
        if isinstance(self._database_path, Path):
            self._database_path.parent.mkdir(parents=True, exist_ok=True)
            target = str(self._database_path)
        else:
            target = str(self._database_path)

        # isolation_level=None gives explicit control over BEGIN IMMEDIATE / COMMIT / ROLLBACK.
        conn = sqlite3.connect(
            target,
            timeout=self._busy_timeout_ms / 1000.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        self._apply_connection_pragmas(conn)
        return conn

    def initialize(self) -> None:
        """Enable WAL mode once, create tables/indexes idempotently, and enforce connection PRAGMAs."""
        schema_sql = _SCHEMA_FILE.read_text(encoding="utf-8")
        with self.connection() as conn:
            if str(self._database_path) != ":memory:":
                conn.execute("PRAGMA journal_mode = WAL;")
            conn.executescript(schema_sql)
            # Re-apply connection PRAGMAs because executescript resets connection state.
            self._apply_connection_pragmas(conn)

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        """Yield a read-configured SQLite connection and guarantee closure."""
        conn = self._connect()
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Yield a connection inside an explicit BEGIN IMMEDIATE write transaction."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            yield conn
            conn.execute("COMMIT;")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def health_check(self) -> dict[str, Any]:
        """Verify DB connectivity, PRAGMA state, and presence of core schema tables."""
        with self.connection() as conn:
            ping = conn.execute("SELECT 1 AS ok;").fetchone()
            journal_mode_row = conn.execute("PRAGMA journal_mode;").fetchone()
            foreign_keys_row = conn.execute("PRAGMA foreign_keys;").fetchone()
            busy_timeout_row = conn.execute("PRAGMA busy_timeout;").fetchone()

            placeholders = ", ".join("?" for _ in _EXPECTED_CORE_TABLES)
            rows = conn.execute(
                f"SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ({placeholders});",
                _EXPECTED_CORE_TABLES,
            ).fetchall()
            present_tables = {row["name"] for row in rows}
            missing_tables = [t for t in _EXPECTED_CORE_TABLES if t not in present_tables]

        return {
            "connected": bool(ping and ping["ok"] == 1),
            "journal_mode": str(journal_mode_row[0]) if journal_mode_row else "unknown",
            "foreign_keys_enabled": bool(foreign_keys_row and int(foreign_keys_row[0]) == 1),
            "busy_timeout_ms": int(busy_timeout_row[0]) if busy_timeout_row else 0,
            "schema_ready": len(missing_tables) == 0,
            "missing_tables": missing_tables,
        }
