"""Permission-checked guest resources and isolated SQLite execution."""

import asyncio
import base64
import contextvars
import json
import math
import re
import sqlite3
import threading
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, override
lazy from collections.abc import AsyncIterator, Callable, Generator
lazy from concurrent.futures import ThreadPoolExecutor
lazy from string.templatelib import Template

from datasette.database import Database as Source
from datasette.resources import DatabaseResource, TableResource
lazy from datasette.app import Datasette

from parru.embedded import HostCallbackError
lazy from parru import HostSecretVault

type Data = dict[str, Any]
type Parameters = dict[str, Any] | list[Any]

PERMISSION = "datasette-agent-parru"
SEND = "parru-send-tables"
CAP = 512 * 1024
CELL_CAP = 256 * 1024
SQL_CAP = 32 * 1024
PARAM_CAP = 256
COLUMN_CAP = 256
ROW_CAP = 1000
COPY_ROW_CAP = 100_000
COPY_TABLE_CAP = 32
COPY_BYTE_CAP = 16 * 1024 * 1024
CALLBACK_TIMEOUT_SECONDS = 10.0

FUNCTIONS = frozenset(
    {
        "abs",
        "avg",
        "cast",
        "char",
        "coalesce",
        "count",
        "date",
        "datetime",
        "glob",
        "group_concat",
        "hex",
        "ifnull",
        "iif",
        "instr",
        "json",
        "json_array",
        "json_array_length",
        "json_extract",
        "json_object",
        "json_type",
        "json_valid",
        "julianday",
        "length",
        "like",
        "lower",
        "ltrim",
        "max",
        "min",
        "nullif",
        "printf",
        "quote",
        "replace",
        "round",
        "rtrim",
        "sign",
        "strftime",
        "substr",
        "substring",
        "sum",
        "time",
        "total",
        "trim",
        "typeof",
        "unicode",
        "unixepoch",
        "upper",
        "zeroblob",
    }
)


class Denied(Exception):
    """An error containing only information suitable for the user."""

    def __init__(self, message: str, code: str = "denied") -> None:
        super().__init__(message)
        self.code = code


def require(condition: object, message: str = "Invalid arguments.") -> None:
    if not condition:
        raise Denied(message)


def number(value: object, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise Denied("Integer outside the allowed range.")
    result = int(value)
    if not low <= result <= high:
        raise Denied("Integer outside the allowed range.")
    return result


def name(value: object) -> str:
    if not isinstance(value, str) or not value.isprintable() or not 1 <= len(value) <= 255:
        raise Denied("Expected a nonempty printable name.")
    return value


def clean(value: Any, vault: HostSecretVault | None) -> Any:
    """Produce redacted values representable by both JSON and TWIT."""
    if isinstance(value, str):
        return vault.redact_text(value) if vault is not None else value
    if isinstance(value, bytes):
        data = vault.redact_bytes(value) if vault is not None else value
        return {"type": "bytes", "base64": base64.b64encode(data).decode("ascii")}
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise Denied("Non-finite SQLite value.", "conversion")
        return float(value)
    if isinstance(value, (list, tuple)):
        return [clean(item, vault) for item in value]
    if isinstance(value, dict):
        return {
            clean(key, vault) if isinstance(key, str) else key: clean(item, vault)
            for key, item in value.items()
        }
    return value


def _size(value: object) -> int:
    return len(
        json.dumps(
            value,
            ensure_ascii=True,
            allow_nan=False,
            separators=(",", ":"),
        ).encode()
    )


def _error(code: str, message: str) -> Data:
    return {"ok": False, "code": code, "error": message}


def _too_large() -> Data:
    return _error("too-large", "Single cell exceeds 256 KiB limit.")


async def allowed(
    ds: Datasette,
    actor: Data,
    action: str,
    resource: DatabaseResource | TableResource | None = None,
) -> bool:
    """Use an independent permission context for each authoritative decision."""
    check = (
        ds.allowed(actor=actor, action=action)
        if resource is None
        else ds.allowed(actor=actor, action=action, resource=resource)
    )
    return await asyncio.create_task(check, context=contextvars.Context()) is True


async def authorize(ds: Datasette, actor: Data, owner: str, conversation: str) -> str:
    require(await allowed(ds, actor, PERMISSION), "Permission denied.")
    internal = ds.get_internal_database()
    require(
        await internal.table_exists("agent_conversations"),
        "Conversation authorization unavailable.",
    )
    row = (
        await internal.execute(
            "SELECT actor_id,created_at FROM agent_conversations WHERE id=?",
            [conversation],
        )
    ).first()
    if row is None or row["actor_id"] != owner:
        raise Denied("Conversation owner mismatch.")
    return str(row["created_at"])


def _public(ds: Datasette, database: str) -> Source:
    internal = ds.get_internal_database()
    db = ds.databases.get(name(database))
    if not isinstance(db, Source) or db is internal or database == "_internal":
        raise Denied("Internal or unknown database.")
    if (
        db.path is not None
        and db.path != ""
        and internal.path is not None
        and internal.path != ""
        and Path(db.path).samefile(internal.path)
    ):
        raise Denied("Internal database access denied.")
    return db


def _source_path(db: Source, internal: Source) -> Path:
    raw = db.path
    if raw is None or raw == "" or db.is_memory:
        raise Denied("Select an on-disk SQLite database.")
    path = Path(raw).resolve(strict=True)
    require(path.is_file(), "Select a regular SQLite database file.")
    if internal.path is not None and internal.path != "" and path.samefile(internal.path):
        raise Denied("Internal database access denied.")
    return path


async def _check(ds: Datasette, actor: Data, database: str, action: str) -> None:
    if not await allowed(ds, actor, action, DatabaseResource(database)):
        raise Denied(f"Permission denied for {action}.")


def _reserved(identifier: str) -> bool:
    return TableResource.normalize_child(identifier[:7]) == "sqlite_"


async def _visible(ds: Datasette, actor: Data, database: str, table: str) -> bool:
    if _reserved(table):
        return False
    return await allowed(ds, actor, "view-table", TableResource(database, table))


@dataclass(frozen=True, slots=True)
class SourceIdentity:
    path: Path
    device: int
    inode: int
    schema_version: int
    tables: tuple[str, ...]


def _ordinary(conn: sqlite3.Connection) -> tuple[str, ...]:
    tables: list[str] = sorted(
        str(row[1])
        for row in conn.execute("PRAGMA main.table_list")
        if row[0] == "main"
        and row[2] == "table"
        and isinstance(row[1], str)
        and not _reserved(row[1])
    )
    require(len(tables) <= 5000, "Too many database tables.")
    require(
        len({TableResource.normalize_child(table) for table in tables}) == len(tables),
        "Ambiguous table identifiers.",
    )
    return tuple(tables)


def _identity(conn: sqlite3.Connection, path: Path) -> SourceIdentity:
    stat = path.stat()
    version = conn.execute("PRAGMA main.schema_version").fetchone()[0]
    return SourceIdentity(path, stat.st_dev, stat.st_ino, version, _ordinary(conn))


def _configure(conn: sqlite3.Connection, *, readonly: bool) -> None:
    disable = getattr(conn, "enable_load_extension", None)
    if disable is not None:
        disable(False)
    conn.execute("PRAGMA trusted_schema=OFF")
    conn.execute("PRAGMA temp_store=MEMORY")
    conn.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
    conn.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, SQL_CAP)
    conn.setlimit(sqlite3.SQLITE_LIMIT_COLUMN, COLUMN_CAP)
    conn.setlimit(sqlite3.SQLITE_LIMIT_EXPR_DEPTH, 200)
    conn.setlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, PARAM_CAP)
    if readonly:
        conn.execute("PRAGMA query_only=ON")


@contextmanager
def _reader(
    path: Path,
    deadline: float,
    cancel_event: threading.Event,
) -> Generator[sqlite3.Connection]:
    remaining = deadline - time.monotonic()
    if cancel_event.is_set():
        raise Denied("Database operation cancelled.", "cancelled")
    if remaining <= 0:
        raise Denied("Database operation timed out.", "timeout")
    with closing(
        sqlite3.connect(
            path.as_uri() + "?mode=ro",
            uri=True,
            check_same_thread=False,
            timeout=min(remaining, 0.25),
            cached_statements=0,
        )
    ) as conn:
        _configure(conn, readonly=True)
        conn.set_progress_handler(
            lambda: int(cancel_event.is_set() or time.monotonic() >= deadline),
            500,
        )
        conn.execute("BEGIN")
        try:
            yield conn
        finally:
            conn.set_progress_handler(None, 0)


def _catalog(
    path: Path,
    deadline: float,
    cancel_event: threading.Event,
) -> SourceIdentity:
    with _reader(path, deadline, cancel_event) as conn:
        return _identity(conn, path)


async def worker[T](
    executor: ThreadPoolExecutor,
    cancel_event: threading.Event,
    operation: Callable[[], T],
) -> T:
    """Keep ownership until the SQLite worker has actually released its connection."""
    loop = asyncio.get_running_loop()
    future = loop.run_in_executor(executor, operation)
    try:
        return await asyncio.shield(future)
    except asyncio.CancelledError:
        cancel_event.set()
        while not future.done():
            try:
                await asyncio.shield(future)
            except asyncio.CancelledError:
                continue
            except Exception:
                break
        if not future.cancelled():
            future.exception()
        raise


async def source(
    ds: Datasette,
    actor: Data,
    database: str,
    tables: list[str],
    executor: ThreadPoolExecutor,
    cancel_event: threading.Event,
) -> SourceIdentity:
    require(1 <= len(tables) <= COPY_TABLE_CAP, "Select between 1 and 32 tables.")
    require(len(tables) == len(set(tables)), "Duplicate table selection.")
    require(await allowed(ds, actor, PERMISSION), "Permission denied.")
    db = _public(ds, database)
    await _check(ds, actor, database, "view-database")
    await _check(ds, actor, database, SEND)
    for table in tables:
        require(
            await _visible(ds, actor, database, name(table)),
            "Permission denied for view-table.",
        )

    internal = ds.get_internal_database()
    deadline = time.monotonic() + 5

    def inspect_source() -> SourceIdentity:
        return _catalog(_source_path(db, internal), deadline, cancel_event)

    result = await worker(executor, cancel_event, inspect_source)
    require(set(tables) <= set(result.tables), "Select ordinary tables only.")
    return result


def _quote(identifier: object) -> str:
    if not isinstance(identifier, str) or "\0" in identifier:
        raise Denied("Invalid SQLite identifier.")
    return '"' + identifier.replace('"', '""') + '"'


def _sql(template: Template) -> str:
    """Quote identifiers in host-authored SQL. Row values always use bindings."""
    parts = []
    for part in template:
        if isinstance(part, str):
            parts.append(part)
            continue
        require(part.conversion is None, "SQL conversions are unsupported.")
        match part.format_spec, part.value:
            case "", identifier:
                parts.append(_quote(identifier))
            case "names", list(names) if names:
                parts.append(",".join(_quote(item) for item in names))
            case "params", list(names) if names:
                parts.append(",".join("?" for _ in names))
            case _:
                raise Denied("Invalid SQLite template.")
    return "".join(parts)


def _affinity(declared: str, *, strict: bool) -> str:
    value = declared.upper()
    if strict and value == "ANY":
        return "ANY"
    if "INT" in value:
        # Only the exact spelling INTEGER can alias rowid. Reintroduce it
        # below only when the source primary key really is a rowid alias.
        return "INT"
    if any(part in value for part in ("CHAR", "CLOB", "TEXT")):
        return "TEXT"
    if value == "" or "BLOB" in value:
        return "BLOB"
    if any(part in value for part in ("REAL", "FLOA", "DOUB")):
        return "REAL"
    return "NUMERIC"


_DDL_TOKEN = re.compile(
    r"""--[^\n]*|/\*.*?\*/|"(?:[^"]|"")*"|'(?:[^']|'')*'|`(?:[^`]|``)*`|\[[^\]]*\]|"""
    r"""[^\s(),'"`\[\]/-]+|\S""",
    re.DOTALL,
)


def _identifier_text(token: str) -> str:
    if token.startswith("["):
        return token[1:-1]
    if token[0] in "\"'`":
        return token[1:-1].replace(token[0] * 2, token[0])
    return token


def _collation(value: str) -> str:
    collation = value.upper()
    require(collation in {"BINARY", "NOCASE", "RTRIM"}, "Unsupported SQLite collation.")
    return collation


def _column_collations(src: sqlite3.Connection, table: str, columns: list[str]) -> dict[str, str]:
    """Read top-level column clauses only. Never execute or splice source DDL."""
    row = src.execute(
        "SELECT sql FROM main.sqlite_schema WHERE type='table' AND name=?", (table,)
    ).fetchone()
    require(row is not None and isinstance(row[0], str), "Missing table definition.")
    # table_xinfo omits column collations. Ignore comments, quoted punctuation,
    # type arguments and nested key lists. Index terms come from index_xinfo.
    depth = 0
    clauses: list[list[str]] = []
    for match in _DDL_TOKEN.finditer(row[0]):
        part = match[0]
        if part.startswith(("--", "/*")):
            continue
        if part == "(":
            depth += 1
            if depth == 1:
                clauses.append([])
        elif part == ")":
            depth -= 1
            if depth == 0:
                break
        elif depth == 1:
            if part == ",":
                clauses.append([])
            else:
                clauses[-1].append(part)
    require(depth == 0 and len(clauses) >= len(columns), "Unsupported table definition.")
    collations: dict[str, str] = {}
    for index, clause in enumerate(clauses):
        require(bool(clause), "Empty column definition.")
        terms = clause[1:] if index < len(columns) else clause
        keywords = [term.upper() for term in terms]
        require(
            not {"CHECK", "REFERENCES", "FOREIGN", "CONFLICT"}.intersection(keywords),
            "Unsupported SQLite constraint.",
        )
        if index >= len(columns):
            require("PRIMARY" in keywords or "UNIQUE" in keywords, "Unsupported table constraint.")
            continue
        column = columns[index]
        require(_identifier_text(clause[0]) == column, "Column metadata mismatch.")
        if "COLLATE" in keywords:
            pos = keywords.index("COLLATE") + 1
            require(
                keywords.count("COLLATE") == 1 and pos < len(terms),
                "Ambiguous column collation.",
            )
            collations[column] = _collation(_identifier_text(terms[pos]))
    return collations


def _index_terms(src: sqlite3.Connection, index: str, columns: set[str]) -> tuple[list[str], str]:
    names: list[str] = []
    terms: list[str] = []
    for row in src.execute(_sql(t"PRAGMA main.index_xinfo({index})")):
        if not row[5]:
            continue
        column, descending, collation = row[2:5]
        require(
            row[1] >= 0 and column in columns and isinstance(collation, str),
            "Expression indexes are unsupported.",
        )
        names.append(column)
        direction = "DESC" if descending else "ASC"
        terms.append(f"{_quote(column)} COLLATE {_collation(collation)} {direction}")
    require(bool(terms), "Missing index key columns.")
    return names, ", ".join(terms)


@dataclass(slots=True)
class _CopyBudget:
    remaining_bytes: int
    remaining_rows: int = COPY_ROW_CAP

    def charge(self, row: tuple[Any, ...]) -> None:
        require(self.remaining_rows > 0, "Table copy exceeds 100,000 rows.")
        self.remaining_rows -= 1
        for value in row:
            if isinstance(value, str):
                size = len(value.encode())
            elif isinstance(value, bytes):
                size = len(value)
            else:
                size = 1 if value is None else 8
            self.remaining_bytes -= size
            require(self.remaining_bytes >= 0, "Table copy exceeds the extracted byte limit.")


def _index_definitions(
    src: sqlite3.Connection,
    table: str,
    columns: set[str],
    primary: list[str],
) -> tuple[str | None, list[str], list[str]]:
    """Return the primary key terms, UNIQUE constraints and standalone indexes."""
    key = None
    constraints: list[str] = []
    statements: list[str] = []
    for count, index in enumerate(src.execute(_sql(t"PRAGMA main.index_list({table})")), 1):
        require(count <= 256, "Too many indexes.")
        index_name = index[1]
        require(not index[4], "Partial indexes are unsupported.")
        names, terms = _index_terms(src, index_name, columns)
        if index[3] == "pk":
            require(names == primary and key is None, "Primary key metadata mismatch.")
            key = terms
        elif index[3] == "u":
            constraints.append(f"UNIQUE ({terms})")
        else:
            require(index[3] == "c" and not _reserved(index_name), "Unsupported index.")
            prefix = (
                t"CREATE UNIQUE INDEX {index_name} ON {table}"
                if index[2]
                else t"CREATE INDEX {index_name} ON {table}"
            )
            statements.append(_sql(prefix) + f" ({terms})")
    return key, constraints, statements


def _copy(
    src: sqlite3.Connection,
    dst: sqlite3.Connection,
    table: str,
    budget: _CopyBudget,
    deadline: float,
    cancel_event: threading.Event,
) -> None:
    info = src.execute(_sql(t"PRAGMA main.table_xinfo({table})")).fetchall()
    require(0 < len(info) <= COLUMN_CAP, "Unsupported table width.")
    require(all(row[6] == 0 for row in info), "Generated or hidden columns are unsupported.")
    columns = [row[1] for row in info]
    collations = _column_collations(src, table, columns)
    meta = src.execute(_sql(t"PRAGMA main.table_list({table})")).fetchone()
    require(meta is not None and meta[1] == table and meta[2] == "table")
    without_rowid, strict = bool(meta[4]), bool(meta[5])
    primary = sorted((row[5], row[1]) for row in info if row[5])
    keys = [column for _, column in primary]
    key, constraints, indexes = _index_definitions(src, table, set(columns), keys)
    # INTEGER PRIMARY KEY DESC and nullable INT primary keys both have
    # a separate PK index. Reconstructing either as an alias changes NULLs.
    alias = not without_rowid and len(primary) == 1 and key is None
    declarations = []
    for row in info:
        kind = _affinity(row[2], strict=strict)
        if row[5] and alias:
            require(row[2].upper() == "INTEGER", "Unsupported primary key.")
            kind = "INTEGER"
        declaration = f"{_quote(row[1])} {kind}"
        if row[1] in collations:
            declaration += f" COLLATE {collations[row[1]]}"
        if row[3]:
            declaration += " NOT NULL"
        if row[4] is not None:
            require(
                re.fullmatch(
                    r"(?i:NULL|TRUE|FALSE|[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?|'(?:[^']|'')*')",
                    row[4],
                ),
                "Unsupported column default expression.",
            )
            declaration += f" DEFAULT {row[4]}"
        declarations.append(declaration)
    if primary:
        require(alias or key is not None, "Missing primary key metadata.")
        declarations.append(f"PRIMARY KEY ({key or _quote(keys[0])})")
    declarations.extend(constraints)
    schema = ",".join(declarations)
    options = []
    if without_rowid:
        options.append("WITHOUT ROWID")
    if strict:
        options.append("STRICT")
    dst.execute(_sql(t"CREATE TABLE {table}") + f" ({schema}) " + ", ".join(options))
    read = _sql(t"SELECT {columns:names} FROM {table}")
    insert = _sql(t"INSERT INTO {table} ({columns:names}) VALUES ({columns:params})")
    with closing(src.cursor()) as cursor:
        cursor.execute(read)
        # A single row can approach the entire image limit. Do not stage
        # additional Python rows before SQLite enforces max_page_count.
        for row in cursor:
            if cancel_event.is_set():
                raise Denied("Table copy cancelled.", "cancelled")
            if time.monotonic() >= deadline:
                raise Denied("Table copy timed out.", "timeout")
            budget.charge(row)
            dst.execute(insert, row)
    for statement in indexes:
        dst.execute(statement)


def snapshot(
    identity: SourceIdentity,
    tables: list[str],
    limit: int,
    cancel_event: threading.Event,
) -> bytes:
    """Construct a bounded data-only SQLite image in one read transaction."""
    number(limit, 8192, COPY_BYTE_CAP)
    require(1 <= len(tables) <= COPY_TABLE_CAP, "Select between 1 and 32 tables.")
    require(len(tables) == len(set(tables)), "Duplicate table selection.")
    deadline = time.monotonic() + 30
    try:
        with (
            _reader(identity.path, deadline, cancel_event) as src,
            closing(sqlite3.connect(":memory:", cached_statements=0)) as dst,
        ):
            require(
                _identity(src, identity.path) == identity,
                "Database changed. Request approval again.",
            )
            require(set(tables) <= set(identity.tables), "Select ordinary tables only.")
            _configure(dst, readonly=False)
            dst.execute("PRAGMA foreign_keys=OFF")
            dst.set_progress_handler(
                lambda: int(cancel_event.is_set() or time.monotonic() >= deadline),
                500,
            )
            for conn in (src, dst):
                conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, limit)
            page = dst.execute("PRAGMA page_size").fetchone()[0]
            require(limit // page >= 2, "Database copy limit is too small.")
            dst.execute(f"PRAGMA max_page_count={limit // page}")
            dst.execute("BEGIN")
            budget = _CopyBudget(limit)
            for table in tables:
                _copy(src, dst, table, budget, deadline, cancel_event)
            dst.commit()
            data = dst.serialize()
            require(len(data) <= limit, "Snapshot exceeds the size limit.")
            require(not cancel_event.is_set(), "Table copy cancelled.")
            require(time.monotonic() < deadline, "Table copy timed out.")
            return data
    except sqlite3.Error as exc:
        if cancel_event.is_set():
            raise Denied("Table copy cancelled.", "cancelled") from exc
        if time.monotonic() >= deadline:
            raise Denied("Table copy timed out.", "timeout") from exc
        raise Denied("Table copy failed or exceeded its configured limits.") from exc


@dataclass(frozen=True, slots=True)
class Invocation:
    ds: Datasette
    actor: Data
    loop: asyncio.AbstractEventLoop
    owner: str
    conversation: str
    conversation_generation: str
    copies: list[Data]
    permissions: Data
    vault: HostSecretVault | None
    max_rows: int
    executor: ThreadPoolExecutor
    cancel_event: threading.Event
    online: Callable[[], bool]
    revoke_for_query: Callable[[], bool]
    taint: Callable[[str, tuple[str, ...]], None]
    operations: set[asyncio.Task[Any]] = field(default_factory=set)

    def _finished(self, task: asyncio.Task[Any]) -> None:
        self.operations.discard(task)
        if not task.cancelled():
            task.exception()

    # The deadline belongs to cleanup. Callers need a boolean to decide on session reuse.
    async def drain(self, timeout: float = 5.0) -> bool:  # noqa: ASYNC109
        """Stop database operations and report whether the session can be reused."""
        self.cancel_event.set()
        pending = tuple(self.operations)
        if not pending:
            return True
        for task in pending:
            task.cancel()
        done, unfinished = await asyncio.wait(pending, timeout=timeout)
        for task in done:
            self._finished(task)
        for task in unfinished:
            task.cancel()
            task.add_done_callback(self._finished)
        return not unfinished


class Controller:
    """Publish only the currently leased invocation to guest callbacks."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.active: Invocation | None = None

    def bind(self, invocation: Invocation | None) -> None:
        with self.lock:
            if invocation is not None and self.active is not None:
                raise Denied("A conversation turn is already active.")
            self.active = invocation

    def current(self) -> Invocation:
        with self.lock:
            if self.active is None:
                raise Denied("No active turn.")
            return self.active

    def cancel(self) -> None:
        with self.lock:
            if self.active is not None:
                self.active.cancel_event.set()


@dataclass(slots=True)
class Request:
    controller: Controller

    def actor_id(self) -> str:
        return self.controller.current().owner

    def conversation_id(self) -> str:
        return self.controller.current().conversation

    def copied_tables(self) -> list[Data]:
        return self.controller.current().copies

    def internet_access(self) -> bool:
        return self.controller.current().online()

    def permissions(self) -> Data:
        inv = self.controller.current()
        result = dict(inv.permissions)
        if not inv.online():
            http = dict(result.get("http", {}))
            http["rules"] = []
            http["approval_callback_registered"] = False
            result["http"] = http
        return result


def _params(value: object) -> Parameters:
    if value is None:
        return {}
    if not isinstance(value, (dict, list)):
        raise Denied("Expected named or positional parameters.")
    require(len(value) <= PARAM_CAP, "At most 256 SQL parameters are allowed.")
    if isinstance(value, dict):
        require(all(isinstance(key, str) and "\0" not in key for key in value))
    total = 0

    def normalize(item: object) -> Any:
        nonlocal total
        require(item is None or isinstance(item, (str, int, float, bytes)))
        if isinstance(item, bool):
            return int(item)
        if isinstance(item, int):
            plain = int(item)
            require(-(2**63) <= plain < 2**63)
            return plain
        if isinstance(item, float):
            plain_f = float(item)
            require(math.isfinite(plain_f))
            return plain_f
        if isinstance(item, (str, bytes)):
            length = len(item.encode()) if isinstance(item, str) else len(item)
            if length > CELL_CAP:
                raise Denied("Single cell exceeds 256 KiB limit.", "too-large")
            total += length
        return item

    normalized: Parameters = (
        {key: normalize(item) for key, item in value.items()}
        if isinstance(value, dict)
        else [normalize(item) for item in value]
    )
    require(total <= CAP, "SQL parameters exceed the byte limit.")
    return normalized


@dataclass(frozen=True, slots=True)
class QueryPlan:
    identity: SourceIdentity
    database: str
    sql: str
    params: Parameters
    permitted_tables: frozenset[str]
    row_limit: int
    deadline: float


def _authorizer(
    permitted: frozenset[str],
    accessed: set[str],
) -> Callable[[int, str | None, str | None, str | None, str | None], int]:
    def check(
        action: int,
        arg1: str | None,
        arg2: str | None,
        arg3: str | None,
        origin: str | None,
    ) -> int:
        if action == sqlite3.SQLITE_SELECT:
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_READ:
            if (arg3 or "main") != "main" or arg1 is None or origin is not None:
                return sqlite3.SQLITE_DENY
            if arg1 == "":
                return sqlite3.SQLITE_OK
            # SQLite reports the table name as stored in the catalog, even
            # when the SELECT uses different capitalization. Keep Datasette's
            # original spelling for authorization and the consent ledger.
            if _reserved(arg1) or arg1 not in permitted:
                return sqlite3.SQLITE_DENY
            accessed.add(arg1)
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_FUNCTION and arg2 is not None and arg2.lower() in FUNCTIONS:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    return check


def _cell(value: Any, vault: HostSecretVault | None) -> Any:
    if isinstance(value, bytes) and len(value) > CELL_CAP:
        raise Denied("Single cell exceeds 256 KiB limit.", "too-large")
    if isinstance(value, str) and len(value.encode()) > CELL_CAP:
        raise Denied("Single cell exceeds 256 KiB limit.", "too-large")
    return clean(value, vault)


def _check_deadline(deadline: float, cancel_event: threading.Event) -> None:
    if cancel_event.is_set():
        raise Denied("Database operation cancelled.", "cancelled")
    if time.monotonic() >= deadline:
        raise Denied("Database operation timed out.", "timeout")


def _query_batches(inv: Invocation, plan: QueryPlan, batch_size: int) -> Generator[Data]:
    """Advance one read-only cursor, charging metadata and cells across all batches."""
    accessed: set[str] = set()
    recorded = False
    try:
        _check_deadline(plan.deadline, inv.cancel_event)
        with _reader(plan.identity.path, plan.deadline, inv.cancel_event) as conn:
            require(
                _identity(conn, plan.identity.path) == plan.identity,
                "Database schema changed. Retry the query.",
            )
            conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, CELL_CAP)
            conn.set_authorizer(_authorizer(plan.permitted_tables, accessed))
            with closing(conn.cursor()) as cursor:
                cursor.execute(plan.sql, plan.params)
                if cursor.description is None:
                    raise Denied("Only read-only SELECT queries are permitted.")
                columns = [_cell(item[0], inv.vault) for item in cursor.description]
                require(len(columns) <= COLUMN_CAP, "Too many result columns.")
                metadata: Data = {
                    "ok": True,
                    "database": clean(plan.database, inv.vault),
                    "columns": columns,
                    "rows": [],
                    "truncated": False,
                    "row_count": 0,
                }

                def batch(truncated: bool) -> Data:
                    _check_deadline(plan.deadline, inv.cancel_event)
                    result = dict(metadata, rows=rows, row_count=len(rows), truncated=truncated)
                    if _size(result) > CAP:
                        raise Denied("Result exceeds the byte limit.", "too-large")
                    return result

                rows: list[list[Any]] = []
                overhead = _size(metadata) + 128 + 8 * len(columns)
                budget = CAP - overhead
                if budget < 0:
                    raise Denied("Column metadata exceeds the result limit.", "too-large")
                # Authorization runs at statement preparation. Record the source
                # before any frame, including an empty result, reaches the guest.
                inv.taint(plan.database, tuple(sorted(accessed)))
                recorded = True
                truncated = False
                for count, row in enumerate(cursor):
                    _check_deadline(plan.deadline, inv.cancel_event)
                    if count >= plan.row_limit or (count + 1) * (len(columns) + 1) > 60_000:
                        truncated = True
                        break
                    # Charge each converted cell before retaining it. A single
                    # expression may yield a full-size BLOB per column.
                    values = []
                    cost = 2 + 8 * (len(row) + 1) + (overhead if len(rows) == batch_size else 0)
                    for value in row:
                        _check_deadline(plan.deadline, inv.cancel_event)
                        cell = _cell(value, inv.vault)
                        cost += _size(cell) + 1
                        if cost > budget:
                            if not count:
                                raise Denied("Row exceeds the result limit.", "too-large")
                            truncated = True
                            break
                        values.append(cell)
                    if truncated:
                        break
                    # A single lookahead row determines whether the preceding
                    # batch was truncated at a row or byte boundary.
                    if len(rows) == batch_size:
                        yield batch(False)
                        rows = []
                    budget -= cost
                    rows.append(values)
                yield batch(truncated)
    except sqlite3.DataError:
        yield _too_large()
    except sqlite3.Error as exc:
        _check_deadline(plan.deadline, inv.cancel_event)
        if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_TOOBIG:
            yield _too_large()
        else:
            yield _error("denied", "SQL operation is unavailable or not permitted.")
    finally:
        if not recorded:
            inv.taint(plan.database, tuple(sorted(accessed)))


def _execute_query(inv: Invocation, plan: QueryPlan) -> Data:
    with closing(_query_batches(inv, plan, plan.row_limit)) as batches:
        return next(batches)


async def _authorize_read(inv: Invocation) -> None:
    generation = await authorize(inv.ds, inv.actor, inv.owner, inv.conversation)
    require(generation == inv.conversation_generation, "Conversation changed.")
    if inv.cancel_event.is_set():
        raise Denied("Database operation cancelled.", "cancelled")


async def _query_plan(
    inv: Invocation,
    database: str,
    sql: str,
    params: object,
    max_rows: int,
) -> QueryPlan:
    await _authorize_read(inv)
    ds = inv.ds
    db = _public(ds, database)
    await _check(ds, inv.actor, database, "view-database")
    await _check(ds, inv.actor, database, "execute-sql")
    require(not ds.crossdb, "Cross-database SQL is disabled.")
    require(
        isinstance(sql, str)
        and bool(sql.strip())
        and "\0" not in sql
        and len(sql.encode()) <= SQL_CAP,
        "Expected nonempty SQL of at most 32 KiB.",
    )
    bound = _params(params)
    limit = min(number(max_rows, 1, ROW_CAP), inv.max_rows)
    require(ds.sql_time_limit_ms > 0, "Configure a positive Datasette SQL time limit.")
    if ds.max_returned_rows > 0:
        limit = min(limit, ds.max_returned_rows)
    duration = min(ds.sql_time_limit_ms, 5000) / 1000
    deadline = time.monotonic() + duration
    internal = ds.get_internal_database()

    def inspect_source() -> SourceIdentity:
        return _catalog(_source_path(db, internal), deadline, inv.cancel_event)

    identity = await worker(inv.executor, inv.cancel_event, inspect_source)
    permitted: set[str] = set()
    for table in identity.tables:
        _check_deadline(deadline, inv.cancel_event)
        if await _visible(ds, inv.actor, database, table):
            permitted.add(table)
    _check_deadline(deadline, inv.cancel_event)
    require(ds.databases.get(database) is db, "Database changed. Retry the query.")
    return QueryPlan(
        identity,
        database,
        sql,
        bound,
        frozenset(permitted),
        limit,
        deadline,
    )


async def _read(
    inv: Invocation,
    op: str,
    database: str,
    table: str | None,
    sql: str,
    params: object,
    max_rows: int,
) -> Any:
    ds, actor = inv.ds, inv.actor
    if op == "query":
        plan = await _query_plan(inv, database, sql, params, max_rows)
        return await worker(inv.executor, inv.cancel_event, lambda: _execute_query(inv, plan))
    await _authorize_read(inv)
    if op == "list":
        names = []
        for key in sorted(ds.databases):
            try:
                db = _public(ds, key)
                _source_path(db, ds.get_internal_database())
                await _check(ds, actor, key, "view-database")
            except Denied, OSError:
                continue
            names.append(key)
        require(len(names) <= 5000, "Too many databases.")
        return names

    db = _public(ds, database)
    await _check(ds, actor, database, "view-database")
    if op == "schema":
        internal = ds.get_internal_database()
        deadline = time.monotonic() + 5

        def inspect_source() -> SourceIdentity:
            return _catalog(_source_path(db, internal), deadline, inv.cancel_event)

        identity = await worker(inv.executor, inv.cancel_event, inspect_source)
        if table is None:
            return [item for item in identity.tables if await _visible(ds, actor, database, item)]
        selected = name(table)
        require(
            await _visible(ds, actor, database, selected),
            "Permission denied for view-table.",
        )
        require(selected in identity.tables, "Unknown table.")

        def columns() -> list[Data]:
            with _reader(identity.path, deadline, inv.cancel_event) as conn:
                require(_identity(conn, identity.path) == identity, "Database changed.")
                return [
                    {
                        "name": column[1],
                        "type": column[2],
                        "pk": column[5],
                        "notnull": bool(column[3]),
                    }
                    for column in conn.execute(_sql(t"PRAGMA main.table_xinfo({selected})"))
                ]

        return await worker(inv.executor, inv.cancel_event, columns)
    raise Denied("Unsupported database operation.")


class _StreamStop(threading.Event):
    """Closing a stream interrupts its cursor without cancelling its siblings."""

    def __init__(self, turn: threading.Event) -> None:
        super().__init__()
        self.turn = turn

    @override
    def is_set(self) -> bool:
        return self.turn.is_set() or super().is_set()


async def _serve_batches(
    inv: Invocation,
    database: str,
    sql: str,
    params: object,
    max_rows: int,
    batch_size: int,
    requests: asyncio.Queue[asyncio.Future[Data]],
) -> None:
    """Own one cursor through cancellation and release the SQL worker between reads."""
    local = replace(inv, cancel_event=_StreamStop(inv.cancel_event))
    batch_size = number(batch_size, 1, ROW_CAP)
    async with asyncio.timeout(CALLBACK_TIMEOUT_SECONDS):
        plan = await _query_plan(local, database, sql, params, max_rows)
        batches = _query_batches(local, plan, batch_size)
        try:
            async with asyncio.timeout(max(0, plan.deadline - time.monotonic())):
                while True:
                    request = await requests.get()
                    result = await worker(
                        local.executor, local.cancel_event, lambda: next(batches, None)
                    )
                    if result is None:
                        return
                    if not result["ok"]:
                        raise Denied(result["error"], result["code"])
                    request.set_result(result)
        finally:
            await worker(local.executor, local.cancel_event, batches.close)


@dataclass(slots=True)
class Database:
    controller: Controller

    async def _call(
        self,
        op: str,
        database: str = "",
        table: str | None = None,
        sql: str = "",
        params: object = None,
        max_rows: int = 500,
    ) -> Any:
        inv = self.controller.current()
        if op == "query" and inv.revoke_for_query():
            return {
                "ok": False,
                "code": "denied",
                "internet_access": False,
                "error": (
                    "Internet access was revoked before executing a new database query. "
                    "Retry the query offline."
                ),
            }
        if inv.cancel_event.is_set():
            return _error("cancelled", "Database operation cancelled.")
        # Native async resource methods resume on the owning Datasette loop.
        # Keep a separate task so callback timeout and SQLite connection
        # cleanup have distinct completion points, both owned by this turn.
        require(asyncio.get_running_loop() is inv.loop, "Invalid database callback loop.")
        operation = asyncio.create_task(
            _read(inv, op, database, table, sql, params, max_rows),
            context=contextvars.Context(),
        )
        inv.operations.add(operation)
        try:
            async with asyncio.timeout(CALLBACK_TIMEOUT_SECONDS):
                result = await asyncio.shield(operation)
            if op != "query":
                result = clean(result, inv.vault)
            if _size(result) > CAP:
                return _error("too-large", "Database result exceeds 512 KiB.")
            return result
        except Denied as exc:
            return _error(exc.code, str(exc))
        except TimeoutError:
            inv.cancel_event.set()
            operation.cancel()
            return _error("timeout", "Database operation timed out.")
        except asyncio.CancelledError:
            inv.cancel_event.set()
            operation.cancel()
            raise
        except Exception:
            inv.cancel_event.set()
            return _error("failed", "Database operation failed.")
        finally:
            if operation.done():
                inv.operations.discard(operation)
                if not operation.cancelled():
                    operation.exception()

    async def list_databases(self) -> list[str] | Data:
        return await self._call("list")

    async def schema(self, database: str, table: str | None = None) -> list[Any] | Data:
        return await self._call("schema", database, table)

    async def query(
        self,
        database: str,
        sql: str,
        params: object = None,
        max_rows: int = 500,
    ) -> Data:
        return await self._call("query", database, sql=sql, params=params, max_rows=max_rows)

    async def iter_query(
        self,
        database: str,
        sql: str,
        params: object = None,
        max_rows: int = 500,
        *,
        batch_size: int = 32,
    ) -> AsyncIterator[Data]:
        """Yield bounded result batches on demand using the current conversation lease."""
        inv = self.controller.current()
        if inv.revoke_for_query():
            raise HostCallbackError("denied", "Retry this query offline.")
        if inv.cancel_event.is_set():
            raise HostCallbackError("cancelled", "Database operation cancelled.")
        require(asyncio.get_running_loop() is inv.loop, "Invalid database callback loop.")
        requests: asyncio.Queue[asyncio.Future[Data]] = asyncio.Queue(maxsize=1)
        operation = asyncio.create_task(
            _serve_batches(inv, database, sql, params, max_rows, batch_size, requests),
            context=contextvars.Context(),
        )
        inv.operations.add(operation)
        try:
            while not operation.done():
                request: asyncio.Future[Data] = inv.loop.create_future()
                requests.put_nowait(request)
                await asyncio.wait((request, operation), return_when=asyncio.FIRST_COMPLETED)
                if request.done():
                    yield request.result()
            await operation
        except Denied as exc:
            if exc.code == "too-large":
                raise HostCallbackError("too-large", "Database result too large.") from None
            if exc.code in {"timeout", "cancelled"}:
                raise HostCallbackError("cancelled", "Database operation cancelled.") from None
            raise HostCallbackError("denied", "Database operation denied.") from None
        except TimeoutError:
            raise HostCallbackError("cancelled", "Database operation timed out.") from None
        finally:
            if not operation.done():
                operation.cancel()
            await asyncio.gather(operation, return_exceptions=True)
            inv.operations.discard(operation)
