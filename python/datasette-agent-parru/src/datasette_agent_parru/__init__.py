"""Conversation-isolated Parru execution tools for Datasette Agent.

Gate 2A prohibits re-entering a running session from a host callback.
An online SQL attempt revokes the synchronous broker grant immediately.
The grant owner interrupts response streams independently of evaluation.
SQL resumes only in a new turn after offline verification.
"""

import asyncio
import hashlib
import html
import json
import logging
import re
import secrets
import sys
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, suppress
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, Literal, overload
from urllib.parse import quote
lazy import sqlite3
lazy from collections.abc import AsyncGenerator, Callable
lazy from contextlib import AbstractAsyncContextManager

from datasette import Response, hookimpl
from datasette.permissions import Action
from datasette.resources import DatabaseResource, TableResource
lazy from datasette import Request as WebRequest
lazy from datasette.app import Datasette
lazy from datasette_agent.questions import QuestionPending
lazy from datasette_agent.tool_context import ToolContext
lazy from datasette_agent.tools import AgentTool

import parru
from datasette_agent_parru.resources import (
    COPY_BYTE_CAP,
    PERMISSION,
    ROW_CAP,
    SEND,
    SQL_CAP,
    Controller,
    Data,
    Database,
    Denied,
    Invocation,
    Request,
    SourceIdentity,
    allowed,
    authorize,
    clean,
    name,
    number,
    require,
    snapshot,
    source,
    worker,
)
from parru.embedded import _await_uninterruptible

__version__ = "0.1.0a1"

METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]
MIB = 1024 * 1024
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
ROUTE = r"^/-/parru/export/(?P<file_id>[a-f0-9]{32})\Z"
STREAM_ROUTE = r"^/-/parru/stream/(?P<ticket_id>[a-f0-9]{32})\Z"
STREAM_TICKET_SECONDS = 60
STREAM_TICKET_CAP = 32
STREAM_CHUNK_CAP = 64 * 1024
STREAM_LIFETIME_SECONDS = 120
PROMPT_VERSION = 3
CONSENT_SECONDS = 600
EXPORTS = """
CREATE TABLE IF NOT EXISTS parru_agent_exported_files (
    id TEXT PRIMARY KEY,
    actor_id TEXT NOT NULL,
    conversation_id TEXT NOT NULL,
    conversation_generation TEXT NOT NULL,
    filename TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
    content BLOB NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
    source_revision INTEGER NOT NULL,
    source_taint_revision INTEGER NOT NULL
)
"""

EXPORT_MIGRATIONS = {
    "conversation_generation": (
        "ALTER TABLE parru_agent_exported_files "
        "ADD COLUMN conversation_generation TEXT NOT NULL DEFAULT ''"
    ),
    "expires_at": (
        "ALTER TABLE parru_agent_exported_files "
        "ADD COLUMN expires_at TEXT NOT NULL DEFAULT '1970-01-01T00:00:00+00:00'"
    ),
    "revoked": (
        "ALTER TABLE parru_agent_exported_files ADD COLUMN revoked INTEGER NOT NULL DEFAULT 0"
    ),
    "source_revision": (
        "ALTER TABLE parru_agent_exported_files "
        "ADD COLUMN source_revision INTEGER NOT NULL DEFAULT 0"
    ),
    "source_taint_revision": (
        "ALTER TABLE parru_agent_exported_files "
        "ADD COLUMN source_taint_revision INTEGER NOT NULL DEFAULT 0"
    ),
}


@hookimpl
def register_actions() -> list[Action]:
    return [
        Action(
            name=PERMISSION,
            description="Use Parru sandbox tools in Datasette Agent",
        ),
        Action(
            name=SEND,
            description="Send tables to Parru",
            resource_class=DatabaseResource,
        ),
    ]


def _json(value: object) -> str:
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":"))


def _digest(value: object) -> str:
    return hashlib.sha256(_json(value).encode()).hexdigest()


async def _finish_cleanup[T](task: asyncio.Task[T]) -> T:
    """Drain owned work and preserve the first cancellation during unwinding."""
    original = sys.exception()
    if isinstance(original, asyncio.CancelledError):
        try:
            return await _await_uninterruptible(task)
        except asyncio.CancelledError, Exception:
            raise original from None
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        with suppress(asyncio.CancelledError, Exception):
            await _await_uninterruptible(task)
        raise


def _config(ds: Datasette) -> Data:
    config = ds.plugin_config(PERMISSION) or {}
    require(isinstance(config, dict), "Invalid Parru configuration.")
    return json.loads(_json(config))


def _identity(actor: Data | None) -> str:
    value = actor.get("id") if actor is not None else None
    require(type(value) in (str, int), "Sign in to use Parru.")
    return name(str(value))


def _strings(values: object, minimum: int = 1) -> list[str]:
    if not isinstance(values, list) or not minimum <= len(values) <= 32:
        raise Denied("Supply the required number of entries, up to 32.")
    items = [name(value) for value in values]
    require(len(items) == len(set(items)), "Duplicate entries.")
    return sorted(items)


def _hosts(values: object) -> list[str]:
    hosts = _strings(values)
    reserved = {"local", "internal", "localhost", "localdomain", "lan", "home"}
    for host in hosts:
        labels = host.split(".")
        require(
            host.isascii()
            and len(host) <= 253
            and len(labels) >= 2
            and labels[-1][:1].isalpha()
            and all(LABEL.fullmatch(label) for label in labels)
            and labels[-1] not in reserved
            and not {"localhost", "metadata", "instance-data"}.intersection(labels),
            "Use exact lowercase public DNS names.",
        )
    return hosts


@dataclass(frozen=True, slots=True)
class Credential:
    hosts: tuple[str, ...]
    header: parru.HttpHeaderSecretRule


def _credentials(
    config: Data,
) -> tuple[dict[str, Credential], parru.HostSecretVault | None]:
    entries: dict[str, str] = {}
    rules: dict[str, Credential] = {}
    configured = config.get("allowed_secrets", {})
    require(isinstance(configured, dict), "Invalid credential configuration.")
    for alias, spec in configured.items():
        require(
            isinstance(alias, str)
            and re.fullmatch(r"[a-z][a-z0-9_]{0,62}", alias)
            and isinstance(spec, dict),
            "Invalid credential configuration.",
        )
        value = spec.get("value")
        header = spec.get("header_name")
        template = spec.get("value_template", "{secret}")
        if (
            not isinstance(value, str)
            or not value.isascii()
            or not value.isprintable()
            or not value.strip()
            or len(value) > 8192
        ):
            raise Denied("Invalid credential configuration.")
        if not isinstance(header, str) or not re.fullmatch(
            r"(?i:Authorization|X-[A-Za-z0-9-]+)", header
        ):
            raise Denied("Invalid credential header.")
        require(
            template in ("Bearer {secret}", "{secret}"),
            "Invalid credential template.",
        )
        key = "PARRU_" + alias.upper()
        entries[key] = value
        rules[alias] = Credential(
            tuple(_hosts(spec.get("hosts"))),
            parru.HttpHeaderSecretRule(
                header,
                f"secretspec:{key}",
                value_template=template,
            ),
        )
    if not entries:
        return rules, None
    return rules, parru.HostSecretVault.from_entries(
        "default",
        entries,
        native_module=parru.load_native_module(),
    )


@dataclass(slots=True)
class TaintLedger:
    taint_revision: int = 0
    historical_sources: set[str] = field(default_factory=set)
    query_sources: set[str] = field(default_factory=set)
    copied_tables: list[Data] = field(default_factory=list)
    snapshots: dict[str, tuple[int, frozenset[str]]] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def query(self, database: str, tables: tuple[str, ...]) -> None:
        with self.lock:
            sources = {f"{database}.{table}" for table in tables}
            if not sources:
                sources.add(f"{database}.[query]")
            self.query_sources.update(sources)
            self.historical_sources.update(sources)
            self.taint_revision += 1

    def copy(self, record: Data) -> None:
        with self.lock:
            self.copied_tables.append(record)
            self.historical_sources.update(
                f"{record['database']}.{table}" for table in record["tables"]
            )
            self.historical_sources.add(record["guest_path"])
            self.taint_revision += 1

    def inventory(self, files: set[str]) -> None:
        with self.lock:
            observed = {path for path in files if path.startswith("/work/")}
            if not observed <= self.historical_sources:
                self.historical_sources.update(observed)
                self.taint_revision += 1

    def checkpoint(self, key: str) -> None:
        with self.lock:
            self.snapshots[key] = (
                self.taint_revision,
                frozenset(self.historical_sources),
            )

    def restored(self, key: str) -> None:
        with self.lock:
            previous = self.snapshots.get(key)
            if previous is not None:
                self.historical_sources.update(previous[1])
            self.taint_revision += 1

    def exposure(self, files: set[str]) -> Data:
        self.inventory(files)
        with self.lock:
            inputs = {path for path in files if path.startswith("/inputs/")}
            require(
                inputs == {record["guest_path"] for record in self.copied_tables},
                "Unknown input inventory.",
            )
            return {
                "copied_tables": sorted(
                    {
                        f"{record['database']}.{table}"
                        for record in self.copied_tables
                        for table in record["tables"]
                    }
                ),
                "inputs": sorted(inputs),
                "work_files": sorted(path for path in files if path.startswith("/work/")),
                "historical_sources": sorted(self.historical_sources),
                "query_sources": sorted(self.query_sources),
                "taint_revision": self.taint_revision,
            }


@dataclass(frozen=True, slots=True)
class Route:
    hosts: tuple[str, ...]
    methods: tuple[str, ...]
    path_prefixes: tuple[str, ...]
    secret_aliases: tuple[str, ...]
    max_response_bytes: int
    duration_seconds: int

    def public(self) -> Data:
        return {
            "hosts": list(self.hosts),
            "methods": list(self.methods),
            "path_prefixes": list(self.path_prefixes),
            "secret_aliases": list(self.secret_aliases),
            "max_response_bytes": self.max_response_bytes,
            "duration_seconds": self.duration_seconds,
            "ports": [443],
        }


@dataclass(frozen=True, slots=True)
class ActiveGrant:
    grant_id: str
    actor_id: str
    conversation_id: str
    session_id: str
    store_generation: int
    config_generation: str
    authority_revision: int
    route: Route
    header_names: frozenset[str]
    expires_at: float
    revoked: threading.Event = field(default_factory=threading.Event)
    ending: asyncio.Event = field(default_factory=asyncio.Event)

    def revoke(self) -> None:
        # Approval can run on a native worker. Grant lifecycle transitions
        # run on the Datasette loop, including async database callbacks.
        self.revoked.set()
        self.ending.set()

    def active(self) -> bool:
        return not self.revoked.is_set() and time.monotonic() < self.expires_at

    def approve(self, request: Data) -> bool:
        if not self.active():
            return False
        host = request.get("host")
        method = request.get("method")
        path = request.get("path")
        headers = request.get("injected_header_names")
        if (
            request.get("rule_name") != self.grant_id
            or request.get("port") != 443
            or host not in self.route.hosts
            or method not in self.route.methods
            or not isinstance(path, str)
            or not any(
                path.startswith(prefix)
                if prefix.endswith("/")
                else path == prefix or path.startswith(prefix + "/")
                for prefix in self.route.path_prefixes
            )
            or not isinstance(headers, list)
            or not all(isinstance(header, str) for header in headers)
        ):
            return False
        return (
            frozenset(header.lower() for header in headers) == self.header_names and self.active()
        )


@dataclass(frozen=True, slots=True)
class Consent:
    original_call_key: str
    scope: str
    prompt: str
    call_key: str
    expires_at: float
    nonce: str


class Lease(StrEnum):
    IDLE = "Idle"
    RESERVED = "Reserved"
    RUNNING = "Running"
    CLOSING = "Closing"
    CLOSED = "Closed"


@dataclass(frozen=True, slots=True)
class StreamTicket:
    ticket_id: str
    owner: str
    conversation: str
    conversation_generation: str
    session_id: str
    store_generation: int
    config_generation: str
    workspace_revision: int
    authority_revision: int
    database: str
    sql: str
    max_bytes: int
    expires_at: float


@dataclass(slots=True)
class StreamSink:
    loop: asyncio.AbstractEventLoop
    queue: asyncio.Queue[bytes]
    stopped: asyncio.Event
    redactor: Any
    max_bytes: int
    response_task: asyncio.Task[Any] | None = None
    total_bytes: int = 0
    raw_bytes: int = 0

    def stop(self) -> None:
        with suppress(RuntimeError):
            self.loop.call_soon_threadsafe(self.stopped.set)

    def cancel_response(self) -> None:
        self.stop()
        if self.response_task is not None:
            with suppress(RuntimeError):
                self.loop.call_soon_threadsafe(self.response_task.cancel)

    async def emit(self, chunk: object) -> None:
        require(asyncio.get_running_loop() is self.loop, "Invalid stream callback loop.")
        if not isinstance(chunk, str):
            raise Denied("Expected a text stream chunk.")
        data = chunk.encode("utf-8")
        require(len(data) <= STREAM_CHUNK_CAP, "Stream chunk exceeds the byte limit.")
        require(not self.stopped.is_set(), "Stream was cancelled.")
        require(self.raw_bytes + len(data) <= self.max_bytes, "Stream byte limit reached.")
        self.raw_bytes += len(data)
        redacted = bytes(self.redactor.write_chunk(data)) if self.redactor is not None else data
        for offset in range(0, len(redacted), STREAM_CHUNK_CAP):
            await self.put(redacted[offset : offset + STREAM_CHUNK_CAP])

    async def put(self, data: bytes) -> None:
        require(not self.stopped.is_set(), "Stream was cancelled.")
        require(len(data) <= STREAM_CHUNK_CAP, "Stream chunk exceeds the byte limit.")
        require(self.total_bytes + len(data) <= self.max_bytes, "Stream byte limit reached.")
        self.total_bytes += len(data)
        if not data:
            return
        put = asyncio.create_task(self.queue.put(data))
        stopped = asyncio.create_task(self.stopped.wait())
        try:
            done, _ = await asyncio.wait((put, stopped), return_when=asyncio.FIRST_COMPLETED)
            if stopped in done:
                raise Denied("Stream was cancelled.", "cancelled")
            await put
        finally:
            for task in (put, stopped):
                if not task.done():
                    task.cancel()
            await asyncio.gather(put, stopped, return_exceptions=True)


@dataclass(slots=True)
class State:
    session: parru.SandboxWarmSession
    credentials: dict[str, Credential]
    owner: str
    conversation: str
    conversation_generation: str
    config_generation: str
    store_generation: int
    controller: Controller = field(default_factory=Controller)
    stream_sink: StreamSink | None = None
    ledger: TaintLedger = field(default_factory=TaintLedger)
    active_http_rules: tuple[parru.HttpRule, ...] = ()
    grant: ActiveGrant | None = None
    monitor: asyncio.Task[None] | None = None
    pending: Consent | None = None
    workspace_revision: int = 0
    authority_revision: int = 0
    generation_counter: int = 0
    lease: Lease = Lease.RESERVED
    publication_pending: bool = False
    retired: bool = False
    revoked_during_cell: threading.Event = field(default_factory=threading.Event)
    authority_lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def copied_tables(self) -> list[Data]:
        return self.ledger.copied_tables

    @property
    def taint_revision(self) -> int:
        return self.ledger.taint_revision

    def online(self) -> bool:
        grant = self.grant
        return grant is not None and grant.active() and bool(self.active_http_rules)

    async def asgi_emit(self, chunk: object) -> None:
        sink = self.stream_sink
        if sink is None:
            raise Denied("No active ASGI stream.")
        await sink.emit(chunk)

    def signal_revoke(self) -> None:
        with self.authority_lock:
            if self.grant is not None:
                self.grant.revoke()
            self.pending = None

    async def watch_grant(self, grant: ActiveGrant) -> None:
        """Interrupt a live native read on disable, query, shutdown or expiry."""
        try:
            async with asyncio.timeout(grant.expires_at - time.monotonic()):
                await grant.ending.wait()
        except TimeoutError:
            grant.revoke()
        if self.grant is grant:
            try:
                await asyncio.to_thread(self.session.clear_http_rules)
            except Exception:
                # No further turns if the native transition could not finish.
                self.retired = True

    async def drain_revocation(self) -> None:
        """Never let a previous monitor revoke a replacement grant."""
        monitor = self.monitor
        if monitor is not None and not self.online():
            try:
                await _finish_cleanup(monitor)
            finally:
                self.monitor = None

    async def drain_turn(self, invocation: Invocation) -> None:
        try:
            if not await invocation.drain():
                self.retired = True
                self.signal_revoke()
            await self.drain_revocation()
        finally:
            if self.controller.active is invocation:
                self.controller.bind(None)
            if not self.session.is_closed:
                if self.revoked_during_cell.is_set():
                    self.offline(increment=False)
                elif self.grant is not None and not self.online():
                    self.offline()

    def revoke_for_query(self) -> bool:
        """Never enter the native session lock from an active guest callback."""
        with self.authority_lock:
            if not self.active_http_rules:
                return False
            if self.grant is not None:
                self.grant.revoke()
            if not self.revoked_during_cell.is_set():
                self.authority_revision += 1
                self.pending = None
                self.revoked_during_cell.set()
            return True

    def permissions(self) -> Data:
        return self.session.describe_permissions()

    def verify_offline(self) -> Data:
        permissions = self.permissions()
        http = permissions["http"]
        require(
            http["rules"] == []
            and http["approval_callback_registered"] is False
            and http["allow_http_plaintext"] is False
            and http["allow_loopback"] is False
            and http["allow_private_ips"] is False
            and http["legacy_allowed_hosts"] == []
            and http["active_streams"] == 0
            and http["tls_mode"] == "disabled",
            "Unable to establish the offline baseline.",
        )
        return permissions

    def offline(self, *, increment: bool = True) -> Data:
        self.signal_revoke()
        try:
            self.session.set_http_rules([])
            self.session.set_http_approval_callback(None)
            permissions = self.verify_offline()
        except BaseException:
            self.retired = True
            raise
        with self.authority_lock:
            self.active_http_rules = ()
            self.grant = None
            if increment:
                self.authority_revision += 1
            self.revoked_during_cell.clear()
        return permissions

    def observe_store(self) -> None:
        telemetry = self.session.telemetry()
        current = getattr(telemetry, "store_generation", None)
        generation = current if type(current) is int else self.generation_counter
        if generation != self.store_generation:
            self.offline()
            self.store_generation = generation
            self.workspace_revision += 1
            self.retired = True
            raise Denied("Interpreter generation changed. Start a fresh session.")

    def inventory(self) -> set[str]:
        return {"/" + path.lstrip("/") for path in self.session.list_files()}

    def exposure(self) -> Data:
        require(not self.publication_pending, "Input publication is incomplete.")
        return self.ledger.exposure(self.inventory())

    def status(self) -> Data:
        return {
            "copied_tables": self.copied_tables,
            "internet_access": self.online(),
            "revocation_pending": self.revoked_during_cell.is_set(),
            "permissions": self.permissions(),
            "store_generation": self.store_generation,
            "taint_revision": self.taint_revision,
            "workspace_revision": self.workspace_revision,
            "authority_revision": self.authority_revision,
        }

    def close(self) -> None:
        self.signal_revoke()
        if self.stream_sink is not None:
            self.stream_sink.cancel_response()
        self.controller.cancel()
        vault = self.session.secret_vault
        try:
            self.session.close()
        finally:
            if vault is not None:
                vault.close()


@dataclass(slots=True)
class Room:
    owner: str
    generation: str
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    users: int = 0


class Manager:
    """Own application-local conversation leases and isolated SQL workers."""

    def __init__(self, config: Data) -> None:
        self.generation = _digest(config)
        self.application_id = secrets.token_hex(16)
        self.output = number(config.get("max_output_chars", 16_000), 1, MIB)
        self.export = number(config.get("max_export_bytes", 8 * MIB), 1, 8 * MIB)
        self.aggregate = number(
            config.get("max_conversation_export_bytes", 16 * MIB),
            1,
            16 * MIB,
        )
        self.export_ttl = number(config.get("export_ttl_seconds", 600), 1, 86_400)
        self.copy = number(
            config.get("max_database_bytes", COPY_BYTE_CAP),
            8192,
            COPY_BYTE_CAP,
        )
        self.rows = number(config.get("max_rows", ROW_CAP), 1, ROW_CAP)
        self.grant_ttl = number(config.get("grant_ttl_seconds", 600), 1, 3600)
        self.hosts = _hosts(config["allowed_hosts"]) if "allowed_hosts" in config else None
        capacity = number(config.get("max_sessions", 4), 1, 64)
        self.hub = parru.WarmSessionHub(
            max_sessions=capacity,
            eviction_policy="reject",
            durability=parru.PatchFsDurability(config.get("durability", "strict")),
            dynamic=True,
            auto_link_bundles=True,
            max_output_bytes=self.output * 4,
        )
        self.executor = ThreadPoolExecutor(
            max_workers=capacity,
            thread_name_prefix="parru-sql",
        )
        self.guard = asyncio.Lock()
        self.rooms: dict[str, Room] = {}
        self.live: OrderedDict[str, State] = OrderedDict()
        self.stream_tickets: dict[str, StreamTicket] = {}
        self.persisted_consents: OrderedDict[tuple[str, str, str], str] = OrderedDict()
        self.constructing: set[str] = set()
        self.stopping = False

    def _new(
        self,
        config: Data,
        owner: str,
        cid: str,
        generation: str,
    ) -> State:
        credentials, vault = _credentials(config)
        try:
            session = self.hub.create_session(
                session_id=secrets.token_hex(16),
                secret_vault=vault,
            )
            if not isinstance(session, parru.SandboxWarmSession):
                closer = getattr(session, "close", None)
                if callable(closer):
                    closer()
                raise Denied("Expected an embedded Parru session.")
            try:
                telemetry = session.telemetry()
                current = getattr(telemetry, "store_generation", None)
                state = State(
                    session=session,
                    credentials=credentials,
                    owner=owner,
                    conversation=cid,
                    conversation_generation=generation,
                    config_generation=_digest(config),
                    store_generation=current if type(current) is int else 0,
                )
                session.set_fs_acl(
                    {"/lib/**": "ro", "/inputs/**": "ro", "/work/**": "rw"},
                    default_mode="ro",
                )
                state.offline(increment=False)
                session.bind_host_object(
                    "db",
                    Database(state.controller),
                    methods=("list_databases", "schema", "query"),
                    streaming_methods=("iter_query",),
                )
                session.bind_host_object(
                    "request",
                    Request(state.controller),
                    methods=(
                        "actor_id",
                        "conversation_id",
                        "copied_tables",
                        "internet_access",
                        "permissions",
                    ),
                )

                session.add_func_async("asgi_emit", state.asgi_emit)
                return state
            except BaseException:
                session.close()
                raise
        except BaseException:
            if vault is not None:
                vault.close()
            raise

    @asynccontextmanager
    async def room(self, owner: str, cid: str, generation: str) -> AsyncGenerator[Room]:
        """Pin the per-conversation lock for callers, including queued waiters."""
        async with self.guard:
            require(not self.stopping, "Parru is shutting down.")
            room = self.rooms.get(cid)
            if room is None:
                room = Room(owner, generation)
                self.rooms[cid] = room
            require(
                room.owner == owner and room.generation == generation,
                "Conversation owner mismatch.",
            )
            room.users += 1
        try:
            yield room
        finally:

            async def release_room() -> None:
                async with self.guard:
                    room.users -= 1
                    self._forget_unused(cid)

            await _finish_cleanup(asyncio.create_task(release_room()))

    def _forget_unused(self, cid: str) -> None:
        room = self.rooms.get(cid)
        if room and not room.users and cid not in self.live and cid not in self.constructing:
            del self.rooms[cid]

    async def signal(self, owner: str, cid: str, generation: str) -> None:
        async with self.guard:
            state = self.live.get(cid)
            if (
                state is not None
                and state.owner == owner
                and state.conversation_generation == generation
            ):
                state.signal_revoke()

    async def _dispose(self, state: State) -> None:
        state.signal_revoke()

        async def dispose() -> None:
            try:
                try:
                    await state.drain_revocation()
                finally:
                    await asyncio.to_thread(state.close)
            finally:
                async with self.guard:
                    state.lease = Lease.CLOSED
                    self._forget_unused(state.conversation)

        await _finish_cleanup(asyncio.create_task(dispose()))

    async def _reserve(
        self,
        ds: Datasette,
        room: Room,
        cid: str,
        reset: bool,
        *,
        create: bool = True,
    ) -> State | None:
        config = _config(ds)
        generation = _digest(config)
        victim: State | None = None
        async with self.guard:
            require(not self.stopping, "Parru is shutting down.")
            current = self.live.get(cid)
            if generation != self.generation:
                for existing in self.live.values():
                    existing.signal_revoke()
                    existing.retired = True
                raise Denied("Parru configuration changed. Restart the Datasette instance.")
            if not create and (
                current is None or current.session.is_closed or current.retired or reset
            ):
                return None
            if current is not None:
                require(current.lease == Lease.IDLE, "Conversation is busy.")
                if not reset and not current.session.is_closed and not current.retired:
                    current.lease = Lease.RESERVED
                    self.live.move_to_end(cid)
                    return current
                victim = self.live.pop(cid)
            elif len(self.live) + len(self.constructing) >= self.hub.max_sessions:
                key = next(
                    (item for item, state in self.live.items() if state.lease == Lease.IDLE),
                    None,
                )
                if key is None:
                    raise Denied("All Parru sessions are busy.", "busy")
                victim = self.live.pop(key)
            if victim is not None:
                victim.lease = Lease.CLOSING
                victim.signal_revoke()
            self.constructing.add(cid)

        task: asyncio.Task[State] | None = None

        async def rollback() -> None:
            try:
                if task is not None:
                    try:
                        unpublished = await task
                    except asyncio.CancelledError, Exception:
                        return
                    unpublished.lease = Lease.CLOSING
                    await self._dispose(unpublished)
            finally:
                async with self.guard:
                    self.constructing.discard(cid)
                    self._forget_unused(cid)

        try:
            if victim is not None:
                await self._dispose(victim)
            task = asyncio.create_task(
                asyncio.to_thread(self._new, config, room.owner, cid, room.generation)
            )
            created = await asyncio.shield(task)
            async with self.guard:
                require(not self.stopping, "Parru is shutting down.")
                require(cid in self.constructing and cid not in self.live, "Invalid reservation.")
                self.live[cid] = created
                self.constructing.discard(cid)
                return created
        except BaseException:
            await _finish_cleanup(asyncio.create_task(rollback()))
            raise

    @overload
    def lease(
        self,
        ds: Datasette,
        actor: Data,
        cid: str,
        room: Room,
        *,
        reset: bool = False,
        create: Literal[True] = True,
    ) -> AbstractAsyncContextManager[State]: ...

    @overload
    def lease(
        self,
        ds: Datasette,
        actor: Data,
        cid: str,
        room: Room,
        *,
        reset: bool = False,
        create: bool,
    ) -> AbstractAsyncContextManager[State | None]: ...

    def lease(
        self,
        ds: Datasette,
        actor: Data,
        cid: str,
        room: Room,
        *,
        reset: bool = False,
        create: bool = True,
    ) -> AbstractAsyncContextManager[State | None]:
        return self._lease(ds, actor, cid, room, reset=reset, create=create)

    @asynccontextmanager
    async def _lease(
        self,
        ds: Datasette,
        actor: Data,
        cid: str,
        room: Room,
        *,
        reset: bool = False,
        create: bool = True,
    ) -> AsyncGenerator[State | None]:
        async with room.lock:
            generation = await authorize(ds, actor, room.owner, cid)
            require(generation == room.generation, "Conversation changed.")
            state = await self._reserve(ds, room, cid, reset, create=create)
            if state is None:
                yield None
                return
            try:
                async with self.guard:
                    require(not self.stopping, "Parru is shutting down.")
                    require(state.lease == Lease.RESERVED, "Invalid conversation lease.")
                    state.lease = Lease.RUNNING
                await state.drain_revocation()
                require(not state.retired, "Session retired during network revocation.")
                state.observe_store()
                require(not state.publication_pending, "Input publication is incomplete.")
                if state.grant is not None and not state.online():
                    state.offline()
                yield state
            except Denied:
                raise
            except BaseException:
                state.retired = True
                state.signal_revoke()
                raise
            finally:
                await _finish_cleanup(asyncio.create_task(self._release(cid, state)))

    async def _release(self, cid: str, state: State) -> None:
        async with self.guard:
            if not (
                self.stopping
                or state.retired
                or state.session.is_closed
                or state.publication_pending
            ):
                state.lease = Lease.IDLE
                self.live.move_to_end(cid)
                return
            state.lease = Lease.CLOSING
            if self.live.get(cid) is state:
                self.live.pop(cid)
            # Keep the capacity slot until the hub has actually closed the session.
            self.constructing.add(cid)
        try:
            await self._dispose(state)
        finally:
            async with self.guard:
                self.constructing.discard(cid)
                self._forget_unused(cid)


def _manager(ds: Datasette) -> Manager:
    obj = vars(ds).get("_parru_manager")
    if obj is None:
        obj = Manager(_config(ds))
        vars(ds)["_parru_manager"] = obj
    if not isinstance(obj, Manager):
        raise Denied("Invalid Parru manager.")
    return obj


@hookimpl
async def shutdown(datasette: Datasette) -> None:
    manager = vars(datasette).get("_parru_manager")
    if not isinstance(manager, Manager):
        return
    async with manager.guard:
        if manager.stopping:
            return
        manager.stopping = True
        rooms = list(manager.rooms.values())
        for state in manager.live.values():
            state.signal_revoke()
            if state.stream_sink is not None:
                state.stream_sink.cancel_response()
            state.controller.cancel()
            if not state.session.is_closed:
                with suppress(Exception):
                    cell = state.session.active_cell_id
                    if cell is not None:
                        state.session.cancel(cell)
    for room in rooms:
        async with room.lock:
            pass
    async with manager.guard:
        states = list(manager.live.values())
        manager.live.clear()
        manager.stream_tickets.clear()
        manager.persisted_consents.clear()
        manager.rooms.clear()
        for state in states:
            state.lease = Lease.CLOSING
    for state in states:
        await manager._dispose(state)
    await asyncio.to_thread(manager.executor.shutdown, wait=True, cancel_futures=True)
    await asyncio.to_thread(manager.hub.close)


async def _run(manager: Manager, state: State, ctx: ToolContext, args: Data) -> Data:
    session = state.session
    timeout = number(args.get("timeout_seconds", 120), 1, 300)
    session.set_turn_timeout_ms(timeout * 1000)
    vault = session.secret_vault
    status = clean(state.status(), vault)
    cancel_event = threading.Event()
    invocation = Invocation(
        ds=ctx.datasette,
        actor=dict(ctx.actor),
        loop=asyncio.get_running_loop(),
        owner=state.owner,
        conversation=state.conversation,
        conversation_generation=state.conversation_generation,
        copies=status["copied_tables"],
        permissions=status["permissions"],
        vault=vault,
        max_rows=manager.rows,
        executor=manager.executor,
        cancel_event=cancel_event,
        online=state.online,
        revoke_for_query=state.revoke_for_query,
        taint=state.ledger.query,
    )
    state.pending = None
    state.workspace_revision += 1
    state.controller.bind(invocation)
    try:
        evaluation = asyncio.create_task(session.eval_cell_async(args["code"]))
        try:
            reply = await asyncio.shield(evaluation)
        except asyncio.CancelledError:
            cancel_event.set()
            state.signal_revoke()
            evaluation.cancel()
            with suppress(asyncio.CancelledError, Exception):
                await _await_uninterruptible(evaluation)
            state.retired = True
            raise
    finally:
        await _finish_cleanup(asyncio.create_task(state.drain_turn(invocation)))

    failed = reply.interpreter_reset or session.is_closed or reply.cancelled
    telemetry = {} if session.is_closed else asdict(session.telemetry())
    if failed:
        state.retired = True
        state.signal_revoke()
        status = {"internet_access": False, "permissions": {}, "copied_tables": []}
    else:
        state.observe_store()
        state.ledger.inventory(state.inventory())
        status = state.status()

    remaining = manager.output
    truncated = reply.truncated

    def clip(text: str) -> str:
        nonlocal remaining, truncated
        if vault is not None:
            stream = vault.new_redaction_stream()
            text = stream.redact_text(text)
        if len(text) > remaining:
            truncated = True
        part = text[:remaining]
        remaining -= len(part)
        return part

    error = reply.exception
    result: Data = {
        "ok": reply.succeeded and not failed,
        "stdout": clip(reply.stdout),
        "stderr": clip(reply.stderr),
        "result": None if reply.result_repr is None else clip(reply.result_repr),
        "exception": None
        if error is None
        else {"type": clip(error.exception_type), "message": clip(error.message)},
        "truncated": truncated,
        "interpreter_reset": failed or args.get("reset_context", False),
        "telemetry": telemetry,
        **status,
    }
    if args.get("show_result"):
        display = json.dumps(result["exception"]) if error else result["result"] or ""
        result["_html"] = (
            "<pre>" + html.escape(result["stdout"] + result["stderr"] + display) + "</pre>"
        )
    return result


async def _issue_stream(manager: Manager, state: State, ctx: ToolContext, args: Data) -> Data:
    """Issue a short-lived, single-use URL without embedding SQL in the URL."""
    database = name(args["database"])
    sql = args["sql"]
    require(
        isinstance(sql, str)
        and bool(sql.strip())
        and "\0" not in sql
        and len(sql.encode()) <= SQL_CAP,
        "Expected nonempty SQL of at most 32 KiB.",
    )
    max_bytes = number(args.get("max_bytes", manager.export), 1, manager.export)
    if state.active_http_rules or state.grant is not None:
        state.offline()
    else:
        state.verify_offline()
    state.pending = None
    ticket = StreamTicket(
        ticket_id=secrets.token_hex(16),
        owner=state.owner,
        conversation=state.conversation,
        conversation_generation=state.conversation_generation,
        session_id=state.session.session_id,
        store_generation=state.store_generation,
        config_generation=state.config_generation,
        workspace_revision=state.workspace_revision,
        authority_revision=state.authority_revision,
        database=database,
        sql=sql,
        max_bytes=max_bytes,
        expires_at=time.monotonic() + STREAM_TICKET_SECONDS,
    )
    async with manager.guard:
        now = time.monotonic()
        manager.stream_tickets = {
            key: item for key, item in manager.stream_tickets.items() if item.expires_at > now
        }
        require(len(manager.stream_tickets) < STREAM_TICKET_CAP, "Too many pending streams.")
        manager.stream_tickets[ticket.ticket_id] = ticket
    url = ctx.datasette.urls.path(f"/-/parru/stream/{ticket.ticket_id}")
    return {
        "ok": True,
        "stream_url": url,
        "expires_in_seconds": STREAM_TICKET_SECONDS,
        "max_bytes": max_bytes,
        "content_type": "application/x-ndjson",
        "_html": f'<a href="{html.escape(url)}" download>Download NDJSON stream</a>',
    }


def _route(manager: Manager, state: State, args: Data) -> Route:
    hosts = _hosts(args["hosts"])
    require(manager.hosts is None or set(hosts) <= set(manager.hosts), "Host not allowed.")
    methods = _strings(args.get("methods", ["GET"]))
    require(set(methods) <= set(METHODS), "Unsupported method.")
    paths = _strings(args.get("path_prefixes", ["/"]))
    for path in paths:
        require(
            re.fullmatch(r"/[A-Za-z0-9._~/-]*", path)
            and "//" not in path
            and not {".", ".."}.intersection(path.split("/")),
            "Invalid path prefix.",
        )
    aliases = _strings(args.get("secret_aliases", []), 0)
    headers: set[str] = set()
    for alias in aliases:
        credential = state.credentials.get(alias)
        if credential is None or not set(hosts) <= set(credential.hosts):
            raise Denied("Secret alias not allowed for these hosts.")
        header = credential.header.header_name.lower()
        require(header not in headers, "Duplicate credential header.")
        headers.add(header)
    return Route(
        tuple(hosts),
        tuple(methods),
        tuple(paths),
        tuple(aliases),
        number(args.get("max_response_bytes", MIB), 1024, 16 * MIB),
        manager.grant_ttl,
    )


def _internet_prompt(state: State, route: Route, exposure: Data, args: Data) -> str:
    mapping = {alias: state.credentials[alias].header.header_name for alias in route.secret_aliases}
    reason = name(args["reason"]) if "reason" in args else ""
    copies = _json(exposure["copied_tables"]) if exposure["copied_tables"] else "none"
    return (
        "EXFILTRATION BLAST-RADIUS WARNING\n"
        f"HTTPS hosts {_json(route.hosts)} on port 443\n"
        f"Methods {_json(route.methods)}\n"
        f"Path prefixes {_json(route.path_prefixes)}\n"
        f"Response limit {route.max_response_bytes} bytes\n"
        f"Grant duration {route.duration_seconds} seconds\n"
        f"Credentials sent to every listed host (alias to injected header) {_json(mapping)}\n"
        f"Copied tables in /inputs/ {copies}\n"
        f"Input files {_json(exposure['inputs'])}\n"
        f"Files in /work/ {_json(exposure['work_files'])}\n"
        f"Historical sources {_json(exposure['historical_sources'])}\n"
        f"Query sources {_json(exposure['query_sources'])}\n"
        f"Taint revision {exposure['taint_revision']}\n"
        f"Complete exposure inventory {_json(exposure)}\n"
        f"Untrusted agent reason {_json(reason)}\n"
        "Code can transmit all retained sandbox data, including Python variables, "
        "earlier db.query() results and db.iter_query() batches, copied tables, "
        "renamed or deleted files, "
        "snapshots, and current or later derived files. "
        "GET requests can transmit data. Credentials may authorize remote actions. "
        "A new db.query() or db.iter_query() read will revoke access and require an offline retry. "
        "Allow this exact HTTPS policy?"
    )


def _scope(
    manager: Manager,
    state: State,
    ctx: ToolContext,
    original_call_key: str,
    operation: Data,
    exposure: Data,
    prompt: str,
) -> str:
    return _json(
        {
            "prompt_version": PROMPT_VERSION,
            "original_call_key": original_call_key,
            "tool": ctx.tool_name,
            "application_id": manager.application_id,
            "actor_id": _identity(ctx.actor),
            "actor_revision": _digest(ctx.actor),
            "conversation_id": ctx.conversation_id,
            "conversation_generation": state.conversation_generation,
            "session_id": state.session.session_id,
            "store_generation": state.store_generation,
            "config_generation": state.config_generation,
            "taint_revision": state.taint_revision,
            "workspace_revision": state.workspace_revision,
            "authority_revision": state.authority_revision,
            "operation": operation,
            "exposure": exposure,
            "prompt": prompt,
        }
    )


async def _prepare(
    ds: Datasette,
    state: State,
    original_call_key: str,
    scope: str,
    prompt: str,
) -> Consent:
    require(len(prompt) <= 64_000, "Too much exposure metadata to display safely.")
    require(
        clean(prompt, state.session.secret_vault) == prompt,
        "Sensitive approval metadata.",
    )
    now = time.monotonic()
    pending = state.pending
    if (
        pending is not None
        and pending.original_call_key == original_call_key
        and pending.scope == scope
        and pending.prompt == prompt
        and now < pending.expires_at
    ):
        return pending
    nonce = secrets.token_hex(16)
    expiry = now + CONSENT_SECONDS
    key = "parru:" + _digest([scope, nonce, expiry])
    pending = Consent(original_call_key, scope, prompt, key, expiry, nonce)
    state.pending = pending
    # There is at most one active approval per conversation. Expire stale
    # prompts while holding its lease, including after a session was evicted.
    await ds.get_internal_database().execute_write(
        "UPDATE agent_questions SET status = "
        "CASE WHEN status='answered' THEN 'consumed' ELSE 'cancelled' END "
        "WHERE conversation_id=? AND call_key GLOB 'parru:*' "
        "AND tool_name IN ('parru_request_internet','parru_send_tables') "
        "AND status IN ('pending','answered')",
        [state.conversation],
    )
    require(state.pending is pending, "Approval was superseded.")
    return pending


async def _ask(ctx: ToolContext, consent: Consent) -> bool:
    require(
        not ctx.auto_approve,
        "Explicit human approval required. Automatic approval is disabled.",
    )
    remaining = consent.expires_at - time.monotonic()
    require(remaining > 0, "Approval expired. Request approval again.")
    ctx.call_key = consent.call_key
    try:
        async with asyncio.timeout(remaining):
            answer = await ctx.ask_user(
                consent.prompt,
                html=f"<pre>{html.escape(consent.prompt)}</pre>",
                text=consent.prompt,
            )
    except TimeoutError as exc:
        raise Denied("Approval expired. Request approval again.", "timeout") from exc

    if ctx.ask_user_callback is None:
        row = (
            await ctx.datasette.get_internal_database().execute(
                "SELECT answered_by,answer_json FROM agent_questions "
                "WHERE conversation_id=? AND call_key=? AND ask_index=0 "
                "AND status='answered'",
                [ctx.conversation_id, consent.call_key],
            )
        ).first()
        require(
            row is not None
            and row["answered_by"] == _identity(ctx.actor)
            and json.loads(row["answer_json"]) is answer,
            "Approval is missing or belongs to another actor.",
        )

    # Datasette Agent consumes answered questions when the tool completes.
    return answer is True and time.monotonic() < consent.expires_at


async def _revalidate(
    manager: Manager,
    state: State,
    ctx: ToolContext,
    consent: Consent,
    operation: Data,
    prompt: str,
    exposure: Data,
) -> None:
    require(not manager.stopping, "Parru is shutting down.")
    require(
        state.pending is consent and time.monotonic() < consent.expires_at,
        "Approval expired or was superseded.",
    )
    require(
        ctx.call_key == consent.call_key
        and ctx.conversation_id == state.conversation
        and _identity(ctx.actor) == state.owner,
        "Approval identity changed.",
    )
    generation = await authorize(
        ctx.datasette,
        ctx.actor,
        state.owner,
        state.conversation,
    )
    require(generation == state.conversation_generation, "Conversation changed.")
    state.observe_store()
    require(
        _digest(_config(ctx.datasette)) == state.config_generation == manager.generation,
        "Configuration changed. Request approval again.",
    )
    current = _scope(
        manager,
        state,
        ctx,
        consent.original_call_key,
        operation,
        exposure,
        prompt,
    )
    require(
        current == consent.scope
        and prompt == consent.prompt
        and consent.call_key == "parru:" + _digest([current, consent.nonce, consent.expires_at])
        and state.pending is consent
        and time.monotonic() < consent.expires_at,
        "Approval scope changed. Request approval again.",
    )
    state.pending = None


def _verify_grant(
    state: State,
    grant: ActiveGrant,
    headers: tuple[parru.HttpHeaderSecretRule, ...],
) -> Data:
    permissions = state.permissions()
    http = permissions["http"]
    require(
        http["allow_http_plaintext"] is False
        and http["allow_loopback"] is False
        and http["allow_private_ips"] is False
        and http["max_redirects"] == 0
        and http["legacy_allowed_hosts"] == []
        and http["approval_callback_registered"] is True
        and len(http["rules"]) == 1,
        "Unexpected effective network permissions.",
    )
    rule = http["rules"][0]
    route = grant.route
    installed = sorted(
        (header["header_name"].lower(), header["secret_ref"]) for header in rule["inject_headers"]
    )
    requested = sorted((header.header_name.lower(), header.secret_ref) for header in headers)
    require(
        rule["name"] == grant.grant_id
        and rule["approval"] == "prompt"
        and sorted(rule["hosts"]) == list(route.hosts)
        and sorted(rule["methods"]) == list(route.methods)
        and sorted(rule["path_prefixes"]) == list(route.path_prefixes)
        and rule["max_response_bytes"] == route.max_response_bytes
        and installed == requested
        and grant.active(),
        "Installed network policy differs from the approved policy.",
    )
    return permissions


def _activate(state: State, route: Route, exposure: Data) -> Data:
    state.verify_offline()
    headers = tuple(state.credentials[alias].header for alias in route.secret_aliases)
    grant = ActiveGrant(
        grant_id="parru-" + secrets.token_hex(12),
        actor_id=state.owner,
        conversation_id=state.conversation,
        session_id=state.session.session_id,
        store_generation=state.store_generation,
        config_generation=state.config_generation,
        authority_revision=state.authority_revision + 1,
        route=route,
        header_names=frozenset(header.header_name.lower() for header in headers),
        expires_at=time.monotonic() + route.duration_seconds,
    )
    rule = parru.HttpRule(
        name=grant.grant_id,
        hosts=route.hosts,
        methods=route.methods,
        path_prefixes=route.path_prefixes,
        inject_headers=headers,
        max_response_bytes=route.max_response_bytes,
        approval="prompt",
    )
    try:
        state.session.set_http_approval_callback(grant.approve)
        state.session.set_http_rules([rule])
        permissions = _verify_grant(state, grant, headers)
        with state.authority_lock:
            state.authority_revision = grant.authority_revision
            state.grant = grant
            state.active_http_rules = (rule,)
        state.monitor = asyncio.create_task(state.watch_grant(grant))
    except BaseException:
        grant.revoke()
        state.offline()
        raise
    return {
        "ok": True,
        "approved": True,
        "internet_access": True,
        **route.public(),
        "blast_radius_acknowledged": exposure,
        "permissions": permissions,
        "authority_revision": state.authority_revision,
        "store_generation": state.store_generation,
        "taint_revision": state.taint_revision,
    }


async def _peek_persisted(
    manager: Manager,
    cid: str,
    owner: str,
    original: str,
) -> str | None:
    async with manager.guard:
        return manager.persisted_consents.get((cid, owner, original))


async def _record_persisted(
    manager: Manager,
    cid: str,
    owner: str,
    original: str,
    call_key: str,
) -> None:
    key = (cid, owner, original)
    async with manager.guard:
        manager.persisted_consents[key] = call_key
        manager.persisted_consents.move_to_end(key)
        while len(manager.persisted_consents) > 1024:
            manager.persisted_consents.popitem(last=False)


async def _take_persisted(
    manager: Manager,
    cid: str,
    owner: str,
    original: str,
) -> str | None:
    async with manager.guard:
        return manager.persisted_consents.pop((cid, owner, original), None)


async def _resolve_evicted_persisted(
    ds: Datasette,
    ctx: ToolContext,
    call_key: str,
    declined_error: str,
) -> Data:
    internal = ds.get_internal_database()
    row = (
        await internal.execute(
            "SELECT status,answered_by,answer_json FROM agent_questions "
            "WHERE conversation_id=? AND call_key=? AND ask_index=0 "
            "AND status IN ('pending','answered')",
            [ctx.conversation_id, call_key],
        )
    ).first()
    await internal.execute_write(
        "UPDATE agent_questions SET status = "
        "CASE WHEN status='answered' THEN 'consumed' ELSE 'cancelled' END "
        "WHERE conversation_id=? AND call_key=? AND ask_index=0 "
        "AND status IN ('pending','answered')",
        [ctx.conversation_id, call_key],
    )
    if (
        row is not None
        and row["status"] == "answered"
        and row["answered_by"] == _identity(ctx.actor)
        and json.loads(row["answer_json"]) is False
    ):
        return {
            "ok": False,
            "approved": False,
            "internet_access": False,
            "error": declined_error,
        }
    raise Denied("Approval was superseded.")


async def _internet(
    manager: Manager,
    room: Room,
    ctx: ToolContext,
    args: Data,
) -> Data:
    ds = ctx.datasette
    cid = ctx.conversation_id
    original = ctx.call_key
    persisted = ctx.ask_user_callback is None
    recorded = await _peek_persisted(manager, cid, room.owner, original) if persisted else None
    async with manager.lease(ds, ctx.actor, cid, room, create=recorded is None) as state:
        if state is None:
            taken = await _take_persisted(manager, cid, room.owner, original)
            require(taken is not None, "Approval was superseded.")
            return await _resolve_evicted_persisted(
                ds,
                ctx,
                taken or "",
                "User declined internet access request.",
            )
        if state.active_http_rules or state.grant is not None:
            state.offline()
        else:
            state.verify_offline()
        route = _route(manager, state, args)
        exposure = state.exposure()
        prompt = _internet_prompt(state, route, exposure, args)
        scope = _scope(manager, state, ctx, original, route.public(), exposure, prompt)
        consent = await _prepare(ds, state, original, scope, prompt)
        if persisted:
            await _record_persisted(manager, cid, room.owner, original, consent.call_key)

    try:
        approved = await _ask(ctx, consent)
    except QuestionPending:
        raise
    except BaseException:
        if persisted:
            await _take_persisted(manager, cid, room.owner, original)
        raise
    if persisted:
        await _take_persisted(manager, cid, room.owner, original)

    async with manager.lease(ds, ctx.actor, cid, room, create=False) as state:
        if not approved:
            if state is not None and state.pending is consent:
                state.pending = None
            return {
                "ok": False,
                "approved": False,
                "internet_access": state is not None and state.online(),
                "error": "User declined internet access request.",
            }
        if state is None or state.pending is not consent:
            raise Denied("Approval was superseded.")
        current = _route(manager, state, args)
        exposure = state.exposure()
        prompt = _internet_prompt(state, current, exposure, args)
        await _revalidate(
            manager,
            state,
            ctx,
            consent,
            current.public(),
            prompt,
            exposure,
        )
        require(current == route, "Network policy changed. Request approval again.")
        result = _activate(state, current, exposure)
        return clean(result, state.session.secret_vault)


def _selection(identity: SourceIdentity, database: str, tables: list[str]) -> Data:
    return {
        "database": database,
        "tables": tables,
        "source_identity": _digest(
            [
                str(identity.path),
                identity.device,
                identity.inode,
                identity.schema_version,
                identity.tables,
            ]
        ),
    }


async def _send(
    manager: Manager,
    room: Room,
    ctx: ToolContext,
    args: Data,
) -> Data:
    ds = ctx.datasette
    cid = ctx.conversation_id
    database = name(args["database"])
    tables = _strings(args["tables"])
    original = ctx.call_key
    persisted = ctx.ask_user_callback is None
    cancel_event = threading.Event()
    prompt = (
        f"Copy all rows of {_json({'database': database, 'tables': tables})} "
        "into this sandbox? Internet access will be disabled first. "
        "Code can read and export the copy."
    )

    recorded = await _peek_persisted(manager, cid, room.owner, original) if persisted else None
    async with manager.lease(ds, ctx.actor, cid, room, create=recorded is None) as state:
        if state is None:
            taken = await _take_persisted(manager, cid, room.owner, original)
            require(taken is not None, "Approval was superseded.")
            return await _resolve_evicted_persisted(
                ds,
                ctx,
                taken or "",
                "User declined table transfer.",
            )
        if state.active_http_rules or state.grant is not None:
            state.offline()
        else:
            state.verify_offline()
        identity = await source(
            ds,
            ctx.actor,
            database,
            tables,
            manager.executor,
            cancel_event,
        )
        selection = _selection(identity, database, tables)
        scope = _scope(manager, state, ctx, original, selection, state.exposure(), prompt)
        consent = await _prepare(ds, state, original, scope, prompt)
        if persisted:
            await _record_persisted(manager, cid, room.owner, original, consent.call_key)

    try:
        approved = await _ask(ctx, consent)
    except QuestionPending:
        raise
    except BaseException:
        if persisted:
            await _take_persisted(manager, cid, room.owner, original)
        raise
    if persisted:
        await _take_persisted(manager, cid, room.owner, original)

    async with manager.lease(ds, ctx.actor, cid, room, create=False) as state:
        if not approved:
            if state is not None and state.pending is consent:
                state.pending = None
            return {
                "ok": False,
                "approved": False,
                "internet_access": state is not None and state.online(),
                "error": "User declined table transfer.",
            }
        if state is None or state.pending is not consent:
            raise Denied("Approval was superseded.")
        current = await source(
            ds,
            ctx.actor,
            database,
            tables,
            manager.executor,
            cancel_event,
        )
        require(current == identity, "Database changed. Request approval again.")
        await _revalidate(
            manager,
            state,
            ctx,
            consent,
            _selection(current, database, tables),
            prompt,
            state.exposure(),
        )
        state.offline()
        data = await worker(
            manager.executor,
            cancel_event,
            lambda: snapshot(current, tables, manager.copy, cancel_event),
        )
        verified = await source(
            ds,
            ctx.actor,
            database,
            tables,
            manager.executor,
            cancel_event,
        )
        require(verified == current, "Database changed during the transfer.")
        generation = await authorize(ds, ctx.actor, state.owner, cid)
        require(generation == state.conversation_generation, "Conversation changed.")
        require(
            _digest(_config(ds)) == state.config_generation,
            "Configuration changed during the transfer.",
        )
        vault = state.session.secret_vault
        require(vault is None or vault.redact_bytes(data) == data, "Sensitive data in snapshot.")
        folder = re.sub(r"[^A-Za-z0-9_-]", "_", database)[:64]
        guest_path = f"/inputs/{folder}/{secrets.token_hex(16)}.db"
        record = {
            "database": database,
            "tables": tables,
            "guest_path": guest_path,
            "size_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        require(
            len(_json([*state.copied_tables, record])) <= 48_000,
            "Copy metadata limit reached.",
        )
        require(not manager.stopping, "Parru is shutting down.")
        state.verify_offline()
        state.publication_pending = True
        try:
            state.session.write_guest_file(guest_path, data)
            published = state.session.stat_path(guest_path.lstrip("/"))
            require(
                published.kind == "byte_stream" and published.byte_length == len(data),
                "Input publication could not be verified.",
            )
            state.ledger.copy(record)
            state.workspace_revision += 1
            state.publication_pending = False
            state.exposure()
        except BaseException:
            state.retired = True
            raise
        result = {"ok": True, **record, "path": guest_path, **state.status()}
        return clean(result, vault)


def _export_path(value: object) -> tuple[str, str]:
    if not isinstance(value, str):
        raise Denied("Invalid guest path.")
    require(
        value.startswith("/work/")
        and len(value.encode()) <= 4096
        and value.isprintable()
        and "\\" not in value
        and "\0" not in value
        and "//" not in value
        and not value.endswith("/"),
        "Export a canonical path under /work/ only.",
    )
    parts = value.split("/")[2:]
    require(
        bool(parts)
        and all(part not in ("", ".", "..") and len(part.encode()) <= 255 for part in parts),
        "Invalid guest path component.",
    )
    return value, parts[-1]


def _export_schema(conn: sqlite3.Connection) -> None:
    conn.execute(EXPORTS)
    columns = {row[1] for row in conn.execute("PRAGMA main.table_info(parru_agent_exported_files)")}
    for column, statement in EXPORT_MIGRATIONS.items():
        if column not in columns:
            conn.execute(statement)
    conn.execute(
        "CREATE INDEX IF NOT EXISTS parru_agent_exported_files_conversation "
        "ON parru_agent_exported_files(conversation_id,revoked,expires_at)"
    )


@dataclass(frozen=True, slots=True)
class Artifact:
    file_id: str
    owner: str
    conversation: str
    conversation_generation: str
    filename: str
    sha256: str
    content: bytes
    created_at: str
    expires_at: str
    source_revision: int
    source_taint_revision: int


def _publish_artifact(
    conn: sqlite3.Connection,
    artifact: Artifact,
    aggregate: int,
) -> bool:
    _export_schema(conn)
    now = datetime.now(UTC).isoformat()
    conn.execute(
        "DELETE FROM parru_agent_exported_files "
        "WHERE revoked != 0 OR julianday(expires_at) <= julianday(?)",
        (now,),
    )
    cursor = conn.execute(
        """
        INSERT INTO parru_agent_exported_files (
            id,actor_id,conversation_id,conversation_generation,filename,
            sha256,size_bytes,content,created_at,expires_at,revoked,
            source_revision,source_taint_revision
        )
        SELECT ?,?,?,?,?,?,?,?,?,?,0,?,?
        WHERE EXISTS (
            SELECT 1 FROM agent_conversations
            WHERE id=? AND actor_id=? AND created_at=?
        )
        AND julianday(?) > julianday(?)
        AND (
            SELECT COALESCE(SUM(length(content)),0)
            FROM parru_agent_exported_files
            WHERE conversation_id=? AND revoked=0
            AND julianday(expires_at) > julianday(?)
        ) + ? <= ?
        """,
        (
            artifact.file_id,
            artifact.owner,
            artifact.conversation,
            artifact.conversation_generation,
            artifact.filename,
            artifact.sha256,
            len(artifact.content),
            artifact.content,
            artifact.created_at,
            artifact.expires_at,
            artifact.source_revision,
            artifact.source_taint_revision,
            artifact.conversation,
            artifact.owner,
            artifact.conversation_generation,
            artifact.expires_at,
            now,
            artifact.conversation,
            now,
            len(artifact.content),
            aggregate,
        ),
    )
    return cursor.rowcount == 1


async def _export(manager: Manager, state: State, ctx: ToolContext, value: object) -> Data:
    path, filename = _export_path(value)
    session = state.session
    key = path.lstrip("/")
    before = session.stat_path(key)
    require(
        before.kind == "byte_stream" and not before.has_conflicts,
        "Select a regular, conflict-free file.",
    )
    require(0 <= before.byte_length <= manager.export, "File too large.")
    revision = state.workspace_revision
    taint_revision = state.taint_revision
    data = session.read_guest_file(path)
    after = session.stat_path(key)
    require(
        before == after
        and len(data) == before.byte_length
        and len(data) <= manager.export
        and revision == state.workspace_revision
        and taint_revision == state.taint_revision,
        "File changed during export.",
    )
    vault = session.secret_vault
    if vault is not None:
        require(
            vault.redact_bytes(data) == data and vault.redact_text(path) == path,
            "Sensitive export.",
        )
    generation = await authorize(ctx.datasette, ctx.actor, state.owner, state.conversation)
    require(generation == state.conversation_generation, "Conversation changed.")
    require(
        _digest(_config(ctx.datasette)) == state.config_generation,
        "Configuration changed during export.",
    )
    now = datetime.now(UTC)
    artifact = Artifact(
        file_id=secrets.token_hex(16),
        owner=state.owner,
        conversation=state.conversation,
        conversation_generation=generation,
        filename=filename,
        sha256=hashlib.sha256(data).hexdigest(),
        content=data,
        created_at=now.isoformat(),
        expires_at=(now + timedelta(seconds=manager.export_ttl)).isoformat(),
        source_revision=revision,
        source_taint_revision=taint_revision,
    )
    internal = ctx.datasette.get_internal_database()
    stored = await internal.execute_write_fn(
        lambda conn: _publish_artifact(conn, artifact, manager.aggregate)
    )
    require(stored is True, "Conversation export limit reached or authorization changed.")
    url = ctx.datasette.urls.path(f"/-/parru/export/{artifact.file_id}")
    return {
        "ok": True,
        "path": path,
        "file_name": filename,
        "size_bytes": len(data),
        "sha256": artifact.sha256,
        "expires_at": artifact.expires_at,
        "source_revision": artifact.source_revision,
        "source_taint_revision": artifact.source_taint_revision,
        "download_url": url,
        "_html": f'<a href="{html.escape(url)}" download>{html.escape(filename)}</a>',
    }


async def download(datasette: Datasette, request: WebRequest) -> Response:
    headers = {
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "private, no-store",
    }
    if request.method not in {"GET", "HEAD"}:
        return Response(b"", status=405, headers={**headers, "Allow": "GET, HEAD"})
    missing = Response(b"", status=404, headers=headers)
    try:
        actor = request.actor
        owner = _identity(actor)
        if actor is None or not await allowed(datasette, actor, PERMISSION):
            return missing
        internal = datasette.get_internal_database()
        if not await internal.table_exists("parru_agent_exported_files"):
            return missing
        if not await internal.table_exists("agent_conversations"):
            return missing
        file_id = request.url_vars["file_id"]
        row = (
            await internal.execute(
                "SELECT conversation_id,conversation_generation,filename,sha256,"
                "size_bytes,expires_at,revoked "
                "FROM parru_agent_exported_files WHERE id=? AND actor_id=?",
                [file_id, owner],
            )
        ).first()
        if row is None or row["revoked"] != 0:
            return missing
        expires = datetime.fromisoformat(row["expires_at"])
        if expires.tzinfo is None or expires <= datetime.now(UTC):
            return missing
        conversation = (
            await internal.execute(
                "SELECT actor_id,created_at FROM agent_conversations WHERE id=?",
                [row["conversation_id"]],
            )
        ).first()
        if (
            conversation is None
            or conversation["actor_id"] != owner
            or str(conversation["created_at"]) != row["conversation_generation"]
        ):
            return missing
        if not await allowed(datasette, actor, PERMISSION):
            return missing
        result = (
            await internal.execute(
                """
                SELECT f.filename,f.size_bytes,f.sha256,f.expires_at,f.content
                FROM parru_agent_exported_files AS f
                JOIN agent_conversations AS c
                  ON c.id=f.conversation_id
                 AND c.actor_id=f.actor_id
                 AND c.created_at=f.conversation_generation
                WHERE f.id=? AND f.actor_id=? AND f.conversation_id=?
                  AND f.conversation_generation=? AND f.revoked=0
                  AND f.size_bytes=length(f.content)
                  AND f.size_bytes BETWEEN 0 AND ?
                  AND julianday(f.expires_at)>julianday(?)
                """,
                [
                    file_id,
                    owner,
                    row["conversation_id"],
                    row["conversation_generation"],
                    8 * MIB,
                    datetime.now(UTC).isoformat(),
                ],
            )
        ).first()
        if result is None:
            return missing
        expiry = datetime.fromisoformat(result["expires_at"])
        if expiry.tzinfo is None or expiry <= datetime.now(UTC):
            return missing
        filename = name(result["filename"])
        if "/" in filename or "\\" in filename or filename in {".", ".."}:
            return missing
        body = result["content"]
        if (
            not isinstance(body, bytes)
            or len(body) != result["size_bytes"]
            or hashlib.sha256(body).hexdigest() != result["sha256"]
        ):
            return missing
        headers["Content-Disposition"] = "attachment; filename*=UTF-8''" + quote(
            filename,
            safe="",
        )
        headers["Content-Length"] = str(result["size_bytes"])
        return Response(
            body if request.method == "GET" else b"",
            headers=headers,
            content_type="application/octet-stream",
        )
    except Denied, TypeError, ValueError:
        return missing
    except Exception as exc:
        # Keep storage diagnostics separate from the client response. Do not
        # log the request, SQL parameters, file contents or exception text.
        logging.getLogger(__name__).warning("Download failed (%s)", type(exc).__name__)
        return missing


def _stream_state_matches(state: State, ticket: StreamTicket) -> bool:
    return (
        not state.retired
        and not state.session.is_closed
        and state.owner == ticket.owner
        and state.conversation == ticket.conversation
        and state.conversation_generation == ticket.conversation_generation
        and state.session.session_id == ticket.session_id
        and state.store_generation == ticket.store_generation
        and state.config_generation == ticket.config_generation
        and state.workspace_revision == ticket.workspace_revision
        and state.authority_revision == ticket.authority_revision
    )


async def _stream_authorize(
    ds: Datasette, actor: Data, ticket: StreamTicket, tables: set[str]
) -> None:
    generation = await authorize(ds, actor, ticket.owner, ticket.conversation)
    require(generation == ticket.conversation_generation, "Conversation changed.")
    resource = DatabaseResource(ticket.database)
    require(await allowed(ds, actor, "view-database", resource), "Database access revoked.")
    require(await allowed(ds, actor, "execute-sql", resource), "SQL access revoked.")
    for table in sorted(tables):
        require(
            await allowed(ds, actor, "view-table", TableResource(ticket.database, table)),
            "Table access revoked.",
        )


def _stream_code(ticket: StreamTicket, rows: int) -> str:
    database = repr(ticket.database)
    sql = repr(ticket.sql)
    return (
        "import json as _parru_stream_json\n"
        f"for _parru_stream_batch in db.iter_query({database}, {sql}, "
        f"max_rows={rows}, batch_size=1):\n"
        "    _parru_stream_line = _parru_stream_json.dumps(_parru_stream_batch, "
        "ensure_ascii=True, separators=(',', ':')) + '\\n'\n"
        "    for _parru_stream_offset in range("
        f"0, len(_parru_stream_line), {STREAM_CHUNK_CAP}):\n"
        "        asgi_emit(_parru_stream_line["
        f"_parru_stream_offset:_parru_stream_offset + {STREAM_CHUNK_CAP}])\n"
    )


async def _watch_stream_disconnect(request: WebRequest, sink: StreamSink) -> None:
    while not sink.stopped.is_set():
        event = await request.receive()
        if event.get("type") == "http.disconnect":
            sink.cancel_response()
            return


async def _expire_stream(sink: StreamSink) -> None:
    await asyncio.sleep(STREAM_LIFETIME_SECONDS)
    sink.cancel_response()


async def _stream_body(
    ds: Datasette,
    request: WebRequest,
    actor: Data,
    manager: Manager,
    ticket: StreamTicket,
) -> AsyncGenerator[bytes]:
    async with (
        manager.room(ticket.owner, ticket.conversation, ticket.conversation_generation) as room,
        manager.lease(ds, actor, ticket.conversation, room, create=False) as state,
    ):
        if state is None or not _stream_state_matches(state, ticket):
            raise Denied("Stream ticket is stale.")
        state.verify_offline()
        await _stream_authorize(ds, actor, ticket, set())
        vault = state.session.secret_vault
        sink = StreamSink(
            loop=asyncio.get_running_loop(),
            queue=asyncio.Queue(maxsize=1),
            stopped=asyncio.Event(),
            redactor=vault.new_redaction_stream() if vault is not None else None,
            max_bytes=ticket.max_bytes,
            response_task=asyncio.current_task(),
        )
        status = clean(state.status(), vault)
        cancel_event = threading.Event()
        source_tables: set[str] = set()
        source_lock = threading.Lock()

        def record_source(database: str, tables: tuple[str, ...]) -> None:
            state.ledger.query(database, tables)
            if database == ticket.database:
                with source_lock:
                    source_tables.update(tables)

        invocation = Invocation(
            ds=ds,
            actor=dict(actor),
            loop=asyncio.get_running_loop(),
            owner=state.owner,
            conversation=state.conversation,
            conversation_generation=state.conversation_generation,
            copies=status["copied_tables"],
            permissions=status["permissions"],
            vault=vault,
            max_rows=manager.rows,
            executor=manager.executor,
            cancel_event=cancel_event,
            online=state.online,
            revoke_for_query=state.revoke_for_query,
            taint=record_source,
        )
        state.pending = None
        state.workspace_revision += 1
        state.session.set_turn_timeout_ms(STREAM_LIFETIME_SECONDS * 1000)
        state.stream_sink = sink
        disconnect = asyncio.create_task(_watch_stream_disconnect(request, sink))
        lifetime = asyncio.create_task(_expire_stream(sink))
        # Registration evaluates a guest bootstrap. Own its worker until it exits,
        # even if the client disconnects before the query turn starts.
        refresh = asyncio.create_task(
            asyncio.to_thread(state.session.add_func_async, "asgi_emit", state.asgi_emit)
        )
        tasks: list[asyncio.Task[Any]] = [disconnect, lifetime, refresh]
        evaluation = None
        try:
            await asyncio.shield(refresh)
            if sink.stopped.is_set() or disconnect.done() or lifetime.done():
                state.retired = True
                state.signal_revoke()
                return
            state.controller.bind(invocation)
            evaluation = asyncio.create_task(
                state.session.eval_cell_async(_stream_code(ticket, manager.rows))
            )
            tasks.append(evaluation)
            while True:
                chunk_task = asyncio.create_task(sink.queue.get())
                try:
                    done, _ = await asyncio.wait(
                        (chunk_task, evaluation, disconnect, lifetime),
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    if disconnect in done or lifetime in done or sink.stopped.is_set():
                        state.retired = True
                        return
                    if chunk_task in done:
                        chunk = chunk_task.result()
                        with source_lock:
                            tables = set(source_tables)
                        await _stream_authorize(ds, actor, ticket, tables)
                        if sink.stopped.is_set():
                            state.retired = True
                            return
                        yield chunk
                        continue
                finally:
                    if not chunk_task.done():
                        chunk_task.cancel()
                        tasks.append(chunk_task)
                if not sink.queue.empty():
                    continue
                reply = await evaluation
                if (
                    reply.interpreter_reset
                    or reply.cancelled
                    or state.session.is_closed
                    or not reply.succeeded
                ):
                    state.retired = True
                    state.signal_revoke()
                    raise Denied("Stream evaluation failed.")
                state.observe_store()
                state.ledger.inventory(state.inventory())
                tail = bytes(sink.redactor.end_region()) if sink.redactor is not None else b""
                require(
                    sink.total_bytes + len(tail) <= sink.max_bytes,
                    "Stream byte limit reached.",
                )
                if tail:
                    with source_lock:
                        tables = set(source_tables)
                    for offset in range(0, len(tail), STREAM_CHUNK_CAP):
                        await _stream_authorize(ds, actor, ticket, tables)
                        if sink.stopped.is_set():
                            state.retired = True
                            return
                        yield tail[offset : offset + STREAM_CHUNK_CAP]
                return
        finally:
            sink.stopped.set()
            cancel_event.set()
            disconnect.cancel()
            lifetime.cancel()
            if evaluation is None or not evaluation.done():
                state.retired = True
                state.signal_revoke()
                if evaluation is not None:
                    evaluation.cancel()
                elif not refresh.done():
                    with suppress(Exception):
                        cell = state.session.active_cell_id
                        if cell is not None:
                            state.session.cancel(cell)

            async def drain_stream() -> None:
                try:
                    await asyncio.gather(*tasks, return_exceptions=True)
                    await state.drain_turn(invocation)
                finally:
                    state.stream_sink = None

            await _finish_cleanup(asyncio.create_task(drain_stream()))


async def stream_query(datasette: Datasette, request: WebRequest) -> Response:
    headers = {
        "Cache-Control": "private, no-store",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; sandbox",
    }
    if request.method != "GET":
        return Response(b"", status=405, headers={**headers, "Allow": "GET"})
    missing = Response(b"", status=404, headers=headers)
    try:
        actor = request.actor
        if not isinstance(actor, dict):
            raise Denied("Invalid actor.")
        owner = _identity(actor)
        manager = vars(datasette).get("_parru_manager")
        if not isinstance(manager, Manager):
            raise Denied("No active Parru manager.")
        ticket_id = request.url_vars["ticket_id"]
        async with manager.guard:
            now = time.monotonic()
            manager.stream_tickets = {
                key: item for key, item in manager.stream_tickets.items() if item.expires_at > now
            }
            ticket = manager.stream_tickets.get(ticket_id)
            if ticket is None or ticket.owner != owner:
                raise Denied("Unknown stream ticket.")
        await _stream_authorize(datasette, actor, ticket, set())
        require(_digest(_config(datasette)) == ticket.config_generation, "Configuration changed.")
        async with manager.guard:
            state = manager.live.get(ticket.conversation)
            require(
                not manager.stopping
                and manager.stream_tickets.get(ticket_id) is ticket
                and state is not None
                and _stream_state_matches(state, ticket),
                "Stream ticket is stale.",
            )
            del manager.stream_tickets[ticket_id]
        response = Response.stream(
            _stream_body(datasette, request, actor, manager, ticket),
            headers=headers,
            content_type="application/x-ndjson; charset=utf-8",
        )
        if not isinstance(response, Response):
            raise Denied("Unable to open stream.")
        return response
    except Denied, KeyError, TypeError, ValueError:
        return missing
    except Exception as exc:
        # Do not include the ticket, SQL or exception text in diagnostics.
        logging.getLogger(__name__).warning("Stream setup failed (%s)", type(exc).__name__)
        return missing


@hookimpl
def register_routes() -> list[tuple[str, Callable[[Datasette, WebRequest], Any]]]:
    return [(ROUTE, download), (STREAM_ROUTE, stream_query)]


def _restore(state: State, key: str) -> Data:
    session = state.session
    require(
        any(item["snapshot_uuid"] == key for item in session.list_snapshots()),
        "Unknown snapshot.",
    )
    state.offline()
    state.verify_offline()
    state.workspace_revision += 1
    try:
        session.reset_state()
        state.generation_counter += 1
        restored = session.restore_snapshot(key, include_inputs=False)
        state.ledger.restored(key)
        state.exposure()
        telemetry = session.telemetry()
        current = getattr(telemetry, "store_generation", None)
        state.store_generation = current if type(current) is int else state.generation_counter
        state.verify_offline()
    except BaseException:
        state.retired = True
        raise
    return {
        "ok": True,
        "snapshot_id": key,
        "include_inputs": False,
        "interpreter_reset": True,
        "restore": restored,
        **state.status(),
    }


async def _dispatch(
    tool: str,
    ctx: ToolContext,
    manager: Manager,
    state: State,
    args: Data,
) -> Data:
    session = state.session
    match tool:
        case "run_python":
            return await _run(manager, state, ctx, args)
        case "stream_query":
            return await _issue_stream(manager, state, ctx, args)
        case "export_file":
            return await _export(manager, state, ctx, args["path"])
        case "snapshot":
            label = name(args["label"]) if "label" in args else None
            state.ledger.inventory(state.inventory())
            receipt = session.create_snapshot(label=label)
            key = str(receipt["snapshot_uuid"])
            state.ledger.checkpoint(key)
            state.pending = None
            state.workspace_revision += 1
            return {
                "ok": True,
                "snapshot_id": key,
                "label": label,
                "snapshot": receipt,
                **state.status(),
            }
        case "restore_snapshot":
            return _restore(state, name(args["snapshot_id"]))
        case "disable_internet":
            permissions = state.offline()
            return {
                "ok": True,
                "internet_access": False,
                "audit_events_count": len(session.http_audit_log()),
                "authority_revision": state.authority_revision,
                "permissions": permissions,
            }
        case _:
            raise Denied("Unknown Parru tool.")


def _validate(fields: Data, required: list[str], arguments: Data) -> None:
    require(set(required) <= arguments.keys() <= fields.keys())
    for key, value in arguments.items():
        schema = fields[key]
        kind = schema["type"]
        if kind == "boolean":
            require(type(value) is bool)
        elif kind == "integer":
            number(value, schema["minimum"], schema["maximum"])
        elif kind == "string":
            require(
                isinstance(value, str)
                and 0 < len(value) <= schema.get("maxLength", 4096)
                and "\0" not in value,
                "Invalid string argument.",
            )
        elif kind == "array":
            _strings(value, schema["minItems"])
        else:
            raise Denied("Unsupported argument type.")


def _failure(tool: str) -> str:
    message = "Parru operation failed. Check the session and server configuration."
    if tool == "run_python":
        return _json(
            {
                "ok": False,
                "error": message,
                "interpreter_reset": True,
                "stdout": "",
                "stderr": "",
                "result": None,
                "exception": {"type": "SandboxError", "message": message},
                "truncated": False,
                "copied_tables": [],
                "internet_access": False,
                "permissions": {},
                "telemetry": {},
            }
        )
    return _json({"ok": False, "error": message})


def _tool(
    app: Datasette,
    tool: str,
    description: str,
    fields: Data,
    required: list[str],
) -> AgentTool:
    from datasette_agent.questions import QuestionPending, QuestionsNotSupported
    from datasette_agent.tools import AgentTool

    async def run(
        datasette: Datasette,
        actor: Data,
        context: ToolContext,
        **kwargs: Any,
    ) -> str:
        try:
            require(
                datasette is app
                and context.datasette is datasette
                and context.actor == actor
                and context.tool_name == f"parru_{tool}",
                "Invalid invocation context.",
            )
            cid = name(context.conversation_id)
            owner = _identity(actor)
            generation = await authorize(datasette, actor, owner, cid)
            manager = _manager(datasette)
            async with manager.room(owner, cid, generation) as room:
                if tool == "disable_internet":
                    await manager.signal(owner, cid, generation)
                _validate(fields, required, kwargs)

                if tool == "request_internet":
                    return _json(await _internet(manager, room, context, kwargs))
                if tool == "send_tables":
                    return _json(await _send(manager, room, context, kwargs))

                async with manager.lease(
                    datasette,
                    actor,
                    cid,
                    room,
                    reset=kwargs.get("reset_context", False),
                ) as state:
                    reply = await _dispatch(tool, context, manager, state, kwargs)
                    return _json(clean(reply, state.session.secret_vault))
        except QuestionPending:
            raise
        except QuestionsNotSupported:
            return _json(
                {
                    "ok": False,
                    "internet_access": False,
                    "error": "Interactive human approval is required.",
                }
            )
        except Denied as exc:
            return _json({"ok": False, "code": exc.code, "error": str(exc)})
        except Exception:
            return _failure(tool)

    return AgentTool(
        name=f"parru_{tool}",
        description=description,
        input_schema={
            "type": "object",
            "properties": fields,
            "required": required,
            "additionalProperties": False,
        },
        fn=run,
        required_permission=PERMISSION,
    )


@hookimpl
def register_agent_tools(datasette: Datasette) -> list[AgentTool]:
    string = {"type": "string", "minLength": 1}
    boolean = {"type": "boolean", "default": False}
    array = {
        "type": "array",
        "items": string,
        "minItems": 1,
        "maxItems": 32,
        "uniqueItems": True,
    }
    return [
        _tool(
            datasette,
            "run_python",
            "Run persistent Wasm64 Python. Use db.list_databases(), db.schema(database, table), "
            "db.query(database, sql, params), db.iter_query(database, sql, params, batch_size=32), "
            "request.permissions() and /work/. "
            "Database queries require offline execution. Reset discards all files and state.",
            {
                "code": {**string, "maxLength": 262144},
                "show_result": boolean,
                "reset_context": boolean,
                "timeout_seconds": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 300,
                    "default": 120,
                },
            },
            ["code"],
        ),
        _tool(
            datasette,
            "stream_query",
            "Create a short-lived, single-use NDJSON stream for an offline read-only SQL query. "
            "The URL streams db.iter_query() batches on demand and is bound to this conversation.",
            {
                "database": string,
                "sql": {**string, "maxLength": SQL_CAP},
                "max_bytes": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 8 * MIB,
                },
            },
            ["database", "sql"],
        ),
        _tool(
            datasette,
            "send_tables",
            "Ask to copy selected ordinary SQLite tables into read-only /inputs/ offline.",
            {"database": string, "tables": array},
            ["database", "tables"],
        ),
        _tool(
            datasette,
            "export_file",
            "Export one canonical /work/ file for the current conversation owner.",
            {"path": string},
            ["path"],
        ),
        _tool(
            datasette,
            "snapshot",
            "Save a PatchFS checkpoint with conservative source history.",
            {"label": string},
            [],
        ),
        _tool(
            datasette,
            "restore_snapshot",
            "Revoke internet access, reset Python globals and restore writable files "
            "while preserving current read-only inputs.",
            {"snapshot_id": string},
            ["snapshot_id"],
        ),
        _tool(
            datasette,
            "request_internet",
            "Revoke existing access and ask for a time-limited HTTPS grant. "
            "Use configured credential aliases only.",
            {
                "hosts": array,
                "methods": {
                    **array,
                    "items": {"type": "string", "enum": METHODS},
                    "default": ["GET"],
                },
                "path_prefixes": {**array, "default": ["/"]},
                "secret_aliases": {**array, "minItems": 0, "default": []},
                "max_response_bytes": {
                    "type": "integer",
                    "minimum": 1024,
                    "maximum": 16 * MIB,
                    "default": MIB,
                },
                "reason": {**string, "maxLength": 255},
            },
            ["hosts"],
        ),
        _tool(
            datasette,
            "disable_internet",
            "Immediately revoke HTTPS approval and verify the offline policy.",
            {},
            [],
        ),
    ]
