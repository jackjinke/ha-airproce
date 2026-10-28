"""Async Socket B listener, confirmed commands, and silence recovery."""

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
import logging
import socket
import time

from homeassistant.core import HomeAssistant

from .models import AirProceDeviceState, LocalBridgeConfig
from .protocol import (
    COMMANDS, CONTROL_SPEED_INDEX, STATUS_QUERY, FrameParser, PurifierState,
    decode_state, state_to_device_state,
)

_LOGGER = logging.getLogger(__name__)
_ACK_TIMEOUT = 2.2
_STATE_TIMEOUT = 1.5
_STATE_RETRY_TIMEOUT = 2.0
_WATCHDOG_INTERVAL = 5.0
_WATCHDOG_RETRY_DELAY = 2.0


@dataclass(eq=False, slots=True)
class _Connection:
    writer: asyncio.StreamWriter
    connected_at: float = field(default_factory=time.monotonic)
    disconnected: asyncio.Event = field(default_factory=asyncio.Event)
    state_event: asyncio.Event = field(default_factory=asyncio.Event)
    pending_acks: dict[bytes, asyncio.Event] = field(default_factory=dict)


class AirProceLocalServer:
    """Own one purifier connection; all methods run on HA's event loop.

    Commands raise ConnectionError on disconnect/replacement and TimeoutError
    when ACK or fresh-state confirmation is missing. Listeners take no args
    and read device_state; async_add_listener is synchronous registration.
    """

    def __init__(self, hass: HomeAssistant, config: LocalBridgeConfig) -> None:
        self.hass = hass
        self.config = config
        self.last_state: PurifierState | None = None
        self.last_manual_speed = 1
        self.last_state_at = 0.0
        self.state_counter = 0
        self._server: asyncio.Server | None = None
        self._connection: _Connection | None = None
        self._command_lock = asyncio.Lock()
        self._listeners: set[Callable[[], None]] = set()
        self._clients: set[asyncio.Task] = set()
        self._watchdog: asyncio.Task | None = None
        self._stopping = True

    @property
    def connected(self) -> bool:
        connection = self._connection
        return connection is not None and not connection.disconnected.is_set()

    @property
    def device_state(self) -> AirProceDeviceState:
        return state_to_device_state(
            self.config, self.last_state, self.connected and self.last_state_at > 0
        )

    def async_add_listener(self, callback: Callable[[], None]) -> Callable[[], None]:
        self._listeners.add(callback)
        return lambda: self._listeners.discard(callback)

    def _notify(self) -> None:
        for callback in tuple(self._listeners):
            try:
                callback()
            except Exception:
                _LOGGER.exception("AirProce local state listener failed")

    async def async_start(self) -> None:
        if self._server is not None:
            return
        self._server = await asyncio.start_server(
            self._handle_client, self.config.listen_host, self.config.listen_port,
            reuse_address=True,
        )
        self._stopping = False
        self._watchdog = asyncio.create_task(
            self._watchdog_loop(), name=f"airproce-watchdog-{self.config.device_id}"
        )

    async def async_stop(self) -> None:
        self._stopping = True
        server = self._server
        self._server = None
        if server is not None:
            server.close()
        if self._connection is not None:
            self._disconnect(self._connection)
        tasks = list(self._clients)
        if self._watchdog is not None:
            tasks.append(self._watchdog)
            self._watchdog = None
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        # Modern asyncio waits for accepted transports as well as the listener.
        # Disconnect sessions and finish their handlers before awaiting it.
        if server is not None:
            await server.wait_closed()

    def _disconnect(self, connection: _Connection) -> None:
        connection.disconnected.set()
        connection.writer.close()
        if self._connection is connection:
            self._connection = None
            self._notify()

    def _require_connection(self, connection: _Connection) -> None:
        if self._connection is not connection or connection.disconnected.is_set():
            raise ConnectionError("AirProce Socket B disconnected or was replaced")

    async def _send(self, connection: _Connection, data: bytes) -> None:
        self._require_connection(connection)
        connection.writer.write(data)
        await connection.writer.drain()
        self._require_connection(connection)

    async def _wait_event(
        self, connection: _Connection, event: asyncio.Event, timeout: float, label: str
    ) -> None:
        self._require_connection(connection)
        event_task = asyncio.create_task(event.wait())
        disconnect_task = asyncio.create_task(connection.disconnected.wait())
        try:
            done, _ = await asyncio.wait(
                (event_task, disconnect_task), timeout=timeout,
                return_when=asyncio.FIRST_COMPLETED,
            )
            self._require_connection(connection)
            if event_task not in done:
                raise TimeoutError(f"AirProce {label} timed out after {timeout}s")
        finally:
            event_task.cancel()
            disconnect_task.cancel()
            await asyncio.gather(event_task, disconnect_task, return_exceptions=True)

    async def _query_state(self, connection: _Connection, timeout: float) -> None:
        before = self.state_counter
        connection.state_event.clear()
        await self._send(connection, STATUS_QUERY)
        deadline = asyncio.get_running_loop().time() + timeout
        while self.state_counter <= before:
            await self._wait_event(
                connection, connection.state_event,
                max(0.0, deadline - asyncio.get_running_loop().time()), "state confirmation",
            )
            connection.state_event.clear()
        self._require_connection(connection)

    def _context_speed(self) -> int:
        if self.last_state is not None and 1 <= self.last_state.raw_speed_code <= 6:
            return self.last_state.raw_speed_code
        return self.last_manual_speed

    async def async_send_command(self, name: str, contextual_speed: int | None = None) -> None:
        if name not in COMMANDS:
            raise ValueError(f"Unknown AirProce command: {name}")
        async with self._command_lock:
            connection = self._connection
            if connection is None:
                raise ConnectionError("AirProce Socket B is not connected")
            command = COMMANDS[name]
            if name in ("auto", "sleep"):
                speed = self._context_speed() if contextual_speed is None else contextual_speed
                if isinstance(speed, bool) or not isinstance(speed, int) or speed not in range(1, 7):
                    raise ValueError("Context speed must be 1..6")
                mutable = bytearray(command)
                mutable[CONTROL_SPEED_INDEX] = speed
                command = bytes(mutable)
            sequence = command[4:6]
            ack = asyncio.Event()
            connection.pending_acks[sequence] = ack
            try:
                await self._send(connection, command)
                await self._wait_event(connection, ack, _ACK_TIMEOUT, f"ACK for {name}")
                try:
                    await self._query_state(connection, _STATE_TIMEOUT)
                except TimeoutError:
                    await self._query_state(connection, _STATE_RETRY_TIMEOUT)
            finally:
                connection.pending_acks.pop(sequence, None)

    async def async_set_speed(self, rank: int) -> None:
        if isinstance(rank, bool) or not isinstance(rank, int) or rank not in range(1, 7):
            raise ValueError("Fan speed must be 1..6")
        await self.async_send_command(f"fan_{rank}")

    async def async_set_preset(self, preset: str) -> None:
        if preset == "manual":
            await self.async_set_speed(self.last_manual_speed)
        elif preset in ("smart", "sleep"):
            await self.async_send_command("auto" if preset == "smart" else "sleep")
        else:
            raise ValueError(f"Unsupported fan preset: {preset!r}")

    async def async_set_power(self, on: bool) -> None:
        await self.async_send_command("power_on" if on else "power_off")

    async def _initial_query(self, connection: _Connection) -> None:
        await asyncio.sleep(0.5)
        try:
            async with self._command_lock:
                await self._send(connection, STATUS_QUERY)
        except (ConnectionError, OSError):
            self._disconnect(connection)

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.current_task()
        self._clients.add(task)
        connection = _Connection(writer)
        initial_query: asyncio.Task | None = None
        try:
            peer = writer.get_extra_info("peername")
            if self._stopping or not peer or peer[0] != self.config.usr_host:
                return
            sock = writer.get_extra_info("socket")
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            for name, value in (("TCP_KEEPIDLE", 60), ("TCP_KEEPINTVL", 10), ("TCP_KEEPCNT", 3)):
                option = getattr(socket, name, None)
                if option is not None:
                    try:
                        sock.setsockopt(socket.IPPROTO_TCP, option, value)
                    except OSError:
                        _LOGGER.debug("Cannot set TCP option %s", name, exc_info=True)
            # Invalidate the old session before publishing the replacement. Its
            # delayed query, ACKs, and finally block cannot affect this session.
            if self._connection is not None:
                self._disconnect(self._connection)
            self._connection = connection
            self.last_state_at = 0.0
            self._notify()
            initial_query = asyncio.create_task(self._initial_query(connection))
            parser = FrameParser()
            while data := await reader.read(4096):
                if self._connection is not connection:
                    break
                for frame in parser.feed(data):
                    if len(frame) == 16 and frame[:4] == b"\x00\x09\xff\xf9":
                        ack = connection.pending_acks.get(frame[4:6])
                        if ack is not None:
                            ack.set()
                        continue
                    state = decode_state(frame)
                    if state is None:
                        continue
                    self.last_state = state
                    self.last_state_at = time.monotonic()
                    if state.mode == "manual":
                        self.last_manual_speed = state.speed
                    self.state_counter += 1
                    connection.state_event.set()
                    self._notify()
        except (ConnectionError, OSError):
            if not self._stopping:
                _LOGGER.debug("AirProce Socket B connection failed", exc_info=True)
        finally:
            self._disconnect(connection)
            if initial_query is not None:
                initial_query.cancel()
                await asyncio.gather(initial_query, return_exceptions=True)
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass
            self._clients.discard(task)

    async def _watchdog_loop(self) -> None:
        while True:
            await asyncio.sleep(_WATCHDOG_INTERVAL)
            connection = self._connection
            if connection is None:
                continue
            reference = self.last_state_at or connection.connected_at
            if time.monotonic() - reference < self.config.watchdog_silence:
                continue
            async with self._command_lock:
                try:
                    self._require_connection(connection)
                    # A queued command may already have refreshed the state.
                    if time.monotonic() - (self.last_state_at or connection.connected_at) < self.config.watchdog_silence:
                        continue
                    try:
                        await self._query_state(connection, self.config.watchdog_timeout)
                    except TimeoutError:
                        await asyncio.sleep(_WATCHDOG_RETRY_DELAY)
                        await self._query_state(connection, self.config.watchdog_timeout)
                except (TimeoutError, ConnectionError, OSError):
                    _LOGGER.warning("Closing stale AirProce Socket B session")
                    self._disconnect(connection)
