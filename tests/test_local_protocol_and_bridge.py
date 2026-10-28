"""Wire-level regressions using independent encoders and real loopback peers.

Failure modes: malformed report envelopes, fragmented/coalesced input, invalid
control context, wrong ACK, missing fresh status, disconnect during a command,
replacement-session isolation, stale watchdog sessions, and shutdown leaks.
"""

import asyncio
from dataclasses import asdict, replace
import json
import struct
import time

from homeassistant.core import HomeAssistant
import pytest

from custom_components.airproce import local_bridge
from custom_components.airproce.local_bridge import AirProceLocalServer
from custom_components.airproce.models import LocalBridgeConfig
from custom_components.airproce.protocol import FrameParser, decode_state, state_to_device_state


def report(speed=4, mode=1, *, panel=False, pm25=9, temperature=302, humidity=521, voc=41):
    """Encode the captured UART layout without calling production encoders."""
    state = struct.pack("!HHHHHHBBBBI", pm25, 1, temperature, humidity, voc, 0, speed, mode, 1, 0x11, 0)
    if panel:
        return struct.pack("!HHHBQ", 28, 9, 300, 0, 123456) + state
    return struct.pack("!HHHHQ", 29, 0xfffc, 300, 200, 123456) + state


def ack(sequence):
    return struct.pack("!HH2sHQ", 9, 0xfff9, sequence, 200, 123456)


def config(**changes):
    return replace(LocalBridgeConfig(
        device_name="Bedroom", device_model="AI-600", device_id="loopback-purifier",
        usr_host="127.0.0.1", usr_web_port=80, usr_username="admin", usr_password="admin",
        ha_host="127.0.0.1", listen_host="127.0.0.1", listen_port=0,
        auto_provision=False, watchdog_silence=45, watchdog_timeout=5,
    ), **changes)


@pytest.fixture
def evidence(tmp_path, request):
    record = {
        "test": request.node.nodeid,
        "rerun": f"/tmp/airproce-verify/bin/python -m pytest {request.node.nodeid} -v",
        "inputs": [], "results": [],
    }
    try:
        yield record
    finally:
        (tmp_path / "local-transport.json").write_text(json.dumps(record, indent=2))


def test_report_modes_and_mapping(evidence):
    cfg = config()
    for speed, mode, expected_mode, expected_rank, expected_power in (
        *((rank, 1, "manual", rank, True) for rank in range(1, 7)),
        (6, 2, "auto", 6, True), (0xff, 2, "auto", 0, True),
        (4, 0x20, "sleep", 4, True), (3, 0x21, "sleep", 3, True),
        (2, 0x22, "sleep", 2, True), (0xff, 0x11, "off", 0, False),
    ):
        for panel in (False, True):
            frame = report(speed, mode, panel=panel)
            evidence["inputs"].append(frame.hex())
            decoded = decode_state(frame)
            assert decoded is not None
            assert (decoded.mode, decoded.speed, decoded.power) == (expected_mode, expected_rank, expected_power)
            state = state_to_device_state(cfg, decoded, True)
            assert (state.pm25, state.temperature, state.humidity, state.voc) == (9, 30.2, 52.1, .041)
            assert state.mode == {"manual": 1, "auto": 2, "sleep": 20, "off": 10}[expected_mode]
            assert (state.rank, state.is_on, state.online) == (expected_rank, expected_power, True)
            assert (state.uuid, state.name, state.model, state.series) == ("loopback-purifier", "Bedroom", "AI-600", "AI")
            assert state.configuration_url == "http://127.0.0.1:80/"
            evidence["results"].append(asdict(state))
    absent = state_to_device_state(cfg, None, False)
    assert (absent.online, absent.is_on, absent.rank, absent.temperature) == (False, False, 0, None)


def test_ai_7_2_2_reports(evidence):
    # Captured query/panel payloads; sequence and timestamp are anonymized.
    for raw, pm25, rank in (
        ("001dfffc000100c800000000000000000020002100d00148000b00000202010400010007", 32, 2),
        ("001c00090001000000000000000000001f002100d00148000b00000102010400010007", 31, 1),
    ):
        frame = bytes.fromhex(raw)
        evidence["inputs"].append(raw)
        state = decode_state(frame)
        assert state is not None
        assert (state.pm25, state.temperature, state.humidity, state.voc) == (pm25, 20.8, 32.8, .011)
        assert (state.mode, state.speed, state.power) == ("auto", rank, True)
        evidence["results"].append(asdict(state))


def test_framing_and_report_validation(evidence):
    state = report()
    acknowledgement = ack(b"\x0b\x96")
    stream = acknowledgement + state + report(panel=True)
    evidence["inputs"].append(stream.hex())
    for cut in range(len(stream) + 1):
        parser = FrameParser()
        assert parser.feed(stream[:cut]) + parser.feed(stream[cut:]) == [acknowledgement, state, report(panel=True)]
        assert not parser.buffer
    parser = FrameParser()
    assert parser.feed(b"\xfe" * 20000 + stream) == [acknowledgement, state, report(panel=True)]
    assert len(parser.buffer) < 4096
    assert parser.feed(b"\x00\xff") == []
    assert len(parser.buffer) == 2
    invalid = [
        state[-20:], b"junk" + state[-20:], state[1:], state + b"\0",
        b"\x00\x1d\x00\x07" + state[4:],
        report(pm25=65535), report(temperature=1001), report(humidity=1001),
        report(0xff, 1), report(4, 0x55),
    ]
    for frame in invalid:
        assert decode_state(frame) is None
    evidence["results"].append({"stream_splits": len(stream) + 1, "invalid_reports": len(invalid)})


async def open_peer(server):
    port = server._server.sockets[0].getsockname()[1]
    return await asyncio.open_connection("127.0.0.1", port)


async def receive_query(reader, evidence, timeout=1):
    data = await asyncio.wait_for(reader.readexactly(15), timeout)
    assert data.hex() == "000800040b97250000019fd0e781af"
    evidence["results"].append({"query": data.hex()})


async def eventually(predicate, timeout=1):
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(.005)


def test_loopback_commands_and_callbacks(tmp_path, evidence):
    async def scenario():
        server = AirProceLocalServer(HomeAssistant(str(tmp_path)), config())
        snapshots = []
        unsubscribe = server.async_add_listener(lambda: snapshots.append(asdict(server.device_state)))
        await server.async_start()
        reader, writer = await open_peer(server)
        try:
            started = time.monotonic()
            await receive_query(reader, evidence, timeout=.6)
            assert time.monotonic() - started < .6
            assert server.connected and not server.device_state.online
            frame = report(3, 1)
            evidence["inputs"].append(frame.hex())
            writer.write(frame[:7])
            await writer.drain()
            await asyncio.sleep(.01)
            assert server.last_state is None
            assert not server.device_state.online
            writer.write(frame[7:])
            await writer.drain()
            await eventually(lambda: server.state_counter == 1)
            assert (server.device_state.rank, server.last_manual_speed) == (3, 3)
            assert server.device_state.online
            for context in (0, 7, True, 1.5):
                with pytest.raises(ValueError):
                    await server.async_send_command("sleep", context)

            async def control(action, expected_hex, speed, mode):
                task = asyncio.create_task(action())
                try:
                    command = await asyncio.wait_for(reader.readexactly(23), 1)
                    assert command.hex() == expected_hex
                    evidence["results"].append({"command": command.hex()})
                    acknowledgement = ack(command[4:6])
                    # A pre-query report coalesced with a fragmented ACK must
                    # not substitute for the fresh response to the query.
                    writer.write(acknowledgement[:5])
                    await writer.drain()
                    writer.write(acknowledgement[5:] + report(speed, mode))
                    await writer.drain()
                    await receive_query(reader, evidence)
                    assert not task.done()
                    writer.write(report(speed, mode, panel=True))
                    await writer.drain()
                    await asyncio.wait_for(task, 1)
                finally:
                    if not task.done():
                        task.cancel()
                        await asyncio.gather(task, return_exceptions=True)

            await control(lambda: server.async_set_speed(4), "001000070b96950000019fd0e780f30401011300000000", 4, 1)
            assert (server.device_state.rank, server.device_state.mode, server.last_manual_speed) == (4, 1, 4)
            await control(lambda: server.async_set_preset("sleep"), "001000070ba11d0000019fd0e8dd200420011300000000", 4, 0x20)
            assert (server.device_state.mode, server.device_state.is_on) == (20, True)
            await control(lambda: server.async_set_preset("smart"), "001000070b9e280000019fd0e85cdf0402011300000000", 2, 2)
            assert server.device_state.mode == 2
            await control(lambda: server.async_send_command("sleep", 5), "001000070ba11d0000019fd0e8dd200520011300000000", 5, 0x21)
            assert server.last_manual_speed == 4
            await control(lambda: server.async_set_preset("manual"), "001000070b96950000019fd0e780f30401011300000000", 4, 1)
            await control(lambda: server.async_set_power(False), "001000070ba8c10000019fd0e9f1a60110011300000000", 0xff, 0x11)
            assert (server.device_state.mode, server.device_state.rank, server.device_state.is_on) == (10, 0, False)
            await control(lambda: server.async_set_power(True), "001000070bab270000019fd0ea20920100011300000000", 4, 1)
            assert server.device_state.is_on
            assert all((s["pm25"], s["temperature"], s["humidity"], s["voc"]) == (9, 30.2, 52.1, .041) for s in snapshots if s["pm25"] is not None)
            assert any(s["mode"] == 20 and s["rank"] == 5 for s in snapshots)
            count = len(snapshots)
            unsubscribe()
            writer.write(report(6, 1))
            await writer.drain()
            await eventually(lambda: server.device_state.rank == 6)
            assert len(snapshots) == count
        finally:
            writer.close()
            await writer.wait_closed()
            await server.async_stop()
            evidence["results"].append({"snapshots": snapshots, "stopped": not server.connected})
        assert not server.connected
        assert not server._clients
    asyncio.run(scenario())


def test_wrong_ack_and_missing_fresh_state(tmp_path, evidence, monkeypatch):
    async def scenario():
        server = AirProceLocalServer(HomeAssistant(str(tmp_path)), config())
        await server.async_start()
        reader, writer = await open_peer(server)
        try:
            await receive_query(reader, evidence)
            command_task = asyncio.create_task(server.async_set_speed(4))
            command = await asyncio.wait_for(reader.readexactly(23), 1)
            wrong_ack = ack(b"\xab\xcd")
            evidence["inputs"].append(wrong_ack.hex())
            writer.write(wrong_ack + report())
            await writer.drain()
            with pytest.raises(TimeoutError, match="ACK"):
                await command_task
            # A previous command's report cannot confirm a new query.
            monkeypatch.setattr(local_bridge, "_STATE_TIMEOUT", .04)
            monkeypatch.setattr(local_bridge, "_STATE_RETRY_TIMEOUT", .04)
            command_task = asyncio.create_task(server.async_set_speed(4))
            command = await asyncio.wait_for(reader.readexactly(23), 1)
            writer.write(ack(command[4:6]))
            await writer.drain()
            await receive_query(reader, evidence)
            await receive_query(reader, evidence)
            with pytest.raises(TimeoutError, match="state confirmation"):
                await command_task
            assert not server._connection.pending_acks
            evidence["results"].append("wrong ACK and missing fresh state propagated TimeoutError")
        finally:
            writer.close()
            await writer.wait_closed()
            await server.async_stop()
    asyncio.run(scenario())


def test_replacement_and_shutdown_cancel_waiters(tmp_path, evidence):
    async def scenario():
        server = AirProceLocalServer(HomeAssistant(str(tmp_path)), config())
        await server.async_start()
        reader, writer = await open_peer(server)
        replacement = None
        pending = None
        try:
            await receive_query(reader, evidence)
            writer.write(report(3, 1))
            await writer.drain()
            await eventually(lambda: server.device_state.online)
            pending = asyncio.create_task(server.async_set_speed(4))
            await asyncio.wait_for(reader.readexactly(23), 1)
            new_reader, replacement = await open_peer(server)
            with pytest.raises(ConnectionError):
                await asyncio.wait_for(pending, .3)
            assert await asyncio.wait_for(reader.read(), .3) == b""
            await receive_query(new_reader, evidence, timeout=.6)
            assert not server.device_state.online
            replacement.write(report(6, 1))
            await replacement.drain()
            await eventually(lambda: server.device_state.rank == 6)
            assert server.connected
            pending = asyncio.create_task(server.async_set_power(False))
            await asyncio.wait_for(new_reader.readexactly(23), 1)
            await asyncio.wait_for(server.async_stop(), .5)
            with pytest.raises(ConnectionError):
                await asyncio.wait_for(pending, .3)
            assert not server.connected
            assert not server._clients
            await server.async_stop()
            with pytest.raises(ConnectionError):
                await server.async_set_speed(1)
            evidence["results"].append("replacement isolates sessions; shutdown wakes pending ACK waiter")
        finally:
            if pending is not None and not pending.done():
                pending.cancel()
                await asyncio.gather(pending, return_exceptions=True)
            writer.close()
            await writer.wait_closed()
            if replacement is not None:
                replacement.close()
                await replacement.wait_closed()
            await server.async_stop()
    asyncio.run(scenario())


def test_watchdog_retry_recovery_then_disconnect(tmp_path, evidence, monkeypatch):
    monkeypatch.setattr(local_bridge, "_WATCHDOG_INTERVAL", .02)
    monkeypatch.setattr(local_bridge, "_WATCHDOG_RETRY_DELAY", .03)

    async def scenario():
        server = AirProceLocalServer(HomeAssistant(str(tmp_path)), config(watchdog_silence=.04, watchdog_timeout=.04))
        transitions = []
        server.async_add_listener(lambda: transitions.append(server.connected))
        await server.async_start()
        reader, writer = await open_peer(server)
        try:
            # The watchdog runs before the delayed initial query. A response
            # only to its retry recovers the session; two later misses close it.
            await receive_query(reader, evidence)
            await receive_query(reader, evidence)
            writer.write(report(2, 1))
            await writer.drain()
            await eventually(lambda: server.state_counter == 1)
            assert server.connected
            await receive_query(reader, evidence)
            await receive_query(reader, evidence)
            assert await asyncio.wait_for(reader.read(), .3) == b""
            assert not server.connected
            assert transitions == [True, True, False]
            evidence["results"].append({"availability": transitions})
        finally:
            writer.close()
            await writer.wait_closed()
            await server.async_stop()
    asyncio.run(scenario())


def test_caller_cancellation_and_status_disconnect(tmp_path, evidence):
    async def scenario():
        server = AirProceLocalServer(HomeAssistant(str(tmp_path)), config())
        await server.async_start()
        reader, writer = await open_peer(server)
        pending = None
        try:
            await receive_query(reader, evidence)
            pending = asyncio.create_task(server.async_set_speed(4))
            await asyncio.wait_for(reader.readexactly(23), 1)
            pending.cancel()
            with pytest.raises(asyncio.CancelledError):
                await pending
            assert not server._connection.pending_acks
            # The cancelled caller must release the command lock and all ACK
            # waiters, so a later action can reach status confirmation.
            pending = asyncio.create_task(server.async_set_power(False))
            command = await asyncio.wait_for(reader.readexactly(23), 1)
            writer.write(ack(command[4:6]))
            await writer.drain()
            await receive_query(reader, evidence)
            writer.close()
            await writer.wait_closed()
            with pytest.raises(ConnectionError):
                await asyncio.wait_for(pending, .3)
            assert not server.connected
            evidence["results"].append("caller cancellation releases command; disconnect wakes status waiter")
        finally:
            if pending is not None and not pending.done():
                pending.cancel()
                await asyncio.gather(pending, return_exceptions=True)
            writer.close()
            await writer.wait_closed()
            await server.async_stop()
    asyncio.run(scenario())


def test_unexpected_peer_and_invalid_controls(tmp_path, evidence):
    async def scenario():
        server = AirProceLocalServer(HomeAssistant(str(tmp_path)), config(usr_host="127.0.0.2"))
        await server.async_start()
        reader, writer = await open_peer(server)
        try:
            assert await asyncio.wait_for(reader.read(), .3) == b""
            assert not server.connected
            for speed in (0, 7, -1, True, 1.5):
                with pytest.raises(ValueError):
                    await server.async_set_speed(speed)
            with pytest.raises(ValueError):
                await server.async_send_command("not-a-command")
            with pytest.raises(ValueError):
                await server.async_set_preset("unsupported")
            evidence["results"].append("unexpected peer rejected; invalid controls raise ValueError")
        finally:
            writer.close()
            await writer.wait_closed()
            await server.async_stop()
    asyncio.run(scenario())
