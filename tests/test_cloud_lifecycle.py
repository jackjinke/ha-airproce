"""Native entry lifecycle against a synthetic loopback cloud, not a live account.

Failure modes covered before implementation:
* A token-only v1 entry fails migration, logs in/out unexpectedly, or loses IDs.
* Reload/restart invalidates a valid token or recreates entity/device records.
* A server-invalidated legacy token loads as an empty successful account, or its
  native reauth flow replaces the entry/registry records instead of recovering.
* Password renewal fails to persist its token, tears down the live coordinator,
  duplicates entities, or treats rejected credentials as successful empty data.

Each scenario retains prepared storage, HTTP traffic, results and a rerun command.
"""

import asyncio
from contextlib import asynccontextmanager
import json
from types import MappingProxyType

from aiohttp import web
from homeassistant.config_entries import ConfigEntry, ConfigEntryDisabler, ConfigEntryState
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers import device_registry as dr, entity_registry as er

from custom_components.airproce.api import AirProceCloudApi
from ha_runtime import install_integration, start_hass


ENTRY_ID = "legacy-airproce-cloud-entry"
UUID = "legacy-airproce-uuid"
ACCOUNT = "15500000000"
PASSWORD = "synthetic-password"
SUFFIXES = ("fan", "temp", "humidity", "pm25", "pm10", "voc")


class CloudPeer:
    """Stateful HTTP account/device peer: tokens really gate device requests."""

    def __init__(self):
        self.accepted = {"legacy-valid-token"}
        self.issued = "renewed-token"
        self.reject_password = False
        self.requests = []
        self.meta = {"id": 42, "uuid": UUID, "model": "AI-600", "alias": "Living Room"}

    async def handle(self, request):
        body = await request.json()
        token = request.headers.get("token")
        path = request.path
        record = {"path": path, "token": token, "body": body}
        self.requests.append(record)
        if path == "/user/accountLogin":
            if self.reject_password or (body.get("account"), body.get("password")) != (ACCOUNT, PASSWORD):
                result = {"code": 0, "msg": "Account or password rejected"}
            else:
                self.accepted.add(self.issued)
                result = {"code": 1, "data": {"token": self.issued}}
        elif token not in self.accepted:
            result = {"code": 401, "msg": "Server invalidated token"}
        elif path == "/user_device/groupList":
            result = {"code": 1, "data": [{"name": "Home", "devices": [self.meta]}]}
        elif path == "/user_device/device_by_id":
            result = {"code": 1, "data": [self.meta]}
        elif path == "/user_device/get_status":
            result = {"code": 1, "data": {"control": {"mode": 1, "rank": 3}, "status": {
                "humidity": 501, "temperature": 234, "pm25": 12, "pm10": 18, "voc": 123}}}
        else:
            result = {"code": 0, "msg": f"Unexpected lifecycle request: {path}"}
        record["response"] = result
        return web.json_response(result)


@asynccontextmanager
async def cloud_peer(monkeypatch, artifact_dir, test_name):
    artifact_dir.mkdir(parents=True, exist_ok=True)
    (artifact_dir / "rerun.txt").write_text(
        f"/tmp/airproce-verify/bin/python -m pytest tests/test_cloud_lifecycle.py::{test_name} -v "
        f"--basetemp=/tmp/airproce-cloud-lifecycle-rerun\n", encoding="utf-8")
    peer = CloudPeer()
    app = web.Application()
    app.router.add_post('/{path:.*}', peer.handle)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, '127.0.0.1', 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    monkeypatch.setattr(AirProceCloudApi, "BASE_URL", f"http://127.0.0.1:{port}")
    try:
        yield peer
    except BaseException as err:
        (artifact_dir / "result.json").write_text(json.dumps({"passed": False, "error": repr(err)}, indent=2))
        raise
    else:
        (artifact_dir / "result.json").write_text(json.dumps({"passed": True, "requests": len(peer.requests)}, indent=2))
    finally:
        await runner.cleanup()
        (artifact_dir / "traffic.json").write_text(json.dumps(peer.requests, indent=2))


def registry_snapshot(hass):
    registry = er.async_get(hass)
    return {row.unique_id: {"entity_id": row.entity_id, "id": row.id, "device_id": row.device_id,
                            "name": row.name}
            for row in er.async_entries_for_config_entry(registry, ENTRY_ID)}


async def prepare_legacy_storage(config_dir, data):
    """Prepare actual persisted v1 entry and old public registry identities.

    Disable only while seeding native registries; remove that preparation flag
    from disk before the first actual integration setup/migration under test.
    """
    install_integration(config_dir)
    hass = await start_hass(config_dir)
    try:
        entry = ConfigEntry(domain="airproce", title="Legacy AirProce", version=1,
                            minor_version=1, data=data, options={}, source="user",
                            unique_id=None, entry_id=ENTRY_ID, discovery_keys=MappingProxyType({}),
                            subentries_data=(), disabled_by=ConfigEntryDisabler.USER)
        await hass.config_entries.async_add(entry)
        device = dr.async_get(hass).async_get_or_create(
            config_entry_id=ENTRY_ID, identifiers={("airproce", UUID)}, name="Living Room",
            manufacturer="AirProce", model="AI-600")
        registry = er.async_get(hass)
        for suffix in SUFFIXES:
            row = registry.async_get_or_create(
                "fan" if suffix == "fan" else "sensor", "airproce", f"{UUID}-{suffix}",
                config_entry=entry, device_id=device.id, suggested_object_id=f"legacy_living_room_{suffix}")
            if suffix == "fan":
                registry.async_update_entity(row.entity_id, name="My existing purifier")
        expected = registry_snapshot(hass)
    finally:
        await hass.async_stop()
    storage = config_dir / ".storage" / "core.config_entries"
    payload = json.loads(storage.read_text())
    next(row for row in payload["data"]["entries"] if row["entry_id"] == ENTRY_ID)["disabled_by"] = None
    storage.write_text(json.dumps(payload))
    (config_dir.parent / "input-entry.json").write_text(json.dumps(payload, indent=2))
    for key, table in (("core.device_registry", "devices"), ("core.entity_registry", "entities")):
        registry_storage = config_dir / ".storage" / key
        registry_payload = json.loads(registry_storage.read_text())
        for row in registry_payload["data"][table]:
            if row.get("config_entry_id") == ENTRY_ID:
                row["disabled_by"] = None
        registry_storage.write_text(json.dumps(registry_payload))
        (config_dir.parent / f"input-{key}.json").write_text(json.dumps(registry_payload, indent=2))
    (config_dir.parent / "input-identities.json").write_text(json.dumps(expected, indent=2))
    return expected


def assert_identity(hass, expected, *, available=True):
    assert registry_snapshot(hass) == expected
    assert len(hass.config_entries.async_entries("airproce")) == 1
    devices = dr.async_entries_for_config_entry(dr.async_get(hass), ENTRY_ID)
    assert len(devices) == 1
    assert devices[0].id == expected[f"{UUID}-fan"]["device_id"]
    assert devices[0].identifiers == {("airproce", UUID)}
    if available:
        fan = hass.states.get(expected[f"{UUID}-fan"]["entity_id"])
        assert fan is not None and fan.state == "on"
        temperature = hass.states.get(expected[f"{UUID}-temp"]["entity_id"])
        assert temperature is not None and float(temperature.state) == 23.4
        assert all(hass.states.get(row["entity_id"]).state not in ("unknown", "unavailable")
                   for row in expected.values())


def reauth_flow(hass):
    flows = [flow for flow in hass.config_entries.flow.async_progress()
             if flow["handler"] == "airproce" and flow["context"]["source"] == "reauth"]
    assert len(flows) == 1
    assert flows[0]["context"]["entry_id"] == ENTRY_ID
    assert flows[0]["step_id"] == "reauth_confirm"
    return flows[0]


def test_valid_legacy_token_upgrade_reload_restart(tmp_path, monkeypatch):
    async def scenario():
        async with cloud_peer(monkeypatch, tmp_path, "test_valid_legacy_token_upgrade_reload_restart") as peer:
            config_dir = tmp_path / "ha"
            expected = await prepare_legacy_storage(config_dir, {"token": "legacy-valid-token"})
            for restart in range(2):
                hass = await start_hass(config_dir)
                try:
                    entry = hass.config_entries.async_get_entry(ENTRY_ID)
                    assert entry.version == 2 and entry.state == ConfigEntryState.LOADED
                    assert entry.data["token"] == "legacy-valid-token"
                    assert_identity(hass, expected)
                    if restart == 0:
                        assert await hass.config_entries.async_unload(ENTRY_ID)
                        assert_identity(hass, expected, available=False)
                        assert await hass.config_entries.async_setup(ENTRY_ID)
                        assert await hass.config_entries.async_reload(ENTRY_ID)
                        await hass.async_block_till_done()
                        assert_identity(hass, expected)
                    assert not hass.config_entries.flow.async_progress()
                finally:
                    await hass.async_stop()
            assert all(row["path"].startswith("/user_device/") for row in peer.requests)
            assert all(row["token"] == "legacy-valid-token" for row in peer.requests)
    asyncio.run(scenario())


def test_expired_legacy_token_native_reauth_retains_identity(tmp_path, monkeypatch):
    async def scenario():
        async with cloud_peer(monkeypatch, tmp_path, "test_expired_legacy_token_native_reauth_retains_identity") as peer:
            config_dir = tmp_path / "ha"
            expected = await prepare_legacy_storage(config_dir, {"token": "legacy-expired-token"})
            hass = await start_hass(config_dir)
            try:
                entry = hass.config_entries.async_get_entry(ENTRY_ID)
                assert entry.version == 2 and entry.state == ConfigEntryState.SETUP_ERROR
                assert_identity(hass, expected, available=False)
                assert all(row["path"] == "/user_device/groupList" for row in peer.requests)
                assert all(row["response"]["code"] == 401 for row in peer.requests)
                flow = reauth_flow(hass)
                result = await hass.config_entries.flow.async_configure(flow["flow_id"], {"auth_method": "password"})
                assert result["step_id"] == "cloud_password"
                result = await hass.config_entries.flow.async_configure(flow["flow_id"], {
                    "account": ACCOUNT, "password": PASSWORD})
                assert result["type"] == "abort" and result["reason"] == "reauth_successful"
                await hass.async_block_till_done()
                assert hass.config_entries.async_get_entry(ENTRY_ID) is entry
                assert entry.state == ConfigEntryState.LOADED and entry.data["token"] == peer.issued
                assert_identity(hass, expected)
                assert not hass.config_entries.flow.async_progress()
                assert sum(row["path"] == "/user/accountLogin" for row in peer.requests) == 1
            finally:
                await hass.async_stop()
            hass = await start_hass(config_dir)
            try:
                assert hass.config_entries.async_get_entry(ENTRY_ID).data["token"] == peer.issued
                assert_identity(hass, expected)
            finally:
                await hass.async_stop()
            assert not any(row["path"] == "/user/logout" for row in peer.requests)
    asyncio.run(scenario())


def test_password_renewal_preserves_runtime_and_rejection_requires_reauth(tmp_path, monkeypatch):
    async def scenario():
        async with cloud_peer(monkeypatch, tmp_path, "test_password_renewal_preserves_runtime_and_rejection_requires_reauth") as peer:
            config_dir = tmp_path / "ha"
            expected = await prepare_legacy_storage(config_dir, {
                "token": "legacy-valid-token", "auth_method": "password", "account": ACCOUNT, "password": PASSWORD})
            hass = await start_hass(config_dir)
            try:
                entry = hass.config_entries.async_get_entry(ENTRY_ID)
                runtime = entry.runtime_data
                coordinator = runtime.coordinator
                assert_identity(hass, expected)
                peer.accepted.clear()
                await coordinator.async_refresh()
                await hass.async_block_till_done()
                assert entry.runtime_data is runtime and runtime.coordinator is coordinator
                assert coordinator.last_update_success
                assert entry.data["token"] == peer.issued
                assert_identity(hass, expected)
                assert not hass.config_entries.flow.async_progress()
            finally:
                await hass.async_stop()
            hass = await start_hass(config_dir)
            try:
                entry = hass.config_entries.async_get_entry(ENTRY_ID)
                assert entry.data["token"] == peer.issued
                assert_identity(hass, expected)
                assert sum(row["path"] == "/user/accountLogin" for row in peer.requests) == 1
                peer.accepted.clear()
                peer.reject_password = True
                await entry.runtime_data.coordinator.async_refresh()
                await hass.async_block_till_done()
                coordinator = entry.runtime_data.coordinator
                assert not coordinator.last_update_success
                assert isinstance(coordinator.last_exception, ConfigEntryAuthFailed)
                assert_identity(hass, expected, available=False)
                assert reauth_flow(hass)
                assert all(hass.states.get(row["entity_id"]).state == "unavailable" for row in expected.values())
                assert sum(row["path"] == "/user/accountLogin" for row in peer.requests) == 2
            finally:
                await hass.async_stop()
            assert not any(row["path"] == "/user/logout" for row in peer.requests)
    asyncio.run(scenario())
