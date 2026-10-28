"""Native persisted-upgrade scenario; no HA modules or services are substituted.

Failure modes: registry identity churn; user metadata loss; token-only entries
misclassified as local; title-case public presets rejected or changed; broken
entity/device service targets; template references detached; unload logs out.

Generate the sanitized fixture with the unmodified 0.1.3 (adb548f) archive:
  /tmp/airproce-verify/bin/python tests/legacy_upgrade_runtime.py generate \
    --config /tmp/airproce-legacy-upgrade --source-archive /tmp/airproce-legacy-0.1.3.tar
The only release override is AirProceApi.base_url, pointing at the HTTP peer.
"""
from __future__ import annotations

import argparse
import asyncio
import importlib
import json
from pathlib import Path
import sys
import tarfile

from aiohttp import web
from homeassistant.helpers import area_registry as ar, device_registry as dr, entity_registry as er

from ha_runtime import install_integration, start_hass

TOKEN = "synthetic-legacy-token-not-a-real-credential"
UUID = "sanitized-airproce-ai600-0001"
FAN = "fan.legacy_bedroom_purifier"
OLD_SUFFIXES = ("fan", "temp", "humidity", "pm25", "pm10", "voc")
METADATA = {
    "entry_title": "Bedroom cloud account (custom)",
    "entry_unique_id": "legacy-synthetic-account",
    "entry_options": {"legacy_preference": "keep"},
    "entity_name": "Bedroom purifier (custom)",
    "entity_icon": "mdi:air-purifier-off",
    "device_name": "Bedroom purifier device (custom)",
}


def save(path: Path, value) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False, default=str) + "\n")


class CloudPeer:
    """Old server response shapes, shared by actual old and new API clients."""

    def __init__(self, model):
        self.traffic = []
        self.control = {"mode": 1, "rank": 3, "ext1": 0, "ext2": 0}
        self.meta = {"id": "60001", "uuid": UUID, "model": model, "fm": "1.2.3",
                     "type": 3 if model.startswith("CV") else 1}

    async def handle(self, request):
        body = await request.json()
        endpoint = request.path.removeprefix("/addons/shopro/")
        self.traffic.append({"endpoint": endpoint, "body": body,
                             "token": request.headers.get("token"),
                             "platform": request.headers.get("platform")})
        match endpoint:
            case "sms/send":
                data = {}
            case "user/smsLoginOrRegister":
                data = {"token": TOKEN}
            case "user_device/groupList":
                data = [{"name": "Bedroom", "devices": [self.meta]}]
            case "user_device/device_by_id":
                data = [{**self.meta, "status": {"ControlStatus_info": self.control.copy()}}]
            case "user_device/get_status":
                data = {"control": self.control.copy(), "status": {
                    "temperature": "235", "humidity": "456", "pm25": "12",
                    "pm10": "18", "voc": "125"}}
            case "user_device/action_control":
                self.control.update({key: int(value) for key, value in body.items()
                                     if key in ("mode", "rank")})
                data = {}
            case "user/logout":
                # Record the legacy bug without revoking this synthetic token.
                data = {}
            case _:
                raise web.HTTPNotFound(text=endpoint)
        return web.json_response({"code": 1, "msg": "ok", "data": data})


def snapshot(hass, entry):
    entities = er.async_get(hass)
    devices = dr.async_get(hass)
    rows = [row for row in entities.entities.values() if row.config_entry_id == entry.entry_id]
    device = devices.async_get(next(row.device_id for row in rows if row.unique_id == f"{UUID}-fan"))
    return {
        "entity_record_count": len(rows),
        "entry": {"entry_id": entry.entry_id, "version": entry.version,
                  "minor_version": entry.minor_version, "title": entry.title,
                  "unique_id": entry.unique_id, "data": dict(entry.data),
                  "options": dict(entry.options)},
        "device": {"id": device.id, "identifiers": sorted(device.identifiers),
                   "name_by_user": device.name_by_user, "area_id": device.area_id},
        "entities": {row.unique_id: {
            "id": row.id, "entity_id": row.entity_id, "device_id": row.device_id,
            "name": row.name, "icon": row.icon,
            "disabled_by": row.disabled_by.value if row.disabled_by else None,
        } for row in rows},
    }


def automation_inputs(device_id):
    steps = [
        ("manual", "fan.set_preset_mode", {"entity_id": FAN}, {"preset_mode": "Manual"}),
        ("smart", "fan.set_preset_mode", {"device_id": device_id}, {"preset_mode": "Smart"}),
        ("sleep", "fan.set_preset_mode", {"entity_id": FAN}, {"preset_mode": "Sleep"}),
        ("percentage", "fan.set_percentage", {"device_id": device_id}, {"percentage": 50}),
        ("off", "fan.turn_off", {"entity_id": FAN}, {}),
    ]
    return {
        "automation": [{"id": f"legacy_upgrade_{name}", "alias": f"Legacy upgrade {name}",
                        "triggers": [], "actions": [{"action": action, "target": target, "data": data}]}
                       for name, action, target, data in steps],
        "template": [{"sensor": [{"name": "Legacy fan preset mirror",
                                    "unique_id": "legacy-upgrade-template-reference",
                                    "state": "{{ state_attr('" + FAN + "', 'preset_mode') or 'none' }}"}]}],
    }


async def exercise(hass, peer, inputs, coordinator):
    await hass.async_block_till_done()
    registry = er.async_get(hass)
    observations = []
    for automation in inputs["automation"]:
        name = automation["id"].removeprefix("legacy_upgrade_")
        start = len(peer.traffic)
        error = None
        try:
            automation_entity_id = registry.async_get_entity_id("automation", "automation", automation["id"])
            assert automation_entity_id is not None, f"Automation not loaded: {automation['id']}"
            await hass.services.async_call("automation", "trigger", {
                "entity_id": automation_entity_id,
                "skip_condition": True,
            }, blocking=True)
            await hass.async_block_till_done()
            # Poll the real peer explicitly: the release's coordinator otherwise
            # defers a service-triggered refresh during its debounce cooldown.
            await coordinator.async_refresh()
            await hass.async_block_till_done()
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
        state = hass.states.get(FAN)
        mirror = hass.states.get("sensor.legacy_fan_preset_mirror")
        observations.append({
            "name": name, "error": error,
            "actions": [row["body"] for row in peer.traffic[start:]
                        if row["endpoint"] == "user_device/action_control"],
            "fan_state": state.state if state else None,
            "preset": state.attributes.get("preset_mode") if state else None,
            "template_state": mirror.state if mirror else None,
        })
    return observations


async def run(args):
    config_dir = args.config.resolve()
    config_dir.mkdir(parents=True, exist_ok=True)
    if args.mode in ("generate", "baseline"):
        extracted = config_dir.parent / (config_dir.name + "-release-source")
        extracted.mkdir(exist_ok=True)
        with tarfile.open(args.source_archive) as archive:
            archive.extractall(extracted, filter="data")
        source = extracted / "custom_components" / "airproce"
        install_integration(config_dir, source)
    else:
        install_integration(config_dir)
    sys.path.insert(0, str(config_dir))
    api = importlib.import_module("custom_components.airproce.api")
    peer = CloudPeer(args.model)
    app = web.Application()
    app.router.add_post("/addons/shopro/{path:.*}", peer.handle)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    if args.mode in ("generate", "baseline"):
        api.AirProceApi.base_url = f"http://127.0.0.1:{port}"
    else:
        api.AirProceCloudApi.BASE_URL = f"http://127.0.0.1:{port}/addons/shopro"
    hass = None
    result = {"mode": args.mode, "ha_version": importlib.import_module("homeassistant.const").__version__}
    try:
        inputs_path = config_dir / "legacy_upgrade_inputs.json"
        inputs = json.loads(inputs_path.read_text()) if inputs_path.exists() else None
        hass = await start_hass(config_dir, inputs)
        if args.mode == "generate":
            flow = await hass.config_entries.flow.async_init("airproce", context={"source": "user"})
            flow = await hass.config_entries.flow.async_configure(flow["flow_id"], {"phone_number": "15500000000"})
            flow = await hass.config_entries.flow.async_configure(flow["flow_id"], {"sms_code": "123456"})
            assert flow["type"] == "create_entry", flow
            entry = flow["result"]
            await hass.async_block_till_done()
            registry = er.async_get(hass)
            fan = registry.async_get_entity_id("fan", "airproce", f"{UUID}-fan")
            assert fan is not None, "Unmodified release failed to create fan"
            registry.async_update_entity(fan, new_entity_id=FAN, name=METADATA["entity_name"], icon=METADATA["entity_icon"])
            disabled = registry.async_get_entity_id("sensor", "airproce", f"{UUID}-pm10")
            registry.async_update_entity(disabled, disabled_by=er.RegistryEntryDisabler.USER)
            device = dr.async_get(hass).async_get(registry.async_get(FAN).device_id)
            area = ar.async_get(hass).async_create("Legacy bedroom")
            dr.async_get(hass).async_update_device(device.id, name_by_user=METADATA["device_name"], area_id=area.id)
            hass.config_entries.async_update_entry(entry, title=METADATA["entry_title"],
                                                   unique_id=METADATA["entry_unique_id"], options=METADATA["entry_options"])
            await hass.async_block_till_done()
            inputs = automation_inputs(device.id)
            if args.presets_only:
                inputs["automation"] = inputs["automation"][:3]
            save(config_dir / "legacy_upgrade_inputs.json", inputs)
        else:
            entry, = hass.config_entries.async_entries("airproce")
            assert inputs is not None
        result["registry"] = snapshot(hass, entry)
        if args.mode == "generate":
            result["observations"] = []
        else:
            coordinator = (hass.data["airproce"][entry.entry_id]["coordinator"]
                           if args.mode == "baseline" else entry.runtime_data.coordinator)
            result["observations"] = await exercise(hass, peer, inputs, coordinator)
        result["runtime_mode"] = getattr(getattr(entry, "runtime_data", None), "mode", None)
        result["entry_state"] = entry.state.value
        before_shutdown = len(peer.traffic)
        await hass.async_stop()
        hass = None
        result["shutdown_traffic"] = peer.traffic[before_shutdown:]
    finally:
        if hass is not None:
            await hass.async_stop()
        result["traffic"] = peer.traffic
        save(config_dir / f"legacy_upgrade_{args.mode}_results.json", result)
        await runner.cleanup()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("generate", "baseline", "upgrade"))
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--source-archive", type=Path)
    parser.add_argument("--model", default="AI-600")
    parser.add_argument("--presets-only", action="store_true")
    args = parser.parse_args()
    asyncio.run(run(args))
    if args.mode == "generate":
        import subprocess
        command = [sys.executable, __file__, "baseline", "--config", str(args.config),
                   "--source-archive", str(args.source_archive), "--model", args.model]
        if args.presets_only:
            command.append("--presets-only")
        subprocess.run(command, check=True)
