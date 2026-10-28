"""AirProce cloud polling and local push lifecycle."""

import asyncio
from dataclasses import dataclass, field, replace
from datetime import timedelta
import logging
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryNotReady
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from . import const as c
from .api import AirProceApiError, AirProceAuthError, AirProceCloudApi, AirProceConnectionError, parse_cloud_device_state
from .local_bridge import AirProceLocalServer
from .models import AirProceDeviceState, LocalBridgeConfig
from .usr_provision import CannotConnectUsr, InvalidUsrAuth, provision_usr_socket_b

_LOGGER = logging.getLogger(__name__)


class AirProceCloudCoordinator(DataUpdateCoordinator[dict[str, AirProceDeviceState]]):
    def __init__(self, hass: HomeAssistant, entry: ConfigEntry, api: AirProceCloudApi) -> None:
        super().__init__(hass, _LOGGER, config_entry=entry, name=c.DOMAIN,
                         update_interval=timedelta(seconds=60))
        self.api = api
        self.devices_meta: dict[str, tuple[dict[str, Any], str | None]] = {}
        self._details: dict[str, dict[str, Any] | None] = {}
        self._poll = 0
        self._discovered = False
        self._refresh_details = True
        self.command_lock = asyncio.Lock()

    async def _fetch(self) -> dict[str, AirProceDeviceState]:
        if not self._discovered:
            groups = await self.api.async_list_groups()
            self.devices_meta = {
                str(device["id"]): (device, group.get("name"))
                for group in groups for device in group.get("devices") or []
            }
            self._discovered = True
        refresh_details = self._refresh_details or self._poll % 10 == 0

        async def fetch_device(device_id: str) -> AirProceDeviceState:
            meta, room = self.devices_meta[device_id]
            if refresh_details:
                status, detail = await asyncio.gather(
                    self.api.async_get_device_status(device_id),
                    self.api.async_get_device_detail(device_id),
                )
                self._details[device_id] = detail
            else:
                status = await self.api.async_get_device_status(device_id)
            state = parse_cloud_device_state(meta, self._details.get(device_id), status, room)
            if not status:
                state.online = False
            return state

        ids = list(self.devices_meta)
        responses = await asyncio.gather(*(fetch_device(key) for key in ids), return_exceptions=True)
        result = {}
        failures = 0
        for key, response in zip(ids, responses, strict=True):
            if isinstance(response, AirProceAuthError):
                raise response
            if isinstance(response, AirProceApiError):
                failures += 1
                previous = (self.data or {}).get(key)
                meta, room = self.devices_meta[key]
                result[key] = replace(previous, online=False) if previous else replace(
                    parse_cloud_device_state(meta, self._details.get(key), None, room), online=False)
            elif isinstance(response, BaseException):
                raise response
            else:
                result[key] = response
        if ids and failures == len(ids):
            raise UpdateFailed("All AirProce devices failed to update")
        self._poll += 1
        self._refresh_details = bool(failures)
        return result

    async def _async_update_data(self) -> dict[str, AirProceDeviceState]:
        try:
            try:
                return await self._fetch()
            except AirProceAuthError:
                entry = self.config_entry
                if entry.data.get(c.CONF_AUTH_METHOD) != c.AUTH_PASSWORD:
                    raise
                try:
                    token = await self.api.async_login_password(entry.data[c.CONF_ACCOUNT], entry.data[c.CONF_PASSWORD])
                except AirProceConnectionError:
                    raise
                except AirProceApiError as err:
                    raise ConfigEntryAuthFailed("Stored credentials were rejected") from err
                self.hass.config_entries.async_update_entry(entry, data={**entry.data, c.CONFIG_KEY_TOKEN: token})
                return await self._fetch()
        except AirProceAuthError as err:
            raise ConfigEntryAuthFailed(str(err)) from err
        except AirProceApiError as err:
            raise UpdateFailed(str(err)) from err

    def request_detail_refresh(self) -> None:
        self._refresh_details = True

    async def async_control(self, device_id: str, **values: Any) -> None:
        await self.api.async_action_control(device_id, **values)
        self.request_detail_refresh()
        # Packed controls must observe the previous write before another edit.
        await self.async_refresh()

    async def async_reset_filter(self, device_id: str, index: int) -> None:
        await self.api.async_reset_filter(device_id, index)
        self.request_detail_refresh()
        await self.async_refresh()


@dataclass(slots=True)
class AirProceRuntimeData:
    mode: str
    coordinator: AirProceCloudCoordinator | None = None
    local_server: AirProceLocalServer | None = None
    provision_task: asyncio.Task | None = None
    config_data: dict[str, Any] = field(default_factory=dict)


type AirProceConfigEntry = ConfigEntry[AirProceRuntimeData]


async def _ensure_local_connection(hass: HomeAssistant, server: AirProceLocalServer) -> None:
    await asyncio.sleep(10)
    if server.connected:
        return
    try:
        await hass.async_add_executor_job(provision_usr_socket_b, server.config)
    except (CannotConnectUsr, InvalidUsrAuth) as err:
        _LOGGER.warning("Socket B provisioning failed: %s", err)


async def async_setup_entry(hass: HomeAssistant, entry: AirProceConfigEntry) -> bool:
    mode = entry.data.get(c.CONF_CONNECTION_MODE, c.MODE_CLOUD)
    runtime = AirProceRuntimeData(mode, config_data={
        key: value for key, value in entry.data.items() if key != c.CONFIG_KEY_TOKEN
    })
    if mode == c.MODE_CLOUD:
        api = AirProceCloudApi(async_get_clientsession(hass), token=entry.data[c.CONFIG_KEY_TOKEN],
                              country=entry.data.get(c.CONF_COUNTRY, c.DEFAULT_COUNTRY))
        runtime.coordinator = AirProceCloudCoordinator(hass, entry, api)
        await runtime.coordinator.async_config_entry_first_refresh()
    else:
        config = LocalBridgeConfig.from_mapping(entry.data)
        runtime.local_server = AirProceLocalServer(hass, config)
        try:
            await runtime.local_server.async_start()
        except OSError as err:
            raise ConfigEntryNotReady(f"Cannot listen on TCP port {config.listen_port}") from err
        if config.auto_provision:
            runtime.provision_task = hass.async_create_background_task(
                _ensure_local_connection(hass, runtime.local_server), f"airproce-provision-{entry.entry_id}")
    entry.runtime_data = runtime
    try:
        await hass.config_entries.async_forward_entry_setups(entry, c.PLATFORMS)
    except BaseException:
        await _stop_runtime(runtime)
        raise
    entry.async_on_unload(entry.add_update_listener(_async_update_listener))
    return True


async def _stop_runtime(runtime: AirProceRuntimeData) -> None:
    if runtime.provision_task:
        runtime.provision_task.cancel()
        await asyncio.gather(runtime.provision_task, return_exceptions=True)
    if runtime.local_server:
        await runtime.local_server.async_stop()


async def async_unload_entry(hass: HomeAssistant, entry: AirProceConfigEntry) -> bool:
    unload_ok = await hass.config_entries.async_unload_platforms(entry, c.PLATFORMS)
    if unload_ok:
        await _stop_runtime(entry.runtime_data)
    return unload_ok


async def _async_update_listener(hass: HomeAssistant, entry: AirProceConfigEntry) -> None:
    # The refreshed token is already active; avoid tearing down its coordinator.
    current = {key: value for key, value in entry.data.items() if key != c.CONFIG_KEY_TOKEN}
    if current != entry.runtime_data.config_data:
        await hass.config_entries.async_reload(entry.entry_id)


async def async_migrate_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    if entry.version > 2:
        return False
    if entry.version == 1:
        hass.config_entries.async_update_entry(entry, data={c.CONF_CONNECTION_MODE: c.MODE_CLOUD, **entry.data}, version=2)
    return True
