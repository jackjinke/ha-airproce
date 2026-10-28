"""Shared identity, state and lifecycle for cloud and local entities."""

from typing import Any

from aiohttp import ClientError
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity import Entity
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from . import AirProceRuntimeData
from .api import AirProceApiError
from .const import MODE_CLOUD
from .device import build_device_info
from .models import AirProceDeviceState


def get_device_states(runtime: AirProceRuntimeData) -> list[AirProceDeviceState]:
    """Return the current transport-independent device snapshots."""
    if runtime.mode == MODE_CLOUD:
        assert runtime.coordinator is not None
        return list((runtime.coordinator.data or {}).values())
    assert runtime.local_server is not None
    return [runtime.local_server.device_state]


class AirProceEntity(CoordinatorEntity):
    """Use the real cloud coordinator or the local server's push lifecycle."""

    _attr_has_entity_name = True
    _attr_should_poll = False

    def __init__(
        self, runtime: AirProceRuntimeData, state: AirProceDeviceState, suffix: str
    ) -> None:
        self._runtime = runtime
        self._device_id = state.device_id
        self._initial_state = state
        self._attr_unique_id = f"{state.uuid}-{suffix}"
        if runtime.mode == MODE_CLOUD:
            assert runtime.coordinator is not None
            super().__init__(runtime.coordinator, context=state.device_id)
        else:
            assert runtime.local_server is not None
            Entity.__init__(self)

    @property
    def device_state(self) -> AirProceDeviceState:
        """Keep initial metadata available even when a device report is absent."""
        if self._runtime.mode == MODE_CLOUD:
            return (self.coordinator.data or {}).get(self._device_id, self._initial_state)
        assert self._runtime.local_server is not None
        return self._runtime.local_server.device_state

    @property
    def available(self) -> bool:
        if self._runtime.mode == MODE_CLOUD:
            return (
                self.coordinator.last_update_success
                and self._device_id in (self.coordinator.data or {})
                and self.device_state.online
            )
        assert self._runtime.local_server is not None
        return self._runtime.local_server.connected and self.device_state.online

    @property
    def device_info(self) -> DeviceInfo:
        return build_device_info(self.device_state)

    async def async_added_to_hass(self) -> None:
        if self._runtime.mode == MODE_CLOUD:
            await super().async_added_to_hass()
        else:
            await Entity.async_added_to_hass(self)
            assert self._runtime.local_server is not None
            self.async_on_remove(
                self._runtime.local_server.async_add_listener(self.async_write_ha_state)
            )

    async def async_update(self) -> None:
        """Only cloud entities have a coordinator to refresh manually."""
        if self._runtime.mode == MODE_CLOUD:
            await super().async_update()

    async def async_control(self, **kwargs: Any) -> None:
        """Send a cloud command and expose transport failures as service errors."""
        if self._runtime.mode != MODE_CLOUD:
            raise HomeAssistantError("This control is not supported over Socket B")
        try:
            await self.coordinator.async_control(self._device_id, **kwargs)
        except (AirProceApiError, ClientError, OSError, TimeoutError) as err:
            raise HomeAssistantError(f"AirProce command failed: {err}") from err
