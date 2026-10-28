"""AirProce fan controls shared by cloud and Socket B devices."""

import math
from typing import Any

from homeassistant.components.fan import FanEntity, FanEntityFeature
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.util.percentage import (
    percentage_to_ranged_value,
    ranged_value_to_percentage,
)

from . import AirProceConfigEntry
from .const import MODE_CLOUD
from .entity import AirProceEntity, get_device_states

_PRESET_COMMANDS = {"manual": 1, "smart": 2, "sleep": 20}
_CLOUD_PRESET_COMMANDS = {"Manual": 1, "Smart": 2, "Sleep": 20}
_CV_PRESET_COMMANDS = {
    "two_way": 0,
    "Manual": 1,
    "Smart": 2,
    "internal_circulation": 3,
    "Sleep": 20,
    "leave": 40,
}


async def async_setup_entry(
    hass: HomeAssistant, entry: AirProceConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    runtime = entry.runtime_data
    async_add_entities(
        AirPurifierFan(runtime, state, "fan") for state in get_device_states(runtime)
    )


class AirPurifierFan(AirProceEntity, FanEntity):
    """Translate fan intent into each transport's supported commands."""

    _attr_name = None
    _attr_supported_features = (
        FanEntityFeature.TURN_ON
        | FanEntityFeature.TURN_OFF
        | FanEntityFeature.PRESET_MODE
        | FanEntityFeature.SET_SPEED
    )

    @property
    def translation_key(self) -> str:
        if self._runtime.mode == MODE_CLOUD and self.device_state.series == "CV":
            return "ventilator"
        return "purifier"

    @property
    def is_on(self) -> bool:
        return self.device_state.is_on

    @property
    def speed_count(self) -> int:
        return self.device_state.max_rank

    @property
    def preset_modes(self) -> list[str]:
        if self._runtime.mode == MODE_CLOUD:
            if self.device_state.series == "CV":
                return list(_CV_PRESET_COMMANDS)
            if self.device_state.series == "AX":
                return ["Manual", "Smart"]
            return list(_CLOUD_PRESET_COMMANDS)
        return list(_PRESET_COMMANDS)

    @property
    def preset_mode(self) -> str | None:
        state = self.device_state
        cloud = self._runtime.mode == MODE_CLOUD
        if not state.is_on:
            return None
        if cloud and state.series == "CV":
            if 20 <= state.mode < 30:
                return "Sleep"
            if 40 <= state.mode < 50:
                return "leave"
            return next(
                (preset for preset, mode in _CV_PRESET_COMMANDS.items() if mode == state.mode),
                None,
            )
        if state.mode == 2 or 90 <= state.mode < 100:
            return "Smart" if cloud else "smart"
        if 20 <= state.mode < 30:
            sleep = "Sleep" if cloud else "sleep"
            return sleep if sleep in self.preset_modes else None
        if 0 <= state.mode < 10:
            return "Manual" if cloud else "manual"
        return None

    @property
    def percentage(self) -> int | None:
        state = self.device_state
        if not state.is_on:
            return 0
        if not 1 <= state.rank <= state.max_rank:
            return None
        return ranged_value_to_percentage((1, state.max_rank), state.rank)

    async def _async_set_power(self, on: bool) -> None:
        if self._runtime.mode == MODE_CLOUD:
            await self.async_control(mode=0 if on else 10)
            return
        assert self._runtime.local_server is not None
        try:
            await self._runtime.local_server.async_set_power(on)
        except (OSError, TimeoutError) as err:
            raise HomeAssistantError(f"AirProce power command failed: {err}") from err

    async def async_turn_on(
        self,
        percentage: int | None = None,
        preset_mode: str | None = None,
        **kwargs: Any,
    ) -> None:
        if preset_mode is not None:
            self._validate_preset(preset_mode)
            if not self.is_on:
                await self._async_set_power(True)
            await self.async_set_preset_mode(preset_mode)
        elif percentage is not None:
            await self.async_set_percentage(percentage)
        else:
            await self._async_set_power(True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self._async_set_power(False)

    def _validate_preset(self, preset_mode: str) -> None:
        if preset_mode not in self.preset_modes:
            raise ServiceValidationError(f"Unsupported AirProce preset: {preset_mode}")

    async def async_set_preset_mode(self, preset_mode: str) -> None:
        self._validate_preset(preset_mode)
        if self._runtime.mode == MODE_CLOUD:
            commands = _CV_PRESET_COMMANDS if self.device_state.series == "CV" else _CLOUD_PRESET_COMMANDS
            await self.async_control(mode=commands[preset_mode])
            return
        assert self._runtime.local_server is not None
        try:
            await self._runtime.local_server.async_set_preset(preset_mode)
        except (OSError, TimeoutError) as err:
            raise HomeAssistantError(f"AirProce preset command failed: {err}") from err

    async def async_set_percentage(self, percentage: int) -> None:
        if percentage <= 0:
            await self.async_turn_off()
            return
        max_rank = self.speed_count
        rank = max(1, min(max_rank, math.ceil(
            percentage_to_ranged_value((1, max_rank), percentage)
        )))
        if self._runtime.mode == MODE_CLOUD:
            if not self.is_on:
                await self._async_set_power(True)
            await self.async_control(rank=rank)
            return
        assert self._runtime.local_server is not None
        try:
            if not self.is_on:
                await self._async_set_power(True)
            await self._runtime.local_server.async_set_speed(rank)
        except (OSError, TimeoutError) as err:
            raise HomeAssistantError(f"AirProce speed command failed: {err}") from err
