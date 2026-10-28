"""Cloud controls for model-specific AirProce features."""

from dataclasses import dataclass
from typing import Any

from homeassistant.components.switch import SwitchEntity, SwitchEntityDescription
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity import EntityCategory
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from . import AirProceConfigEntry, AirProceRuntimeData
from .const import MODE_CLOUD
from .entity import AirProceEntity, get_device_states
from .models import AirProceDeviceState


@dataclass(frozen=True, kw_only=True)
class AirProceSwitchDescription(SwitchEntityDescription):
    """Identify the decimal field and optional digit controlled by a switch."""

    suffix: str
    field: str
    digit: str | None = None
    on_value: int = 1
    off_value: int = 0


SWITCH_DESCRIPTIONS = (
    AirProceSwitchDescription(
        key="auxiliary_heat", translation_key="auxiliary_heat", suffix="aux-heat",
        field="ext2", on_value=4, off_value=1, entity_category=EntityCategory.CONFIG,
    ),
    AirProceSwitchDescription(
        key="sound", translation_key="sound", suffix="sound", field="ext2",
        digit="units", entity_category=EntityCategory.CONFIG,
    ),
    AirProceSwitchDescription(
        key="uv_sterilization", translation_key="uv_sterilization", suffix="uv",
        field="ext2", digit="tens", entity_category=EntityCategory.CONFIG,
    ),
    AirProceSwitchDescription(
        key="turbo_mode", translation_key="turbo_mode", suffix="turbo", field="ext1",
        digit="tens", entity_category=EntityCategory.CONFIG,
    ),
)


async def async_setup_entry(
    hass: HomeAssistant, entry: AirProceConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    """Expose only the cloud features implemented by each device model."""
    runtime = entry.runtime_data
    if runtime.mode != MODE_CLOUD:
        return
    entities = []
    for state in get_device_states(runtime):
        for description in SWITCH_DESCRIPTIONS:
            if description.key == "auxiliary_heat":
                supported = state.series == "AC"
            elif description.key == "uv_sterilization":
                supported = state.series == "S" and state.model != "S-12"
            elif description.key == "turbo_mode":
                supported = state.series == "S" and state.model in ("S-9", "S-12")
            else:
                supported = state.series == "S"
            if supported:
                entities.append(AirProceSwitch(runtime, state, description))
    async_add_entities(entities)


class AirProceSwitch(AirProceEntity, SwitchEntity):
    """Control one feature while retaining the neighboring packed digit."""

    entity_description: AirProceSwitchDescription

    def __init__(
        self, runtime: AirProceRuntimeData, state: AirProceDeviceState,
        description: AirProceSwitchDescription,
    ) -> None:
        super().__init__(runtime, state, description.suffix)
        self.entity_description = description

    @property
    def is_on(self) -> bool:
        description = self.entity_description
        value = getattr(self.device_state, description.field)
        if description.digit == "units":
            return value % 10 != 0
        if description.digit == "tens":
            return value // 10 != 0
        return value == description.on_value

    async def _async_set_enabled(self, enabled: bool) -> None:
        description = self.entity_description
        # Hold the lock through refresh: the next writer must read the new digit.
        async with self.coordinator.command_lock:
            value = description.on_value if enabled else description.off_value
            current = getattr(self.device_state, description.field)
            if description.digit == "units":
                value = f"{current // 10}{value}"
            elif description.digit == "tens":
                value = f"{value}{current % 10}"
            await self.async_control(**{description.field: value})

    async def async_turn_on(self, **kwargs: Any) -> None:
        await self._async_set_enabled(True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self._async_set_enabled(False)
