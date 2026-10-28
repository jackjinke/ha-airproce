"""Cloud selectors for AirProce ventilation and S-series settings."""

from collections.abc import Callable
from dataclasses import dataclass

from homeassistant.components.select import SelectEntity, SelectEntityDescription
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity import EntityCategory
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from . import AirProceConfigEntry, AirProceRuntimeData
from .const import (
    AC_EXT1_TO_RATIO,
    AC_FRESH_AIR_RATIOS,
    MODE_CLOUD,
    S_DISPLAY_MODES,
    S_FRAGRANCE_DURATIONS,
    S_FRAGRANCE_LEVELS,
)
from .entity import AirProceEntity, get_device_states
from .models import AirProceDeviceState


@dataclass(frozen=True, kw_only=True)
class AirProceSelectDescription(SelectEntityDescription):
    """Define the device field and its App-compatible encoding."""

    suffix: str
    field: str
    current_fn: Callable[[AirProceDeviceState], str | None]
    value_fn: Callable[[AirProceDeviceState, str], int | str]


_DISPLAY_OPTIONS = {value: key for key, value in S_DISPLAY_MODES.items()}
_FRAGRANCE_OPTIONS = {value: key for key, value in S_FRAGRANCE_LEVELS.items()}

SELECT_DESCRIPTIONS = (
    AirProceSelectDescription(
        key="fresh_air_ratio", translation_key="fresh_air_ratio", suffix="fresh-air-ratio",
        field="ext1", options=list(AC_FRESH_AIR_RATIOS), entity_category=EntityCategory.CONFIG,
        current_fn=lambda state: AC_EXT1_TO_RATIO.get(state.ext1),
        value_fn=lambda state, option: AC_FRESH_AIR_RATIOS[option],
    ),
    AirProceSelectDescription(
        key="sleep_wind_speed", translation_key="sleep_wind_speed", suffix="sleep-speed",
        field="ext1", options=["1", "2", "3", "4", "5", "6"],
        entity_category=EntityCategory.CONFIG,
        current_fn=lambda state: str(max(1, min(6, state.ext1 % 10))),
        value_fn=lambda state, option: f"{1 if state.ext1 >= 10 else 0}{option}",
    ),
    AirProceSelectDescription(
        key="led_brightness", translation_key="led_brightness", suffix="led-brightness",
        field="ext3", options=["1", "2", "3"], entity_category=EntityCategory.CONFIG,
        current_fn=lambda state: str(max(1, min(3, state.ext3 % 10))),
        value_fn=lambda state, option: f"{state.ext3 // 10}{option}",
    ),
    AirProceSelectDescription(
        key="display_metric", translation_key="display_metric", suffix="display-metric",
        field="ext3", options=list(S_DISPLAY_MODES), entity_category=EntityCategory.CONFIG,
        current_fn=lambda state: _DISPLAY_OPTIONS.get(state.ext3 // 10),
        value_fn=lambda state, option: f"{S_DISPLAY_MODES[option]}{state.ext3 % 10}",
    ),
    AirProceSelectDescription(
        key="fragrance_level", translation_key="fragrance_level", suffix="fragrance-level",
        field="function", options=list(S_FRAGRANCE_LEVELS), entity_category=EntityCategory.CONFIG,
        current_fn=lambda state: _FRAGRANCE_OPTIONS.get(state.function // 10),
        value_fn=lambda state, option: f"{S_FRAGRANCE_LEVELS[option]}{state.function % 10}",
    ),
    AirProceSelectDescription(
        key="fragrance_light", translation_key="fragrance_light", suffix="fragrance-light",
        field="controller", options=list(S_FRAGRANCE_LEVELS), entity_category=EntityCategory.CONFIG,
        current_fn=lambda state: _FRAGRANCE_OPTIONS.get(state.controller // 10),
        value_fn=lambda state, option: f"{S_FRAGRANCE_LEVELS[option]}{state.controller % 10}",
    ),
    AirProceSelectDescription(
        key="fragrance_duration", translation_key="fragrance_duration", suffix="fragrance-duration",
        field="ext4", options=list(S_FRAGRANCE_DURATIONS), entity_category=EntityCategory.CONFIG,
        current_fn=lambda state: str(state.ext4) if str(state.ext4) in S_FRAGRANCE_DURATIONS else None,
        value_fn=lambda state, option: option,
    ),
)


async def async_setup_entry(
    hass: HomeAssistant, entry: AirProceConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    """Expose the settings supported by each cloud device."""
    runtime = entry.runtime_data
    if runtime.mode != MODE_CLOUD:
        return
    entities = []
    for state in get_device_states(runtime):
        for description in SELECT_DESCRIPTIONS:
            if description.key == "fresh_air_ratio":
                supported = state.series == "AC"
            elif description.key.startswith("fragrance_"):
                supported = state.series == "S" and state.model == "S-12"
            elif description.key == "display_metric":
                supported = state.series == "S" and state.model != "S-12"
            else:
                supported = state.series == "S"
            if supported:
                entities.append(AirProceSelect(runtime, state, description))
    async_add_entities(entities)


class AirProceSelect(AirProceEntity, SelectEntity):
    """Set a validated option without overwriting a neighboring setting."""

    entity_description: AirProceSelectDescription

    def __init__(
        self, runtime: AirProceRuntimeData, state: AirProceDeviceState,
        description: AirProceSelectDescription,
    ) -> None:
        super().__init__(runtime, state, description.suffix)
        self.entity_description = description

    @property
    def current_option(self) -> str | None:
        return self.entity_description.current_fn(self.device_state)

    async def async_select_option(self, option: str) -> None:
        description = self.entity_description
        if option not in description.options:
            raise HomeAssistantError(f"Invalid option {option!r} for {description.key}")
        # Reading under the shared lock also serializes against switches on this field.
        async with self.coordinator.command_lock:
            value = description.value_fn(self.device_state, option)
            await self.async_control(**{description.field: value})
