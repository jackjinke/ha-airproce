"""Cloud filter lifecycle reset buttons."""

from homeassistant.components.button import ButtonEntity
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity import EntityCategory
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from . import AirProceConfigEntry, AirProceRuntimeData
from .api import AirProceApiError
from .const import MODE_CLOUD
from .entity import AirProceEntity, get_device_states
from .models import AirProceDeviceState, FilterInfo


async def async_setup_entry(
    hass: HomeAssistant, entry: AirProceConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    """Discover filters at setup and after delayed detail responses."""
    runtime = entry.runtime_data
    if runtime.mode != MODE_CLOUD:
        return
    known: set[tuple[str, int]] = set()

    @callback
    def async_discover_filters() -> None:
        entities = []
        for state in get_device_states(runtime):
            for filter_info in state.filters:
                key = (state.uuid, filter_info.index)
                if key in known:
                    continue
                known.add(key)
                entities.append(AirProceFilterResetButton(runtime, state, filter_info))
        if entities:
            async_add_entities(entities)

    async_discover_filters()
    entry.async_on_unload(runtime.coordinator.async_add_listener(async_discover_filters))


class AirProceFilterResetButton(AirProceEntity, ButtonEntity):
    """Reset one physical filter and refresh its detail-derived lifecycle."""

    _attr_entity_category = EntityCategory.CONFIG
    _attr_icon = "mdi:restart"
    _attr_translation_key = "filter_reset"

    def __init__(
        self, runtime: AirProceRuntimeData, state: AirProceDeviceState, filter_info: FilterInfo,
    ) -> None:
        super().__init__(runtime, state, f"filter-reset-{filter_info.index}")
        self._filter_index = filter_info.index
        self._attr_name = f"Reset {filter_info.name}"
        self._attr_translation_placeholders = {"filter_name": filter_info.name}

    @property
    def available(self) -> bool:
        return super().available and any(
            item.index == self._filter_index for item in self.device_state.filters
        )

    async def async_press(self) -> None:
        try:
            async with self.coordinator.command_lock:
                await self.coordinator.async_reset_filter(self._device_id, self._filter_index)
        except (AirProceApiError, OSError, TimeoutError) as err:
            raise HomeAssistantError(f"Unable to reset AirProce filter: {err}") from err
