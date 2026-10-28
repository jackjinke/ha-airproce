"""Measurements and dynamically discovered cloud filter life sensors."""

from typing import Any

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import (
    UnitOfDensity,
    UnitOfRatio,
    PERCENTAGE,
    EntityCategory,
    UnitOfTemperature,
)
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from . import AirProceConfigEntry, AirProceRuntimeData
from .const import MODE_CLOUD
from .entity import AirProceEntity, get_device_states
from .models import AirProceDeviceState, FilterInfo

SENSOR_DESCRIPTIONS = (
    SensorEntityDescription(
        key="temperature",
        device_class=SensorDeviceClass.TEMPERATURE,
        native_unit_of_measurement=UnitOfTemperature.CELSIUS,
        suggested_display_precision=1,
        state_class=SensorStateClass.MEASUREMENT,
    ),
    SensorEntityDescription(
        key="humidity",
        device_class=SensorDeviceClass.HUMIDITY,
        native_unit_of_measurement=PERCENTAGE,
        suggested_display_precision=1,
        state_class=SensorStateClass.MEASUREMENT,
    ),
    SensorEntityDescription(
        key="pm25",
        device_class=SensorDeviceClass.PM25,
        native_unit_of_measurement=UnitOfDensity.MICROGRAMS_PER_CUBIC_METER,
        suggested_display_precision=0,
        state_class=SensorStateClass.MEASUREMENT,
    ),
    SensorEntityDescription(
        key="pm10",
        device_class=SensorDeviceClass.PM10,
        native_unit_of_measurement=UnitOfDensity.MICROGRAMS_PER_CUBIC_METER,
        suggested_display_precision=0,
        state_class=SensorStateClass.MEASUREMENT,
    ),
    SensorEntityDescription(
        key="voc",
        device_class=SensorDeviceClass.VOLATILE_ORGANIC_COMPOUNDS,
        native_unit_of_measurement=UnitOfDensity.MILLIGRAMS_PER_CUBIC_METER,
        suggested_display_precision=3,
        state_class=SensorStateClass.MEASUREMENT,
    ),
    SensorEntityDescription(
        key="hcho",
        translation_key="hcho",
        native_unit_of_measurement=UnitOfDensity.MILLIGRAMS_PER_CUBIC_METER,
        suggested_display_precision=3,
        icon="mdi:chemical-weapon",
        state_class=SensorStateClass.MEASUREMENT,
    ),
    SensorEntityDescription(
        key="co2",
        device_class=SensorDeviceClass.CO2,
        native_unit_of_measurement=UnitOfRatio.PARTS_PER_MILLION,
        suggested_display_precision=0,
        state_class=SensorStateClass.MEASUREMENT,
    ),
)
_LOCAL_METRICS = {"temperature", "humidity", "pm25", "voc"}


def _supports_metric(state: AirProceDeviceState, key: str, cloud: bool) -> bool:
    if not cloud:
        return key in _LOCAL_METRICS
    if key == "hcho":
        return state.series == "S" or (state.series == "AI" and state.ext2 == 1) or state.hcho is not None
    if key == "co2":
        return state.series in ("AC", "CV", "AH", "AX") or state.co2 is not None
    # Always retain all five legacy cloud IDs, even without a current reading.
    return True


async def async_setup_entry(
    hass: HomeAssistant, entry: AirProceConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    runtime = entry.runtime_data
    cloud = runtime.mode == MODE_CLOUD
    seen: set[str] = set()

    @callback
    def async_discover_sensors() -> None:
        entities: list[AirProceEntity] = []
        for state in get_device_states(runtime):
            for description in SENSOR_DESCRIPTIONS:
                suffix = "temp" if description.key == "temperature" else description.key
                unique_id = f"{state.uuid}-{suffix}"
                if unique_id not in seen and _supports_metric(state, description.key, cloud):
                    entities.append(AirProceSensor(runtime, state, description))
                    seen.add(unique_id)
            if cloud:
                for info in state.filters:
                    unique_id = f"{state.uuid}-filter-{info.index}"
                    if unique_id not in seen:
                        entities.append(AirProceFilterSensor(runtime, state, info))
                        seen.add(unique_id)
        if entities:
            async_add_entities(entities)

    async_discover_sensors()
    if cloud:
        assert runtime.coordinator is not None
        entry.async_on_unload(runtime.coordinator.async_add_listener(async_discover_sensors))


class AirProceSensor(AirProceEntity, SensorEntity):
    """Read a measurement from the latest normalized device snapshot."""

    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(
        self,
        runtime: AirProceRuntimeData,
        state: AirProceDeviceState,
        description: SensorEntityDescription,
    ) -> None:
        suffix = "temp" if description.key == "temperature" else description.key
        super().__init__(runtime, state, suffix)
        self.entity_description = description

    @property
    def native_value(self) -> int | float | None:
        return getattr(self.device_state, self.entity_description.key)


class AirProceFilterSensor(AirProceEntity, SensorEntity):
    """Resolve filters by their stable lifecycle index after every refresh."""

    _attr_native_unit_of_measurement = PERCENTAGE
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_icon = "mdi:air-filter"

    def __init__(
        self, runtime: AirProceRuntimeData, state: AirProceDeviceState, info: FilterInfo
    ) -> None:
        super().__init__(runtime, state, f"filter-{info.index}")
        self._filter_index = info.index
        self._attr_name = info.name

    @property
    def _filter(self) -> FilterInfo | None:
        return next(
            (info for info in self.device_state.filters if info.index == self._filter_index),
            None,
        )

    @property
    def native_value(self) -> int | None:
        info = self._filter
        return info.remaining_percent if info else None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        info = self._filter
        if info is None:
            return {}
        return {
            "remaining_days": info.remaining_days,
            "remaining_hours": info.remain_hours,
            "total_days": info.total_days,
            "filter_code": info.code,
        }
