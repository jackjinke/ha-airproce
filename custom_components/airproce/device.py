"""Device registry identity shared by all platforms."""

import re

from homeassistant.helpers.device_registry import CONNECTION_NETWORK_MAC, DeviceInfo, format_mac

from .const import DOMAIN
from .models import AirProceDeviceState


def build_device_info(state: AirProceDeviceState) -> DeviceInfo:
    info = DeviceInfo(
        identifiers={(DOMAIN, state.uuid)},
        name=state.name,
        manufacturer="AirProce",
        model=state.model,
        sw_version=state.sw_version,
        serial_number=state.sn,
        suggested_area=state.room_name,
        configuration_url=state.configuration_url,
    )
    if state.mac and re.fullmatch(r"[0-9a-fA-F]{12}", re.sub(r"[:.\-]", "", state.mac)):
        info["connections"] = {(CONNECTION_NETWORK_MAC, format_mac(state.mac))}
    return info
