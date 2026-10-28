"""Transport-independent AirProce state."""

from collections.abc import Mapping
from dataclasses import dataclass, field
import math
from typing import Any

from . import const as c


@dataclass(slots=True)
class FilterInfo:
    index: int
    name: str
    code: str
    total_days: int
    remain_hours: float

    @property
    def remaining_percent(self) -> int:
        if self.total_days <= 0 or self.remain_hours <= 0:
            return 0
        return min(100, math.ceil(self.remain_hours / (self.total_days * 24) * 100))

    @property
    def remaining_days(self) -> int:
        return max(0, math.floor(self.remain_hours / 24))


@dataclass(slots=True)
class AirProceDeviceState:
    device_id: str
    uuid: str
    name: str
    model: str
    series: str
    sw_version: str | None = None
    sn: str | None = None
    mac: str | None = None
    room_name: str | None = None
    configuration_url: str | None = None
    online: bool = True
    mode: int = 1
    rank: int = 1
    ext1: int = 0
    ext2: int = 0
    ext3: int = 0
    ext4: int = 0
    function: int = 0
    controller: int = 0
    water_level: int | None = None
    temperature: float | None = None
    humidity: float | None = None
    pm25: int | None = None
    pm10: int | None = None
    voc: float | None = None
    hcho: float | None = None
    co2: int | None = None
    filters: list[FilterInfo] = field(default_factory=list)

    @property
    def is_on(self) -> bool:
        return f"{self.mode:02d}"[0] not in ("1", "3")

    @property
    def max_rank(self) -> int:
        if self.series == c.SERIES_S and self.ext1 >= 10:
            return 8
        return c.SERIES_MAX_RANK.get(self.series, 6)


@dataclass(slots=True, frozen=True)
class LocalBridgeConfig:
    device_name: str
    device_model: str
    device_id: str
    usr_host: str
    usr_web_port: int
    usr_username: str
    usr_password: str
    ha_host: str
    listen_host: str
    listen_port: int
    auto_provision: bool
    watchdog_silence: float
    watchdog_timeout: float

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> "LocalBridgeConfig":
        model = data.get(c.CONF_DEVICE_MODEL, c.DEFAULT_DEVICE_MODEL)
        return cls(
            device_name=data.get(c.CONF_DEVICE_NAME, model),
            device_model=model,
            device_id=data.get(c.CONF_DEVICE_ID, f"airproce_{data[c.CONF_USR_HOST]}"),
            usr_host=data[c.CONF_USR_HOST],
            usr_web_port=int(data.get(c.CONF_USR_WEB_PORT, c.DEFAULT_USR_WEB_PORT)),
            usr_username=data.get(c.CONF_USR_USERNAME, c.DEFAULT_USR_USERNAME),
            usr_password=data.get(c.CONF_USR_PASSWORD, c.DEFAULT_USR_PASSWORD),
            ha_host=data[c.CONF_HA_HOST],
            listen_host=c.DEFAULT_LISTEN_HOST,
            listen_port=int(data.get(c.CONF_LISTEN_PORT, c.DEFAULT_LISTEN_PORT)),
            auto_provision=data.get(c.CONF_AUTO_PROVISION, True),
            watchdog_silence=float(data.get(c.CONF_WATCHDOG_SILENCE, c.DEFAULT_WATCHDOG_SILENCE)),
            watchdog_timeout=float(data.get(c.CONF_WATCHDOG_TIMEOUT, c.DEFAULT_WATCHDOG_TIMEOUT)),
        )

    @property
    def configuration_url(self) -> str:
        return f"http://{self.usr_host}:{self.usr_web_port}/"
