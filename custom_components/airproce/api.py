"""Native async client and normalization for the MyAirProce cloud."""

from typing import Any
import json

import aiohttp

from .const import DEFAULT_COUNTRY, DEFAULT_LANG, SERIES_BY_TYPE, SERIES_MAX_RANK
from .models import AirProceDeviceState, FilterInfo


class AirProceApiError(Exception):
    """The cloud rejected a request or returned an invalid response."""


class AirProceAuthError(AirProceApiError):
    """The cloud session expired."""


class AirProceConnectionError(AirProceApiError):
    """The cloud could not be reached."""


class AirProceCloudApi:
    BASE_URL = "https://aph.airproce.com/addons/shopro"

    def __init__(self, session: aiohttp.ClientSession, token: str | None = None,
                 lang: str = DEFAULT_LANG, country: str = DEFAULT_COUNTRY) -> None:
        self._session = session
        self._token = token
        self._lang = lang
        self._country = country

    async def _request(self, path: str, payload: dict[str, Any] | None = None,
                       *, timeout: float = 15.0) -> dict[str, Any]:
        headers = {"Content-Type": "application/json;charset=utf-8", "Accept": "application/json", "platform": "App"}
        if self._token:
            headers["token"] = self._token
        try:
            async with self._session.post(
                f"{self.BASE_URL}/{path.lstrip('/')}",
                json={**(payload or {}), "language": self._lang}, headers=headers,
                timeout=aiohttp.ClientTimeout(total=timeout),
            ) as response:
                if response.status == 401:
                    raise AirProceAuthError("Authentication expired (HTTP 401)")
                response.raise_for_status()
                try:
                    result = await response.json()
                except (ValueError, aiohttp.ContentTypeError) as err:
                    raise AirProceApiError("Invalid JSON response") from err
        except (aiohttp.ClientError, TimeoutError) as err:
            raise AirProceConnectionError(f"Cloud request failed: {path}") from err
        if not isinstance(result, dict):
            raise AirProceApiError("Expected a JSON object")
        if result.get("code") == 401:
            raise AirProceAuthError(result.get("msg") or "Token expired")
        if result.get("code") != 1:
            raise AirProceApiError(result.get("msg") or f"API error on {path}")
        return result

    async def _login(self, path: str, payload: dict[str, Any]) -> str:
        result = await self._request(path, payload)
        token = _mapping(result.get("data")).get("token")
        if not isinstance(token, str) or not token:
            raise AirProceApiError("Login response has no token")
        self._token = token
        return token

    async def async_send_sms(self, phone_number: str) -> dict[str, Any]:
        return await self._request("sms/send", {"event": "loginOrRegister", "mobile": phone_number})

    async def async_login_sms(self, phone_number: str, sms_code: str, country: str = DEFAULT_COUNTRY) -> str:
        return await self._login("user/smsLoginOrRegister", {"mobile": phone_number, "code": sms_code, "country": country})

    async def async_login_password(self, account: str, password: str) -> str:
        return await self._login("user/accountLogin", {"account": account, "password": password})

    async def async_send_email_code(self, email: str) -> dict[str, Any]:
        return await self._request("user/emailSend", {"email": email})

    async def async_login_email(self, email: str, code: str, country: str = "United States") -> str:
        return await self._login("user/emailLoginOrRegister", {"email": email, "code": code, "country": country})

    async def async_list_groups(self) -> list[dict[str, Any]]:
        data = (await self._request("user_device/groupList")).get("data")
        if data is None:
            return []
        if not isinstance(data, list) or any(not isinstance(group, dict) for group in data):
            raise AirProceApiError("Invalid device groups")
        for group in data:
            devices = group.get("devices") or []
            if not isinstance(devices, list) or any(not isinstance(device, dict) or device.get("id") is None for device in devices):
                raise AirProceApiError("Invalid device list")
        return data

    async def async_get_device_detail(self, device_id: str | int) -> dict[str, Any] | None:
        data = (await self._request("user_device/device_by_id", {"id": device_id})).get("data")
        if not data:
            return None
        if not isinstance(data, list) or not isinstance(data[0], dict):
            raise AirProceApiError("Invalid device detail")
        return data[0]

    async def async_get_device_status(self, device_id: str | int) -> dict[str, Any]:
        return self._data(await self._request("user_device/get_status", {"did": device_id}))

    async def async_action_control(self, device_id: str | int, **kwargs: Any) -> dict[str, Any]:
        return self._data(await self._request("user_device/action_control", {"did": device_id, **kwargs}))

    async def async_reset_filter(self, device_id: str | int, box_lifecycle_index: int) -> dict[str, Any]:
        return await self._request("user_device/reset_box", {"did": device_id, "box_lifecycle_index": box_lifecycle_index})

    @staticmethod
    def _data(result: dict[str, Any]) -> dict[str, Any]:
        data = result.get("data")
        if data is None:
            return {}
        if not isinstance(data, dict):
            raise AirProceApiError("Invalid device response")
        return data


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _integer(value: Any, default: int | None = None) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _json_value(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return None
    return value


def _filters(detail: dict[str, Any]) -> list[FilterInfo]:
    boxes = _json_value(detail.get("boxtype"))
    remain = _mapping(_json_value(_mapping(detail.get("box_lifecycle")).get("remain")))
    if not isinstance(boxes, list):
        return []
    result = []
    for box in boxes:
        if not isinstance(box, dict):
            continue
        index = _integer(box.get("box_lifecycle_index"))
        if index is None:
            continue
        result.append(FilterInfo(
            index=index, name=str(box.get("name") or f"Filter {index}"),
            code=str(box.get("code") or ""), total_days=_integer(box.get("total"), 0),
            remain_hours=_integer(remain.get(f"BOX_TYPE{index}"), 0),
        ))
    return result


def parse_cloud_device_state(device_meta: dict[str, Any], detail_data: dict[str, Any] | None,
                             status_data: dict[str, Any] | None, room_name: str | None = None) -> AirProceDeviceState:
    """Normalize optional firmware fields once, at the cloud trust boundary."""
    detail = _mapping(detail_data)
    status = _mapping(status_data)
    meta = {**device_meta, **detail}
    control = {
        **_mapping(_mapping(device_meta.get("status")).get("ControlStatus_info")),
        **_mapping(_mapping(detail.get("status")).get("ControlStatus_info")),
        **_mapping(status.get("control")),
    }
    device_id = str(meta.get("id") or meta.get("did") or device_meta.get("id") or "")
    model = str(meta.get("model") or "AirProce")
    series = str(meta.get("series") or model.split("-")[0]).rstrip("-")
    if series not in SERIES_MAX_RANK:
        series = SERIES_BY_TYPE.get(_integer(meta.get("type")), "AI")
    metrics = _mapping(status.get("status"))
    humidity = _integer(metrics.get("humidity"))
    absent = humidity in (0, 1)

    def metric(key: str, *, zero_absent: bool = False) -> int | None:
        value = _integer(metrics.get(key))
        if value == 65535 or (zero_absent and value == 0):
            return None
        return value

    temperature = metric("temperature", zero_absent=absent)
    raw_voc = metric("voc")
    voc = round(raw_voc / 1000, 3) if raw_voc is not None else None
    ext2 = _integer(control.get("ext2"), 0)
    online = status.get("online", meta.get("online", True))
    return AirProceDeviceState(
        device_id=device_id, uuid=str(meta.get("uuid") or device_id),
        name=str(meta.get("alias") or f"{model}-{device_id}"), model=model, series=series,
        sw_version=str(meta["fm"]) if meta.get("fm") is not None else None,
        sn=meta.get("sn"), mac=meta.get("mac"), room_name=room_name,
        online=bool(metrics or control) and str(online).lower() not in ("0", "false", "offline"),
        mode=_integer(control.get("mode"), 1), rank=_integer(control.get("rank"), 1),
        ext1=_integer(control.get("ext1"), 0), ext2=ext2,
        ext3=_integer(control.get("ext3"), 0), ext4=_integer(control.get("ext4"), 0),
        function=_integer(control.get("function"), 0), controller=_integer(control.get("controller"), 0),
        water_level=_integer(metrics.get("water_level")),
        temperature=temperature / 10 if temperature is not None else None,
        humidity=humidity / 10 if humidity not in (None, 0, 1, 65535) else None,
        pm25=metric("pm25", zero_absent=absent), pm10=metric("pm10"),
        co2=metric("co2", zero_absent=True), voc=voc,
        hcho=voc if series == "S" or (series == "AI" and ext2 == 1) else None,
        filters=_filters(detail),
    )
