"""Local Socket B setup and reconfiguration for the native config flow."""

from __future__ import annotations

import ipaddress
import math
import re
import socket
from typing import Any

import probatio as vol
from homeassistant.helpers.service_info.dhcp import DhcpServiceInfo
from homeassistant.components import network
from homeassistant.config_entries import ConfigFlowResult
from homeassistant.data_entry_flow import section
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.selector import (
    BooleanSelector,
    NumberSelector,
    NumberSelectorMode,
    SelectSelector,
    SelectSelectorMode,
    TextSelector,
    TextSelectorType,
)

from . import const as c
from .models import LocalBridgeConfig
from .usr_provision import (
    CannotConnectUsr,
    InvalidUsrAuth,
    UnverifiedAirProce,
    UsrDiscoveredDevice,
    async_discover_airproce_modules,
    provision_usr_socket_b,
    validate_usr,
)

_ADVANCED = "advanced"
_ADVANCED_KEYS = (
    c.CONF_HA_HOST,
    c.CONF_USR_WEB_PORT,
    c.CONF_USR_USERNAME,
    c.CONF_USR_PASSWORD,
    c.CONF_WATCHDOG_SILENCE,
    c.CONF_WATCHDOG_TIMEOUT,
)
_MODELS = ["AI-600", "AI-300", "AI-700"]


def _local_ipv4(value: str) -> str:
    """Reject remote, wildcard, broadcast, and non-IPv4 module addresses."""
    if not isinstance(value, str):
        raise ValueError("Expected an IPv4 address")
    address = ipaddress.IPv4Address(value)
    if (
        not address.is_private
        or address.is_unspecified
        or address.is_multicast
        or address.is_reserved
        or str(address) == "255.255.255.255"
    ):
        raise ValueError("Not a local unicast IPv4 address")
    return str(address)


def _ha_host(value: str) -> str:
    """Accept a local IPv4 address or an ASCII DNS name safe in AT commands."""
    try:
        return _local_ipv4(value)
    except ValueError:
        if re.fullmatch(r"[0-9.]+", value):
            raise ValueError("Invalid IPv4 address") from None
    if len(value) > 253 or not all(
        re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
        for label in value.removesuffix(".").split(".")
    ):
        raise ValueError("Invalid Home Assistant hostname")
    return value.removesuffix(".")


def _port_available(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind((c.DEFAULT_LISTEN_HOST, port))
            listener.listen(1)
        except OSError:
            return False
    return True


class LocalFlowMixin:
    """Keep local setup state independent of cloud authentication state."""

    async def _async_local_init(
        self, discovered_host: str | None = None, *, discover: bool = True
    ) -> None:
        if hasattr(self, "_local_values"):
            return
        self._local_entry = (
            self._get_reconfigure_entry()
            if self.context.get("source") == "reconfigure"
            else None
        )
        self._local_pending: dict[str, Any] | None = None
        self._local_discovered = []
        self._local_auto_host: str | None = None
        self._local_values = {
            c.CONF_DEVICE_NAME: c.DEFAULT_DEVICE_MODEL,
            c.CONF_DEVICE_MODEL: c.DEFAULT_DEVICE_MODEL,
            c.CONF_USR_HOST: "",
            c.CONF_LISTEN_PORT: c.DEFAULT_LISTEN_PORT,
            c.CONF_AUTO_PROVISION: True,
            c.CONF_HA_HOST: "",
            c.CONF_USR_WEB_PORT: c.DEFAULT_USR_WEB_PORT,
            c.CONF_USR_USERNAME: c.DEFAULT_USR_USERNAME,
            c.CONF_USR_PASSWORD: c.DEFAULT_USR_PASSWORD,
            c.CONF_WATCHDOG_SILENCE: c.DEFAULT_WATCHDOG_SILENCE,
            c.CONF_WATCHDOG_TIMEOUT: c.DEFAULT_WATCHDOG_TIMEOUT,
        }
        if self._local_entry is not None:
            self._local_values.update(self._local_entry.data)
        else:
            if discovered_host is not None:
                self._local_values[c.CONF_USR_HOST] = discovered_host
            elif discover:
                interfaces = []
                for adapter in await network.async_get_adapters(self.hass):
                    if not adapter["enabled"]:
                        continue
                    for ipv4 in adapter["ipv4"]:
                        interface = ipaddress.IPv4Interface(
                            f"{ipv4['address']}/{ipv4['network_prefix']}"
                        )
                        if not interface.ip.is_loopback:
                            interfaces.append(interface)
                if interfaces:
                    self._local_discovered = await async_discover_airproce_modules(
                        source_ips=tuple(dict.fromkeys(str(interface.ip) for interface in interfaces)),
                        subnet_broadcasts=tuple(dict.fromkeys(
                            str(interface.network.broadcast_address) for interface in interfaces
                        )),
                    )
            if len(self._local_discovered) == 1:
                self._local_values[c.CONF_USR_HOST] = self._local_discovered[0].ip
            used = self._local_used_ports()
            self._local_values[c.CONF_LISTEN_PORT] = next(
                (port for port in range(9001, 9100) if port not in used),
                c.DEFAULT_LISTEN_PORT,
            )
        try:
            host = self._local_values[c.CONF_USR_HOST]
            source = (
                await network.async_get_source_ip(self.hass, target_ip=host)
                if host
                else await network.async_get_source_ip(self.hass)
            )
            source = _local_ipv4(source)
        except (HomeAssistantError, OSError, ValueError):
            source = ""
        if self._local_entry is None:
            self._local_values[c.CONF_HA_HOST] = source
            self._local_auto_host = source

    def _local_used_ports(self) -> set[int]:
        return {
            int(entry.data.get(c.CONF_LISTEN_PORT, c.DEFAULT_LISTEN_PORT))
            for entry in self._async_current_entries()
            if entry.data.get(c.CONF_CONNECTION_MODE) == c.MODE_LOCAL
            and entry is not self._local_entry
        }

    def _local_schema(self) -> vol.Schema:
        values = self._local_values

        def number(minimum: int, maximum: int) -> NumberSelector:
            return NumberSelector(
                {"min": minimum, "max": maximum, "step": 1, "mode": NumberSelectorMode.BOX}
            )

        advanced = {
            vol.Optional(c.CONF_HA_HOST, default=values[c.CONF_HA_HOST]): TextSelector(),
            vol.Required(c.CONF_USR_WEB_PORT, default=values[c.CONF_USR_WEB_PORT]): number(1, 65535),
            vol.Required(c.CONF_USR_USERNAME, default=values[c.CONF_USR_USERNAME]): TextSelector(),
            vol.Required(c.CONF_USR_PASSWORD, default=values[c.CONF_USR_PASSWORD]): TextSelector({"type": TextSelectorType.PASSWORD}),
            vol.Required(c.CONF_WATCHDOG_SILENCE, default=values[c.CONF_WATCHDOG_SILENCE]): number(30, 300),
            vol.Required(c.CONF_WATCHDOG_TIMEOUT, default=values[c.CONF_WATCHDOG_TIMEOUT]): number(2, 30),
        }
        return vol.Schema(
            {
                vol.Required(c.CONF_DEVICE_NAME, default=values[c.CONF_DEVICE_NAME]): TextSelector(),
                vol.Required(c.CONF_DEVICE_MODEL, default=values[c.CONF_DEVICE_MODEL]): SelectSelector(
                    {"options": _MODELS, "custom_value": True, "mode": SelectSelectorMode.DROPDOWN}
                ),
                vol.Required(c.CONF_USR_HOST, default=values[c.CONF_USR_HOST]): TextSelector(),
                vol.Required(c.CONF_LISTEN_PORT, default=values[c.CONF_LISTEN_PORT]): number(1, 65535),
                vol.Required(c.CONF_AUTO_PROVISION, default=values[c.CONF_AUTO_PROVISION]): BooleanSelector(),
                vol.Required(_ADVANCED): section(vol.Schema(advanced), {"collapsed": True}),
            }
        )
    async def async_step_dhcp(self, discovery_info: DhcpServiceInfo) -> ConfigFlowResult:
        """Treat a DHCP hostname as a candidate, not proof of device identity."""
        if not re.fullmatch(r"ai-[0-9a-z]+", discovery_info.hostname, re.IGNORECASE):
            return self.async_abort(reason="not_airproce")
        try:
            host = _local_ipv4(discovery_info.ip)
            await self._async_local_init(discovered_host=host)
            config = LocalBridgeConfig.from_mapping(self._local_values)
            identity = await self.hass.async_add_executor_job(validate_usr, config)
        except (CannotConnectUsr, InvalidUsrAuth, ValueError):
            return self.async_abort(reason="not_airproce")
        mac = (identity.mac or discovery_info.macaddress or "").lower().replace(":", "").replace("-", "")
        device_id = mac or f"airproce_{host}"
        await self.async_set_unique_id(device_id)
        self._abort_if_unique_id_configured()
        if any(
            entry.data.get(c.CONF_CONNECTION_MODE) == c.MODE_LOCAL
            and entry.data.get(c.CONF_USR_HOST) == host
            for entry in self._async_current_entries()
        ):
            return self.async_abort(reason="already_configured")
        self._local_values[c.CONF_DEVICE_ID] = device_id
        self._local_discovered = [
            UsrDiscoveredDevice(host, mac, identity.model or discovery_info.hostname)
        ]
        return await self.async_step_local()


    async def async_step_local(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        return await self._async_local_step("local", user_input)

    async def async_step_reconfigure(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        entry = self._get_reconfigure_entry()
        if entry.data.get(c.CONF_CONNECTION_MODE, c.MODE_CLOUD) != c.MODE_LOCAL:
            return self.async_abort(reason="reconfigure_not_supported")
        return await self._async_local_step("reconfigure", user_input)

    async def _async_local_step(self, step_id: str, user_input: dict[str, Any] | None) -> ConfigFlowResult:
        await self._async_local_init(
            discover=not (user_input is not None and user_input.get(c.CONF_AUTO_PROVISION) is False)
        )
        errors: dict[str, str] = {}
        if user_input is not None:
            # Sections are nested in the UI, but config entry data remains flat.
            values = {**self._local_values, **{key: value for key, value in user_input.items() if key != _ADVANCED}}
            values.update(user_input.get(_ADVANCED, {}))
            if (
                self._local_entry is None
                and self._local_values[c.CONF_DEVICE_NAME] == self._local_values[c.CONF_DEVICE_MODEL]
                and values[c.CONF_DEVICE_NAME] == self._local_values[c.CONF_DEVICE_NAME]
            ):
                values[c.CONF_DEVICE_NAME] = values[c.CONF_DEVICE_MODEL]
            self._local_values = values
            errors = await self._async_local_validate(values)
            if not errors:
                config = LocalBridgeConfig.from_mapping(values)
                if not config.auto_provision:
                    # Manual mode only owns the TCP listener, not module management.
                    if self._local_entry is None:
                        await self.async_set_unique_id(values[c.CONF_DEVICE_ID])
                        self._abort_if_unique_id_configured()
                        if any(
                            entry.data.get(c.CONF_CONNECTION_MODE) == c.MODE_LOCAL
                            and entry.data.get(c.CONF_USR_HOST) == config.usr_host
                            for entry in self._async_current_entries()
                        ):
                            return self.async_abort(reason="already_configured")
                    self._local_pending = values.copy()
                    return self._local_finish()
                try:
                    identity = await self.hass.async_add_executor_job(validate_usr, config)
                    mac = (identity.mac or "").lower().replace(":", "").replace("-", "")
                    if self._local_entry is None:
                        if mac:
                            values[c.CONF_DEVICE_ID] = mac
                        await self.async_set_unique_id(values[c.CONF_DEVICE_ID])
                        self._abort_if_unique_id_configured()
                        if any(
                            entry.data.get(c.CONF_CONNECTION_MODE) == c.MODE_LOCAL
                            and entry.data.get(c.CONF_USR_HOST) == config.usr_host
                            for entry in self._async_current_entries()
                        ):
                            return self.async_abort(reason="already_configured")
                    config = LocalBridgeConfig.from_mapping(values)
                    await self.hass.async_add_executor_job(provision_usr_socket_b, config)
                except UnverifiedAirProce:
                    errors["base"] = "not_airproce"
                except InvalidUsrAuth:
                    errors["base"] = "invalid_usr_auth"
                except CannotConnectUsr:
                    errors["base"] = "cannot_connect_usr"
                else:
                    self._local_pending = values.copy()
                    return self._local_finish()
        return self.async_show_form(
            step_id=step_id,
            data_schema=self._local_schema(),
            errors=errors,
            description_placeholders={
                "discovered_devices": ", ".join(
                    f"{device.ip} ({device.model})" for device in self._local_discovered
                ),
            } if step_id == "local" else None,
        )

    async def _async_local_validate(self, values: dict[str, Any]) -> dict[str, str]:
        errors: dict[str, str] = {}
        text_keys = [c.CONF_DEVICE_NAME, c.CONF_DEVICE_MODEL]
        if values[c.CONF_AUTO_PROVISION]:
            text_keys.extend((c.CONF_USR_USERNAME, c.CONF_USR_PASSWORD))
        for key in text_keys:
            if not isinstance(values[key], str) or not values[key].strip():
                errors[key if key not in _ADVANCED_KEYS else "base"] = "invalid_input"
        try:
            values[c.CONF_USR_HOST] = _local_ipv4(values[c.CONF_USR_HOST])
        except (ValueError, TypeError):
            errors[c.CONF_USR_HOST] = "invalid_usr_host"
        for key, low, high in (
            (c.CONF_LISTEN_PORT, 1, 65535),
            (c.CONF_USR_WEB_PORT, 1, 65535),
            (c.CONF_WATCHDOG_SILENCE, 30, 300),
            (c.CONF_WATCHDOG_TIMEOUT, 2, 30),
        ):
            value = values[key]
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or not low <= value <= high
                or (
                    key in (c.CONF_LISTEN_PORT, c.CONF_USR_WEB_PORT)
                    and value != int(value)
                )
            ):
                errors[key if key not in _ADVANCED_KEYS else "base"] = "invalid_input"
            elif key in (c.CONF_LISTEN_PORT, c.CONF_USR_WEB_PORT):
                values[key] = int(value)
        if not isinstance(values[c.CONF_AUTO_PROVISION], bool):
            errors[c.CONF_AUTO_PROVISION] = "invalid_input"
        if errors:
            return errors
        host = values[c.CONF_HA_HOST]
        if not host or (self._local_entry is None and host == self._local_auto_host):
            try:
                host = await network.async_get_source_ip(self.hass, target_ip=values[c.CONF_USR_HOST])
            except (HomeAssistantError, OSError):
                host = ""
        try:
            values[c.CONF_HA_HOST] = _ha_host(host)
        except (ValueError, TypeError):
            errors["base"] = "invalid_ha_host"
        port = values[c.CONF_LISTEN_PORT]
        unchanged_listener = (
            self._local_entry is not None
            and port == int(self._local_entry.data.get(c.CONF_LISTEN_PORT, c.DEFAULT_LISTEN_PORT))
        )
        if port in self._local_used_ports() or (not unchanged_listener and not _port_available(port)):
            errors[c.CONF_LISTEN_PORT] = "listen_port_in_use"
        if self._local_entry is not None:
            values[c.CONF_DEVICE_ID] = self._local_entry.data.get(
                c.CONF_DEVICE_ID,
                self._local_entry.unique_id or f"airproce_{self._local_entry.data[c.CONF_USR_HOST]}",
            )
            if any(
                entry is not self._local_entry
                and entry.data.get(c.CONF_CONNECTION_MODE) == c.MODE_LOCAL
                and entry.data.get(c.CONF_USR_HOST) == values[c.CONF_USR_HOST]
                for entry in self._async_current_entries()
            ):
                errors[c.CONF_USR_HOST] = "already_configured"
        else:
            discovered = next((device for device in self._local_discovered if device.ip == values[c.CONF_USR_HOST]), None)
            values[c.CONF_DEVICE_ID] = (
                discovered.mac.lower().replace(":", "").replace("-", "")
                if discovered and discovered.mac else f"airproce_{values[c.CONF_USR_HOST]}"
            )
        values[c.CONF_CONNECTION_MODE] = c.MODE_LOCAL
        return errors

    def _local_finish(self) -> ConfigFlowResult:
        if self._local_entry is not None:
            return self.async_update_reload_and_abort(
                self._local_entry,
                data_updates=self._local_pending,
                title=self._local_pending[c.CONF_DEVICE_NAME],
            )
        return self.async_create_entry(
            title=self._local_pending[c.CONF_DEVICE_NAME], data=self._local_pending
        )
