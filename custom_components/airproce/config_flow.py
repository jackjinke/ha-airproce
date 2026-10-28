"""Native cloud authentication and connection-mode selection."""

from collections.abc import Mapping
from typing import Any

import probatio as vol

from homeassistant import config_entries
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.selector import (
    SelectSelector,
    SelectSelectorConfig,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from . import const as c
from .api import (
    AirProceApiError,
    AirProceAuthError,
    AirProceCloudApi,
    AirProceConnectionError,
)
from .local_flow import LocalFlowMixin

_AUTH_KEYS = frozenset(
    (c.CONF_AUTH_METHOD, c.CONF_ACCOUNT, c.CONF_PASSWORD,
     c.CONF_PHONE, c.CONF_EMAIL, c.CONF_COUNTRY, c.CONFIG_KEY_TOKEN)
)
_AUTH_STEPS = {
    c.AUTH_PASSWORD: "cloud_password",
    c.AUTH_SMS: "cloud_sms",
    c.AUTH_EMAIL: "cloud_email",
}


def _identity(account: str) -> str:
    """Use the same identity for an account regardless of login method."""
    value = account.strip().casefold()
    phone = value.translate(str.maketrans("", "", " +()-"))
    return phone if phone.isascii() and phone.isdigit() else value


def _entry_identity(entry: config_entries.ConfigEntry) -> str | None:
    for key in (c.CONF_ACCOUNT, c.CONF_PHONE, c.CONF_EMAIL):
        if account := entry.data.get(key):
            return _identity(account)
    if entry.unique_id and entry.unique_id.startswith("cloud_"):
        return _identity(entry.unique_id.removeprefix("cloud_"))
    return None


class AirProceConfigFlow(LocalFlowMixin, config_entries.ConfigFlow, domain=c.DOMAIN):
    """Configure an AirProce cloud account or a local Socket B connection."""

    VERSION = 2

    def __init__(self) -> None:
        self._cloud_api: AirProceCloudApi | None = None
        self._cloud_data: dict[str, Any] = {}
        self._cloud_reauth_entry: config_entries.ConfigEntry | None = None

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> dict:
        return self.async_show_menu(
            step_id="user", menu_options=["cloud_auth_method", "local"]
        )

    async def async_step_cloud_auth_method(
        self, user_input: dict[str, Any] | None = None
    ) -> dict:
        return self.async_show_menu(
            step_id="cloud_auth_method", menu_options=list(_AUTH_STEPS.values())
        )

    def _cloud_client(self) -> AirProceCloudApi:
        if self._cloud_api is None:
            self._cloud_api = AirProceCloudApi(async_get_clientsession(self.hass))
        return self._cloud_api

    def _cloud_default(self, key: str, default: str = "") -> str:
        if key in self._cloud_data:
            return self._cloud_data[key]
        if self._cloud_reauth_entry is not None:
            data = self._cloud_reauth_entry.data
            if key in data:
                return data[key]
            if key in (c.CONF_ACCOUNT, c.CONF_PHONE, c.CONF_EMAIL):
                return _entry_identity(self._cloud_reauth_entry) or default
        return default

    def _cloud_account_error(self, account: str) -> str | None:
        if not account.strip():
            return "invalid_auth"
        if self._cloud_reauth_entry is not None:
            known_identity = _entry_identity(self._cloud_reauth_entry)
            if known_identity is not None and _identity(account) != known_identity:
                return "wrong_account"
        return None

    @staticmethod
    def _cloud_error(error: AirProceApiError, rejected: str) -> str:
        if isinstance(error, AirProceConnectionError):
            return "cannot_connect"
        if isinstance(error, AirProceAuthError):
            return "invalid_auth"
        return rejected

    async def _cloud_finish(self, token: str) -> dict:
        account = next(
            self._cloud_data[key]
            for key in (c.CONF_ACCOUNT, c.CONF_PHONE, c.CONF_EMAIL)
            if key in self._cloud_data
        )
        identity = _identity(account)
        for entry in self._async_current_entries():
            if (
                entry is not self._cloud_reauth_entry
                and entry.data.get(c.CONF_CONNECTION_MODE, c.MODE_CLOUD) == c.MODE_CLOUD
                and _entry_identity(entry) == identity
            ):
                return self.async_abort(reason="already_configured")
        data = {
            **self._cloud_data,
            c.CONFIG_KEY_TOKEN: token,
            c.CONF_CONNECTION_MODE: c.MODE_CLOUD,
        }
        if self._cloud_reauth_entry is not None:
            # Replace auth fields, rather than merge, so switching methods never
            # retains an old password or another method's account identifier.
            retained = {
                key: value for key, value in self._cloud_reauth_entry.data.items()
                if key not in _AUTH_KEYS
            }
            return self.async_update_reload_and_abort(
                self._cloud_reauth_entry, data={**retained, **data}
            )
        await self.async_set_unique_id(f"cloud_{identity}")
        self._abort_if_unique_id_configured()
        return self.async_create_entry(title=f"AirProce: {account}", data=data)

    async def async_step_cloud_password(
        self, user_input: dict[str, Any] | None = None
    ) -> dict:
        errors = {}
        if user_input is not None:
            account = user_input[c.CONF_ACCOUNT].strip()
            if error := self._cloud_account_error(account):
                errors["base"] = error
            else:
                try:
                    token = await self._cloud_client().async_login_password(
                        account, user_input[c.CONF_PASSWORD]
                    )
                except AirProceApiError as err:
                    errors["base"] = self._cloud_error(err, "invalid_auth")
                else:
                    self._cloud_data = {
                        c.CONF_AUTH_METHOD: c.AUTH_PASSWORD,
                        c.CONF_ACCOUNT: account,
                        c.CONF_PASSWORD: user_input[c.CONF_PASSWORD],
                    }
                    return await self._cloud_finish(token)
        return self.async_show_form(
            step_id="cloud_password",
            data_schema=vol.Schema({
                vol.Required(c.CONF_ACCOUNT, default=self._cloud_default(c.CONF_ACCOUNT)): str,
                vol.Required(c.CONF_PASSWORD): TextSelector(
                    TextSelectorConfig(type=TextSelectorType.PASSWORD)
                ),
            }),
            errors=errors,
        )

    async def async_step_cloud_sms(
        self, user_input: dict[str, Any] | None = None
    ) -> dict:
        errors = {}
        if user_input is not None:
            phone = user_input[c.CONF_PHONE].strip()
            if error := self._cloud_account_error(phone):
                errors["base"] = error
            else:
                try:
                    await self._cloud_client().async_send_sms(phone)
                except AirProceApiError as err:
                    errors["base"] = self._cloud_error(err, "sms_send_error")
                else:
                    self._cloud_data = {
                        c.CONF_AUTH_METHOD: c.AUTH_SMS,
                        c.CONF_PHONE: phone,
                        c.CONF_COUNTRY: self._cloud_default(c.CONF_COUNTRY, c.DEFAULT_COUNTRY),
                    }
                    return await self.async_step_verify_code()
        return self.async_show_form(
            step_id="cloud_sms",
            data_schema=vol.Schema({
                vol.Required(c.CONF_PHONE, default=self._cloud_default(c.CONF_PHONE)): str,
            }),
            errors=errors,
        )

    async def async_step_verify_code(
        self, user_input: dict[str, Any] | None = None
    ) -> dict:
        if self._cloud_data.get(c.CONF_AUTH_METHOD) != c.AUTH_SMS:
            return await self.async_step_cloud_sms()
        errors = {}
        if user_input is not None:
            try:
                token = await self._cloud_client().async_login_sms(
                    self._cloud_data[c.CONF_PHONE], user_input["sms_code"],
                    self._cloud_data[c.CONF_COUNTRY],
                )
            except AirProceApiError as err:
                errors["base"] = self._cloud_error(err, "invalid_code")
            else:
                return await self._cloud_finish(token)
        return self.async_show_form(
            step_id="verify_code",
            data_schema=vol.Schema({vol.Required("sms_code"): str}),
            errors=errors,
        )

    async def async_step_cloud_email(
        self, user_input: dict[str, Any] | None = None
    ) -> dict:
        errors = {}
        if user_input is not None:
            email = user_input[c.CONF_EMAIL].strip()
            if error := self._cloud_account_error(email):
                errors["base"] = error
            else:
                try:
                    await self._cloud_client().async_send_email_code(email)
                except AirProceApiError as err:
                    errors["base"] = self._cloud_error(err, "email_send_error")
                else:
                    self._cloud_data = {
                        c.CONF_AUTH_METHOD: c.AUTH_EMAIL,
                        c.CONF_EMAIL: email,
                        c.CONF_COUNTRY: user_input[c.CONF_COUNTRY],
                    }
                    return await self.async_step_verify_email_code()
        return self.async_show_form(
            step_id="cloud_email",
            data_schema=vol.Schema({
                vol.Required(c.CONF_EMAIL, default=self._cloud_default(c.CONF_EMAIL)): TextSelector(
                    TextSelectorConfig(type=TextSelectorType.EMAIL)
                ),
                vol.Required(c.CONF_COUNTRY, default=self._cloud_default(c.CONF_COUNTRY, "United States")): str,
            }),
            errors=errors,
        )

    async def async_step_verify_email_code(
        self, user_input: dict[str, Any] | None = None
    ) -> dict:
        if self._cloud_data.get(c.CONF_AUTH_METHOD) != c.AUTH_EMAIL:
            return await self.async_step_cloud_email()
        errors = {}
        if user_input is not None:
            try:
                token = await self._cloud_client().async_login_email(
                    self._cloud_data[c.CONF_EMAIL], user_input["email_code"],
                    self._cloud_data[c.CONF_COUNTRY],
                )
            except AirProceApiError as err:
                errors["base"] = self._cloud_error(err, "invalid_code")
            else:
                return await self._cloud_finish(token)
        return self.async_show_form(
            step_id="verify_email_code",
            data_schema=vol.Schema({vol.Required("email_code"): str}),
            errors=errors,
        )

    async def async_step_reauth(self, entry_data: Mapping[str, Any]) -> dict:
        self._cloud_reauth_entry = self._get_reauth_entry()
        if entry_data.get(c.CONF_CONNECTION_MODE, c.MODE_CLOUD) != c.MODE_CLOUD:
            return self.async_abort(reason="not_supported")
        self._cloud_data = {}
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> dict:
        if self._cloud_reauth_entry is None:
            self._cloud_reauth_entry = self._get_reauth_entry()
        if user_input is not None:
            return await getattr(self, f"async_step_{_AUTH_STEPS[user_input[c.CONF_AUTH_METHOD]]}")()
        default_method = self._cloud_reauth_entry.data.get(c.CONF_AUTH_METHOD, c.AUTH_SMS)
        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=vol.Schema({
                vol.Required(c.CONF_AUTH_METHOD, default=default_method): SelectSelector(
                    SelectSelectorConfig(
                        options=list(_AUTH_STEPS), translation_key="auth_method"
                    )
                ),
            }),
        )
