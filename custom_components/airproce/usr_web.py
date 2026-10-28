"""Conservative USR web-form provisioning, used only after UDP is unavailable.

Only explicit Socket B layouts are writable. All other successful form controls
are resubmitted verbatim, including repeated Socket A and UART field names.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
from http.client import HTTPException
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urljoin, urlsplit
from urllib.request import (
    HTTPBasicAuthHandler,
    HTTPDigestAuthHandler,
    HTTPPasswordMgrWithDefaultRealm,
    HTTPRedirectHandler,
    ProxyHandler,
    Request,
    build_opener,
)

from .models import LocalBridgeConfig
from .usr_provision import CannotConnectUsr, InvalidUsrAuth, ProvisionResult

_HTTP_TIMEOUT = 5.0
_MAX_HTML = 1024 * 1024
_PAGES = ("/port_cn.html", "/port_en.html", "/other.html", "/uart.html", "/netp.html")
_SUBMIT_PATHS = {"/do_cmd_cn.html", "/do_cmd_en.html", "/do_cmd.html"}
_CLIENT_MODES = {"tcp", "tcpclient"}
_B_FIELD = re.compile(
    r"(?:sock(?:et)?_?b|tcp_?b|udp_?b|port_?b|ip_?b)|"
    r"(?:sock|tcp|udp|port|ip|host|mode|protocol|server|client|enable).*_?b$|"
    r"(?:socket|sock|tcp)_?b_", re.IGNORECASE,
)


def _origin(url: str) -> tuple[str, str | None, int]:
    try:
        parsed = urlsplit(url)
        if parsed.username is not None or parsed.password is not None or parsed.fragment:
            raise ValueError("Credentials or fragments in a USR URL")
        port = parsed.port if parsed.port is not None else 80
        return parsed.scheme.lower(), parsed.hostname, port
    except ValueError as err:
        raise CannotConnectUsr("Unsafe USR web URL") from err


class _SameOriginRedirect(HTTPRedirectHandler):
    def __init__(self, origin: tuple[str, str | None, int]) -> None:
        self.origin = origin

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if _origin(newurl) != self.origin:
            raise CannotConnectUsr("Refusing cross-origin USR web redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


@dataclass(slots=True)
class _Control:
    name: str
    kind: str
    values: list[str]
    options: list[tuple[str, str]] = field(default_factory=list)


@dataclass(slots=True)
class _Form:
    action: str
    method: str
    controls: list[_Control] = field(default_factory=list)
    safe: bool = True

    def pairs(self) -> list[tuple[str, str]]:
        return [(control.name, value) for control in self.controls for value in control.values]


class _Forms(HTMLParser):
    """Parse successful controls rather than flattening a form into a dict."""

    def __init__(self, html: str) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[_Form] = []
        self.current: _Form | None = None
        self.select: _Control | None = None
        self.multiple = False
        self.option: dict | None = None
        self.textarea: _Control | None = None
        self.external_controls = False
        self.feed(html)
        self.close()
        if self.current is not None:
            self.current.safe = False
        if self.external_controls:
            for form in self.forms:
                form.safe = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = dict(attrs)
        if tag in ("input", "select", "textarea", "button") and "form" in a:
            self.external_controls = True
        if tag == "form":
            if self.current is not None:
                self.current.safe = False
                return
            self.current = _Form(a.get("action") or "", (a.get("method") or "get").lower())
            self.current.safe = (
                (a.get("enctype") or "application/x-www-form-urlencoded").lower()
                == "application/x-www-form-urlencoded"
                and self.current.method in ("get", "post")
            )
            self.forms.append(self.current)
            return
        form = self.current
        if form is None:
            return
        if tag == "fieldset" and "disabled" in a:
            # The first-legend exception is deliberately unsupported.
            form.safe = False
        if tag in ("input", "select", "textarea", "button") and any(
            key in a for key in ("form", "formaction", "formmethod", "formenctype")
        ):
            form.safe = False
        if "disabled" in a:
            if tag in ("option", "optgroup"):
                # Disabled choices have browser-specific selection fallbacks.
                form.safe = False
            return
        name = a.get("name") or ""
        if tag == "input" and name:
            kind = (a.get("type") or "text").lower()
            if kind in ("file", "image"):
                form.safe = False
                return
            if kind in ("reset", "button") or (kind in ("checkbox", "radio") and "checked" not in a):
                return
            if kind == "submit" and any(c.kind == "submit" for c in form.controls):
                form.safe = False
                return
            value = a.get("value")
            if value is None:
                value = "on" if kind in ("checkbox", "radio") else ""
            form.controls.append(_Control(name, kind, [value]))
        elif tag == "select" and name:
            if self.select is not None:
                form.safe = False
            self.select = _Control(name, "select", [])
            self.multiple = "multiple" in a
            form.controls.append(self.select)
        elif tag == "option" and self.select is not None:
            if self.option is not None:
                self._finish_option()
            self.option = {"value": a.get("value"), "selected": "selected" in a, "text": ""}
        elif tag == "textarea" and name:
            self.textarea = _Control(name, "textarea", [""])
            form.controls.append(self.textarea)
        elif tag == "button" and (a.get("type") or "submit").lower() == "submit":
            if any(c.kind == "submit" for c in form.controls):
                form.safe = False
            elif name:
                form.controls.append(_Control(name, "submit", [a.get("value") or ""]))

    def _finish_option(self) -> None:
        if self.select is not None and self.option is not None:
            label = self.option["text"].strip()
            value = self.option["value"]
            if value is None:
                value = label
            self.select.options.append((value, label))
            if self.option["selected"]:
                self.select.values.append(value)
        self.option = None

    def handle_endtag(self, tag: str) -> None:
        if tag == "option":
            self._finish_option()
        elif tag == "select" and self.select is not None:
            self._finish_option()
            if not self.multiple:
                if len(self.select.values) > 1:
                    if self.current is not None:
                        self.current.safe = False
                elif not self.select.values and self.select.options:
                    self.select.values = [self.select.options[0][0]]
            self.select = None
        elif tag == "textarea":
            self.textarea = None
        elif tag == "form":
            if self.current is not None and (self.select is not None or self.textarea is not None):
                self.current.safe = False
            self.current = None

    def handle_data(self, data: str) -> None:
        if self.option is not None:
            self.option["text"] += data
        if self.textarea is not None:
            self.textarea.values[0] += data


class _Web:
    def __init__(self, config: LocalBridgeConfig) -> None:
        self.base = config.configuration_url
        self.config = config
        self.origin = _origin(self.base)
        manager = HTTPPasswordMgrWithDefaultRealm()
        manager.add_password(None, self.base, config.usr_username, config.usr_password)
        self.opener = build_opener(
            ProxyHandler({}), _SameOriginRedirect(self.origin),
            HTTPDigestAuthHandler(manager), HTTPBasicAuthHandler(manager),
        )

    def url(self, path: str, *, base: str | None = None) -> str:
        url = urljoin(base or self.base, path)
        if _origin(url) != self.origin:
            raise CannotConnectUsr("Refusing cross-origin USR form action")
        return url

    def fetch(
        self, url: str, *, pairs: list[tuple[str, str]] | None = None,
        method: str = "get", missing_ok: bool = False,
    ) -> tuple[str, str] | None:
        self.url(url)
        body = None
        if pairs is not None:
            encoded = urlencode(pairs)
            if method == "get":
                url = url.split("?", 1)[0] + "?" + encoded
            else:
                body = encoded.encode("ascii")
        request = Request(url, data=body, method=method.upper())
        if body is not None:
            request.add_header("Content-Type", "application/x-www-form-urlencoded")
        try:
            with self.opener.open(request, timeout=_HTTP_TIMEOUT) as response:
                content = response.read(_MAX_HTML + 1)
                if len(content) > _MAX_HTML:
                    raise CannotConnectUsr("USR HTML page is too large")
                charset = response.headers.get_content_charset() or "utf-8"
                return response.geturl(), content.decode(charset, errors="replace")
        except HTTPError as err:
            err.close()
            if err.code in (401, 403):
                raise InvalidUsrAuth("USR web interface rejected its credentials") from err
            if missing_ok and err.code in (404, 405):
                return None
            raise CannotConnectUsr(f"USR web interface returned HTTP {err.code}") from err
        except (HTTPException, URLError, OSError, ValueError, LookupError) as err:
            raise CannotConnectUsr("Cannot communicate with the USR web interface") from err

    def action(self, form: _Form, page: str) -> str | None:
        # Check origin even for an unknown endpoint, before any credentials or
        # form values can be sent. Known same-origin endpoints alone are writable.
        action = self.url(form.action, base=page)
        parsed = urlsplit(action)
        if parsed.query or not (
            parsed.path in _SUBMIT_PATHS or parsed.path.startswith("/goform/")
        ):
            return None
        return action


def _mode(value: str) -> str:
    return re.sub(r"[\s_-]", "", value).lower()


def _client_value(control: _Control) -> str | None:
    if control.kind == "select":
        for value, label in sorted(control.options, key=lambda option: option[0] not in control.values):
            # A numeric option is safe only when its label identifies the mode.
            if _mode(label) in _CLIENT_MODES or (
                _mode(value) in _CLIENT_MODES and _mode(label) in ("", _mode(value))
            ):
                return value
        return None
    if len(control.values) == 1 and _mode(control.values[0]) in _CLIENT_MODES:
        return control.values[0]
    return None


def _set_value(control: _Control, value: str) -> bool:
    if control.kind == "select" and value not in [option[0] for option in control.options]:
        return False
    if control.kind not in ("text", "hidden", "number", "select", "textarea"):
        return False
    control.values = [value]
    return True


def _socket_b_values(form: _Form, config: LocalBridgeConfig) -> list[tuple[str, str]] | None:
    """Return a complete understood form, never a partial Socket B update."""
    if not form.safe:
        return None
    controls: dict[str, _Control] = {}
    for control in form.controls:
        name = control.name.lower()
        if _B_FIELD.search(name):
            if name not in ("sockb", "tcpb", "portb", "ipb") or name in controls:
                return None
            if len(control.values) != 1:
                return None
            controls[name] = control
    packed = controls.get("sockb")
    if set(controls) == {"sockb"} and packed is not None:
        # A packed field must already demonstrate the exact protocol/port/host
        # layout; an empty or opaque value is not evidence of its schema.
        if not re.fullmatch(r"TCP,\d{1,5},[A-Za-z0-9.-]+", packed.values[0], re.IGNORECASE):
            return None
        _, old_port, old_host = packed.values[0].split(",")
        if int(old_port) == config.listen_port and old_host.lower() == config.ha_host.lower():
            return form.pairs()
        if not _set_value(packed, f"TCP,{config.listen_port},{config.ha_host}"):
            return None
        return form.pairs()
    if set(controls) not in (
        {"sockb", "portb", "ipb"}, {"tcpb", "portb", "ipb"},
        {"sockb", "tcpb", "portb", "ipb"},
    ):
        return None
    protocol = controls.get("sockb") or controls["tcpb"]
    if (mode := _client_value(protocol)) is None or not _set_value(protocol, mode):
        return None
    if "sockb" in controls and "tcpb" in controls:
        enabled = controls["tcpb"]
        if enabled.kind == "select":
            choices = [value for value, label in enabled.options if value.lower() == "on"]
            if not choices or not _set_value(enabled, choices[0]):
                return None
        elif enabled.values[0].lower() in ("on", "off"):
            value = enabled.values[0] if enabled.values[0].lower() == "on" else "on"
            if not _set_value(enabled, value):
                return None
        else:
            return None
    port, host = controls["portb"], controls["ipb"]
    if not re.fullmatch(r"[0-9]+", port.values[0]) or int(port.values[0]) != config.listen_port:
        if not _set_value(port, str(config.listen_port)):
            return None
    if host.values[0].lower() != config.ha_host.lower():
        if not _set_value(host, config.ha_host):
            return None
    return form.pairs()


def validate_http(config: LocalBridgeConfig) -> ProvisionResult:
    """Classify an AI module through authenticated, recognized settings pages."""
    from .usr_identity import verify_http_identity

    identity = verify_http_identity(_Web(config))
    return ProvisionResult(False, "http_verified", identity.mac, identity.module_id)


def _restart(web: _Web, configured_page: str) -> None:
    paths = ["/restart_cn.html", "/restart_en.html", "/restart.html"]
    if "_en" in configured_page:
        paths[0], paths[1] = paths[1], paths[0]
    for path in paths:
        page = web.fetch(web.url(path), missing_ok=True)
        if page is None:
            continue
        url, html = page
        forms = _Forms(html).forms
        if forms:
            for form in forms:
                if form.safe and (action := web.action(form, url)) is not None:
                    # Restart forms cannot also change network/UART settings.
                    # Only explicit command controls and submit buttons qualify.
                    restart_controls = [
                        c for c in form.controls
                        if c.name.lower() in ("cmd", "command", "restart", "reboot", "reset")
                        and len(c.values) == 1
                        and c.values[0].lower() in ("restart", "reboot", "reset", "sysreset", "1")
                    ]
                    if restart_controls and all(
                        c.kind == "submit" or c in restart_controls for c in form.controls
                    ):
                        web.fetch(action, pairs=form.pairs(), method=form.method)
                        return
            continue
        # These are documented restart endpoints; submit them, do not mistake
        # merely viewing the page for a completed reboot request.
        if web.fetch(url, pairs=[], method="post", missing_ok=True) is not None:
            return
    raise CannotConnectUsr("Socket B was submitted, but no supported USR restart endpoint was found")


def provision_http(config: LocalBridgeConfig) -> ProvisionResult:
    web = _Web(config)
    from .usr_c210 import provision_c210
    from .usr_identity import verify_form_socket_a, verify_http_identity
    from .usr_provision import UnverifiedAirProce

    identity = verify_http_identity(web)
    result = provision_c210(web, config, snapshot=web._c210_snapshot)
    if result is not None:
        return result
    root = web.fetch(web.base)
    assert root is not None
    for path in (None, *_PAGES):
        page = root if path is None else web.fetch(web.url(path), missing_ok=True)
        if page is None:
            continue
        url, html = page
        for form in _Forms(html).forms:
            before = form.pairs()
            pairs = _socket_b_values(form, config)
            if pairs is None:
                continue
            verify_form_socket_a(form)
            action = web.action(form, url)
            if action is None:
                continue
            if pairs == before:
                return ProvisionResult(True, "http", identity.mac, identity.module_id)
            web.fetch(action, pairs=pairs, method=form.method)
            _restart(web, url)
            return ProvisionResult(True, "http", identity.mac, identity.module_id)
    raise UnverifiedAirProce("USR web interface has no supported Socket B write action")
