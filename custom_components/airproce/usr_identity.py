"""Read-only AI module classification, not cryptographic authentication.

Automatic writes require an AI identifier, a recognized configuration interface,
and an original Socket A hostname in the official cloud domain. MAC is metadata.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import TYPE_CHECKING
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, build_opener

from .usr_provision import UnverifiedAirProce

if TYPE_CHECKING:
    from .usr_c210 import C210Snapshot
    from .usr_web import _Form, _Web


@dataclass(frozen=True, slots=True)
class AirProceIdentity:
    mac: str | None
    module_id: str | None


def is_airproce_id(module_id: str) -> bool:
    """Accept only an AI prefix and a nonempty ASCII alphanumeric identifier."""
    return re.fullmatch(r"AI-[A-Za-z0-9]+", module_id, re.IGNORECASE | re.ASCII) is not None


def require_official_cloud_host(host: str) -> None:
    """Accept only the official DNS domain or complete DNS-label subdomains."""
    name = host[:-1] if host.endswith(".") else host
    if len(name) > 253 or re.fullmatch(
        r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*airproce\.com",
        name, re.IGNORECASE | re.ASCII,
    ) is None:
        raise UnverifiedAirProce("Socket A does not point to the official AirProce cloud")


def netp_host(value: str) -> str:
    """Extract the host from the known protocol,role,port,host NETP layout."""
    parts = value.split(",")
    if len(parts) != 4:
        raise UnverifiedAirProce("Unrecognized Socket A NETP setting")
    return parts[3]


def verify_form_socket_a(form: _Form) -> None:
    """Read explicit Socket A controls, never page text or Socket B values."""
    if not form.safe:
        raise UnverifiedAirProce("Unsafe Socket A configuration form")
    hosts = []
    seen = set()
    for control in form.controls:
        name = control.name.lower().replace("_", "").replace("-", "")
        packed = name in ("netp", "socka", "socketa")
        host_field = name in (
            "ipa", "hosta", "servera", "sockahost", "socketahost",
            "sockaip", "socketaip", "sockaserver", "socketaserver",
        )
        if not packed and not host_field:
            continue
        if name in seen or len(control.values) != 1:
            raise UnverifiedAirProce("Ambiguous Socket A configuration controls")
        seen.add(name)
        value = control.values[0]
        if name == "netp":
            hosts.append(netp_host(value))
        elif packed:
            # Split layouts may expose the mode alone as socka/socket_a.
            if "," in value:
                parts = value.split(",")
                if len(parts) not in (3, 4):
                    raise UnverifiedAirProce("Unrecognized packed Socket A setting")
                hosts.append(parts[-1])
        else:
            hosts.append(value)
    if not hosts:
        raise UnverifiedAirProce("USR form has no recognized Socket A hostname control")
    for host in hosts:
        require_official_cloud_host(host)


def optional_mac(value: str) -> str | None:
    """Keep valid metadata without turning missing or malformed MACs into a gate."""
    if re.fullmatch(r"(?:[0-9A-Fa-f]{12}|(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2})", value):
        return value
    return None


def ensure_http_candidate(web: _Web) -> str:
    """Read only the unauthenticated root before probing module settings."""
    from .usr_provision import CannotConnectUsr
    from .usr_web import _HTTP_TIMEOUT, _SameOriginRedirect

    if hasattr(web, "_airproce_candidate"):
        return web._airproce_candidate
    opener = build_opener(ProxyHandler({}), _SameOriginRedirect(web.origin))
    try:
        with opener.open(web.base, timeout=_HTTP_TIMEOUT):
            raise UnverifiedAirProce("HTTP root has no supported AirProce AI identity")
    except HTTPError as err:
        challenge = err.headers.get("WWW-Authenticate", "")
        status = err.code
        err.close()
        if status >= 500:
            raise CannotConnectUsr(f"USR identity endpoint returned HTTP {status}") from err
        match = re.fullmatch(
            r'(?:Basic|Digest)\s+realm="(AI-[A-Za-z0-9]+)"(?:\s*,.*)?',
            challenge, re.IGNORECASE | re.ASCII,
        )
        if status not in (401, 403) or match is None:
            raise UnverifiedAirProce("HTTP realm does not identify an AirProce AI module") from err
        web._airproce_candidate = match[1]
        return match[1]
    except (URLError, OSError) as err:
        raise CannotConnectUsr("Cannot reach the USR identity endpoint") from err


def verify_c210_identity(snapshot: C210Snapshot) -> AirProceIdentity:
    """Require the recognized C210 identity and original official cloud host."""
    if not is_airproce_id(snapshot.module_id):
        raise UnverifiedAirProce("USR-C210 module identifier is not a supported AirProce purifier")
    require_official_cloud_host(snapshot.socket_a_host)
    return AirProceIdentity(snapshot.mac, snapshot.module_id)


def verify_http_identity(web: _Web) -> AirProceIdentity:
    """Require an AI realm, a recognized interface, and official Socket A host."""
    from .usr_c210 import inspect_c210
    from .usr_web import _Forms, _PAGES, _socket_b_values

    candidate = ensure_http_candidate(web)
    if (snapshot := inspect_c210(web)) is not None:
        return verify_c210_identity(snapshot)
    root = web.fetch(web.base)
    for path in (None, *_PAGES):
        page = root if path is None else web.fetch(web.url(path), missing_ok=True)
        if page is None:
            continue
        _, html = page
        for form in _Forms(html).forms:
            if not form.safe:
                continue
            if _socket_b_values(form, web.config) is not None:
                verify_form_socket_a(form)
                return AirProceIdentity(None, candidate)
    raise UnverifiedAirProce("USR web interface has no recognized Socket B configuration page")
