"""Discover USR modules and configure only their secondary TCP socket.

Provisioning and validation are blocking functions: callers must use an executor.
A responsive but failing AT session is never silently replaced with HTTP writes.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import ipaddress
import logging
import re
import socket
import time

from aiodiscover import DiscoverHosts

from .models import LocalBridgeConfig

_LOGGER = logging.getLogger(__name__)
UDP_PORT = 48899
UDP_TIMEOUT = 2.5
DISCOVERY_SECONDS = 1.5
# Allow the library's PTR buckets and ARP population window without letting a
# broken interface hold the wizard indefinitely.
INTERFACE_DISCOVERY_SECONDS = 30.0
DISCOVERY_BROADCAST = "255.255.255.255"
_DISCOVERY_KEY = b"HF-A11ASSISTHREAD"


class InvalidUsrAuth(Exception):
    """The USR web interface rejected its configured credentials."""


class CannotConnectUsr(Exception):
    """The module could not be reached or did not complete provisioning."""


class UnverifiedAirProce(CannotConnectUsr):
    """The endpoint lacks supported AirProce identity evidence."""


@dataclass(frozen=True, slots=True)
class UsrDiscoveredDevice:
    ip: str
    mac: str | None
    model: str


@dataclass(frozen=True, slots=True)
class ProvisionResult:
    auto_configured: bool
    method: str
    mac: str | None = None
    model: str | None = None


def _discovered(data: bytes) -> UsrDiscoveredDevice | None:
    from .usr_identity import optional_mac

    try:
        host, mac, model = data.decode("ascii").strip("\x00\r\n ").split(",")
        host, mac, model = host.strip(), mac.strip(), model.strip()
        ipaddress.IPv4Address(host)
        if not model:
            return None
        return UsrDiscoveredDevice(host, optional_mac(mac), model)
    except (UnicodeDecodeError, ValueError):
        return None


async def async_discover_usr_modules(
    *, subnet_broadcast: str | None = None,
    subnet_broadcasts: tuple[str, ...] = (),
) -> list[UsrDiscoveredDevice]:
    """Collect candidate-only, deduplicated IPv4 replies for 1.5 seconds.

    Broadcasts share one receive window; no network-wide IP scan is performed.
    Discovery does not enter AT mode or change any module settings.
    """
    loop = asyncio.get_running_loop()
    found: dict[str, UsrDiscoveredDevice] = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.setblocking(False)
        sock.bind(("0.0.0.0", 0))
        sent = False
        targets = tuple(filter(None, (subnet_broadcast, *subnet_broadcasts)))
        for target in dict.fromkeys(targets or (DISCOVERY_BROADCAST,)):
            try:
                await loop.sock_sendto(sock, _DISCOVERY_KEY, (target, UDP_PORT))
                sent = True
            except OSError as err:
                _LOGGER.debug("USR discovery broadcast to %s failed: %s", target, err)
        if not sent:
            return []
        deadline = loop.time() + DISCOVERY_SECONDS
        while (remaining := deadline - loop.time()) > 0:
            try:
                data, peer = await asyncio.wait_for(loop.sock_recvfrom(sock, 1024), remaining)
            except TimeoutError:
                break
            except OSError as err:
                _LOGGER.debug("USR discovery receive failed: %s", err)
                break
            if (device := _discovered(data)) is not None and device.ip == peer[0]:
                found[device.ip] = device
    return list(found.values())


async def _async_discover_interface(source_ip: str) -> list[UsrDiscoveredDevice]:
    """Collect AI-named ARP/PTR candidates only on the selected interface."""
    from .usr_identity import is_airproce_id, optional_mac

    try:
        async with DiscoverHosts(local_ip=source_ip) as discovery:
            async with asyncio.timeout(INTERFACE_DISCOVERY_SECONDS):
                hosts = await discovery.async_discover()
    except (TimeoutError, OSError) as err:
        _LOGGER.debug("AirProce ARP/PTR discovery on %s failed: %s", source_ip, err)
        return []

    candidates = []
    for host in hosts:
        name = host.get("hostname", "")
        if not is_airproce_id(name):
            continue
        try:
            address = str(ipaddress.IPv4Address(host["ip"]))
        except ValueError:
            continue
        candidates.append(UsrDiscoveredDevice(address, optional_mac(host.get("macaddress", "")), name))
    return candidates


async def async_discover_airproce_modules(
    *, subnet_broadcasts: tuple[str, ...] = (), source_ips: tuple[str, ...] = (),
    username: str = "admin", password: str = "admin", web_port: int = 80,
) -> list[UsrDiscoveredDevice]:
    """Collect selected-interface candidates, then classify them read-only."""
    groups = await asyncio.gather(
        async_discover_usr_modules(subnet_broadcasts=subnet_broadcasts),
        *(_async_discover_interface(source) for source in dict.fromkeys(source_ips)),
    )
    candidates: dict[str, UsrDiscoveredDevice] = {}
    for group in groups:
        for device in group:
            previous = candidates.get(device.ip)
            candidates[device.ip] = (
                UsrDiscoveredDevice(device.ip, previous.mac or device.mac, previous.model)
                if previous is not None else device
            )
    limit = asyncio.Semaphore(4)

    async def verify(device: UsrDiscoveredDevice) -> UsrDiscoveredDevice | None:
        config = LocalBridgeConfig.from_mapping({
            "usr_host": device.ip, "usr_web_port": web_port,
            "usr_username": username, "usr_password": password,
            "ha_host": "127.0.0.1",
        })
        async with limit:
            try:
                result = await asyncio.to_thread(validate_usr, config)
            except (CannotConnectUsr, InvalidUsrAuth) as err:
                _LOGGER.debug("Excluding unverified USR candidate %s: %s", device.ip, err)
                return None
        return UsrDiscoveredDevice(device.ip, result.mac or device.mac, result.model or device.model)

    return [device for device in await asyncio.gather(*(verify(candidate) for candidate in candidates.values())) if device is not None]


def _validate_config(config: LocalBridgeConfig) -> None:
    # These strings enter both AT commands and URLs; reject delimiters here.
    for host in (config.usr_host, config.ha_host):
        if not isinstance(host, str) or len(host) > 253 or not re.fullmatch(
            r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", host
        ):
            raise CannotConnectUsr("USR and Home Assistant hosts must be IPv4 addresses or DNS names")
    if not 1 <= config.listen_port <= 65535 or not 1 <= config.usr_web_port <= 65535:
        raise CannotConnectUsr("USR web and Socket B ports must be between 1 and 65535")


def _unsupported(reply: bytes) -> bool:
    """Only explicit unsupported-command replies permit an optional fallback."""
    normalized = reply.upper().strip()
    return normalized in (b"+ERR", b"+ERR=UNSUPPORTED", b"+ERR=NOT SUPPORTED", b"+ERR=UNKNOWN COMMAND")


def _exchange(sock: socket.socket, command: bytes, *, value: bool = False) -> bytes:
    sock.send(command)
    deadline = time.monotonic() + UDP_TIMEOUT
    while (remaining := deadline - time.monotonic()) > 0:
        sock.settimeout(remaining)
        reply = sock.recv(4096).strip(b"\x00\r\n ")
        # Some firmwares acknowledge the +ok handshake, others do not. Its
        # bare acknowledgement cannot be mistaken for the SOCKB query result.
        if value and reply.lower() == b"+ok":
            continue
        if reply.lower().startswith(b"+ok") or reply.upper().startswith(b"+ERR"):
            return reply
        raise CannotConnectUsr(f"Unexpected USR response to {command.decode('ascii').strip()}")
    raise TimeoutError("USR command timed out")


def _require_ok(reply: bytes, command: bytes) -> None:
    if reply.lower() != b"+ok":
        raise CannotConnectUsr(f"USR rejected {command.decode('ascii').split('=', 1)[0].strip()}: {reply.decode('ascii', errors='replace')}")


def _value(reply: bytes) -> str:
    if not reply.lower().startswith(b"+ok="):
        raise CannotConnectUsr("USR query did not return a setting")
    try:
        return reply[4:].decode("ascii").strip()
    except UnicodeDecodeError as err:
        raise CannotConnectUsr("USR returned a non-ASCII setting") from err


def _udp_session(config: LocalBridgeConfig, *, provision: bool) -> ProvisionResult | None:
    """Enter AT only with an AI hint, then read A and recognize B before writes."""
    from .usr_identity import (
        is_airproce_id, netp_host, require_official_cloud_host, verify_http_identity,
    )
    from .usr_web import _Web

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(UDP_TIMEOUT)
        try:
            sock.connect((config.usr_host, UDP_PORT))
            sock.send(_DISCOVERY_KEY)
            device = _discovered(sock.recv(1024))
        except OSError:
            return None
        if device is None or device.ip != sock.getpeername()[0]:
            raise UnverifiedAirProce("USR UDP identity does not match its endpoint")
        module_id = device.model
        mac = device.mac
        if not is_airproce_id(module_id):
            web = _Web(config)
            identity = verify_http_identity(web)
            # A generic UDP model alone never permits AT entry. The captured
            # C210 interface can supply the missing AI identifier read-only.
            if web._c210_snapshot is None:
                raise UnverifiedAirProce("Generic UDP module has no recognized C210 AI interface")
            module_id = identity.module_id
            mac = identity.mac or mac
        entered = False
        try:
            sock.send(b"+ok")
            entered = True
            primary = _exchange(sock, b"AT+NETP\r", value=True)
            try:
                primary_setting = _value(primary)
            except CannotConnectUsr as err:
                raise UnverifiedAirProce("Cannot verify the original Socket A cloud address") from err
            require_official_cloud_host(netp_host(primary_setting))
            query = _exchange(sock, b"AT+SOCKB\r", value=True)
            target = f"TCP,{config.listen_port},{config.ha_host}"
            if query.lower().startswith(b"+ok="):
                current = _value(query)
                match = re.fullmatch(r"(?:TCP|UDP),([0-9]{1,5}),[A-Za-z0-9.-]+", current, re.IGNORECASE)
                if match is None or not 1 <= int(match[1]) <= 65535:
                    raise CannotConnectUsr("USR returned an unrecognized Socket B setting")
                if not provision:
                    return ProvisionResult(False, "udp_verified", mac, module_id)
                if _value(query).lower() == target.lower():
                    return ProvisionResult(True, "udp_at", mac, module_id)
                command = f"AT+SOCKB={target}\r".encode("ascii")
                _require_ok(_exchange(sock, command), command)
                optional = _exchange(sock, b"AT+TCPDISB=on\r")
                if not _unsupported(optional):
                    _require_ok(optional, b"AT+TCPDISB=on\r")
            elif _unsupported(query):
                current = []
                for name in ("TCPB", "TCPPTB", "TCPADDB"):
                    reply = _exchange(sock, f"AT+{name}\r".encode("ascii"), value=True)
                    if _unsupported(reply):
                        raise CannotConnectUsr("USR has no recognized Socket B command interface")
                    current.append(_value(reply))
                if (
                    current[0].lower() not in ("on", "off")
                    or not re.fullmatch(r"[0-9]{1,5}", current[1])
                    or not 1 <= int(current[1]) <= 65535
                    or not re.fullmatch(r"[A-Za-z0-9.-]+", current[2])
                ):
                    raise CannotConnectUsr("USR returned unrecognized Socket B settings")
                if not provision:
                    return ProvisionResult(False, "udp_verified", mac, module_id)
                if [part.lower() for part in current] == ["on", str(config.listen_port), config.ha_host.lower()]:
                    return ProvisionResult(True, "udp_at", mac, module_id)
                for setting in ("TCPB=on", f"TCPPTB={config.listen_port}", f"TCPADDB={config.ha_host}"):
                    command = f"AT+{setting}\r".encode("ascii")
                    _require_ok(_exchange(sock, command), command)
            else:
                raise CannotConnectUsr("USR rejected the Socket B settings query")
            _require_ok(_exchange(sock, b"AT+Z\r"), b"AT+Z\r")
            return ProvisionResult(True, "udp_at", mac, module_id)
        except OSError as err:
            raise CannotConnectUsr("USR UDP AT session did not complete") from err
        finally:
            if entered:
                # Rebooting modules may no longer answer; cleanup is best effort,
                # and must never replace an earlier command failure.
                try:
                    sock.send(b"AT+Q\r")
                except OSError:
                    pass


def validate_usr(config: LocalBridgeConfig) -> ProvisionResult:
    """Read-only AI classification for automatic preflight and discovery only."""
    from .usr_web import validate_http

    _validate_config(config)
    if (result := _udp_session(config, provision=False)) is None:
        result = validate_http(config)
    return result


def provision_usr_socket_b(config: LocalBridgeConfig) -> ProvisionResult:
    """Configure Socket B, leaving every Socket A and UART setting untouched."""
    from .usr_web import provision_http

    _validate_config(config)
    if (result := _udp_session(config, provision=True)) is not None:
        return result
    return provision_http(config)
