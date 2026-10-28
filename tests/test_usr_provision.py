"""Real UDP/HTTP peers exercise provisioning without replacing HA modules.

Failure modes: AI identifier/interface/cloud-host gates, optional MAC metadata,
handshake ACKs, unsupported commands vs silence, idempotence, loss of Socket A/UART
values, failed authentication, cross-origin credential/form disclosure, default
interface leakage, and duplicate UDP/ARP candidates causing repeated preflight.
"""

import asyncio
import base64
from contextlib import contextmanager
from dataclasses import asdict
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import shlex
import socket
import threading
from urllib.parse import parse_qsl, urlsplit

import pytest

from custom_components.airproce.models import LocalBridgeConfig
from custom_components.airproce import usr_provision as usr


@pytest.fixture
def evidence(request, tmp_path):
    parameters = getattr(getattr(request.node, "callspec", None), "params", {})
    data = {
        "inputs": {
            "test": request.node.nodeid, "config": asdict(config()),
            "parameters": {name: repr(value) for name, value in parameters.items()},
        },
        "traffic": {}, "results": {},
    }
    yield data
    (tmp_path / "inputs.json").write_text(json.dumps(data["inputs"], indent=2))
    (tmp_path / "results.json").write_text(json.dumps(data, indent=2))
    (tmp_path / "rerun.txt").write_text(
        "PYTHONPATH=. /tmp/airproce-verify/bin/python -m pytest "
        + shlex.quote(request.node.nodeid) + " -v\n"
    )


def config(web_port=80):
    return LocalBridgeConfig.from_mapping({
        "usr_host": "127.0.0.1", "usr_web_port": web_port,
        "ha_host": "192.168.1.50", "listen_port": 9001,
    })


class _UdpPeer:
    """A module simulator with persistent independent Socket B settings."""

    def __init__(self, host="127.0.0.1", port=0):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.sock.settimeout(.05)
        self.port = self.sock.getsockname()[1]
        self.packets = []
        self.stopped = threading.Event()
        self.cleaned = threading.Event()
        self.errors = []
        self.model = "AI-ABCDEF"
        self.host = host
        self.mac = "AABBCCDDEEFF"
        self.reply_ip = host
        self.netp = "TCP,Client,8800,d2.airproce.com"
        self.first_mac = None
        self.discovery_count = 0
        self.handshake_ack = False
        self.silent = False
        self.faults = {}
        self.sockb = "TCP,8000,192.168.1.10"
        self.b2 = {"TCPB": "off", "TCPPTB": "8000", "TCPADDB": "192.168.1.10"}
        self.reboots = 0
        self.duplicate_discovery = False
        self.thread = threading.Thread(target=self.run, daemon=True)

    def run(self):
        try:
            while not self.stopped.is_set():
                try:
                    data, peer = self.sock.recvfrom(4096)
                except socket.timeout:
                    continue
                self.packets.append(data.decode("ascii"))
                if self.silent:
                    continue
                if data in self.faults:
                    reply = self.faults[data]
                elif data == b"HF-A11ASSISTHREAD":
                    self.discovery_count += 1
                    mac = self.first_mac if self.discovery_count == 1 and self.first_mac else self.mac
                    reply = f"{self.reply_ip},{mac},{self.model}".encode()
                    if self.duplicate_discovery:
                        self.sock.sendto(b"not a USR identity", peer)
                        self.sock.sendto(reply, peer)
                elif data == b"+ok":
                    reply = b"+ok\r\n" if self.handshake_ack else None
                elif data == b"AT+NETP\r":
                    reply = f"+ok={self.netp}\r\n".encode()
                elif data == b"AT+SOCKB\r":
                    reply = b"+ERR\r\n" if self.model.endswith("B2") else f"+ok={self.sockb}\r\n".encode()
                elif data.startswith(b"AT+SOCKB="):
                    self.sockb = data.decode().strip().split("=", 1)[1]
                    reply = b"+ok\r\n"
                elif data == b"AT+TCPDISB=on\r":
                    reply = b"+ERR\r\n"
                elif data == b"AT+Z\r":
                    self.reboots += 1
                    reply = b"+ok\r\n"
                elif data == b"AT+Q\r":
                    self.cleaned.set()
                    reply = None
                else:
                    command = data.decode().strip().removeprefix("AT+")
                    name, equals, value = command.partition("=")
                    if name not in self.b2:
                        reply = b"+ERR=UNKNOWN COMMAND\r\n"
                    elif equals:
                        self.b2[name] = value
                        reply = b"+ok\r\n"
                    else:
                        reply = f"+ok={self.b2[name]}\r\n".encode()
                if reply is not None:
                    self.sock.sendto(reply, peer)
        except Exception as err:
            self.errors.append(repr(err))


@pytest.fixture
def udp(monkeypatch, evidence):
    peer = _UdpPeer()
    # Real sockets use ephemeral ports to avoid depending on a free LAN service
    # port; the production destination remains 48899.
    monkeypatch.setattr(usr, "UDP_PORT", peer.port)
    monkeypatch.setattr(usr, "UDP_TIMEOUT", .2)
    monkeypatch.setattr(usr, "DISCOVERY_BROADCAST", "127.0.0.1")
    monkeypatch.setattr(usr, "DISCOVERY_SECONDS", .1)
    evidence["traffic"]["udp"] = peer.packets
    peer.thread.start()
    try:
        yield peer
    finally:
        peer.stopped.set()
        peer.thread.join(2)
        peer.sock.close()
        assert not peer.thread.is_alive()
        assert not peer.errors


@pytest.mark.parametrize("model,handshake_ack", [
    ("AI-ABCDEF", False), ("ai-livingroom7", True), ("AI-B2", False),
])
def test_udp_provisions_socket_b_only(udp, web_peer, evidence, model, handshake_ack):
    udp.model, udp.handshake_ack = model, handshake_ack
    cfg = config(web_peer.port)
    evidence["inputs"].update(config=asdict(cfg), model=model, handshake_ack=handshake_ack)
    result = usr.provision_usr_socket_b(cfg)
    assert udp.cleaned.wait(1)
    evidence["results"] = {"result": asdict(result), "reboots": udp.reboots, "sockb": udp.sockb, "b2": udp.b2}
    assert (result.auto_configured, result.method, result.mac, result.model) == (True, "udp_at", "AABBCCDDEEFF", model)
    assert udp.packets[:4] == ["HF-A11ASSISTHREAD", "+ok", "AT+NETP\r", "AT+SOCKB\r"]
    if model.endswith("B2"):
        assert udp.packets[4:] == [
            "AT+TCPB\r", "AT+TCPPTB\r", "AT+TCPADDB\r", "AT+TCPB=on\r",
            "AT+TCPPTB=9001\r", "AT+TCPADDB=192.168.1.50\r", "AT+Z\r", "AT+Q\r",
        ]
        assert udp.b2 == {"TCPB": "on", "TCPPTB": "9001", "TCPADDB": "192.168.1.50"}
    else:
        assert udp.packets[4:] == [
            "AT+SOCKB=TCP,9001,192.168.1.50\r", "AT+TCPDISB=on\r", "AT+Z\r", "AT+Q\r",
        ]
        assert udp.sockb == "TCP,9001,192.168.1.50"
    assert udp.reboots == 1
    assert udp.netp == "TCP,Client,8800,d2.airproce.com"
    assert not any(packet.startswith("AT+NETP=") for packet in udp.packets)


@pytest.mark.parametrize("model", ["AI-ABCDEF", "AI-B2"])
def test_udp_already_configured_never_reboots(udp, web_peer, evidence, model):
    udp.model = model
    udp.sockb = "TCP,9001,192.168.1.50"
    udp.b2 = {"TCPB": "on", "TCPPTB": "9001", "TCPADDB": "192.168.1.50"}
    result = usr.provision_usr_socket_b(config(web_peer.port))
    assert udp.cleaned.wait(1)
    evidence["results"] = asdict(result)
    assert result.auto_configured
    assert udp.reboots == 0
    assert not any("=" in packet for packet in udp.packets)
    assert udp.packets[-1] == "AT+Q\r"


@pytest.mark.parametrize("command,reply", [
    (b"AT+NETP\r", None),
    (b"AT+NETP\r", b"+ERR\r\n"),
    (b"AT+NETP\r", b"+ok=opaque\r\n"),
    (b"AT+SOCKB\r", None),
    (b"AT+SOCKB\r", b"+ERR=AUTH\r\n"),
    (b"AT+TCPDISB=on\r", None),
    (b"AT+TCPDISB=on\r", b"+ERR=5\r\n"),
    (b"AT+SOCKB=TCP,9001,192.168.1.50\r", b"+ERR=BUSY\r\n"),
])
def test_udp_failure_does_not_reboot_or_fall_through(udp, web_peer, evidence, command, reply):
    udp.handshake_ack = True
    udp.faults[command] = reply
    cfg = config(web_peer.port)
    with pytest.raises(usr.CannotConnectUsr) as error:
        usr.provision_usr_socket_b(cfg)
    assert udp.cleaned.wait(1)
    evidence["results"] = {"error": str(error.value)}
    assert udp.reboots == 0
    assert udp.packets[-1] == "AT+Q\r"
    assert not web_peer.submissions


def test_discovery_deduplicates_without_entering_at_mode(udp, evidence):
    udp.duplicate_discovery = True
    devices = asyncio.run(usr.async_discover_usr_modules(subnet_broadcast="127.0.0.1"))
    evidence["results"] = [asdict(device) for device in devices]
    assert devices == [usr.UsrDiscoveredDevice("127.0.0.1", "AABBCCDDEEFF", "AI-ABCDEF")]
    assert udp.packets == ["HF-A11ASSISTHREAD"]


_SPLIT_FORM = """
<form action="/do_cmd_cn.html" method="post">
<input type="hidden" name="netp" value="TCP,CLIENT,8800,d2.airproce.com">
<input name="uart" value="115200,8,1,None">
<select name="baud"><option>9600</option><option selected>115200</option></select>
<input type="hidden" name="opaque" value="first &amp; one">
<input type="hidden" name="opaque" value="second">
<select name="sockb"><option value="server">TCP-Server</option>
<option value="client" selected>TCP-Client</option></select>
<select name="tcpb"><option>off</option><option>on</option></select>
<input name="portb" type="number" value="8000">
<input name="ipb" value="192.168.1.10">
<input type="checkbox" name="keepalive" checked value="1">
<input type="checkbox" name="unused" value="1">
<input type="submit" name="save" value="Apply">
</form>
"""


class _HttpPeer:
    def __init__(self):
        self.requests = []
        self.submissions = []
        self.reboots = 0
        self.form = _SPLIT_FORM
        self.status = 200
        self.reject = 401
        self.redirect = None
        self.post_redirect = None
        self.auth_scheme = "basic"
        self.realm = "AI-ABCDEF"
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.serve()

            def do_POST(self):
                self.serve()

            def serve(self):
                size = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(size).decode()
                authorization = self.headers.get("Authorization")
                outer.requests.append({"method": self.command, "path": self.path, "body": body, "authorization": authorization})
                if outer.auth_scheme == "digest":
                    params = {
                        name: quoted or bare for name, quoted, bare in re.findall(
                            r'(\w+)=(?:"([^"]*)"|([^,\s]+))', authorization or ""
                        )
                    }
                    md5 = lambda value: hashlib.md5(value.encode()).hexdigest()
                    ha1 = md5(f"admin:{outer.realm}:admin")
                    ha2 = md5(f"{self.command}:{self.path}")
                    calculated = md5(
                        f"{ha1}:loopback-nonce:{params.get('nc')}:{params.get('cnonce')}:auth:{ha2}"
                    )
                    authenticated = (
                        (authorization or "").startswith("Digest ")
                        and params.get("username") == "admin"
                        and params.get("realm") == outer.realm
                        and params.get("nonce") == "loopback-nonce"
                        and params.get("uri") == self.path
                        and params.get("qop") == "auth"
                        and params.get("response") == calculated
                    )
                    challenge = f'Digest realm="{outer.realm}", nonce="loopback-nonce", algorithm=MD5, qop="auth"'
                else:
                    authenticated = outer.auth_scheme == "none" or authorization == "Basic " + base64.b64encode(b"admin:admin").decode()
                    challenge = f'Basic realm="{outer.realm}"'
                if not authenticated:
                    self.send_response(outer.reject)
                    self.send_header("WWW-Authenticate", challenge)
                    self.end_headers()
                    return
                if outer.status != 200:
                    self.send_response(outer.status)
                    self.end_headers()
                    return
                path = urlsplit(self.path).path
                if outer.redirect is not None and path == "/":
                    self.send_response(302)
                    self.send_header("Location", outer.redirect)
                    self.end_headers()
                    return
                if outer.post_redirect is not None and self.command == "POST":
                    self.send_response(302)
                    self.send_header("Location", outer.post_redirect)
                    self.end_headers()
                    return
                if self.command == "GET" and path == "/":
                    html = "<html>USR module</html>"
                elif self.command == "GET" and path == "/port_cn.html":
                    html = outer.form
                elif self.command == "GET" and path == "/restart_cn.html":
                    html = '<form method="post" action="/do_cmd_cn.html"><input name="CMD" value="SYSReset"></form>'
                elif self.command == "POST" and path == "/do_cmd_cn.html":
                    pairs = parse_qsl(body, keep_blank_values=True)
                    outer.submissions.append(pairs)
                    if pairs == [("CMD", "SYSReset")]:
                        outer.reboots += 1
                    html = "<html>Settings accepted</html>"
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                encoded = html.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)


@contextmanager
def http_peer():
    peer = _HttpPeer()
    peer.thread.start()
    try:
        yield peer
    finally:
        peer.server.shutdown()
        peer.server.server_close()
        peer.thread.join(2)
        assert not peer.thread.is_alive()


@pytest.fixture
def web_peer(evidence):
    with http_peer() as peer:
        evidence["traffic"]["http"] = peer.requests
        evidence["inputs"]["config"] = asdict(config(peer.port))
        yield peer


def test_http_form_preserves_socket_a_uart_and_repeated_controls(udp, web_peer, evidence):
    udp.silent = True
    cfg = config(web_peer.port)
    evidence["inputs"].update(config=asdict(cfg), html=web_peer.form)
    result = usr.provision_usr_socket_b(cfg)
    evidence["results"] = {"result": asdict(result), "submissions": web_peer.submissions, "reboots": web_peer.reboots}
    assert (result.auto_configured, result.method) == (True, "http")
    assert web_peer.submissions == [[
        ("netp", "TCP,CLIENT,8800,d2.airproce.com"), ("uart", "115200,8,1,None"),
        ("baud", "115200"), ("opaque", "first & one"), ("opaque", "second"),
        ("sockb", "client"), ("tcpb", "on"), ("portb", "9001"), ("ipb", "192.168.1.50"),
        ("keepalive", "1"), ("save", "Apply"),
    ], [("CMD", "SYSReset")]]
    assert web_peer.reboots == 1
    assert udp.packets == ["HF-A11ASSISTHREAD"]


@pytest.mark.parametrize("fields", [
    '<input name="sockb" value="TCP,8000,192.168.1.10">',
    '<input name="sockb" value="TCP-Client"><input name="portb" value="8000"><input name="ipb" value="192.168.1.10">',
    '<input name="tcpb" value="TCP"><input name="portb" value="8000"><input name="ipb" value="192.168.1.10">',
])
def test_http_supported_complete_shapes(udp, web_peer, evidence, fields):
    udp.silent = True
    web_peer.form = '<form method="post" action="do_cmd_cn.html"><input name="netp" value="TCP,CLIENT,8800,d2.airproce.com">' + fields + '</form>'
    result = usr.provision_usr_socket_b(config(web_peer.port))
    evidence["results"] = {"result": asdict(result), "submissions": web_peer.submissions}
    assert result.auto_configured
    saved = dict(web_peer.submissions[0])
    assert saved["netp"] == "TCP,CLIENT,8800,d2.airproce.com"
    if "ipb" in saved:
        assert (saved["ipb"], saved["portb"]) == ("192.168.1.50", "9001")
    else:
        assert saved["sockb"] == "TCP,9001,192.168.1.50"
    assert web_peer.reboots == 1


@pytest.mark.parametrize("fields", [
    '<input name="sockb" value="">',
    '<input name="tcpb" value="on"><input name="portb" value="8000"><input name="ipb" value="192.168.1.10">',
    '<input name="sockb" value="TCP"><input name="ipb" value="192.168.1.10">',
    '<input name="sockb" value="TCP"><input name="portb" value="8000"><input name="ipb" value="192.168.1.10"><input name="modeb" value="server">',
    '<input name="sockb" value="TCP,8000,192.168.1.10"><input name="sockb" value="duplicate">',
    '<input name="customSocket" value="opaque">',
])
def test_http_unknown_or_partial_ui_never_writes(udp, web_peer, evidence, fields):
    udp.silent = True
    web_peer.form = '<form method="post" action="/do_cmd_cn.html">' + fields + '</form>'
    with pytest.raises(usr.UnverifiedAirProce) as error:
        usr.provision_usr_socket_b(config(web_peer.port))
    evidence["results"] = {"error": str(error.value)}
    assert not web_peer.submissions
    assert web_peer.reboots == 0
    assert all(request["method"] == "GET" for request in web_peer.requests)


@pytest.mark.parametrize("fields", [
    '<input name="sockb" value="TCP,9001,192.168.1.50">',
    '<input name="sockb" value="tcp,09001,192.168.1.50">',
    '<input name="sockb" value="TCP-Client"><input name="tcpb" value="ON"><input name="portb" value="09001"><input name="ipb" value="192.168.1.50">',
])
def test_http_already_configured_does_not_submit_or_restart(udp, web_peer, evidence, fields):
    udp.silent = True
    web_peer.form = '<form method="post" action="/do_cmd_cn.html"><input name="netp" value="TCP,CLIENT,8800,d2.airproce.com">' + fields + '</form>'
    result = usr.provision_usr_socket_b(config(web_peer.port))
    evidence["results"] = asdict(result)
    assert result.auto_configured
    assert not web_peer.submissions
    assert not any("restart" in request["path"] for request in web_peer.requests)


@pytest.mark.parametrize("operation", [usr.validate_usr, usr.provision_usr_socket_b])
@pytest.mark.parametrize("reject", [401, 403])
def test_http_auth_rejected(udp, web_peer, evidence, operation, reject):
    udp.silent = True
    web_peer.reject = reject
    cfg = LocalBridgeConfig.from_mapping({
        "usr_host": "127.0.0.1", "usr_web_port": web_peer.port,
        "usr_password": "incorrect", "ha_host": "192.168.1.50",
    })
    with pytest.raises(usr.InvalidUsrAuth) as error:
        operation(cfg)
    evidence["results"] = {"error": str(error.value)}
    assert not web_peer.submissions


def test_validate_is_read_only(udp, web_peer, evidence):
    udp.model = "AI-ABCDEF"
    result = usr.validate_usr(config(web_peer.port))
    assert udp.cleaned.wait(1)
    evidence["results"] = asdict(result)
    assert result.method == "udp_verified"
    assert udp.packets == ["HF-A11ASSISTHREAD", "+ok", "AT+NETP\r", "AT+SOCKB\r", "AT+Q\r"]
    assert not web_peer.requests
    assert not web_peer.submissions


def test_http_server_failure_is_not_auth_failure(udp, web_peer, evidence):
    udp.silent = True
    web_peer.status = 503
    with pytest.raises(usr.CannotConnectUsr) as error:
        usr.provision_usr_socket_b(config(web_peer.port))
    evidence["results"] = {"error": str(error.value)}
    assert "503" in str(error.value)
    assert not web_peer.submissions


@pytest.mark.parametrize("attack", ["form", "redirect", "post_redirect"])
def test_cross_origin_never_receives_credentials_or_form(udp, web_peer, evidence, attack):
    udp.silent = True
    with http_peer() as trap:
        external = f"http://127.0.0.1:{trap.port}/do_cmd_cn.html"
        evidence["traffic"]["trap"] = trap.requests
        if attack == "form":
            web_peer.form = _SPLIT_FORM.replace("/do_cmd_cn.html", external)
        elif attack == "redirect":
            web_peer.redirect = external
        else:
            web_peer.post_redirect = external
        with pytest.raises(usr.CannotConnectUsr, match="cross-origin") as error:
            usr.provision_usr_socket_b(config(web_peer.port))
        evidence["results"] = {"error": str(error.value)}
        assert not trap.requests
        assert not web_peer.submissions


def test_digest_authentication_uses_real_challenge(udp, web_peer, evidence):
    udp.silent = True
    web_peer.auth_scheme = "digest"
    result = usr.validate_usr(config(web_peer.port))
    evidence["results"] = asdict(result)
    assert result.method == "http_verified"
    assert any((r["authorization"] or "").startswith("Digest ") for r in web_peer.requests)
    assert not web_peer.submissions


def test_validation_unreachable_tcp_is_connection_error(evidence):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserved:
        reserved.bind(("127.0.0.1", 0))
        cfg = config(reserved.getsockname()[1])
        evidence["inputs"]["config"] = asdict(cfg)
        with pytest.raises(usr.CannotConnectUsr) as error:
            usr.validate_usr(cfg)
        evidence["results"] = {"error": str(error.value)}


@pytest.mark.parametrize("operation", [usr.validate_usr, usr.provision_usr_socket_b])
def test_generic_heater_is_rejected_before_any_at_probe(udp, web_peer, evidence, operation):
    udp.model = "HF-LPB120"
    udp.netp = "TCP,Server,8899,10.10.100.254"
    web_peer.auth_scheme = "none"
    with pytest.raises(usr.UnverifiedAirProce) as error:
        operation(config(web_peer.port))
    evidence["results"] = {"error": str(error.value)}
    assert udp.packets == ["HF-A11ASSISTHREAD"]
    assert udp.reboots == 0
    assert not web_peer.submissions
    assert len(web_peer.requests) == 1
    assert web_peer.requests[0]["path"] == "/"
    assert web_peer.requests[0]["authorization"] is None


@pytest.mark.parametrize("operation", [usr.validate_usr, usr.provision_usr_socket_b])
@pytest.mark.parametrize("host", [
    "custom.example", "10.10.100.254", "192.168.1.50", "127.0.0.1", "::1",
    "airproce.com.evil.test", "evilairproce.com", "airproce.company",
    "https://d2.airproce.com", "user@d2.airproce.com", "d2.airproce.com:8800",
    "airproce.com..", ".airproce.com", "bad..airproce.com", "-bad.airproce.com",
    "bad-.airproce.com", "bad_name.airproce.com", "空气.airproce.com",
    "d2.airproce.com/path", "d2.airproce.com?query", "d2.airproce.com#fragment",
])
def test_ai_udp_nonofficial_primary_socket_refuses_without_writes(udp, web_peer, evidence, operation, host):
    setting = f"UDP,Server,4321,{host}"
    udp.netp = setting
    with pytest.raises(usr.UnverifiedAirProce):
        operation(config(web_peer.port))
    assert udp.cleaned.wait(1)
    evidence["results"] = {"netp": udp.netp, "reboots": udp.reboots}
    assert udp.netp == setting and udp.sockb == "TCP,8000,192.168.1.10"
    assert udp.packets == ["HF-A11ASSISTHREAD", "+ok", "AT+NETP\r", "AT+Q\r"]
    assert udp.b2 == {"TCPB": "off", "TCPPTB": "8000", "TCPADDB": "192.168.1.10"}
    assert not udp.reboots and not web_peer.requests


@pytest.mark.parametrize("operation", [usr.validate_usr, usr.provision_usr_socket_b])
@pytest.mark.parametrize("setting", [
    "UDP,Server,4321,airproce.com",
    "TCP,Server,1,TCPAPH.AIRPROCE.COM",
    "UDP,Client,65535,region.cloud.airproce.com.",
])
def test_udp_official_host_allows_custom_primary_modes_and_ports(udp, evidence, operation, setting):
    udp.netp = setting
    result = operation(config())
    assert udp.cleaned.wait(1)
    evidence["results"] = {"result": asdict(result), "netp": udp.netp}
    assert result.auto_configured == (operation is usr.provision_usr_socket_b)
    assert udp.netp == setting
    assert udp.packets.index("AT+NETP\r") < udp.packets.index("AT+SOCKB\r")
    assert not any(packet.startswith("AT+NETP=") for packet in udp.packets)


@pytest.mark.parametrize("operation", [usr.validate_usr, usr.provision_usr_socket_b])
@pytest.mark.parametrize("html", [
    "<html>airproce.com AI-ABCDEF</html>",
    '<!-- <form><input name="netp" value="TCP,Client,8800,d2.airproce.com"></form> -->',
    '<form><input name="sockb" value="opaque"></form>',
    '<form><input name="netp" value="TCP,Client,8800,airproce.com.evil"></form>',
    '<form><input name="netp" value="TCP,Server,8800,d2.airproce.com"></form>',
    '<form><input name="netp" value="TCP,Client,8800,d2.airproce.com"><input name="netp" value="TCP,Client,8800,d2.airproce.com"></form>',
])
def test_http_ai_realm_without_recognized_configuration_never_writes(udp, web_peer, evidence, operation, html):
    udp.silent = True
    web_peer.form = html
    evidence["inputs"]["html"] = html
    with pytest.raises(usr.UnverifiedAirProce) as error:
        operation(config(web_peer.port))
    evidence["results"] = {"error": str(error.value)}
    assert all(request["method"] == "GET" for request in web_peer.requests)
    assert not web_peer.submissions
    assert web_peer.reboots == 0


@pytest.mark.parametrize("realm", ["USR", "heater", "AI-", "AI-ABCDEF.evil", "AI-abc/path", "AI-abc@evil", "AI-é", "AC-ABCDEF"])
def test_non_ai_http_realm_stops_before_authenticated_probes(udp, web_peer, evidence, realm):
    udp.silent = True
    web_peer.realm = realm
    with pytest.raises(usr.UnverifiedAirProce):
        usr.provision_usr_socket_b(config(web_peer.port))
    evidence["results"] = {"rejected_realm": realm}
    assert len(web_peer.requests) == 1
    assert web_peer.requests[0]["authorization"] is None
    assert not web_peer.submissions


@pytest.mark.parametrize("operation", [usr.validate_usr, usr.provision_usr_socket_b])
def test_udp_endpoint_identity_must_match_source(udp, evidence, operation):
    udp.reply_ip = "127.0.0.2"
    with pytest.raises(usr.UnverifiedAirProce):
        operation(config())
    evidence["results"] = {"rejected_ip": udp.reply_ip}
    assert udp.packets == ["HF-A11ASSISTHREAD"]


@pytest.mark.parametrize("operation", [usr.validate_usr, usr.provision_usr_socket_b])
def test_existing_different_mac_does_not_block_ai_module(udp, evidence, operation):
    udp.model = "AI-ABCDEF"
    cfg = LocalBridgeConfig.from_mapping({
        "usr_host": "127.0.0.1", "ha_host": "192.168.1.50",
        "device_id": "001122334455",
    })
    result = operation(cfg)
    assert udp.cleaned.wait(1)
    evidence["results"] = asdict(result)
    assert result.mac == "AABBCCDDEEFF" and result.model == "AI-ABCDEF"
    writes_b = "AT+SOCKB=TCP,9001,192.168.1.50\r" in udp.packets
    assert writes_b == (operation is usr.provision_usr_socket_b)


def test_verified_discovery_filters_real_peers_across_broadcasts(udp, evidence, discovery_topology):
    udp.model = "AI-ABCDEF"
    heater = _UdpPeer("127.0.0.2", udp.port)
    heater.model = "HF-LPB120"
    heater.mac = "001122334455"
    heater.netp = "TCP,Server,8899,10.10.100.254"
    heater.thread.start()
    evidence["traffic"]["heater"] = heater.packets
    topology, _ = discovery_topology
    topology.update({
        "192.168.1.10": [{"ip": "127.0.0.1", "hostname": "AI-ABCDEF", "macaddress": ""}],
        "192.168.2.10": [
            {"ip": "127.0.0.1", "hostname": "AI-ABCDEF", "macaddress": "not-a-mac"},
            {"ip": "127.0.0.2", "hostname": "heater", "macaddress": "001122334455"},
        ],
    })
    evidence["inputs"]["topology"] = topology
    try:
        devices = asyncio.run(usr.async_discover_airproce_modules(
            subnet_broadcasts=("127.0.0.1", "127.0.0.2", "127.0.0.2"),
            source_ips=("192.168.1.10", "192.168.2.10"),
        ))
        assert udp.cleaned.wait(1)
        evidence["results"] = [asdict(device) for device in devices]
        assert devices == [usr.UsrDiscoveredDevice("127.0.0.1", "AABBCCDDEEFF", "AI-ABCDEF")]
        assert udp.packets == [
            "HF-A11ASSISTHREAD", "HF-A11ASSISTHREAD", "+ok", "AT+NETP\r", "AT+SOCKB\r", "AT+Q\r",
        ]
        assert heater.packets == ["HF-A11ASSISTHREAD", "HF-A11ASSISTHREAD"]
        assert heater.reboots == 0
    finally:
        heater.stopped.set()
        heater.thread.join(2)
        heater.sock.close()
        assert not heater.thread.is_alive()
        assert not heater.errors


def test_explicit_broadcasts_do_not_probe_default_interface(udp, evidence):
    selected = _UdpPeer("127.0.0.2", udp.port)
    selected.thread.start()
    evidence["traffic"]["selected"] = selected.packets
    evidence["inputs"]["subnet_broadcasts"] = ["127.0.0.2"]
    try:
        devices = asyncio.run(usr.async_discover_airproce_modules(
            subnet_broadcasts=("127.0.0.2", "127.0.0.2"),
        ))
        assert selected.cleaned.wait(1)
        evidence["results"] = [asdict(device) for device in devices]
        assert devices == [usr.UsrDiscoveredDevice("127.0.0.2", "AABBCCDDEEFF", "AI-ABCDEF")]
        assert udp.packets == []
        assert selected.packets == [
            "HF-A11ASSISTHREAD", "HF-A11ASSISTHREAD", "+ok",
            "AT+NETP\r", "AT+SOCKB\r", "AT+Q\r",
        ]
        assert selected.reboots == 0
    finally:
        selected.stopped.set()
        selected.thread.join(2)
        selected.sock.close()
        assert not selected.thread.is_alive()
        assert not selected.errors


def test_discovery_mac_changes_are_metadata_not_a_vendor_gate(udp, evidence):
    udp.first_mac = "001122334455"
    devices = asyncio.run(usr.async_discover_airproce_modules())
    assert udp.cleaned.wait(1)
    evidence["results"] = [asdict(device) for device in devices]
    assert devices == [usr.UsrDiscoveredDevice("127.0.0.1", "AABBCCDDEEFF", "AI-ABCDEF")]
    assert udp.packets == ["HF-A11ASSISTHREAD", "HF-A11ASSISTHREAD", "+ok", "AT+NETP\r", "AT+SOCKB\r", "AT+Q\r"]


@pytest.mark.parametrize("mac", ["", "not-a-mac"])
def test_udp_missing_or_malformed_mac_does_not_block_ai_module(udp, evidence, mac):
    udp.mac = mac
    result = usr.provision_usr_socket_b(config())
    assert udp.cleaned.wait(1)
    evidence["results"] = asdict(result)
    assert result.auto_configured and result.mac is None
    assert udp.sockb == "TCP,9001,192.168.1.50"


@pytest.mark.parametrize("model", ["USR-WIFI232-T", "HF-LPB120", "AI-", "AI-room/path", "AI-room.evil", "AI-room@evil"])
def test_generic_or_unsafe_udp_id_cannot_enter_at_with_only_a_generic_http_form(udp, web_peer, evidence, model):
    udp.model = model
    with pytest.raises(usr.UnverifiedAirProce) as error:
        usr.provision_usr_socket_b(config(web_peer.port))
    evidence["results"] = {"error": str(error.value)}
    assert udp.packets == ["HF-A11ASSISTHREAD"]
    assert not web_peer.submissions


@pytest.mark.parametrize("setting", ["opaque", "TCP,0,host", "TCP,8000,http://evil/path"])
def test_ai_hint_with_unrecognized_b_response_never_writes(udp, evidence, setting):
    udp.sockb = setting
    with pytest.raises(usr.CannotConnectUsr):
        usr.provision_usr_socket_b(config())
    assert udp.cleaned.wait(1)
    evidence["results"] = {"rejected_setting": setting}
    assert udp.packets == ["HF-A11ASSISTHREAD", "+ok", "AT+NETP\r", "AT+SOCKB\r", "AT+Q\r"]
    assert not udp.reboots


def test_missing_b2_query_interface_never_writes(udp, evidence):
    udp.model = "AI-B2"
    udp.faults[b"AT+TCPB\r"] = b"+ERR\r\n"
    with pytest.raises(usr.CannotConnectUsr):
        usr.provision_usr_socket_b(config())
    assert udp.cleaned.wait(1)
    evidence["results"] = {"packets": udp.packets}
    assert not any("=" in packet for packet in udp.packets)
    assert not udp.reboots


@pytest.mark.parametrize("realm", ["AI-600", "AI-X", "ai-LivingRoom2026"])
@pytest.mark.parametrize("socket_a", [
    "UDP,Server,4321,airproce.com", "TCP,Server,1,TCPAPH.AIRPROCE.COM",
    "UDP,Client,65535,region.cloud.airproce.com.",
])
def test_http_broader_ai_identifier_and_custom_official_socket_a_need_no_mac(udp, web_peer, evidence, realm, socket_a):
    udp.silent = True
    web_peer.realm = realm
    web_peer.form = _SPLIT_FORM.replace("TCP,CLIENT,8800,d2.airproce.com", socket_a)
    result = usr.provision_usr_socket_b(config(web_peer.port))
    evidence["results"] = {"result": asdict(result), "submissions": web_peer.submissions}
    assert result.auto_configured and result.model == realm and result.mac is None
    saved = dict(web_peer.submissions[0])
    assert saved["netp"] == socket_a
    assert (saved["ipb"], saved["portb"]) == ("192.168.1.50", "9001")
    assert web_peer.reboots == 1


@pytest.mark.parametrize("operation", [usr.validate_usr, usr.provision_usr_socket_b])
@pytest.mark.parametrize("host", [
    "custom.example", "192.168.1.50", "::1", "airproce.com.evil.test",
    "evilairproce.com", "airproce.company", "https://d2.airproce.com",
    "user@d2.airproce.com", "d2.airproce.com:8800", "airproce.com..",
    ".airproce.com", "bad..airproce.com", "-bad.airproce.com",
    "bad-.airproce.com", "bad_name.airproce.com", "空气.airproce.com",
    "d2.airproce.com/path", "d2.airproce.com?query", "d2.airproce.com#fragment",
    "a" * 64 + ".airproce.com", ".".join(["a" * 63] * 4) + ".airproce.com",
])
def test_http_nonofficial_socket_a_refuses_before_any_submission(udp, web_peer, evidence, operation, host):
    udp.silent = True
    web_peer.form = _SPLIT_FORM.replace("d2.airproce.com", host)
    before = web_peer.form
    with pytest.raises(usr.UnverifiedAirProce):
        operation(config(web_peer.port))
    evidence["results"] = {"submissions": web_peer.submissions, "reboots": web_peer.reboots}
    assert web_peer.form == before
    assert not web_peer.submissions and not web_peer.reboots
    assert all(request["method"] == "GET" for request in web_peer.requests)


@pytest.mark.parametrize("operation", [usr.validate_usr, usr.provision_usr_socket_b])
@pytest.mark.parametrize("replacement", [
    "",
    '<p>Socket A: d2.airproce.com</p>',
    '<!-- <input name="netp" value="TCP,Client,8800,d2.airproce.com"> -->',
    '<input name="note" value="d2.airproce.com">',
    '<input name="netpb" value="TCP,Client,8800,d2.airproce.com">',
    '<input name="netp" disabled value="TCP,Client,8800,d2.airproce.com">',
    '<input name="netp" value="TCP,Client,8800,d2.airproce.com">'
    '<input name="netp" value="TCP,Client,8800,d2.airproce.com">',
    '<input name="netp" value="d2.airproce.com">',
    '<input name="netp" value="TCP,Client,8800,custom.example">'
    '<input name="ipa" value="d2.airproce.com">',
])
def test_http_socket_a_requires_unambiguous_named_configuration(udp, web_peer, evidence, operation, replacement):
    udp.silent = True
    original = '<input type="hidden" name="netp" value="TCP,CLIENT,8800,d2.airproce.com">'
    web_peer.form = _SPLIT_FORM.replace(original, replacement)
    with pytest.raises(usr.UnverifiedAirProce):
        operation(config(web_peer.port))
    evidence["results"] = {"submissions": web_peer.submissions, "reboots": web_peer.reboots}
    assert not web_peer.submissions and not web_peer.reboots


@pytest.mark.parametrize("operation", [usr.validate_usr, usr.provision_usr_socket_b])
@pytest.mark.parametrize("fields,expected_a", [
    ('<input name="socket_a" value="UDP,Server,4321,AirProce.com.">',
     [("socket_a", "UDP,Server,4321,AirProce.com.")]),
    ('<input name="socka" value="UDP,4321,other.airproce.com">',
     [("socka", "UDP,4321,other.airproce.com")]),
    ('<input name="socka" value="UDP-Server"><input name="ipa" value="cloud.airproce.com">',
     [("socka", "UDP-Server"), ("ipa", "cloud.airproce.com")]),
    ('<input name="socket_a_host" value="tcpaph.airproce.com">',
     [("socket_a_host", "tcpaph.airproce.com")]),
])
def test_http_named_socket_a_host_controls_preserve_original_values(udp, web_peer, evidence, operation, fields, expected_a):
    udp.silent = True
    original = '<input type="hidden" name="netp" value="TCP,CLIENT,8800,d2.airproce.com">'
    web_peer.form = _SPLIT_FORM.replace(original, fields)
    result = operation(config(web_peer.port))
    evidence["results"] = {"result": asdict(result), "submissions": web_peer.submissions}
    assert result.auto_configured == (operation is usr.provision_usr_socket_b)
    if result.auto_configured:
        assert web_peer.submissions[0][:len(expected_a)] == expected_a
        assert web_peer.reboots == 1
    else:
        assert not web_peer.submissions and not web_peer.reboots


@pytest.mark.parametrize("operation", [usr.validate_usr, usr.provision_usr_socket_b])
@pytest.mark.parametrize("primary", [
    "", '<input name="netp" value="UDP,Server,4321,custom.example">',
])
def test_http_official_hostname_on_socket_b_cannot_qualify_socket_a(udp, web_peer, evidence, operation, primary):
    udp.silent = True
    web_peer.form = (
        '<form method="post" action="/do_cmd_cn.html">' + primary
        + '<input name="sockb" value="TCP,8000,d2.airproce.com"></form>'
    )
    with pytest.raises(usr.UnverifiedAirProce):
        operation(config(web_peer.port))
    evidence["results"] = {"submissions": web_peer.submissions, "reboots": web_peer.reboots}
    assert not web_peer.submissions and not web_peer.reboots


def test_unknown_write_action_is_rejected_without_manual_fallback(udp, web_peer, evidence):
    udp.silent = True
    web_peer.form = _SPLIT_FORM.replace("/do_cmd_cn.html", "/unknown_action.html")
    with pytest.raises(usr.UnverifiedAirProce):
        usr.provision_usr_socket_b(config(web_peer.port))
    evidence["results"] = {"submissions": web_peer.submissions, "reboots": web_peer.reboots}
    assert not web_peer.submissions
    assert not web_peer.reboots
