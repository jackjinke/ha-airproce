"""Captured C210 HTTP transport regressions.

Failure modes: script/field loss or conflicts, unsafe destinations, accidental A
or UART changes, repeated HTH loss, wrong readback, rollback failure, uncertain
restart delivery, writes to non-purifier devices, UDP-silent AI hosts on a
non-default interface, failed/stalled scans, and probing unrelated PTR names.
"""

import asyncio
import base64
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import shlex
import socket
import threading
from urllib.parse import parse_qsl, urlsplit

import pytest

from custom_components.airproce.models import LocalBridgeConfig
from custom_components.airproce import usr_provision as usr
from custom_components.airproce.usr_c210 import inspect_c210
from custom_components.airproce.usr_web import _Web


CAPTURE = Path(__file__).parent / "fixtures" / "usr_c210.json"
ORIGINAL = [
    ("__SL_P_UBP", "115200"), ("__SL_P_UDN", "8"), ("__SL_P_UCH", "N"),
    ("__SL_P_USN", "1"), ("__SL_P_UFC", "NFC"), ("__SL_P_UWM", "TRAN"),
    ("__SL_P_USM", "TCPC"), ("__SL_P_USP", "8283"),
    ("__SL_P_USI", "tcpaph.airproce.com"), ("__SL_P_UsM", "OFF"),
    ("__SL_P_UsP", "8899"), ("__SL_P_UsI", "10.10.100.254"),
    ("__SL_P_HTT", "GET"), ("__SL_P_HTA", "test.usr.cn"),
    ("__SL_P_HTP", "80"), ("__SL_P_HTU", "/1.php[3F]"),
    ("__SL_P_HTH", "Connection: Keep-Alive[0D][0A]"),
    ("__SL_P_HTH", "Connection: Keep-Alive[0D][0A]"), ("__SL_P_HTC", "OFF"),
]


def config(port, **extra):
    return LocalBridgeConfig.from_mapping({
        "usr_host": "127.0.0.1", "usr_web_port": port,
        "ha_host": "192.168.1.50", "listen_port": 9001, **extra,
    })


def target(pairs):
    replacement = {"__SL_P_UsM": "TCPC", "__SL_P_UsP": "9001", "__SL_P_UsI": "192.168.1.50"}
    return [(key, replacement.get(key, value)) for key, value in pairs]


class C210Peer:
    """Store submitted controls independently; render firmware substitution slots."""

    def __init__(self):
        self.pages = json.loads(CAPTURE.read_text())
        self.state = ORIGINAL.copy()
        self.active_state = ORIGINAL.copy()
        self.requests = []
        self.posts = []
        self.reboots = 0
        self.settings_mutation = lambda html: html
        self.restart_mutation = lambda html: html
        self.status_mutation = lambda html: html
        self.corrupt_first_write = False
        self.fail_first_write = False
        self.fail_rollback = False
        self.drop_restart = False
        self.fail_rollback_restart = False
        self.root_is_unrelated = False
        self.realm = "AI-ABCDEF"
        self.discovery_inputs = {}
        self.udp_packets = []
        self.discovered_devices = None

    def collect_udp(self):
        self.udp_socket.setblocking(False)
        while True:
            try:
                packet, _ = self.udp_socket.recvfrom(4096)
            except BlockingIOError:
                return self.udp_packets
            self.udp_packets.append(packet.decode("ascii"))

    def render(self):
        html = self.pages["Peripherals_cn.html"]
        values = dict(self.state)
        direct = ("UBP", "UDN", "UCH", "USN", "UWM", "USP", "USI", "UsP", "UsI", "HTA", "HTP", "HTU")
        for key in direct:
            html = re.sub(
                r'(f\.__SL_P_' + key + r'\.value\s*=\s*)"[^"]*"',
                lambda match: match[1] + json.dumps(values["__SL_P_" + key]), html,
            )
        html = re.sub(r'=="NFC"', lambda _: "==" + json.dumps(values["__SL_P_UFC"]), html)
        # These are firmware-generated repeated current-mode literals, not a
        # browser interpreter or the adapter's extraction implementation.
        html = re.sub(r'(if\s*\()"TCPC"(\s*==)',
                      lambda m: m[1] + json.dumps(values["__SL_P_USM"]) + m[2], html)
        html = re.sub(r'(if\s*\()"OFF"(\s*==)',
                      lambda m: m[1] + json.dumps(values["__SL_P_UsM"]) + m[2], html)
        # HTC has a distinct no-space if spelling in the capture.
        html = html.replace('if(' + json.dumps(values["__SL_P_UsM"]) + '=="ON")',
                            'if(' + json.dumps(values["__SL_P_HTC"]) + '=="ON")')
        html = html.replace('if("GET" == "GET")',
                            'if(' + json.dumps(values["__SL_P_HTT"]) + ' == "GET")')
        html = re.sub(r'(document\.getElementById\("text"\)\.value\s*=\s*)"[^"]*"',
                      lambda m: m[1] + json.dumps(values["__SL_P_HTH"]), html)
        return self.settings_mutation(html)


@pytest.fixture
def peer(monkeypatch, request, tmp_path):
    device = C210Peer()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, code, text="", challenge=False):
            body = text.encode("utf-8")
            self.send_response(code)
            if challenge:
                self.send_header("WWW-Authenticate", f'Basic realm="{device.realm}"')
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = urlsplit(self.path).path
            device.requests.append(("GET", path, bool(self.headers.get("Authorization"))))
            if path == "/" and device.root_is_unrelated:
                self.reply(200, "Unrelated appliance")
                return
            expected = "Basic " + base64.b64encode(b"admin:admin").decode()
            if self.headers.get("Authorization") != expected:
                self.reply(401, challenge=True)
                return
            if path == "/":
                self.reply(200, '<frameset><frame src="status_cn.html"></frameset>')
            elif path == "/Peripherals_cn.html":
                self.reply(200, device.render())
            elif path == "/reload_cn.html":
                self.reply(200, device.restart_mutation(device.pages["reload_cn.html"]))
            elif path == "/status_cn.html":
                self.reply(200, device.status_mutation(device.pages["status_cn.html"]))
            else:
                self.reply(404)

        def do_POST(self):
            path = urlsplit(self.path).path
            pairs = parse_qsl(self.rfile.read(int(self.headers["Content-Length"])).decode(), keep_blank_values=True)
            device.requests.append(("POST", path, bool(self.headers.get("Authorization"))))
            device.posts.append((path, pairs))
            if path == "/do_cmd_cn.html":
                number = sum(p == path for p, _ in device.posts)
                if device.fail_rollback and number > 1:
                    self.reply(503)
                    return
                device.state = pairs.copy()
                if number == 1 and device.corrupt_first_write:
                    device.state = [(k, "9600" if k == "__SL_P_UBP" else v) for k, v in device.state]
                if number == 1 and device.fail_first_write:
                    self.reply(503)
                    return
                self.reply(200, "Saved")
            elif path == "/success_cn.html":
                if pairs != [("__SL_P_WRT", "OK"), ("__SL_P_WFT", "NO")]:
                    self.reply(400, "Unsafe restart")
                    return
                if device.fail_rollback_restart and device.reboots:
                    self.reply(503, "Rollback restart rejected")
                    return
                device.reboots += 1
                device.active_state = device.state.copy()
                if device.drop_restart and device.reboots == 1:
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.connection.close()
                    return
                self.reply(200, "Restarting")
            else:
                self.reply(404)

    host = getattr(request, "param", "127.0.0.1")
    server = ThreadingHTTPServer((host, 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    device.config = config(server.server_port, usr_host=host)
    # A real bound UDP socket deliberately never answers the discovery packet.
    silent_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    silent_udp.bind((host, 0))
    silent_udp.setblocking(False)
    monkeypatch.setattr(usr, "UDP_PORT", silent_udp.getsockname()[1])
    device.udp_socket = silent_udp
    monkeypatch.setattr(usr, "UDP_TIMEOUT", .05)
    monkeypatch.setattr(usr, "DISCOVERY_SECONDS", .02)
    try:
        yield device
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)
        device.collect_udp()
        silent_udp.close()
        (tmp_path / "usr_c210.json").write_text(CAPTURE.read_text())
        (tmp_path / "inputs.json").write_text(json.dumps({
            "config": asdict(device.config), "original": ORIGINAL,
            "test": request.node.nodeid, "discovery": device.discovery_inputs,
        }, indent=2))
        (tmp_path / "results.json").write_text(json.dumps({
            "requests": device.requests, "posts": device.posts,
            "state": device.state, "reboots": device.reboots,
            "active_state": device.active_state, "udp": device.udp_packets,
            "discovered_devices": device.discovered_devices,
        }, indent=2))
        (tmp_path / "rerun.txt").write_text(
            "PYTHONPATH=. /tmp/airproce-verify/bin/python -m pytest "
            + shlex.quote(request.node.nodeid) + " -v\n"
        )


@pytest.mark.parametrize("peer", ["127.0.0.2"], indirect=True)
@pytest.mark.parametrize("failure,mac", [
    ("empty", ""), ("silent", ""), ("timeout", "malformed"),
    ("network", "001122334455"),
])
def test_selected_nondefault_arp_ai_candidate_is_verified_readonly(
    peer, discovery_topology, failure, mac,
):
    topology, closed = discovery_topology
    failed = {
        "empty": [], "silent": None, "timeout": TimeoutError("PTR timeout"),
        "network": OSError("interface unavailable"),
    }[failure]
    topology.update({
        "192.168.1.10": failed,
        "192.168.2.10": [{"ip": "127.0.0.2", "hostname": "ai-abcdef", "macaddress": mac}],
    })
    peer.discovery_inputs = {"sources": list(topology), "failure": failure, "mac": mac}
    peer.status_mutation = lambda html: html.replace("AABBCCDDEEFF", mac)
    devices = asyncio.run(asyncio.wait_for(usr.async_discover_airproce_modules(
        source_ips=tuple(topology), subnet_broadcasts=("127.0.0.2",),
        web_port=peer.config.usr_web_port,
    ), timeout=3))
    peer.discovered_devices = [asdict(device) for device in devices]
    expected_mac = mac if mac == "001122334455" else None
    assert devices == [usr.UsrDiscoveredDevice("127.0.0.2", expected_mac, "AI-ABCDEF")]
    assert peer.collect_udp() == ["HF-A11ASSISTHREAD", "HF-A11ASSISTHREAD"]
    assert any(path == "/Peripherals_cn.html" for _, path, _ in peer.requests)
    assert all(method == "GET" for method, _, _ in peer.requests)
    assert peer.posts == [] and peer.reboots == 0
    assert peer.state == ORIGINAL and peer.active_state == ORIGINAL
    assert set(closed) == set(topology)


@pytest.mark.parametrize("hostname", [
    "heater", "USR-C210", "HF-LPB120", "AI-", "AI-room.evil",
])
def test_unrelated_arp_hostnames_never_receive_module_preflight(
    peer, discovery_topology, hostname,
):
    topology, _ = discovery_topology
    topology["192.168.2.10"] = [
        {"ip": "127.0.0.1", "hostname": hostname, "macaddress": "AABBCCDDEEFF"},
    ]
    peer.discovery_inputs = {"sources": list(topology), "hostname": hostname}
    devices = asyncio.run(usr.async_discover_airproce_modules(
        source_ips=tuple(topology), subnet_broadcasts=("127.0.0.1",),
        web_port=peer.config.usr_web_port,
    ))
    peer.discovered_devices = [asdict(device) for device in devices]
    assert devices == []
    assert peer.collect_udp() == ["HF-A11ASSISTHREAD"]
    assert peer.requests == [] and peer.posts == [] and peer.reboots == 0


def test_public_automatic_setup_preserves_captured_settings(peer):
    result = usr.provision_usr_socket_b(peer.config)
    assert asdict(result) == {
        "auto_configured": True, "method": "http_c210", "mac": "AABBCCDDEEFF", "model": "AI-ABCDEF",
    }
    assert peer.state == target(ORIGINAL)
    assert peer.active_state == target(ORIGINAL)
    assert peer.posts == [
        ("/do_cmd_cn.html", target(ORIGINAL)),
        ("/success_cn.html", [("__SL_P_WRT", "OK"), ("__SL_P_WFT", "NO")]),
    ]
    assert peer.reboots == 1
    authenticated_gets = [path for method, path, auth in peer.requests if method == "GET" and auth]
    assert authenticated_gets.index("/reload_cn.html") < authenticated_gets.index("/Peripherals_cn.html", authenticated_gets.index("/Peripherals_cn.html") + 1)


def test_inspection_extracts_actual_js_and_complete_successful_controls(peer):
    snapshot = inspect_c210(_Web(peer.config))
    assert snapshot is not None
    assert snapshot.pairs == ORIGINAL
    assert (snapshot.mac, snapshot.module_id, snapshot.socket_a_host, snapshot.socket_a_mode, snapshot.socket_a_port) == (
        "AABBCCDDEEFF", "AI-ABCDEF", "tcpaph.airproce.com", "TCPC", 8283,
    )
    assert peer.posts == []


def test_existing_target_is_read_only_and_never_reboots(peer):
    peer.state = target(ORIGINAL)
    peer.active_state = peer.state.copy()
    result = usr.provision_usr_socket_b(peer.config)
    assert result.method == "http_c210" and result.auto_configured
    assert peer.posts == [] and peer.reboots == 0
    assert not any(path == "/reload_cn.html" for _, path, _ in peer.requests)


def test_nondefault_uart_radios_and_headers_are_preserved(peer):
    values = {"__SL_P_UBP": "57600", "__SL_P_UDN": "7", "__SL_P_UCH": "E", "__SL_P_USN": "2",
              "__SL_P_UFC": "485", "__SL_P_HTT": "POST", "__SL_P_HTC": "ON",
              "__SL_P_HTH": "X-Test: device[0D][0A]"}
    peer.state = [(k, values.get(k, v)) for k, v in ORIGINAL]
    before = peer.state.copy()
    usr.provision_usr_socket_b(peer.config)
    assert peer.state == target(before)
    assert [v for k, v in peer.posts[0][1] if k == "__SL_P_HTH"] == ["X-Test: device[0D][0A]"] * 2


@pytest.mark.parametrize("old,new", [
    ('f.__SL_P_USP.value="8283";', ''),
    ('else if ("TCPC"== "TCPC")', 'else if ("UDPC"== "TCPC")'),
    ('f.__SL_P_UsP.value="8899";', 'f.__SL_P_UsP.value="8899"; f.__SL_P_USP.value="1234";'),
    ('name="__SL_P_UsI"', 'name="__SL_P_USI"'),
    ('name="__SL_P_UsI"', 'disabled name="__SL_P_UsI"'),
    ('</form>', '<input name="unknown_setting" value="1"></form>'),
    ('action="do_cmd_cn.html"', 'action="http://127.0.0.1:1/do_cmd_cn.html"'),
    ('action="do_cmd_cn.html"', 'action="/unknown.html"'),
])
def test_unrecognized_or_unsafe_settings_fail_before_any_post(peer, old, new):
    peer.settings_mutation = lambda html: html.replace(old, new)
    with pytest.raises(usr.CannotConnectUsr):
        usr.provision_usr_socket_b(peer.config)
    assert peer.posts == [] and peer.reboots == 0


@pytest.mark.parametrize("old,new", [
    ('action="success_cn.html"', 'action="http://127.0.0.1:1/success_cn.html"'),
    ('action="success_cn.html"', 'action="do_cmd_cn.html"'),
    ('name="__SL_P_WFT"', 'name="other"'),
    ('f.__SL_P_WFT.value = "NO";', 'f.__SL_P_WFT.value = "OK";'),
])
def test_restart_is_validated_before_settings_write(peer, old, new):
    peer.restart_mutation = lambda html: html.replace(old, new)
    with pytest.raises(usr.CannotConnectUsr):
        usr.provision_usr_socket_b(peer.config)
    assert peer.posts == []


@pytest.mark.parametrize("write_error", [False, True])
def test_failed_write_or_readback_restores_original_snapshot(peer, write_error):
    peer.corrupt_first_write = not write_error
    peer.fail_first_write = write_error
    with pytest.raises(usr.CannotConnectUsr, match="original settings restored"):
        usr.provision_usr_socket_b(peer.config)
    assert peer.state == ORIGINAL
    assert peer.active_state == ORIGINAL
    assert [pairs for path, pairs in peer.posts if path == "/do_cmd_cn.html"] == [target(ORIGINAL), ORIGINAL]
    assert peer.reboots == 0


def test_rollback_failure_is_explicit(peer):
    peer.corrupt_first_write = True
    peer.fail_rollback = True
    with pytest.raises(usr.CannotConnectUsr, match="rollback failed"):
        usr.provision_usr_socket_b(peer.config)
    assert len(peer.posts) == 2 and peer.reboots == 0
    assert peer.state != ORIGINAL


def test_dropped_restart_response_reboots_restored_snapshot(peer):
    peer.drop_restart = True
    with pytest.raises(usr.CannotConnectUsr, match="original settings restored"):
        usr.provision_usr_socket_b(peer.config)
    assert peer.state == ORIGINAL and peer.active_state == ORIGINAL
    assert peer.reboots == 2
    assert peer.posts == [
        ("/do_cmd_cn.html", target(ORIGINAL)),
        ("/success_cn.html", [("__SL_P_WRT", "OK"), ("__SL_P_WFT", "NO")]),
        ("/do_cmd_cn.html", ORIGINAL),
        ("/success_cn.html", [("__SL_P_WRT", "OK"), ("__SL_P_WFT", "NO")]),
    ]


def test_rollback_restart_failure_exposes_unrestored_active_settings(peer):
    peer.drop_restart = True
    peer.fail_rollback_restart = True
    with pytest.raises(usr.CannotConnectUsr, match="rollback failed .*Rollback restart failed"):
        usr.provision_usr_socket_b(peer.config)
    assert peer.state == ORIGINAL
    assert peer.active_state == target(ORIGINAL)
    assert peer.reboots == 1
    assert [path for path, _ in peer.posts] == [
        "/do_cmd_cn.html", "/success_cn.html", "/do_cmd_cn.html", "/success_cn.html",
    ]


def test_unrelated_root_is_never_probed_or_written(peer):
    peer.root_is_unrelated = True
    with pytest.raises(usr.UnverifiedAirProce):
        usr.provision_usr_socket_b(peer.config)
    assert {path for _, path, _ in peer.requests} == {"/"}
    assert peer.posts == []


def test_conflicting_status_identity_never_probes_settings(peer):
    peer.status_mutation = lambda html: html.replace("AI-ABCDEF", "AI-123456")
    with pytest.raises(usr.CannotConnectUsr):
        usr.provision_usr_socket_b(peer.config)
    assert not any(path == "/Peripherals_cn.html" for _, path, _ in peer.requests)
    assert peer.posts == []


def test_existing_different_mac_does_not_block_recognized_ai_page(peer):
    peer.config = config(peer.config.usr_web_port, device_id="112233445566")
    result = usr.provision_usr_socket_b(peer.config)
    assert result.auto_configured and result.mac == "AABBCCDDEEFF"
    assert peer.state == target(ORIGINAL)
    assert peer.reboots == 1


@pytest.mark.parametrize("realm", ["admin", "HF-LPB120", "USR-C210", "AI-", "AI-ABCDEF.evil", "AI-abc/path", "AI-abc@evil", "AI-é"])
def test_non_identity_auth_realms_never_receive_authenticated_probes(peer, realm):
    peer.realm = realm
    with pytest.raises(usr.UnverifiedAirProce):
        usr.provision_usr_socket_b(peer.config)
    assert peer.requests and all(path == "/" and not auth for _, path, auth in peer.requests)
    assert peer.posts == []


@pytest.mark.parametrize("old,new", [
    ('document.getElementById("sys_wifi_MAC").innerHTML="AABBCCDDEEFF";', ""),
    ('document.getElementById("sys_module_MID").innerHTML="AI-ABCDEF";',
     'document.getElementById("sys_module_MID").innerHTML="AI-ABCDEF";'
     'document.getElementById("sys_module_MID").innerHTML="AI-123456";'),
    ('document.getElementById("sys_module_MID").innerHTML="AI-ABCDEF";',
     '// document.getElementById("sys_module_MID").innerHTML="AI-ABCDEF";'),
])
def test_incomplete_or_ambiguous_status_never_probes_settings(peer, old, new):
    peer.status_mutation = lambda html: html.replace(old, new)
    with pytest.raises(usr.CannotConnectUsr):
        usr.provision_usr_socket_b(peer.config)
    assert not any(path == "/Peripherals_cn.html" for _, path, _ in peer.requests)
    assert peer.posts == []


@pytest.mark.parametrize("operation", [usr.validate_usr, usr.provision_usr_socket_b])
@pytest.mark.parametrize("mode,host", [
    ("TCPC", "custom.example"), ("TCPS", "10.10.100.254"),
    ("UDPC", "airproce.com.evil.test"), ("UDPS", "192.168.1.50"),
    ("TCPC", "evilairproce.com"), ("TCPC", "airproce.company"),
    ("TCPC", "https://tcpaph.airproce.com"), ("TCPC", "user@tcpaph.airproce.com"),
    ("TCPC", "tcpaph.airproce.com:8283"), ("TCPC", "airproce.com.."),
    ("TCPC", ".airproce.com"), ("TCPC", "bad..airproce.com"),
    ("TCPC", "-bad.airproce.com"), ("TCPC", "bad-.airproce.com"),
    ("TCPC", "bad_name.airproce.com"), ("TCPC", "空气.airproce.com"),
    ("TCPC", "::1"), ("TCPC", "tcpaph.airproce.com/path"),
    ("TCPC", "tcpaph.airproce.com?query"), ("TCPC", "tcpaph.airproce.com#fragment"),
    ("TCPC", "a" * 64 + ".airproce.com"),
    ("TCPC", ".".join(["a" * 63] * 4) + ".airproce.com"),
])
def test_nonofficial_socket_a_host_refuses_auto_without_writes(peer, operation, mode, host):
    replacements = {"__SL_P_USM": mode, "__SL_P_USI": host, "__SL_P_USP": "4321"}
    peer.state = [(key, replacements.get(key, value)) for key, value in ORIGINAL]
    peer.active_state = peer.state.copy()
    before = peer.state.copy()
    with pytest.raises(usr.UnverifiedAirProce):
        operation(peer.config)
    assert peer.state == before and peer.active_state == before
    assert not peer.posts and not peer.reboots


@pytest.mark.parametrize("operation", [usr.validate_usr, usr.provision_usr_socket_b])
@pytest.mark.parametrize("mode,host,port", [
    ("TCPC", "airproce.com", "1"),
    ("TCPS", "D2.AIRPROCE.COM", "4321"),
    ("UDPC", "other.airproce.com.", "65535"),
    ("UDPS", "region.cloud.airproce.com", "9000"),
])
def test_official_socket_a_host_preserves_custom_mode_and_port(peer, operation, mode, host, port):
    replacements = {"__SL_P_USM": mode, "__SL_P_USI": host, "__SL_P_USP": port}
    peer.state = [(key, replacements.get(key, value)) for key, value in ORIGINAL]
    peer.active_state = peer.state.copy()
    before = peer.state.copy()
    result = operation(peer.config)
    assert result.auto_configured == (operation is usr.provision_usr_socket_b)
    if result.auto_configured:
        assert peer.state == target(before) and peer.active_state == target(before)
        assert peer.posts[0] == ("/do_cmd_cn.html", target(before))
        assert peer.reboots == 1
    else:
        assert peer.state == before and peer.active_state == before
        assert not peer.posts and not peer.reboots


@pytest.mark.parametrize("identifier", ["AI-600", "AI-X", "ai-LivingRoom2026"])
def test_broader_ai_identifier_is_accepted_with_captured_interface(peer, identifier):
    peer.realm = identifier
    peer.status_mutation = lambda html: html.replace("AI-ABCDEF", identifier)
    result = usr.provision_usr_socket_b(peer.config)
    assert result.auto_configured and result.model == identifier
    assert peer.state == target(ORIGINAL)


@pytest.mark.parametrize("mac", ["", "malformed", "001122334455"])
def test_mac_metadata_never_blocks_supported_ai_page(peer, mac):
    peer.config = config(peer.config.usr_web_port, device_id="AABBCCDDEEFF")
    peer.status_mutation = lambda html: html.replace("AABBCCDDEEFF", mac)
    result = usr.provision_usr_socket_b(peer.config)
    assert result.auto_configured
    assert result.mac == (mac if mac == "001122334455" else None)
    assert peer.state == target(ORIGINAL)
    assert peer.reboots == 1


def test_generic_udp_model_uses_c210_ai_hint_before_at_entry(peer):
    packets = []
    stopped = threading.Event()
    peer.udp_socket.settimeout(.05)

    def respond():
        while not stopped.is_set():
            try:
                packet, address = peer.udp_socket.recvfrom(1024)
            except socket.timeout:
                continue
            packets.append(packet.decode("ascii"))
            if packet == b"HF-A11ASSISTHREAD":
                response = b"127.0.0.1,001122334455,USR-C210"
            elif packet == b"AT+NETP\r":
                response = b"+ok=TCP,Client,8283,tcpaph.airproce.com\r\n"
            elif packet == b"AT+SOCKB\r":
                response = b"+ok=TCP,9001,192.168.1.50\r\n"
            elif packet == b"AT+Q\r":
                stopped.set()
                continue
            else:
                continue
            peer.udp_socket.sendto(response, address)

    thread = threading.Thread(target=respond, daemon=True)
    thread.start()
    try:
        result = usr.provision_usr_socket_b(peer.config)
        assert stopped.wait(1)
        assert result.auto_configured and result.model == "AI-ABCDEF"
        assert result.mac == "AABBCCDDEEFF"
        assert packets == ["HF-A11ASSISTHREAD", "+ok", "AT+NETP\r", "AT+SOCKB\r", "AT+Q\r"]
        assert peer.posts == []
        assert any(path == "/Peripherals_cn.html" for _, path, _ in peer.requests)
    finally:
        stopped.set()
        thread.join(2)
        assert not thread.is_alive()
