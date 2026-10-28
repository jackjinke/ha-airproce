"""Captured USR-C210 webV2.4.3 form adapter, with verified transactional writes.

The templates below describe the observed firmware grammar, not executable JS.
An unfamiliar layout is deliberately read-only rather than guessed at.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
from urllib.parse import urlsplit

from .models import LocalBridgeConfig
from .usr_provision import CannotConnectUsr, ProvisionResult, UnverifiedAirProce
from .usr_web import _Forms, _Web


@dataclass(slots=True)
class C210Snapshot:
    mac: str | None
    module_id: str
    socket_a_host: str
    socket_a_mode: str
    socket_a_port: int
    pairs: list[tuple[str, str]]
    action: str


class _CapturedPage(_Forms):
    def __init__(self, html: str) -> None:
        self.layouts: list[list[tuple[str, tuple]]] = []
        self.form_attrs: list[dict] = []
        self.scripts: list[str] = []
        self.onloads: list[str] = []
        self.in_script = False
        self.unsafe = False
        super().__init__(html)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if len(a) != len(attrs):
            self.unsafe = True
        if tag == "base":
            self.unsafe = True
        for key, value in attrs:
            if key.startswith("on") and (key, value) not in {
                ("onload", "init_main()"), ("onclick", "submit()"),
                ("onclick", "restart()"), ("onclick", "set_factory()"),
                ("onchange", "mode_check();head_change()"), ("oninput", "head_change()"),
            }:
                self.unsafe = True
        if tag == "body" and "onload" in a:
            self.onloads.append(a["onload"])
        if tag == "script":
            if a.get("src"):
                self.unsafe = True
            self.scripts.append("")
            self.in_script = True
        if tag == "form":
            if set(a) - {"name", "method", "action", "style", "class"}:
                self.unsafe = True
            self.form_attrs.append(a)
            self.layouts.append([])
        elif self.current is not None and tag in ("input", "select", "textarea", "button", "option"):
            self.layouts[-1].append((tag, tuple(sorted(
                (key, value) for key, value in attrs if key not in ("style", "class")
            ))))
        # Retain both radio choices until the supported init grammar selects one.
        if tag == "input" and a.get("type") == "radio" and "checked" not in a:
            attrs = [*attrs, ("checked", None)]
        super().handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        if tag == "script":
            self.in_script = False
        super().handle_endtag(tag)

    def handle_data(self, data):
        if self.in_script:
            self.scripts[-1] += data
        super().handle_data(data)


# Token matching recognizes only the captured fixed assignments and literal
# comparison/selectedIndex branches. It never interprets a program or evaluates JS.
_TOKEN = re.compile(r'"(?:[^"\\\r\n]|\\.)*"|[A-Za-z_$][A-Za-z0-9_$]*|\d+|==|!=|[^\w\s]')


def _tokens(source: str) -> list[str]:
    result = []
    position = 0
    for match in _TOKEN.finditer(source):
        if source[position:match.start()].strip():
            raise CannotConnectUsr("Unrecognized C210 script token")
        result.append(match[0])
        position = match.end()
    if source[position:].strip():
        raise CannotConnectUsr("Unrecognized C210 script token")
    return result


def _script_values(source: str, template: str) -> dict[str, str]:
    actual, expected = _tokens(source), _tokens(template)
    if len(actual) != len(expected):
        raise CannotConnectUsr("Unrecognized C210 initialization script")
    values: dict[str, str] = {}
    for token, pattern in zip(actual, expected, strict=True):
        slot = re.fullmatch(r'"\{\{([A-Za-z0-9_]+)\}\}"', pattern)
        if slot is None:
            if token != pattern:
                raise CannotConnectUsr("Unrecognized C210 initialization script")
            continue
        try:
            value = json.loads(token)
        except (ValueError, TypeError) as err:
            raise CannotConnectUsr("Missing C210 initialization value") from err
        if not isinstance(value, str) or any(ord(c) < 32 for c in value if c != "\n"):
            raise CannotConnectUsr("Invalid C210 initialization value")
        key = slot[1]
        if key in values and values[key] != value:
            raise CannotConnectUsr("Conflicting C210 initialization values")
        values[key] = value
    return values


def _destination(web: _Web, page: str, action: str, expected: str) -> str:
    url = web.url(action, base=page)
    parsed = urlsplit(url)
    if parsed.path != expected or parsed.query:
        raise CannotConnectUsr("Unrecognized C210 form destination")
    return url


def _settings(web: _Web) -> tuple[list[tuple[str, str]], str] | None:
    response = web.fetch(web.url("/Peripherals_cn.html"), missing_ok=True)
    if response is None:
        return None
    url, html = response
    page = _CapturedPage(html)
    recognized = any(a.get("name") == "form_uartnet_setting" for a in page.form_attrs)
    if not recognized and "__SL_P_UsM" not in html:
        return None
    if (page.unsafe or len(page.forms) != 1 or len(page.scripts) != 1
            or page.form_attrs[0].get("name") != "form_uartnet_setting"
            or page.onloads != ["init_main()"]
            or page.layouts[0] != _SETTINGS_LAYOUT
            or not page.forms[0].safe or page.forms[0].method != "post"):
        raise CannotConnectUsr("Unrecognized C210 settings form layout")
    action = _destination(web, url, page.forms[0].action, "/do_cmd_cn.html")
    values = _script_values(page.scripts[0], _SCRIPT_TEMPLATE)
    allowed = {
        "UFC": {"NFC", "FC", "485"}, "USM": {"TCPS", "TCPC", "UDPS", "UDPC"},
        "UsM": {"OFF", "TCPC", "UDPS", "UDPC"}, "HTT": {"GET", "POST"},
        "HTC": {"ON", "OFF"},
    }
    if any(values[key] not in choices for key, choices in allowed.items()):
        raise CannotConnectUsr("Unknown C210 selectedIndex value")
    pairs = []
    for control in page.forms[0].controls:
        key = control.name.removeprefix("__SL_P_")
        value = values.get(key)
        if value is None:
            raise CannotConnectUsr("Missing C210 form initialization value")
        if control.kind == "radio" and control.values != [value]:
            continue
        options = [option[0] for option in control.options]
        if key == "UFC":
            options += ["FC", "485"]
        if control.kind == "select" and value not in options:
            raise CannotConnectUsr("Invalid C210 select value")
        # The observed head_change copies text into the second successful HTH.
        if key == "HTH":
            value = value.replace("\n", "[0D][0A]", 1)
        pairs.append((control.name, value))
    for key in ("USP", "UsP", "HTP"):
        if not re.fullmatch(r"[0-9]{1,5}", values[key]) or not 1 <= int(values[key]) <= 65535:
            raise CannotConnectUsr("Invalid C210 port value")
    if not values["USI"] or not values["UsI"]:
        raise CannotConnectUsr("Missing C210 socket address")
    return pairs, action


def inspect_c210(web: _Web) -> C210Snapshot | None:
    """Read the captured firmware only; recognized incomplete data is an error."""
    if hasattr(web, "_c210_snapshot"):
        return web._c210_snapshot
    from .usr_identity import ensure_http_candidate, optional_mac

    candidate = ensure_http_candidate(web)
    status = web.fetch(web.url("/status_cn.html"), missing_ok=True)
    if status is None or "sys_module_MID" not in status[1]:
        web._c210_snapshot = None
        return None
    page = _CapturedPage(status[1])
    if len(page.scripts) != 1 or page.unsafe:
        raise CannotConnectUsr("Unrecognized C210 status page")
    identity = _script_values(page.scripts[0], _STATUS_TEMPLATE)
    if identity["sys_module_MID"].lower() != candidate.lower():
        raise UnverifiedAirProce("C210 status identity does not match its authentication realm")
    settings = _settings(web)
    if settings is None:
        raise CannotConnectUsr("C210 identity is present but its settings page is missing")
    pairs, action = settings
    fields = dict(pairs)
    snapshot = C210Snapshot(
        optional_mac(identity["sys_wifi_MAC"]), identity["sys_module_MID"], fields["__SL_P_USI"],
        fields["__SL_P_USM"], int(fields["__SL_P_USP"]), pairs, action,
    )
    web._c210_snapshot = snapshot
    return snapshot


def _restart_action(web: _Web) -> str:
    response = web.fetch(web.url("/reload_cn.html"))
    assert response is not None
    url, html = response
    page = _CapturedPage(html)
    indices = [i for i, a in enumerate(page.form_attrs) if a.get("name") == "form_factory"]
    if page.unsafe or len(page.scripts) != 1 or len(indices) != 1:
        raise CannotConnectUsr("Unrecognized C210 restart page")
    if page.onloads != ["init_main()"]:
        raise CannotConnectUsr("Unrecognized C210 restart page")
    index = indices[0]
    form = page.forms[index]
    if not form.safe or form.method != "post" or page.layouts[index] != _RESTART_LAYOUT:
        raise CannotConnectUsr("Unrecognized C210 restart form")
    _script_values(page.scripts[0], _RESTART_TEMPLATE)
    return _destination(web, url, form.action, "/success_cn.html")


def provision_c210(
    web: _Web, config: LocalBridgeConfig, snapshot: C210Snapshot | None = None,
) -> ProvisionResult | None:
    """Change only B, verify every submitted value, then request a safe restart.

    Any failed write/readback/restart triggers a verified restoration attempt.
    A dropped reboot response is not sufficient evidence to report success.
    """
    from .usr_identity import verify_c210_identity

    snapshot = snapshot or inspect_c210(web)
    if snapshot is None:
        return None
    verify_c210_identity(snapshot)
    replacements = {
        "__SL_P_UsM": "TCPC", "__SL_P_UsP": str(config.listen_port),
        "__SL_P_UsI": config.ha_host,
    }
    pairs = [(key, replacements.get(key, value)) for key, value in snapshot.pairs]
    result = ProvisionResult(True, "http_c210", snapshot.mac, snapshot.module_id)
    if pairs == snapshot.pairs:
        return result
    restart = _restart_action(web)
    restart_attempted = False
    try:
        web.fetch(snapshot.action, pairs=pairs, method="post")
        readback = _settings(web)
        if readback is None or readback[0] != pairs:
            raise CannotConnectUsr("C210 settings readback did not match all submitted values")
        restart_attempted = True
        web.fetch(restart, pairs=[("__SL_P_WRT", "OK"), ("__SL_P_WFT", "NO")], method="post")
    except Exception as error:
        try:
            web.fetch(snapshot.action, pairs=snapshot.pairs, method="post")
            restored = _settings(web)
            if restored is None or restored[0] != snapshot.pairs:
                raise CannotConnectUsr("Restored C210 settings did not match the original snapshot")
            if restart_attempted:
                # A lost reply can follow an applied restart. Restoring only
                # persisted settings would leave the changed Socket B active.
                try:
                    web.fetch(
                        restart, pairs=[("__SL_P_WRT", "OK"), ("__SL_P_WFT", "NO")],
                        method="post",
                    )
                except Exception as restart_error:
                    raise CannotConnectUsr(
                        f"Rollback restart failed: {restart_error}"
                    ) from restart_error
        except Exception as rollback_error:
            raise CannotConnectUsr(
                f"C210 provisioning failed ({error}); rollback failed ({rollback_error}); "
                "inspect module settings before retrying"
            ) from error
        raise CannotConnectUsr(f"C210 provisioning failed ({error}); original settings restored") from error
    return result

# Exact observed firmware syntax; only marked literal values may vary.
_SCRIPT_TEMPLATE = r'''
	function init_main()
	{
		f=document.form_uartnet_setting;		
		f.__SL_P_UBP.value="{{UBP}}";
		f.__SL_P_UDN.value="{{UDN}}";
		f.__SL_P_UCH.value="{{UCH}}";
		f.__SL_P_USN.value="{{USN}}";
		
		if("USR-C215"!="__SL_G_NAM")
		{
			f.__SL_P_UFC.options.add(new Option("FC","FC"));
			f.__SL_P_UFC.options.add(new Option("485","485"));
			
			if("FC"=="{{UFC}}")
			{
				f.__SL_P_UFC.options.selectedIndex= 1;
			}
			else if("485"=="{{UFC}}")
			{
				f.__SL_P_UFC.options.selectedIndex= 2;
			}
			else
			{
				f.__SL_P_UFC.options.selectedIndex= 0;
			}
		}
		
		f.__SL_P_UWM.value = "{{UWM}}";
		if("{{USM}}"== "TCPS")
			f.__SL_P_USM.options.selectedIndex= 0;
		else if ("{{USM}}"== "TCPC")
			f.__SL_P_USM.options.selectedIndex= 1;
		else if ("{{USM}}"== "UDPS")
			f.__SL_P_USM.options.selectedIndex= 2;
		else if ("{{USM}}"== "UDPC")
			f.__SL_P_USM.options.selectedIndex= 3;	

		f.__SL_P_USP.value="{{USP}}";
		f.__SL_P_USI.value="{{USI}}";

		if ("{{UsM}}"== "TCPC")
			f.__SL_P_UsM.options.selectedIndex= 1;
		else if ("{{UsM}}"== "UDPS")
			f.__SL_P_UsM.options.selectedIndex= 2;
		else if ("{{UsM}}"== "UDPC")
			f.__SL_P_UsM.options.selectedIndex= 3;	
		else
			f.__SL_P_UsM.options.selectedIndex= 0;	

		f.__SL_P_UsP.value="{{UsP}}";
		f.__SL_P_UsI.value="{{UsI}}";

		if("{{HTT}}" == "GET")
			radio_checked("tp1");
		else
			radio_checked("tp2");
		f.__SL_P_HTA.value="{{HTA}}";
		f.__SL_P_HTP.value="{{HTP}}";
		f.__SL_P_HTU.value="{{HTU}}";
		document.getElementById("text").value = "{{HTH}}";		
		if("{{HTC}}"=="ON")
			radio_checked("ch1");
		else
			radio_checked("ch2");
		head_change();
		mode_check();		
	}
	
	function radio_checked(v)
	{
		document.getElementById(v).checked = true;
	}
	
	function show(v)
  {
      var c = document.getElementById(v);
      if (c != null) {
          c.style.visibility = "visible";
          c.style.display = "";
      }
  }
  function hide(v)
  {
      var c = document.getElementById(v);
      if (c != null) {
          c.style.visibility = "hidden";
          c.style.display = "none";
      }
  }
	function mode_check()
	{
		f=document.form_uartnet_setting;
		if(f.__SL_P_UWM.value=="HTPC")
		{
			hide("tran");
			show("htpc");
		}
		else
		{
			hide("htpc");
			show("tran");
		}
	}
	function head_change() 
	{
		var text = document.getElementById("text");
		var shadow = document.getElementById("shadow");
		text.value = text.value.replace("\n","[0D][0A]");
		
		shadow.value = text.value;
		text.style.height = shadow.scrollHeight + "px";
	}

'''
_RESTART_TEMPLATE = r'''
	function init_main()
	{
		var f=document.webu;
		f.__SL_P_WUN.value="{{username}}";
		f.__SL_P_WUP.value="{{password}}";
	}
	
	function set_factory()
	{
		var f=document.form_factory;
		if(confirm("确认恢复到出厂设置？"))
		{
			f.__SL_P_WRT.value = "NO";
			f.__SL_P_WFT.value = "OK";
			f.submit();
		}
	}
	
	function restart()
	{
		var f=document.form_factory;
		f.__SL_P_WFT.value = "NO";
		f.__SL_P_WRT.value = "OK";
		f.submit();
	}
	'''
_SETTINGS_LAYOUT = [('select', (('name', '__SL_P_UBP'),)),
 ('option', (('value', '1200'),)),
 ('option', (('value', '2400'),)),
 ('option', (('value', '4800'),)),
 ('option', (('value', '9600'),)),
 ('option', (('value', '14400'),)),
 ('option', (('value', '19200'),)),
 ('option', (('value', '38400'),)),
 ('option', (('value', '57600'),)),
 ('option', (('value', '115200'),)),
 ('option', (('value', '128000'),)),
 ('option', (('value', '230400'),)),
 ('option', (('value', '460800'),)),
 ('option', (('selected', 'selected'), ('value', 'err'))),
 ('select', (('name', '__SL_P_UDN'),)),
 ('option', (('value', '7'),)),
 ('option', (('selected', 'selected'), ('value', '8'))),
 ('select', (('name', '__SL_P_UCH'),)),
 ('option', (('value', 'N'),)),
 ('option', (('value', 'O'),)),
 ('option', (('value', 'E'),)),
 ('option', (('value', 'M'),)),
 ('option', (('value', 'S'),)),
 ('select', (('name', '__SL_P_USN'),)),
 ('option', (('value', '1'),)),
 ('option', (('value', '2'),)),
 ('select', (('id', 'uart_fc'), ('name', '__SL_P_UFC'))),
 ('option', (('value', 'NFC'),)),
 ('select',
  (('id', 'div_5_3_tcp'), ('name', '__SL_P_UWM'), ('onchange', 'mode_check();head_change()'))),
 ('option', (('value', 'HTPC'),)),
 ('option', (('value', 'TRAN'),)),
 ('select', (('id', 'div_5_3_tcp'), ('name', '__SL_P_USM'))),
 ('option', (('value', 'TCPS'),)),
 ('option', (('value', 'TCPC'),)),
 ('option', (('value', 'UDPS'),)),
 ('option', (('value', 'UDPC'),)),
 ('input',
  (('id', 'div_5_3_port'), ('maxlength', '5'), ('name', '__SL_P_USP'), ('type', 'text'))),
 ('input',
  (('id', 'div_5_3_add'), ('maxlength', '64'), ('name', '__SL_P_USI'), ('type', 'text'))),
 ('select', (('id', 'div_5_4_tcp'), ('name', '__SL_P_UsM'))),
 ('option', (('value', 'OFF'),)),
 ('option', (('value', 'TCPC'),)),
 ('option', (('value', 'UDPS'),)),
 ('option', (('value', 'UDPC'),)),
 ('input',
  (('id', 'div_5_4_port'), ('maxlength', '5'), ('name', '__SL_P_UsP'), ('type', 'text'))),
 ('input',
  (('id', 'div_5_4_add'), ('maxlength', '64'), ('name', '__SL_P_UsI'), ('type', 'text'))),
 ('input', (('id', 'tp1'), ('name', '__SL_P_HTT'), ('type', 'radio'), ('value', 'GET'))),
 ('input', (('id', 'tp2'), ('name', '__SL_P_HTT'), ('type', 'radio'), ('value', 'POST'))),
 ('input',
  (('id', 'div_5_3_add'), ('maxlength', '64'), ('name', '__SL_P_HTA'), ('type', 'text'))),
 ('input',
  (('id', 'div_5_3_port'), ('maxlength', '5'), ('name', '__SL_P_HTP'), ('type', 'text'))),
 ('input',
  (('id', 'div_5_3_port'), ('maxlength', '127'), ('name', '__SL_P_HTU'), ('type', 'text'))),
 ('textarea',
  (('id', 'text'),
   ('maxlength', '255'),
   ('name', '__SL_P_HTH'),
   ('oninput', 'head_change()'))),
 ('textarea', (('id', 'shadow'), ('maxlength', '255'), ('name', '__SL_P_HTH'))),
 ('input', (('id', 'ch1'), ('name', '__SL_P_HTC'), ('type', 'radio'), ('value', 'ON'))),
 ('input', (('id', 'ch2'), ('name', '__SL_P_HTC'), ('type', 'radio'), ('value', 'OFF'))),
 ('input', (('onclick', 'submit()'), ('type', 'button'), ('value', '保存')))]
_RESTART_LAYOUT = [('input', (('name', '__SL_P_WRT'), ('type', 'hidden'))),
 ('input', (('onclick', 'restart()'), ('type', 'button'), ('value', '重启'))),
 ('input', (('name', '__SL_P_WFT'), ('type', 'hidden'))),
 ('input', (('onclick', 'set_factory()'), ('type', 'button'), ('value', '恢复出厂设置')))]

_STATUS_TEMPLATE = r'''
function init_main()
{
	document.getElementById("sys_wifi_MAC").innerHTML="{{sys_wifi_MAC}}";
	document.getElementById("sys_module_MID").innerHTML="{{sys_module_MID}}";
	document.getElementById("sys_ver").innerHTML="{{sys_ver}}";
		
	document.getElementById("sys_wifi_mode").innerHTML="{{sys_wifi_mode}}";
	var ap_ip="{{ap_ip}}";
	var ap_channel="{{ap_channel}}";
	var ap_ssid="{{ap_ssid}}";
	var ap_secure="{{ap_secure}}";
	var sta_ip="{{sta_ip}}";
	var sta_ssid="{{sta_ssid}}";
	var sta_gateway="{{sta_gateway}}";
	//var sta_dns="{{sta_dns}}";
	var wifi_mode="{{wifi_mode}}";
	if("ap" == wifi_mode)
	{
		document.getElementById("wifi_ap_status").style.display = "";
		document.getElementById("wifi_ap_status").style.visibility = "visible";
		document.getElementById("wifi_sta_status").style.display = "none";
		document.getElementById("wifi_sta_status").style.visibility = "hidden";
		document.getElementById("sys_AP_IP").innerHTML=ap_ip;
		document.getElementById("sys_AP_channel").innerHTML=ap_channel;
		document.getElementById("sys_AP_ssid").innerHTML=ap_ssid;
		document.getElementById("sys_AP_secure").innerHTML=ap_secure;
	}
	else if("sta" == wifi_mode)
	{
		document.getElementById("wifi_sta_status").style.display = "";
		document.getElementById("wifi_sta_status").style.visibility = "visible";
		document.getElementById("wifi_ap_status").style.display = "none";
		document.getElementById("wifi_ap_status").style.visibility = "hidden";
		document.getElementById("sys_sta_ssid").innerHTML=sta_ssid;
		document.getElementById("sys_sta_IP").innerHTML=sta_ip;
		document.getElementById("sys_sta_gateway").innerHTML=sta_gateway;
		//document.getElementById("sys_sta_dns").innerHTML=sta_dns;
	}
	else
	{
		document.getElementById("wifi_ap_status").style.display = "";
		document.getElementById("wifi_ap_status").style.visibility = "visible";
		document.getElementById("wifi_sta_status").style.display = "";
		document.getElementById("wifi_sta_status").style.visibility = "visible";
		document.getElementById("ap_ch").style.display = "none";
		document.getElementById("sys_AP_IP").innerHTML=ap_ip;
		document.getElementById("sys_AP_channel").innerHTML=ap_channel;		
		document.getElementById("sys_AP_ssid").innerHTML=ap_ssid;
		document.getElementById("sys_AP_secure").innerHTML=ap_secure;
		document.getElementById("sys_sta_ssid").innerHTML=sta_ssid;
		document.getElementById("sys_sta_IP").innerHTML=sta_ip;
		document.getElementById("sys_sta_gateway").innerHTML=sta_gateway;
		//document.getElementById("sys_sta_dns").innerHTML=sta_dns;
	}
}
'''
