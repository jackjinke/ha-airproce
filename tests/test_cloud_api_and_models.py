"""Cloud wire contract and malformed firmware response regressions."""

import asyncio
import json

import aiohttp
from aiohttp import web
import pytest

from custom_components.airproce.api import (
    AirProceApiError, AirProceAuthError, AirProceCloudApi,
    AirProceConnectionError, parse_cloud_device_state,
)
from custom_components.airproce.models import FilterInfo


@pytest.mark.parametrize("mode,is_on", [(0, True), (1, True), (10, False), (19, False), (20, True), (30, False), (39, False), (90, True)])
def test_cloud_models(mode, is_on):
    detail = {
        "boxtype": json.dumps([{"name": "HEPA", "code": "001", "total": "100", "box_lifecycle_index": "2"}]),
        "box_lifecycle": {"remain": '{"BOX_TYPE2": 25}'},
        "status": {"ControlStatus_info": {"ext1": "16", "ext2": "1"}},
    }
    state = parse_cloud_device_state(
        {"id": 42, "uuid": "original-uuid", "model": "S-9", "alias": "Bedroom"}, detail,
        {"control": {"mode": str(mode), "rank": "255"}, "status": {"humidity": "501", "temperature": "234", "pm25": "12", "pm10": "65535", "voc": "123", "co2": "450"}}, "Upstairs",
    )
    assert (state.uuid, state.name, state.room_name) == ("original-uuid", "Bedroom", "Upstairs")
    assert state.is_on is is_on
    assert (state.rank, state.max_rank) == (255, 8)
    assert (state.temperature, state.humidity, state.pm25, state.pm10, state.voc, state.hcho, state.co2) == (23.4, 50.1, 12, None, .123, .123, 450)
    assert (state.filters[0].remaining_percent, state.filters[0].remaining_days) == (2, 1)


@pytest.mark.parametrize("humidity", ["0", 0, "1", 1])
def test_absent_sensors_and_malformed_fields(humidity):
    state = parse_cloud_device_state({"id": 1, "model": "AI-600", "status": None}, {"boxtype": "not json", "box_lifecycle": None},
        {"control": {"mode": "bad", "rank": None}, "status": {"humidity": humidity, "temperature": "0", "pm25": "0", "pm10": "bad", "co2": "0", "voc": None}})
    assert (state.temperature, state.humidity, state.pm25, state.pm10, state.voc, state.co2) == (None,) * 6
    assert (state.mode, state.rank, state.filters) == (1, 1, [])
    assert not parse_cloud_device_state({"id": 1}, None, None).online


def test_filter_bounds():
    assert FilterInfo(0, "HEPA", "1", 0, 12).remaining_percent == 0
    assert FilterInfo(0, "HEPA", "1", 1, 100).remaining_percent == 100
    expired = FilterInfo(0, "HEPA", "1", 1, -1)
    assert (expired.remaining_percent, expired.remaining_days) == (0, 0)


def test_cloud_wire_contract(tmp_path):
    async def scenario():
        requests = []
        reply = {"code": 1, "data": {"token": "issued-token"}}
        http_status = 200
        async def handle(request):
            requests.append({"path": request.path, "body": await request.json(), "platform": request.headers.get("platform"), "token": request.headers.get("token")})
            return web.json_response(reply, status=http_status)
        app = web.Application()
        app.router.add_post('/{path:.*}', handle)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, '127.0.0.1', 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        try:
            async with aiohttp.ClientSession() as session:
                api = AirProceCloudApi(session, token="old-token")
                api.BASE_URL = f"http://127.0.0.1:{port}"
                assert await api.async_login_password("account", "secret") == "issued-token"
                await api.async_send_sms("123")
                await api.async_login_sms("123", "456")
                await api.async_send_email_code("me@example.org")
                await api.async_login_email("me@example.org", "789")
                reply = {"code": 1, "data": [{"name": "Home", "devices": [{"id": 42}]}]}
                assert await api.async_list_groups() == [{"name": "Home", "devices": [{"id": 42}]}]
                reply = {"code": 1, "data": [{"id": 42, "model": "AI-600"}]}
                assert (await api.async_get_device_detail(42))["model"] == "AI-600"
                reply = {"code": 1, "data": None}
                assert await api.async_get_device_status(42) == {}
                await api.async_action_control(42, mode=0, rank=4)
                await api.async_reset_filter(42, 2)
                assert requests[0] == {"path": "/user/accountLogin", "body": {"account": "account", "password": "secret", "language": "zh-Hans"}, "platform": "App", "token": "old-token"}
                assert requests[1]["body"] == {"event": "loginOrRegister", "mobile": "123", "language": "zh-Hans"}
                assert requests[2]["body"] == {"mobile": "123", "code": "456", "country": "中国,大陆", "language": "zh-Hans"}
                assert requests[3]["path"] == "/user/emailSend"
                assert requests[4]["body"] == {"email": "me@example.org", "code": "789", "country": "United States", "language": "zh-Hans"}
                assert requests[8]["body"] == {"did": 42, "mode": 0, "rank": 4, "language": "zh-Hans"}
                assert requests[9]["body"] == {"did": 42, "box_lifecycle_index": 2, "language": "zh-Hans"}
                assert all(r["platform"] == "App" and r["token"] == "issued-token" for r in requests[1:])
                for reply, http_status, error in [({"code":401,"data":None},200,AirProceAuthError), ({"code":0,"msg":"rejected"},200,AirProceApiError), ({},401,AirProceAuthError), ([],200,AirProceApiError), ({},503,AirProceConnectionError)]:
                    with pytest.raises(error):
                        await api.async_get_device_status(42)
        finally:
            await runner.cleanup()
            (tmp_path / "cloud-requests.json").write_text(json.dumps(requests, ensure_ascii=False, indent=2))
    asyncio.run(scenario())
