"""AirProce UART frames observed on AI-300/AI-600 Socket B connections.

Command captures and state layout adapted from:
https://github.com/Griddz/home-assistant-airproce-bridge

MIT License
Copyright (c) 2026 Griddz

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""

from dataclasses import dataclass
from typing import Final

from .models import AirProceDeviceState, LocalBridgeConfig


COMMANDS: Final = {
    "fan_1": bytes.fromhex("00 10 00 07 0b a4 1e 00 00 01 9f d0 e9 bd ee 01 01 01 13 00 00 00 00"),
    "fan_2": bytes.fromhex("00 10 00 07 0b 91 7c 00 00 01 9f d0 e7 22 9a 02 01 01 13 00 00 00 00"),
    "fan_3": bytes.fromhex("00 10 00 07 0b 93 9f 00 00 01 9f d0 e7 4b 87 03 01 01 13 00 00 00 00"),
    "fan_4": bytes.fromhex("00 10 00 07 0b 96 95 00 00 01 9f d0 e7 80 f3 04 01 01 13 00 00 00 00"),
    "fan_5": bytes.fromhex("00 10 00 07 0b af 59 00 00 01 9f d0 ea 5b ea 05 01 01 13 00 00 00 00"),
    "fan_6": bytes.fromhex("00 10 00 07 0b 9b b0 00 00 01 9f d0 e7 f3 e4 06 01 01 13 00 00 00 00"),
    "auto": bytes.fromhex("00 10 00 07 0b 9e 28 00 00 01 9f d0 e8 5c df 06 02 01 13 00 00 00 00"),
    "sleep": bytes.fromhex("00 10 00 07 0b a1 1d 00 00 01 9f d0 e8 dd 20 06 20 01 13 00 00 00 00"),
    "power_off": bytes.fromhex("00 10 00 07 0b a8 c1 00 00 01 9f d0 e9 f1 a6 01 10 01 13 00 00 00 00"),
    "power_on": bytes.fromhex("00 10 00 07 0b ab 27 00 00 01 9f d0 ea 20 92 01 00 01 13 00 00 00 00"),
}
CONTROL_SPEED_INDEX: Final = 15
STATUS_QUERY: Final = bytes.fromhex("00 08 00 04 0b 97 25 00 00 01 9f d0 e7 81 af")
MAX_FRAME_SIZE: Final = 4096


@dataclass(slots=True)
class PurifierState:
    """Sensor and control values confirmed by a device report."""

    power: bool
    mode: str
    speed: int
    pm25: int
    temperature: float
    humidity: float
    voc: float
    raw_mode_code: int
    raw_speed_code: int


class FrameParser:
    """Reassemble length-prefixed frames with bounded retained input."""

    def __init__(self) -> None:
        self.buffer = bytearray()

    def feed(self, data: bytes) -> list[bytes]:
        frames: list[bytes] = []
        # Limit even transient retained input when a caller supplies a huge chunk.
        for offset in range(0, len(data), MAX_FRAME_SIZE):
            self.buffer.extend(data[offset:offset + MAX_FRAME_SIZE])
            consumed = 0
            while len(self.buffer) - consumed >= 2:
                size = int.from_bytes(self.buffer[consumed:consumed + 2], "big") + 7
                if self.buffer[consumed] != 0 or not 8 <= size <= MAX_FRAME_SIZE:
                    consumed += 1
                    continue
                if len(self.buffer) - consumed < size:
                    break
                frames.append(bytes(self.buffer[consumed:consumed + size]))
                consumed += size
            if consumed:
                del self.buffer[:consumed]
        return frames


def decode_state(frame: bytes) -> PurifierState | None:
    """Decode only the two captured report envelopes, never arbitrary tails.

    Panel reports have a 15-byte header (type 0x0009); query responses have
    a 16-byte header (type 0xfffc). Other firmware layouts need new captures.
    """
    if not (
        (len(frame) == 35 and frame[:4] == b"\x00\x1c\x00\x09")
        or (len(frame) == 36 and frame[:4] == b"\x00\x1d\xff\xfc")
    ):
        return None
    state = frame[-20:]
    # Unused status/extension fields vary by firmware (including AI-7.2.2).
    # The report envelope, measurements and mode identify supported reports.
    pm25 = int.from_bytes(state[:2], "big")
    temperature = int.from_bytes(state[4:6], "big") / 10
    humidity = int.from_bytes(state[6:8], "big") / 10
    voc = int.from_bytes(state[8:10], "big") / 1000
    if pm25 > 5000 or temperature > 100 or humidity > 100:
        return None
    speed_code, mode_code = state[12:14]
    speed = speed_code if 1 <= speed_code <= 6 else 0
    if (speed_code, mode_code) == (0xff, 0x11):
        mode, power, speed = "off", False, 0
    elif mode_code == 2:
        mode, power = "auto", True
    elif mode_code in (0x20, 0x21, 0x22):
        mode, power = "sleep", True
    elif mode_code == 1 and speed:
        mode, power = "manual", True
    else:
        return None
    return PurifierState(power, mode, speed, pm25, temperature, humidity, voc, mode_code, speed_code)


def state_to_device_state(
    config: LocalBridgeConfig, state: PurifierState | None, online: bool
) -> AirProceDeviceState:
    """Normalize local reports into the shared cloud/local entity model."""
    return AirProceDeviceState(
        device_id=config.device_id,
        uuid=config.device_id,
        name=config.device_name,
        model=config.device_model,
        series=config.device_model.split("-", 1)[0].upper(),
        configuration_url=config.configuration_url,
        online=online,
        mode={"off": 10, "manual": 1, "auto": 2, "sleep": 20}[state.mode] if state else 10,
        rank=state.speed if state else 0,
        temperature=state.temperature if state else None,
        humidity=state.humidity if state else None,
        pm25=state.pm25 if state else None,
        voc=state.voc if state else None,
    )
