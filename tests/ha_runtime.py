"""Isolated native HA runtime for persisted-upgrade and lifecycle scenarios."""
from pathlib import Path
import shutil
import socket

from homeassistant import bootstrap, loader
from homeassistant.core import HomeAssistant

INTEGRATION_SOURCE = Path(__file__).resolve().parents[1] / 'custom_components' / 'airproce'


def install_integration(config_dir: Path, source: Path = INTEGRATION_SOURCE) -> None:
    """Install only test-owned code; keep persisted HA registries intact."""
    destination = config_dir / 'custom_components' / 'airproce'
    if destination.exists():
        shutil.rmtree(destination)
    shutil.copytree(source, destination, ignore=shutil.ignore_patterns('__pycache__'))


async def start_hass(config_dir: Path, extra_config: dict | None = None) -> HomeAssistant:
    """Bootstrap actual registries, services and configured integrations on loopback."""
    config_dir.mkdir(parents=True, exist_ok=True)
    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1', 0))
        port = reservation.getsockname()[1]
    config = {
        'homeassistant': {'name': 'AirProce upgrade verification', 'latitude': 0,
                          'longitude': 0, 'elevation': 0, 'unit_system': 'metric',
                          'time_zone': 'UTC', 'country': 'US'},
        'http': {'server_host': '127.0.0.1', 'server_port': port},
        **(extra_config or {}),
    }
    hass = HomeAssistant(str(config_dir))
    hass.config.skip_pip = True
    loader.async_setup(hass)
    try:
        assert await bootstrap.async_from_config_dict(config, hass) is hass
        await hass.async_start()
        await hass.async_block_till_done()
    except BaseException:
        await hass.async_stop()
        raise
    return hass
