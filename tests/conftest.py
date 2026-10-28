"""Isolate unavailable multi-NIC ARP/PTR topology; retain real module peers."""

import asyncio

import pytest

from custom_components.airproce import usr_provision as usr


@pytest.fixture
def discovery_topology(monkeypatch):
    """Map selected interface addresses to host rows, errors, or a silent scan."""
    topology = {}
    closed = []

    class DiscoverHosts:
        def __init__(self, *, local_ip):
            self.local_ip = local_ip

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            closed.append(self.local_ip)

        async def async_discover(self):
            result = topology[self.local_ip]
            if result is None:
                await asyncio.Event().wait()
            if isinstance(result, Exception):
                raise result
            return result

    monkeypatch.setattr(usr, "DiscoverHosts", DiscoverHosts)
    monkeypatch.setattr(usr, "INTERFACE_DISCOVERY_SECONDS", .15)
    return topology, closed
