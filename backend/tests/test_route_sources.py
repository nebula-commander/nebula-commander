"""
GET /api/device/advertised-routes "sources": per route, who may use it, so the gateway's
own firewall can scope each route to its consumers (an exit consumer's Nebula rule,
local_cidr 0.0.0.0/0, also covers every LAN the gateway routes).
"""
import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.api import device as device_api
from backend.auth.oidc import require_device_token
from backend.database import get_session
from backend.models import Base, Network, Node
from backend.services.config_generator import route_sources


def _node(id, ip, groups=(), routes=()):
    return Node(id=id, network_id=5, hostname=f"n{id}", ip_address=ip, groups=list(groups),
                unsafe_routes=list(routes), is_lighthouse=False, is_relay=False)


GATEWAY = _node(1, "10.100.0.1", routes=[
    {"route": "192.168.56.0/24", "consumers": [2], "consumer_groups": ["ops"]},
    {"route": "0.0.0.0/0", "consumers": [3]},
    {"route": "10.50.0.0/16"},
])
PEERS = [
    _node(2, "10.100.0.2", routes=[{"route": "172.20.0.0/24"}, {"route": "0.0.0.0/0"}]),
    _node(3, "10.100.0.3"),
    _node(4, "10.100.0.4", groups=["ops"]),
    _node(5, "10.100.0.5", groups=["dev"]),
    _node(6, None, groups=["ops"]),
]


def test_sources_are_consumer_ips_and_their_own_subnets():
    got = route_sources(GATEWAY, PEERS)
    # Node 2's own exit route is not a source: it would admit everything.
    assert got["192.168.56.0/24"] == ["10.100.0.2/32", "10.100.0.4/32", "172.20.0.0/24"]


def test_exit_route_sources_are_only_its_consumers():
    assert route_sources(GATEWAY, PEERS)["0.0.0.0/0"] == ["10.100.0.3/32"]


def test_route_without_consumers_maps_to_nobody():
    assert route_sources(GATEWAY, PEERS)["10.50.0.0/16"] == []


def test_ipv6_overlay_ip_is_a_host_prefix():
    gw = _node(1, "fd00::1", routes=[{"route": "fd10::/64", "consumers": [2]}])
    assert route_sources(gw, [_node(2, "fd00::2")]) == {"fd10::/64": ["fd00::2/128"]}


@pytest_asyncio.fixture
async def api(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'test.db'}")
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with sessions() as s:
        s.add(Network(id=5, name="office", subnet_cidr="10.100.0.0/24"))
        await s.flush()
        for n in [GATEWAY, *PEERS]:
            s.add(_node(n.id, n.ip_address, n.groups, n.unsafe_routes))
        s.add(Network(id=6, name="other", subnet_cidr="10.101.0.0/24"))
        await s.flush()
        s.add(Node(id=7, network_id=6, hostname="elsewhere", ip_address="10.101.0.7", groups=["ops"],
                   unsafe_routes=[], is_lighthouse=False, is_relay=False))
        await s.commit()

    async def _session():
        async with sessions() as s:
            yield s

    app = FastAPI()
    app.include_router(device_api.router)
    app.dependency_overrides[get_session] = _session
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        client.app = app
        yield client
    await engine.dispose()


@pytest.mark.asyncio
async def test_endpoint_returns_routes_and_sources(api):
    api.app.dependency_overrides[require_device_token] = lambda: 1
    r = await api.get("/api/device/advertised-routes")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["routes"] == ["192.168.56.0/24", "0.0.0.0/0", "10.50.0.0/16"]
    # Another network's member of "ops" (node 7) is not a source.
    assert body["sources"] == {
        "192.168.56.0/24": ["10.100.0.2/32", "10.100.0.4/32", "172.20.0.0/24"],
        "0.0.0.0/0": ["10.100.0.3/32"],
        "10.50.0.0/16": [],
    }


@pytest.mark.asyncio
async def test_node_without_routes_gets_empty_sources(api):
    api.app.dependency_overrides[require_device_token] = lambda: 3
    r = await api.get("/api/device/advertised-routes")
    assert r.json() == {"routes": [], "sources": {}}
