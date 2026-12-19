"""
Nebula's UDP socket buffers (listen.read_buffer / listen.write_buffer), set per network.

- A network that never set them (column NULL, including every network from before the
  columns existed) gets DEFAULT_LISTEN_BUFFER for both.
- 0 leaves the key out, so nebula keeps the kernel default.
- PATCH /api/networks/{id} accepts 0 or MIN..MAX bytes and rejects anything else
  without changing the network.
"""
import pytest
import pytest_asyncio
import yaml
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.api import networks as networks_api
from backend.auth.oidc import UserInfo, require_user
from backend.database import get_session
from backend.models import Base, Network, NetworkPermission, Node, User
from backend.services.config_generator import (
    DEFAULT_LISTEN_BUFFER,
    MAX_LISTEN_BUFFER,
    MIN_LISTEN_BUFFER,
    build_config,
    generate_config_for_node,
)

OWNER = UserInfo(sub="owner-sub", email="owner@example.com", system_role="user")


def _listen(network: Network) -> dict:
    node = Node(id=1, network_id=1, hostname="n1", ip_address="10.100.0.1", groups=[], unsafe_routes=[])
    return yaml.safe_load(build_config(node, network, [], group_firewalls=[]))["listen"]


def test_network_without_settings_gets_the_default_buffers():
    listen = _listen(Network(id=1, name="net"))
    assert listen["read_buffer"] == DEFAULT_LISTEN_BUFFER
    assert listen["write_buffer"] == DEFAULT_LISTEN_BUFFER


def test_network_values_are_used():
    listen = _listen(Network(id=1, name="net", listen_read_buffer=4 << 20, listen_write_buffer=2 << 20))
    assert (listen["read_buffer"], listen["write_buffer"]) == (4 << 20, 2 << 20)


def test_zero_leaves_the_key_out():
    listen = _listen(Network(id=1, name="net", listen_read_buffer=0, listen_write_buffer=0))
    assert "read_buffer" not in listen and "write_buffer" not in listen
    assert set(listen) == {"host", "port"}


@pytest_asyncio.fixture
async def api(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'test.db'}")
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with sessions() as s:
        user = User(oidc_sub=OWNER.sub, email=OWNER.email, system_role="user")
        network = Network(id=1, name="net", subnet_cidr="10.100.0.0/24")
        s.add_all([user, network])
        await s.flush()
        s.add(NetworkPermission(user_id=user.id, network_id=network.id, role="owner", can_manage_nodes=True))
        s.add(Node(id=1, network_id=network.id, hostname="laptop", ip_address="10.100.0.2", groups=[],
                   unsafe_routes=[], is_lighthouse=False, is_relay=False))
        await s.commit()

    async def _session():
        async with sessions() as s:
            try:
                yield s
                await s.commit()
            except Exception:
                await s.rollback()
                raise

    app = FastAPI()
    app.include_router(networks_api.router)
    app.dependency_overrides[require_user] = lambda: OWNER
    app.dependency_overrides[get_session] = _session
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        client.sessions = sessions
        yield client
    await engine.dispose()


async def _node_listen(api) -> dict:
    async with api.sessions() as s:
        return yaml.safe_load(await generate_config_for_node(s, 1))["listen"]


@pytest.mark.asyncio
async def test_get_reports_the_defaults(api):
    r = await api.get("/api/networks/1")
    assert r.status_code == 200, r.text
    assert r.json()["listen_read_buffer"] == DEFAULT_LISTEN_BUFFER
    assert r.json()["listen_write_buffer"] == DEFAULT_LISTEN_BUFFER


@pytest.mark.asyncio
async def test_patch_sets_the_buffers_in_every_node_config(api):
    r = await api.patch("/api/networks/1", json={"listen_read_buffer": 4 << 20, "listen_write_buffer": 0})
    assert r.status_code == 200, r.text
    assert (r.json()["listen_read_buffer"], r.json()["listen_write_buffer"]) == (4 << 20, 0)
    listen = await _node_listen(api)
    assert listen["read_buffer"] == 4 << 20
    assert "write_buffer" not in listen


@pytest.mark.asyncio
@pytest.mark.parametrize("value", [-1, 1, MIN_LISTEN_BUFFER - 1, MAX_LISTEN_BUFFER + 1])
async def test_patch_rejects_out_of_range_values_and_changes_nothing(api, value):
    r = await api.patch("/api/networks/1", json={"name": "renamed", "listen_read_buffer": value})
    assert r.status_code == 400 and "Receive buffer" in r.json()["detail"], r.text
    r = await api.get("/api/networks/1")
    assert r.json()["name"] == "net"
    assert r.json()["listen_read_buffer"] == DEFAULT_LISTEN_BUFFER


@pytest.mark.asyncio
@pytest.mark.parametrize("value", [0, MIN_LISTEN_BUFFER, MAX_LISTEN_BUFFER])
async def test_patch_accepts_the_range_bounds(api, value):
    r = await api.patch("/api/networks/1", json={"listen_write_buffer": value})
    assert r.status_code == 200, r.text
    assert r.json()["listen_write_buffer"] == value
