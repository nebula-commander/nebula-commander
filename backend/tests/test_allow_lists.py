"""
Per-node exclusions (issue #20): addresses a node must not report to its lighthouses
(lighthouse.local_allow_list) and peer addresses it must never try
(lighthouse.remote_allow_list), e.g. Docker bridges or another VPN's addresses.

Every generated rule is false, so nebula keeps allowing everything else. A node without
exclusions gets no allow-list keys at all.
"""
import pytest
import pytest_asyncio
import yaml
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.api import nodes as nodes_api
from backend.auth.oidc import UserInfo, require_user
from backend.database import get_session
from backend.models import Base, Network, NetworkPermission, Node, User
from backend.services.config_generator import (
    MAX_EXCLUSIONS,
    build_config,
    generate_config_for_node,
    normalize_local_exclusions,
    normalize_remote_exclusions,
)

OWNER = UserInfo(sub="owner-sub", email="owner@example.com", system_role="user")


def _lighthouse(**node_fields) -> dict:
    node = Node(id=1, network_id=1, hostname="n1", ip_address="10.100.0.1", groups=[], unsafe_routes=[],
                **node_fields)
    network = Network(id=1, name="net", subnet_cidr="10.100.0.0/24")
    return yaml.safe_load(build_config(node, network, [], group_firewalls=[]))["lighthouse"]


def test_no_exclusions_no_allow_lists():
    lh = _lighthouse()
    assert "local_allow_list" not in lh and "remote_allow_list" not in lh


def test_exclusions_become_false_rules():
    lh = _lighthouse(local_exclusions=["docker.*", "br-.*", "172.16.0.0/12"], remote_exclusions=["172.16.0.0/12"])
    assert lh["local_allow_list"] == {"interfaces": {"docker.*": False, "br-.*": False}, "172.16.0.0/12": False}
    assert lh["remote_allow_list"] == {"172.16.0.0/12": False}


def test_cidr_only_local_exclusions_have_no_interfaces_key():
    assert _lighthouse(local_exclusions=["fd00::/8"])["local_allow_list"] == {"fd00::/8": False}


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (["docker0", " br-.* ", "veth[0-9a-f]+", "nc-blug|nc-home"], ["docker0", "br-.*", "veth[0-9a-f]+", "nc-blug|nc-home"]),
        (["172.17.0.1/16", "172.17.0.0/16", "", "fd00::1/64"], ["172.17.0.0/16", "fd00::/64"]),
        (["docker0", "docker0"], ["docker0"]),
    ],
)
def test_local_exclusions_are_normalized(raw, expected):
    assert normalize_local_exclusions(raw) == expected


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (["0.0.0.0/0"], "every address"),
        (["::/0"], "every address"),
        (["docker0, br-.*"], "one interface or CIDR per entry"),
        (["eth0$"], "may only use"),
        (["(?=eth)"], "may only use"),
        (["veth[0-9"], "not a valid pattern"),
        ([f"if{i}" for i in range(MAX_EXCLUSIONS + 1)], f"At most {MAX_EXCLUSIONS}"),
    ],
)
def test_local_exclusions_reject(raw, message):
    with pytest.raises(ValueError, match=message):
        normalize_local_exclusions(raw)


def test_remote_exclusions_are_cidrs_only():
    assert normalize_remote_exclusions(["192.168.200.7/24", " "]) == ["192.168.200.0/24"]
    with pytest.raises(ValueError, match="must be a CIDR"):
        normalize_remote_exclusions(["docker0"])
    with pytest.raises(ValueError, match="every address"):
        normalize_remote_exclusions(["0.0.0.0/0"])


@pytest_asyncio.fixture
async def api(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'test.db'}")
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with sessions() as s:
        user = User(oidc_sub=OWNER.sub, email=OWNER.email, system_role="user")
        network = Network(name="net", subnet_cidr="10.100.0.0/24")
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
    app.include_router(nodes_api.router)
    app.dependency_overrides[require_user] = lambda: OWNER
    app.dependency_overrides[get_session] = _session
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        client.sessions = sessions
        yield client
    await engine.dispose()


@pytest.mark.asyncio
async def test_patch_sets_and_clears_exclusions(api):
    r = await api.patch("/api/nodes/1", json={
        "local_exclusions": ["docker.*", "172.17.0.1/16"], "remote_exclusions": ["172.16.0.0/12"],
    })
    assert r.status_code == 200, r.text
    r = await api.get("/api/nodes/1")
    assert r.json()["local_exclusions"] == ["docker.*", "172.17.0.0/16"]
    assert r.json()["remote_exclusions"] == ["172.16.0.0/12"]
    async with api.sessions() as s:
        lh = yaml.safe_load(await generate_config_for_node(s, 1))["lighthouse"]
    assert lh["local_allow_list"] == {"interfaces": {"docker.*": False}, "172.17.0.0/16": False}
    assert lh["remote_allow_list"] == {"172.16.0.0/12": False}

    r = await api.patch("/api/nodes/1", json={"local_exclusions": [], "remote_exclusions": []})
    assert r.status_code == 200, r.text
    async with api.sessions() as s:
        lh = yaml.safe_load(await generate_config_for_node(s, 1))["lighthouse"]
    assert "local_allow_list" not in lh and "remote_allow_list" not in lh


@pytest.mark.asyncio
async def test_patch_rejects_invalid_exclusions(api):
    r = await api.patch("/api/nodes/1", json={"remote_exclusions": ["docker0"]})
    assert r.status_code == 400 and "must be a CIDR" in r.json()["detail"], r.text
    r = await api.get("/api/nodes/1")
    assert r.json()["remote_exclusions"] == []
