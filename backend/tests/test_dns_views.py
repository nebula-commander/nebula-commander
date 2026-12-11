"""
Per-client DNS views (services/dns_views.py): a node resolves a name only if the
node the name points at accepts traffic from it - its hostname, aliases and wildcard
aliases together - except that lighthouses and the node itself are always visible.

The Corefile output was also checked against a real CoreDNS 1.15.0 with queries from
different source IPs (allowed names answered, hidden ones NXDOMAIN, wildcards, NODATA
for other record types, non-node sources see nothing in the zone, upstream forwarding);
these tests pin the generator's side of that.
"""
import pytest
import pytest_asyncio
import yaml
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.api import device as device_api
from backend.api import dns as dns_api
from backend.auth.oidc import UserInfo, require_device_token, require_user
from backend.database import get_session
from backend.models import (
    Base,
    Network,
    NetworkDNSAlias,
    NetworkDNSConfig,
    NetworkGroupFirewall,
    NetworkPermission,
    Node,
    User,
)
from backend.services.config_generator import build_config
from backend.services.dns_views import (
    DNSViewError,
    build_corefile,
    parse_upstream,
    visible_targets,
)

NET = Network(id=1, name="t")
DOMAIN = "nebula.example.com"


def _node(id, hostname, ip, groups, lighthouse=False, status="active", routes=None):
    return Node(
        id=id, network_id=1, hostname=hostname, ip_address=ip, groups=groups,
        is_lighthouse=lighthouse, status=status, unsafe_routes=routes or [],
    )


def _fw(group, *rules):
    return NetworkGroupFirewall(network_id=1, group_name=group, inbound_rules=list(rules))


def _rule(allowed_group, protocol="any", port_range="any"):
    return {"allowed_group": allowed_group, "protocol": protocol, "port_range": port_range}


LH = _node(1, "lh", "10.0.0.1", ["infra"], lighthouse=True)
YOUNG = _node(2, "young", "10.0.0.2", ["young"])
ALICE = _node(3, "alice", "10.0.0.3", ["adults"])
BOB = _node(4, "bob", "10.0.0.4", ["kids"])
NODES = [LH, YOUNG, ALICE, BOB]
FWS = [
    _fw("young", _rule("adults", "tcp", "443")),  # one port is enough to see the names
    _fw("adults", _rule("infra")),
    _fw("kids", _rule("infra")),
    _fw("infra", _rule("infra")),
]


def test_visibility_follows_the_targets_inbound_rules():
    v = visible_targets(NET, NODES, FWS)
    assert v[ALICE.id] == {LH.id, YOUNG.id, ALICE.id}
    assert v[BOB.id] == {LH.id, BOB.id}
    # Lighthouses are always visible, but see only what they can reach themselves.
    assert v[LH.id] == {LH.id, ALICE.id, BOB.id}
    assert v[YOUNG.id] == {LH.id, YOUNG.id}


def test_group_without_rules_is_open_to_everyone():
    open_node = _node(5, "open", "10.0.0.5", ["nogroup-rules"])
    v = visible_targets(NET, NODES + [open_node], FWS)
    assert all(open_node.id in seen for seen in v.values())


def test_forwarded_subnet_rules_do_not_make_a_node_visible():
    """A consumer of young's advertised subnet gets a local_cidr rule on young - that
    covers forwarded traffic only, not young's own IP, so it doesn't reveal young."""
    young = _node(2, "young", "10.0.0.2", ["young"],
                  routes=[{"route": "192.168.1.0/24", "source": "manual", "consumers": [BOB.id]}])
    v = visible_targets(NET, [LH, young, ALICE, BOB], FWS)
    assert young.id not in v[BOB.id]


def test_revoked_nodes_are_neither_shown_nor_given_a_view():
    gone = _node(5, "gone", "10.0.0.5", ["adults"], status="revoked")
    v = visible_targets(NET, NODES + [gone], FWS)
    assert gone.id not in v
    assert all(gone.id not in seen for seen in v.values())


def _views(corefile: str) -> dict[str, str]:
    """client IP -> its zone block text."""
    out = {}
    for block in corefile.split(f"\n{DOMAIN}:53 {{")[1:]:
        block = block.split("\n}\n")[0]
        for line in block.splitlines():
            if "client_ip() in" in line:
                for ip in line.split("[", 1)[1].rstrip("]").split(","):
                    out[ip.strip().strip("'")] = block
    return out


def test_corefile_gives_each_client_only_its_names():
    aliases = [
        NetworkDNSAlias(network_id=1, node_id=YOUNG.id, alias="api"),
        NetworkDNSAlias(network_id=1, node_id=YOUNG.id, alias="*.metis"),
    ]
    core = build_corefile(DOMAIN, NET, NODES, aliases, FWS, "10.0.0.1", ["1.1.1.1", "9.9.9.9#5353"])
    views = _views(core)
    alice, bob = views["10.0.0.3"], views["10.0.0.4"]
    for name in ("young", "api"):
        assert f"^{name}[.]nebula[.]example[.]com[.]$" in alice
        assert f"^{name}[.]nebula" not in bob
    assert "^(.*[.])?metis[.]nebula[.]example[.]com[.]$" in alice
    assert "metis" not in bob
    # Bare domain -> first lighthouse, for everyone.
    for block in (alice, bob):
        assert "^nebula[.]example[.]com[.]$" in block
        assert "IN A 10.0.0.1" in block
    assert "forward . 1.1.1.1 9.9.9.9:5353" in core
    assert core.count("bind 10.0.0.1") == core.count(":53 {")


def test_unknown_sources_get_an_empty_zone_after_all_views():
    core = build_corefile(DOMAIN, NET, NODES, [], FWS, "10.0.0.1", [])
    last_zone = core.split(f"{DOMAIN}:53 {{")[-1].split("\n}\n")[0]
    assert "view" not in last_zone and "answer" not in last_zone
    assert "rcode NXDOMAIN" in last_zone
    # No upstreams: refuse instead of recursing.
    assert "forward" not in core and "rcode REFUSED" in core


def test_identical_visibility_shares_one_view():
    """Two adults who may reach each other see the same set of nodes, so they get one
    view - the Corefile grows with distinct visibility sets, not with node count."""
    carol = _node(5, "carol", "10.0.0.5", ["adults"])
    fws = [f for f in FWS if f.group_name != "adults"] + [_fw("adults", _rule("adults"), _rule("infra"))]
    core = build_corefile(DOMAIN, NET, NODES + [carol], [], fws, "10.0.0.1", [])
    assert "expr client_ip() in ['10.0.0.3', '10.0.0.5']" in core
    assert _views(core)["10.0.0.3"] == _views(core)["10.0.0.5"]


@pytest.mark.parametrize("domain", ["bad domain", "x\n}\n. {\n", "a{b", "ev\"il", ""])
def test_unsafe_domain_is_refused(domain):
    with pytest.raises(DNSViewError):
        build_corefile(domain, NET, NODES, [], FWS, "10.0.0.1", [])


def test_unsafe_names_and_upstreams_are_left_out():
    weird = _node(5, "we\"ird", "10.0.0.5", [])
    alias = NetworkDNSAlias(network_id=1, node_id=LH.id, alias="x}\n.{")
    core = build_corefile(DOMAIN, NET, NODES + [weird], [alias], FWS, "10.0.0.1",
                          ["1.1.1.1\n}", "not-an-ip", "8.8.8.8"])
    assert "we\"ird" not in core and "x}" not in core
    assert "forward . 8.8.8.8\n" in core


@pytest.mark.parametrize("value,expected", [
    ("1.1.1.1", "1.1.1.1"),
    (" 1.1.1.1:53 ", "1.1.1.1:53"),
    ("1.1.1.1#5353", "1.1.1.1:5353"),
    ("2606:4700::1111", "2606:4700::1111"),
    ("[2606:4700::1111]:53", "[2606:4700::1111]:53"),
    ("1.1.1.1:0", None),
    ("1.1.1.1:99999", None),
    ("dns.google", None),
    ("1.1.1.1 forward", None),
])
def test_parse_upstream(value, expected):
    assert parse_upstream(value) == expected


def _inbound(config_yaml: str) -> list[dict]:
    return yaml.safe_load(config_yaml)["firewall"]["inbound"]


def test_restrictive_lighthouse_accepts_dns_when_dns_is_on():
    dns_rules = [{"port": 53, "proto": "udp", "host": "any"}, {"port": 53, "proto": "tcp", "host": "any"}]
    on = _inbound(build_config(LH, NET, [YOUNG, ALICE, BOB], FWS, serves_dns=True))
    off = _inbound(build_config(LH, NET, [YOUNG, ALICE, BOB], FWS, serves_dns=False))
    assert all(r in on for r in dns_rules)
    assert not any(r in off for r in dns_rules)
    # Non-lighthouses don't serve DNS.
    assert not any(r in _inbound(build_config(ALICE, NET, [LH], FWS, serves_dns=True)) for r in dns_rules)


# --- API ---

OWNER = UserInfo(sub="owner-sub", email="owner@example.com", system_role="user")


@pytest_asyncio.fixture
async def api(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'test.db'}")
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with sessions() as s:
        user = User(oidc_sub=OWNER.sub, email=OWNER.email, system_role="user")
        network = Network(id=1, name="net", subnet_cidr="10.0.0.0/24")
        s.add_all([user, network])
        await s.flush()
        s.add(NetworkPermission(user_id=user.id, network_id=1, role="owner", can_manage_nodes=True))
        s.add_all([
            _node(1, "lh", "10.0.0.1", ["infra"], lighthouse=True),
            _node(2, "young", "10.0.0.2", ["young"]),
            _node(3, "alice", "10.0.0.3", ["adults"]),
            NetworkDNSConfig(network_id=1, domain=DOMAIN, enabled=True, upstream_servers=["1.1.1.1"]),
            _fw("young", _rule("adults")),
        ])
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
    app.include_router(device_api.router)
    app.include_router(dns_api.router)
    app.dependency_overrides[require_user] = lambda: OWNER
    app.dependency_overrides[get_session] = _session
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        client.app = app
        yield client
    await engine.dispose()


def _as_device(api, node_id):
    api.app.dependency_overrides[require_device_token] = lambda: node_id


@pytest.mark.asyncio
async def test_lighthouse_gets_corefile_with_etag(api):
    _as_device(api, 1)
    r = await api.get("/api/device/Corefile")
    assert r.status_code == 200, r.text
    assert "bind 10.0.0.1" in r.text and "^young[.]nebula" in r.text
    r2 = await api.get("/api/device/Corefile", headers={"If-None-Match": r.headers["ETag"]})
    assert r2.status_code == 304


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/api/device/Corefile", "/api/device/dnsmasq.conf"])
async def test_non_lighthouse_cannot_download_the_zone(api, path):
    _as_device(api, 3)
    r = await api.get(path)
    assert r.status_code == 403, r.text


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [
    {"domain": "bad domain"},
    {"domain": "x\nserver=1.2.3.4"},
    {"upstream_servers": ["1.1.1.1", "evil\ndhcp-script=/bin/sh"]},
    {"extra_dns_resolvers": ["1.1.1.1:53"]},
])
async def test_dns_settings_that_could_inject_config_are_rejected(api, body):
    r = await api.put("/api/networks/1/dns", json=body)
    assert r.status_code == 400, r.text


@pytest.mark.asyncio
async def test_valid_dns_settings_are_accepted(api):
    r = await api.put("/api/networks/1/dns", json={
        "domain": "mesh.example.com",
        "upstream_servers": ["9.9.9.9", "1.1.1.1#53", "[2606:4700::1111]:53"],
        "extra_dns_resolvers": ["203.0.113.53"],
    })
    assert r.status_code == 200, r.text
