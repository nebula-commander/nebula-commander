"""A host in several networks: each network's nebula must not use another network's
overlay as its underlay (issue #20). The supervisor adds the other networks' tun devices
to lighthouse.local_allow_list and their overlay CIDRs to lighthouse.remote_allow_list,
merged with whatever the server sent without changing its meaning."""
import os
import threading

import pytest
import yaml

from client import config, token_store
from client.allow_lists import exclude_sibling_networks
from client.supervisor import Supervisor

# --- exclude_sibling_networks ------------------------------------------------------------


def test_adds_sibling_devices_and_cidrs():
    parsed = exclude_sibling_networks({}, ["nc-blug"], ["192.168.200.0/24", "fd00:200::/64"])
    lh = parsed["lighthouse"]
    assert lh["local_allow_list"] == {"interfaces": {r"nc\-blug": False}}
    assert lh["remote_allow_list"] == {"192.168.200.0/24": False, "fd00:200::/64": False}


def test_nothing_to_exclude_leaves_the_config_alone():
    parsed = {"lighthouse": {"am_lighthouse": False}}
    assert exclude_sibling_networks(parsed, [], []) == {"lighthouse": {"am_lighthouse": False}}


def test_merges_with_server_exclusions():
    parsed = {"lighthouse": {
        "local_allow_list": {"interfaces": {"docker.*": False}, "172.16.0.0/12": False},
        "remote_allow_list": {"172.16.0.0/12": False},
    }}
    exclude_sibling_networks(parsed, ["nc-blug"], ["192.168.200.0/24"])
    lh = parsed["lighthouse"]
    assert lh["local_allow_list"] == {
        "interfaces": {"docker.*": False, r"nc\-blug": False}, "172.16.0.0/12": False,
    }
    assert lh["remote_allow_list"] == {"172.16.0.0/12": False, "192.168.200.0/24": False}


def test_allow_only_interfaces_already_exclude_everything_else():
    # Nebula requires interface values to all match; with a true rule, unmatched
    # interfaces (the sibling's device) are already excluded.
    parsed = {"lighthouse": {"local_allow_list": {"interfaces": {"eth0": True}}}}
    exclude_sibling_networks(parsed, ["nc-blug"], [])
    assert parsed["lighthouse"]["local_allow_list"] == {"interfaces": {"eth0": True}}


def test_all_true_cidrs_get_their_implicit_default_written_out():
    # {10.0.0.0/8: true} means "IPv4 outside 10/8 is denied". Adding a false rule makes
    # the family mixed, which nebula only accepts with an explicit default.
    parsed = {"lighthouse": {"remote_allow_list": {"10.0.0.0/8": True}}}
    exclude_sibling_networks(parsed, [], ["10.200.0.0/24", "fd00::/64"])
    assert parsed["lighthouse"]["remote_allow_list"] == {
        "10.0.0.0/8": True, "0.0.0.0/0": False, "10.200.0.0/24": False, "fd00::/64": False,
    }


def test_server_rule_for_the_same_cidr_wins():
    parsed = {"lighthouse": {"remote_allow_list": {"0.0.0.0/0": False, "192.168.200.0/24": True}}}
    exclude_sibling_networks(parsed, [], ["192.168.200.0/24"])
    assert parsed["lighthouse"]["remote_allow_list"] == {"0.0.0.0/0": False, "192.168.200.0/24": True}


# --- Supervisor ---------------------------------------------------------------------------

A, B = "aaaa1111", "bbbb2222"
CFG_A = b"tun:\n  dev: nc-coltco\nlisten:\n  port: 0\nlighthouse:\n  am_lighthouse: false\n"
CFG_B = b"tun:\n  dev: nc-blug\nlisten:\n  port: 0\nlighthouse:\n  am_lighthouse: false\n"


@pytest.fixture
def sup(monkeypatch, tmp_path):
    monkeypatch.setenv("NEBULA_COMMANDER_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setattr(token_store, "_shared_dpapi_active", lambda: False)
    networks = {"nc-coltco": ["192.168.100.0/24"], "nc-blug": ["192.168.200.0/24"]}
    up: set[str] = set(networks)
    monkeypatch.setattr("client.connectivity.interface_networks",
                        lambda dev: list(networks.get(dev, [])) if dev in up else [])
    out = tmp_path / "out"
    out.mkdir()
    config.save_settings({"enrollments": [{"id": A, "server": "https://a"}, {"id": B, "server": "https://b"}]})
    s = Supervisor(str(out), 60, None, None, threading.Event(), log=lambda m: None)
    s.test_up = up
    return s


def _write(sup, eid, data):
    d = config.enrollment_dir(sup.output_dir, eid)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "config.yaml"), "wb") as f:
        f.write(data)


def test_single_network_config_is_untouched(sup):
    config.save_settings({"enrollments": [{"id": A, "server": "https://a"}]})
    _write(sup, A, CFG_A)
    assert sup._config_filter(A, "coltco")(CFG_A) == CFG_A


def test_each_network_excludes_the_other(sup):
    _write(sup, A, CFG_A)
    _write(sup, B, CFG_B)
    a = yaml.safe_load(sup._config_filter(A, "coltco")(CFG_A))["lighthouse"]
    b = yaml.safe_load(sup._config_filter(B, "blug")(CFG_B))["lighthouse"]
    assert a["local_allow_list"] == {"interfaces": {r"nc\-blug": False}}
    assert a["remote_allow_list"] == {"192.168.200.0/24": False}
    assert b["local_allow_list"] == {"interfaces": {r"nc\-coltco": False}}
    assert b["remote_allow_list"] == {"192.168.100.0/24": False}


def test_sibling_without_a_config_yet_is_not_excluded(sup):
    _write(sup, A, CFG_A)
    assert sup._config_filter(A, "coltco")(CFG_A) == CFG_A


def test_fingerprint_changes_when_a_sibling_appears_and_comes_up(sup):
    _write(sup, A, CFG_A)
    assert sup._siblings(A) == ()
    sup.test_up.discard("nc-blug")
    _write(sup, B, CFG_B)
    down = sup._siblings(A)
    assert down == (("nc-blug", ()),)
    sup.test_up.add("nc-blug")
    assert sup._siblings(A) == (("nc-blug", ("192.168.200.0/24",)),)


def test_cidrs_are_kept_while_the_sibling_is_down(sup):
    _write(sup, A, CFG_A)
    _write(sup, B, CFG_B)
    before = sup._siblings(A)
    sup.test_up.discard("nc-blug")
    sup._overlays[B] = (sup._overlays[B][0], sup._overlays[B][1], 0.0)  # expire the cache
    assert sup._siblings(A) == before


def test_removed_sibling_drops_out(sup):
    _write(sup, A, CFG_A)
    _write(sup, B, CFG_B)
    assert sup._siblings(A)
    config.save_settings({"enrollments": [{"id": A, "server": "https://a"}]})
    assert sup._siblings(A) == ()
