"""
Keep one network's Nebula from using another network's overlay as its underlay.

A host enrolled in several networks runs one nebula per network, each on its own tun
device. By default every nebula reports all of the host's addresses to its lighthouses,
including the other networks' overlay addresses. Two hosts that share two networks then
learn each other's other-overlay address as an underlay candidate. That address answers,
so nebula can pick it, and every packet of one network is then carried inside the other.
Packets near the outer network's MTU no longer fit the inner tunnel's MTU, get
fragmented, and are lost: SSH between two machines on the same LAN hangs at key
exchange while small pings work.

exclude_sibling_networks() rewrites one network's config so that its nebula:
- does not report the other networks' tun devices (lighthouse.local_allow_list), and
- does not try peer addresses inside the other networks' overlays
  (lighthouse.remote_allow_list), which also covers peers that run an older client.

Nebula's own rules shape the merge with what the server already sent:
- local_allow_list.interfaces values must all be the same bool. If any is true, every
  interface that matches no rule is already excluded, so nothing is added (an admin's
  explicit true for a sibling device wins).
- In remote_allow_list (and local_allow_list CIDRs), an address family whose rules mix
  true and false needs an explicit 0.0.0.0/0 or ::/0 default. When the server's rules
  for a family are all true, the default nebula infers is false; it is written out
  before a false rule is added, so the meaning of the server's rules doesn't change.
- A rule the server already has for the same key is kept as is.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Iterable

__all__ = ["exclude_sibling_networks"]

_DEFAULT_ROUTE = {4: "0.0.0.0/0", 6: "::/0"}


def _as_bool(value: Any) -> bool | None:
    """Nebula's config.AsBool: real bools and the usual YAML-ish strings."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        v = value.strip().lower()
        if v in ("true", "yes", "y", "on", "1"):
            return True
        if v in ("false", "no", "n", "off", "0"):
            return False
    return None


def _family(cidr: str) -> int | None:
    try:
        return ipaddress.ip_network(cidr, strict=False).version
    except ValueError:
        return None


def _add_false_cidrs(rules: dict, cidrs: Iterable[str]) -> None:
    """Add cidr: false to a CIDR allow list in place, keeping its meaning otherwise."""
    for cidr in cidrs:
        fam = _family(cidr)
        if fam is None or cidr in rules:
            continue
        default = _DEFAULT_ROUTE[fam]
        if default not in rules:
            same_family = [_as_bool(v) for k, v in rules.items() if k != "interfaces" and _family(str(k)) == fam]
            if same_family and all(same_family):
                rules[default] = False
        rules[cidr] = False


def exclude_sibling_networks(parsed: dict, devices: Iterable[str], cidrs: Iterable[str]) -> dict:
    """Rewrite a parsed Nebula config (in place, also returned) so it never uses the
    sibling networks' tun `devices` or overlay `cidrs` as underlay addresses."""
    devices = [d for d in devices if d]
    cidrs = [c for c in cidrs if c]
    if not devices and not cidrs:
        return parsed
    lighthouse = parsed.get("lighthouse")
    if not isinstance(lighthouse, dict):
        lighthouse = parsed["lighthouse"] = {}

    if devices:
        local = lighthouse.get("local_allow_list")
        if not isinstance(local, dict):
            local = {}
        interfaces = local.get("interfaces")
        if not isinstance(interfaces, dict):
            interfaces = {}
        if not any(_as_bool(v) for v in interfaces.values()):
            for dev in devices:
                # Keys are Go regexps, anchored by nebula. Device names are plain
                # [A-Za-z0-9-]; escape anyway so a "." can't widen the match.
                key = re.escape(dev)
                if key not in interfaces and dev not in interfaces:
                    interfaces[key] = False
        if interfaces:
            local["interfaces"] = interfaces
            lighthouse["local_allow_list"] = local

    if cidrs:
        remote = lighthouse.get("remote_allow_list")
        if not isinstance(remote, dict):
            remote = {}
        _add_false_cidrs(remote, cidrs)
        if remote:
            lighthouse["remote_allow_list"] = remote

    return parsed
