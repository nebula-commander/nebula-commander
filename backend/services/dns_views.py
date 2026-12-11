"""
Per-client DNS views for lighthouse DNS, served by CoreDNS.

Every name that resolves to a node's Nebula IP (its hostname, its aliases, its
wildcard aliases) is visible to a client node only if that client can reach the
node: the node's own inbound firewall rules - exactly what build_config() writes
into its Nebula config - accept traffic from the client on some port/protocol.
Exceptions: a node always sees itself, every node sees every lighthouse, and the
bare domain resolves to the first lighthouse for everyone. Hidden names get
NXDOMAIN, the same answer as a name that doesn't exist.

Clients are told apart by source IP. That is sound because Nebula drops packets whose
inner source IP doesn't match the sender's certificate - but only for queries that
arrive over Nebula, so the lighthouse must not answer this zone on other interfaces.
Sources that aren't nodes (e.g. LAN hosts behind a subnet router) see no names in
the zone; they still get upstream forwarding.

Visibility hides names, it does not enforce anything: the Nebula firewall does.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Iterable, Optional

from ..models import Network, NetworkDNSAlias, Node
from .config_generator import _firewall_section

# One DNS name: dot-separated labels of letters, digits, '-' and '_' (node names may
# hold '_' and '.'). Checked on everything interpolated into the Corefile, so a stored
# value can never smuggle in a directive, brace or quote.
_DNS_NAME_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*$")

TTL = 60

# Rule selectors build_config() can emit. Nebula ANDs the selectors of one rule.
_SELECTORS = ("host", "group", "groups", "cidr", "ca_name", "ca_sha")


class DNSViewError(ValueError):
    """The stored DNS config can't be rendered safely (e.g. an invalid domain)."""


def valid_dns_name(name: str) -> bool:
    return bool(_DNS_NAME_RE.fullmatch((name or "").strip().lower().rstrip(".")))


def parse_upstream(server: str) -> Optional[str]:
    """An upstream resolver as CoreDNS's forward plugin wants it ("ip" or "ip:port"),
    or None if it isn't an IP with an optional port. Accepts dnsmasq's "ip#port" too."""
    s = (server or "").strip()
    if not s:
        return None
    port: Optional[str] = None
    if s.startswith("["):  # [v6]:port
        host, sep, rest = s[1:].partition("]")
        if not sep:
            return None
        if rest:
            if not rest.startswith(":"):
                return None
            port = rest[1:]
    elif "#" in s:
        host, _, port = s.partition("#")
    elif s.count(":") == 1:
        host, _, port = s.partition(":")
    else:
        host = s
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    if port is not None:
        if not port.isdigit() or not 0 < int(port) < 65536:
            return None
        return f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"
    return str(ip)


def _usable(node: Node) -> bool:
    return bool(node.ip_address) and (node.status or "") != "revoked"


def _ip(node: Node) -> str:
    return (node.ip_address or "").split("/")[0].strip()


def _rule_admits(rule: dict[str, Any], viewer: Node) -> bool:
    """Would this Nebula inbound rule accept traffic from viewer to the node's own IP?"""
    if rule.get("local_cidr"):
        # Forwarded-subnet (unsafe_routes) rules don't cover the node's own IP.
        return False
    present = [k for k in _SELECTORS if k in rule]
    if not present:
        return False
    groups = set(viewer.groups or [])
    for key in present:
        value = rule[key]
        if key == "host":
            if value != "any":
                return False  # host names aren't something build_config emits
        elif key == "group":
            if value not in groups:
                return False
        elif key == "groups":
            if not set(value or []) <= groups:
                return False
        elif key == "cidr":
            try:
                if ipaddress.ip_address(_ip(viewer)) not in ipaddress.ip_network(value, strict=False):
                    return False
            except ValueError:
                return False
        # ca_name / ca_sha: one CA per network, so every node matches.
    return True


def visible_targets(
    network: Network, nodes: list[Node], group_firewalls: list[Any]
) -> dict[int, frozenset[int]]:
    """viewer node id -> ids of the nodes whose names that viewer may resolve."""
    usable = [n for n in nodes if _usable(n)]
    inbound: dict[int, list[dict[str, Any]]] = {}
    for target in usable:
        peers = [n for n in nodes if n.id != target.id]
        inbound[target.id] = _firewall_section(network, target, group_firewalls, peers)["inbound"]
    result: dict[int, frozenset[int]] = {}
    for viewer in usable:
        seen = set()
        for target in usable:
            if (
                target.id == viewer.id
                or target.is_lighthouse
                or any(_rule_admits(r, viewer) for r in inbound[target.id])
            ):
                seen.add(target.id)
        result[viewer.id] = frozenset(seen)
    return result


def _names_by_target(
    domain: str, nodes: Iterable[Node], aliases: Iterable[NetworkDNSAlias]
) -> dict[int, tuple[list[str], list[str]]]:
    """node id -> (exact FQDNs, wildcard bases) for every name pointing at the node.
    A wildcard base "metis.<domain>" covers metis.<domain> and all its subdomains."""
    out: dict[int, tuple[list[str], list[str]]] = {}
    for n in nodes:
        host = (n.hostname or "").strip().lower()
        if host and valid_dns_name(host):
            out.setdefault(n.id, ([], []))[0].append(f"{host}.{domain}")
    for a in aliases:
        label = (a.alias or "").strip().lower()
        wildcard = label.startswith("*.")
        base = label[2:] if wildcard else label
        if not base or not valid_dns_name(base):
            continue
        exact, wild = out.setdefault(a.node_id, ([], []))
        (wild if wildcard else exact).append(f"{base}.{domain}")
    return out


def _regex(fqdn: str, wildcard: bool = False) -> str:
    # Names hold only [a-z0-9_-.]; dots become [.] so no backslashes need quoting.
    body = fqdn.replace(".", "[.]")
    return f"^(.*[.])?{body}[.]$" if wildcard else f"^{body}[.]$"


def _soa(domain: str) -> str:
    return f'"{domain}. {TTL} IN SOA ns.{domain}. hostmaster.{domain}. 1 7200 1800 86400 {TTL}"'


def _zone_block(
    domain: str,
    listen_ip: str,
    records: list[tuple[str, list[str], list[str]]],
    view: Optional[tuple[str, list[str]]],
) -> list[str]:
    """One server block for the zone. records: (ip, exact FQDNs, wildcard bases).
    Answers come only from template, whose templates run in the order written: one A/AAAA
    template per IP, then NODATA for other types of known names, then NXDOMAIN."""
    lines = [f"{domain}:53 {{", f"    bind {listen_ip}"]
    if view:
        name, client_ips = view
        ips = ", ".join(f"'{ip}'" for ip in client_ips)
        lines += [f"    view {name} {{", f"        expr client_ip() in [{ips}]", "    }"]
    lines.append("    errors")
    known: list[str] = []
    for ip, exact, wild in records:
        rtype = "AAAA" if ":" in ip else "A"
        patterns = [_regex(f) for f in exact] + [_regex(w, True) for w in wild]
        known += patterns
        lines.append(f"    template IN {rtype} {domain} {{")
        lines += [f'        match "{p}"' for p in patterns]
        lines.append(f'        answer "{{{{ .Name }}}} {TTL} IN {rtype} {ip}"')
        lines += ["        fallthrough", "    }"]
    if known:
        lines.append(f"    template ANY ANY {domain} {{")
        lines += [f'        match "{p}"' for p in known]
        lines += [f"        authority {_soa(domain)}", "        fallthrough", "    }"]
    lines += [
        f"    template ANY ANY {domain} {{",
        "        rcode NXDOMAIN",
        f"        authority {_soa(domain)}",
        "    }",
        "}",
    ]
    return lines


def build_corefile(
    domain: str,
    network: Network,
    nodes: list[Node],
    aliases: list[NetworkDNSAlias],
    group_firewalls: list[Any],
    listen_ip: str,
    upstream_servers: Optional[list[str]] = None,
) -> str:
    """Corefile for the lighthouse whose Nebula IP is listen_ip."""
    domain = (domain or "").strip().lower().rstrip(".")
    if not valid_dns_name(domain):
        raise DNSViewError(f"DNS domain {domain!r} is not a valid DNS name")
    try:
        listen_ip = str(ipaddress.ip_address((listen_ip or "").split("/")[0].strip()))
    except ValueError as e:
        raise DNSViewError(f"listen address {listen_ip!r} is not an IP address") from e

    usable = sorted((n for n in nodes if _usable(n)), key=lambda n: n.id)
    by_id = {n.id: n for n in usable}
    names = _names_by_target(domain, usable, aliases)
    lighthouses = [n for n in usable if n.is_lighthouse]
    visible = visible_targets(network, usable, group_firewalls)

    def records(target_ids: frozenset[int]) -> list[tuple[str, list[str], list[str]]]:
        out = []
        for tid in sorted(target_ids):
            exact, wild = names.get(tid, ([], []))
            if tid == (lighthouses[0].id if lighthouses else None):
                exact = [domain] + exact
            if exact or wild:
                out.append((_ip(by_id[tid]), sorted(exact), sorted(wild)))
        return out

    # Viewers that see the same set of nodes share one view.
    groups: dict[frozenset[int], list[str]] = {}
    for viewer_id, targets in visible.items():
        groups.setdefault(targets, []).append(_ip(by_id[viewer_id]))
    views = sorted((sorted(ips, key=ipaddress.ip_address), targets) for targets, ips in groups.items())

    lines = [
        "# Generated by Nebula Commander - per-client DNS views. Do not edit.",
        f"# Zone {domain}: each client sees only names of nodes it can reach.",
        "",
    ]
    for i, (ips, targets) in enumerate(views, start=1):
        lines += _zone_block(domain, listen_ip, records(targets), (f"v{i}", ips))
        lines.append("")
    # Catch-all for sources that aren't nodes; must come after every view block.
    lines += _zone_block(domain, listen_ip, [], None)
    lines.append("")

    forwards = [u for u in (parse_upstream(s) for s in upstream_servers or []) if u]
    lines += [".:53 {", f"    bind {listen_ip}", "    errors", "    reload 10s"]
    if forwards:
        lines += [f"    forward . {' '.join(forwards)}", "    cache 30"]
    else:
        # No upstreams: refuse everything outside the zone rather than recurse.
        lines += ["    template ANY ANY {", "        rcode REFUSED", "    }"]
    lines += ["}", ""]
    return "\n".join(lines)
