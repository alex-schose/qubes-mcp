"""qmcp.gateways — the enrolled gateways: the only networks AI space may use.

The operator enrolls a gateway AI qubes may sit on by giving it the use tag
in dom0 (`qvm-tags GW add qmcp-use`), normally a plain router of its own, one
per kind (clearnet, Tor, proxy, VPN), each in front of the qube that kind uses
for the operator's own work. An enrolled gateway is a qube qmcp-mgmt can see
that wears `qmcp-use` (`core.USE_TAG`) and provides network, and is no project
proxy. Nothing is recorded: the tag is the enrolment, and a gateway the
operator recreates is not enrolled until it is tagged again.

AI space uses a network only if it is enrolled: as a project's worker network,
as a lead's network, and as the birth network of the hub's own creates. The
policy lets qmcp-mgmt read only its own scope and the qubes the operator
tagged `qmcp-use`, so asking about any other name is answered as about a name
no qube carries.

A qube's own firewall rules are carried out by the qube directly above it, so
an enrolled gateway must carry them out: `qmcp check` and the operator's
commands require Qubes' own marker for that, the `qubes-firewall` feature
(the qube's own value, else its template's). The marker is not proof. A qube
that hands its clients' traffic to a local program skips their rules:
measured on Qubes 4.3.1, `sys-whonix` (Whonix 18) carries the marker and
applies none of its clients' rules, because Whonix sends their TCP and DNS to
Tor inside the gateway. So a Whonix gateway (`anon-gateway`) is refused, and a
gateway whose own upstream is one is marked: its own rules have no effect
there.

Every read fails closed. `load` and `is_enrolled_strict` raise
`GatewaysUnreadable` when a read they rest on fails, and the lenient forms,
`enrolled_names` and `is_enrolled`, answer "none" and "not enrolled" then, so
every create that needs a network is refused.
"""
from __future__ import annotations

from qmcp import core

#: Whonix's own tag on its gateway: a qube behind one has its firewall rules ignored.
WHONIX_GATEWAY_TAG = "anon-gateway"
#: The feature a template advertises when it runs Qubes' firewall for its clients.
FIREWALL_FEATURE = "qubes-firewall"

class GatewaysUnreadable(Exception):
    """Whether a qube is an enrolled gateway could not be read."""


def _enrolled_vm(vm, tags=None) -> bool:
    """Whether `vm` is an enrolled gateway: it wears the use tag, provides
    network and is no project proxy. Raises `core.Unreadable` (`core.Gone`
    included) when a read fails."""
    tags = core.tags_of(vm) if tags is None else tags
    if core.USE_TAG not in tags:
        return False
    return core.is_gateway(vm, tags)


def is_enrolled_strict(app, name) -> bool:
    """Whether the qube called `name` is an enrolled gateway. False for a name
    that is no qube's (or not one qmcp-mgmt sees); raises `GatewaysUnreadable`
    when the qube is there and a read of it fails, or the list does not read."""
    if not core.valid_qube_name(name):
        return False
    try:
        if name not in app.domains:
            return False
        vm = app.domains[name]
    except Exception:
        raise GatewaysUnreadable(f"cannot look {name} up") from None
    try:
        return _enrolled_vm(vm)
    except core.Gone:
        return False
    except core.Unreadable as e:
        raise GatewaysUnreadable(str(e)) from None


def is_enrolled(app, name) -> bool:
    """`is_enrolled_strict`, with a read that fails answered "not enrolled":
    for a caller that refuses on that answer (fail closed)."""
    try:
        return is_enrolled_strict(app, name)
    except GatewaysUnreadable:
        return False


def usable(app, name) -> bool:
    """Whether `name` is an enrolled gateway that still qualifies
    (`fleet.gateway_refusal`: the firewall marker, no Whonix gateway, no
    template the hub manages, guarded inside AI space). For a create's
    network: an enrolled gateway that stopped qualifying is refused until it
    is fixed or its `qmcp-use` taken off. A read that fails answers False
    (fail closed)."""
    return name in usable_names(app, (name,))


def usable_names(app, names=None) -> frozenset:
    """The enrolled gateways that still qualify, among `names` (every
    enrolled one when None); none at all when the list does not read, and a
    gateway whose own reads fail is left out (fail closed)."""
    try:
        vms = list(app.domains)
        by_name = {core.name_of(vm): vm for vm in vms}
    except Exception:
        return frozenset()
    from qmcp import fleet          # fleet imports this module
    out = set()
    for name in (sorted(enrolled_names(app)) if names is None else names):
        if not core.valid_qube_name(name) or name not in by_name:
            continue
        try:
            if not _enrolled_vm(by_name[name]):
                continue
        except core.Unreadable:
            continue
        try:
            if fleet.gateway_refusal(by_name, name) is None:
                out.add(name)
        except Exception:
            continue
    return frozenset(out)


def load(app) -> frozenset:
    """The names of every enrolled gateway. Raises `GatewaysUnreadable` when
    the list, or a read of any qube that wears the use tag or whose tags do not
    read, fails: a qube whose tags cannot be read may be one."""
    try:
        vms = list(app.domains)
    except Exception as e:
        raise GatewaysUnreadable(f"cannot list the qubes ({type(e).__name__})") from None
    out = set()
    for vm in vms:
        try:
            if _enrolled_vm(vm):
                out.add(core.name_of(vm))
        except core.Gone:
            continue                    # removed since the list was read
        except core.Unreadable as e:
            raise GatewaysUnreadable(str(e)) from None
    return frozenset(out)


def enrolled_names(app) -> frozenset:
    """The enrolled gateways' names; none at all when a read fails, so every
    check that needs one refuses (fail closed)."""
    try:
        return load(app)
    except GatewaysUnreadable:
        return frozenset()
