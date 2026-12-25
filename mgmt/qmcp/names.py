"""qmcp.names — every name that carries this qmcp instance's name.

A host may run several qmcp instances side by side, each with its
own qmcp-mgmt, template, hub, policy file, tags, features and qube name
prefix. The default instance keeps 1.x's names; instance N puts them all
under `N-`:

| | default | instance N |
|---|---|---|
| qmcp-mgmt, its template | `qmcp-mgmt`, `qmcp-mgmt-tpl` | `qmcp-mgmt-N`, `qmcp-mgmt-tpl-N` |
| the hub (its usual name) | `mcp-control` | `mcp-control-N` |
| the policy file | `30-qmcp.policy` | `30-qmcp-N.policy` |
| AI space, drop boxes | `ai-managed`, `ai-dump` | `N-managed`, `N-dump` |
| badges and features | `qmcp-<word>` | `N-<word>` |
| AI qube names | `ai-...` | `N-...` |

Shared by every instance, never renamed: the `qmcp.*` service names, the
markers `mcp-mgmt`, `mcp-held` and `mcp-ai`, Whonix's tags, and 1.x's
fixed-name leftovers, which 2.0 only takes off.

Which instance this is comes from the qube's own name, as dom0 gave it
(qubesdb): `qmcp-mgmt` and `qmcp-mgmt-tpl` are the default instance,
`qmcp-mgmt-N` and `qmcp-mgmt-tpl-N` instance N, and a qmcp-mgmt name with a
malformed N refuses to load. Anywhere else (a development qube, or the
tests) it is the default instance: no other qube holds
qmcp-mgmt's grants, so the names give it nothing. `QMCP_INSTANCE` overrides
the qube's name, for the tests (`""` is the default instance). A wrong
answer fails closed: the policy names each instance's tags exactly, so
qmcp-mgmt-N writing the default's tags is refused, and it reads none of them.
"""
from __future__ import annotations

import os
import re
import subprocess

#: An instance name: lowercase letters and digits, a letter first, at most 8.
#: The same rule as policy/instance.py (tests/test_instances.py holds them in step).
NAME_RE = re.compile(r"\A[a-z][a-z0-9]{0,7}\Z")
#: "tpl" because qmcp-mgmt-tpl is the default instance's template; "hub"
#: because the p00 sink of instance hub (`hub-dump-hub`) would lie inside its
#: own prefix; "whonix" and "sdwdate" because Whonix puts tags of its own in
#: those namespaces (`whonix-updatevm`, `sdwdate-gui-client`).
RESERVED = frozenset({"ai", "qmcp", "mcp", "created", "disp", "audiovm", "guivm",
                      "relayvm", "anon", "dm", "tpl", "hub", "whonix", "sdwdate"})
QUBESDB_READ = "/usr/bin/qubesdb-read"
ENV = "QMCP_INSTANCE"


class InstanceError(RuntimeError):
    """This qube's name says qmcp-mgmt, but no instance a qmcp-mgmt can be."""


def check(name: str) -> str:
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise InstanceError(f"instance name {name!r}: lowercase letters and digits, "
                            f"a letter first, at most 8")
    if name in RESERVED:
        raise InstanceError(f"instance name {name!r} is reserved")
    return name


def of_qube(qube: str) -> str | None:
    """The instance a qube's own name says: None for the default instance
    (and for any qube that is no qmcp-mgmt or its template), N for
    `qmcp-mgmt-N` or `qmcp-mgmt-tpl-N`. Raises `InstanceError` for a
    qmcp-mgmt name whose N is no instance name."""
    if qube in ("qmcp-mgmt", "qmcp-mgmt-tpl"):
        return None
    for head in ("qmcp-mgmt-tpl-", "qmcp-mgmt-"):
        if qube.startswith(head):
            return check(qube[len(head):])
    return None


def _own_qube() -> str:
    """This qube's name from qubesdb; "" where there is no qubesdb at all (no
    qube: a test host). A qubesdb that is there and does not answer is no
    answer: qmcp-mgmt-N must never quietly take the default's names."""
    try:
        r = subprocess.run([QUBESDB_READ, "/name"], capture_output=True, timeout=10,
                           stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        return ""
    except (OSError, subprocess.TimeoutExpired) as e:
        raise InstanceError(f"this qube's name could not be read from qubesdb "
                            f"({type(e).__name__}), so which qmcp instance it is is unknown") \
            from None
    name = r.stdout.decode("ascii", "replace").strip()
    if r.returncode != 0 or not name:
        raise InstanceError("this qube's name could not be read from qubesdb, so which qmcp "
                            "instance it is is unknown")
    return name


def resolve(env=None, own_qube=_own_qube) -> str | None:
    env = os.environ if env is None else env
    if ENV in env:
        word = env[ENV]
        return None if word == "" else check(word)
    return of_qube(own_qube())


INSTANCE: str | None = resolve()

#: The namespace of every badge and feature: `qmcp-` or `N-`.
NS = "qmcp-" if INSTANCE is None else f"{INSTANCE}-"
UMBRELLA = "ai-managed" if INSTANCE is None else f"{INSTANCE}-managed"
DROP_BOX = "ai-dump" if INSTANCE is None else f"{INSTANCE}-dump"
#: The reserved qube name prefix when `/etc/qmcp/name-prefix` sets none.
DEFAULT_NAME_PREFIX = "ai-" if INSTANCE is None else f"{INSTANCE}-"
MGMT = "qmcp-mgmt" if INSTANCE is None else f"qmcp-mgmt-{INSTANCE}"
MGMT_TPL = "qmcp-mgmt-tpl" if INSTANCE is None else f"qmcp-mgmt-tpl-{INSTANCE}"
HUB = "mcp-control" if INSTANCE is None else f"mcp-control-{INSTANCE}"
#: The policy file's name without `.policy`, as `policy.Get` takes it.
POLICY_FILE = "30-qmcp" if INSTANCE is None else f"30-qmcp-{INSTANCE}"


def in_namespace(tag: str) -> bool:
    """One of this instance's badges: for the default instance any `qmcp-...`
    tag (1.x's vocabulary, which no one else uses); for instance N a tag in
    the badge grammar under `N-`, never just any `N-...` tag, since an
    operator's `lab-vpn` is no badge. Not `N-managed` or `N-dump`, which share
    the namespace but are, as `ai-managed` and `ai-dump` are for the default,
    the umbrella and the drop box."""
    if tag in (UMBRELLA, DROP_BOX):
        return False
    if INSTANCE is None:
        return tag.startswith(NS)
    m = _ANY_BADGE.match(tag)
    return bool(m) and m.group(1) == INSTANCE


def badge(word: str) -> str:
    """This instance's badge or feature `word`: `qmcp-word` or `N-word`."""
    return NS + word


#: The words a badge of ANY instance ends in, after `<instance>-`: what
#: `foreign` recognises another instance's badges by. Matched whole.
_BADGE_WORD = (r"(?:managed|dump|birth|adopt|use|lead|blocked|guarded|quarantine|proxy"
               r"|(?:lead|proj|dump|model)-p[0-9]{2}"
               r"|(?:owner|tombstone|egress-locked)_[A-Za-z0-9_-]*)")
_ANY_BADGE = re.compile(r"\A([a-z][a-z0-9]{0,7})-" + _BADGE_WORD + r"\Z")
#: The instance words that are no instance (`foreign` ignores them), but the
#: default's own two, `qmcp` and `ai`.
_NO_INSTANCE = RESERVED - {"qmcp", "ai"}


def own_badge(tag: str) -> bool:
    """A tag in this instance's namespace that reads as a badge."""
    m = _ANY_BADGE.match(tag)
    if not m:
        return False
    if INSTANCE is None:
        return m.group(1) == "qmcp" or tag in ("ai-managed", "ai-dump")
    return m.group(1) == INSTANCE


def foreign(tag: str) -> bool:
    """Another instance's badge, recognised by the badge words: `X-managed`,
    `X-lead-p03`, `qmcp-blocked` seen from instance N, `ai-managed` too.
    Every file's hold and block denies act on a qube wearing one, and a file
    sorting first routes on it, so no instance adopts or copies such a qube's
    badges. An operator tag that happens to end in a badge word reads as one:
    refused, the restrictive answer."""
    m = _ANY_BADGE.match(tag)
    return bool(m) and m.group(1) not in _NO_INSTANCE and not own_badge(tag)


def foreign_scope(tags) -> bool:
    """The qube is in another instance's sight beyond a shared reference:
    it wears another instance's badge other than a use tag, or the shared
    hold marker. Such a qube is never built on, routed through or adopted:
    the other instance's AI may operate it, or its hold keeps it apart."""
    return HELD_MARKER in tags or any(foreign(t) and not t.endswith("-use") for t in tags)


def foreign_hold(tags) -> bool:
    """Another instance holds or blocks the qube: the shared `mcp-held`
    marker is then that instance's too, and stays."""
    return any(foreign(t) and t.endswith(("-blocked", "-quarantine")) for t in tags)


HELD_MARKER = "mcp-held"
_ANY_FEATURE = re.compile(r"\A([a-z][a-z0-9]{0,7})-(?:id|leaving)\Z")


def foreign_feature(key: str) -> bool:
    """Another instance's own feature (`X-id`, `X-leaving`): a copy never carries it."""
    m = _ANY_FEATURE.match(key)
    return bool(m) and m.group(1) not in _NO_INSTANCE and m.group(1) != NS[:-1]


_LEFTOVER_FEATURE = re.compile(r"\A([a-z][a-z0-9]{0,7})-(?:owner|owner-kept|services)\Z")


def leftover_feature(key: str) -> bool:
    """A feature 1.x or an earlier build set and no release reads (`X-owner`,
    `X-owner-kept`, `X-services`), of any instance this one's included: a
    copy never carries it, so the operator's `qvm-features --unset` holds."""
    m = _LEFTOVER_FEATURE.match(key)
    return bool(m) and m.group(1) not in _NO_INSTANCE


def sink_name(label: str | None) -> str:
    """A project's default dump sink (`label` None: p00's): `<label>-dump`,
    `hub-dump`; instance N's carry its name, `<label>-dump-N`, `hub-dump-N`,
    outside N's prefix as its hub is, so two instances' sinks never collide."""
    base = f"{label}-dump" if label else "hub-dump"
    return base if INSTANCE is None else f"{base}-{INSTANCE}"
