"""The 2.0 policy as a gate on the fake: every qubesd call qmcp's code makes
through `fakequbes` is asked of qrexec's REAL parser, against policy/30-qmcp.policy
with Qubes 4.3's default files behind it, from `qmcp-mgmt`, with the system
information built from the fake fleet as it is at that moment (tags, class,
disposable template, default disposable template).

Install with `PolicyGate(app).install()`. Mode "enforce" raises what qubesadmin
raises for a refused call (QubesPermissionDenied, here `PolicyRefused`) before
the fake acts; mode "record" lets the call through and appends it to
`gate.refused`, so one run lists every call the port must drop or route
differently.

What the gate cannot see is said where it matters: a call the fake does not
model is not asked (the fake raises on an unexpected `qubesd_call` anyway).
"""
from __future__ import annotations

import collections
import pathlib
import sys

from qrexec.exc import AccessDenied, RequestError
from qrexec.policy.parser import Request

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from test_policy_v2 import _load  # noqa: E402  (the same directory the matrix loads)

MGMT = "qmcp-mgmt"
_POLICY = []


def policy():
    """The loaded policy, once per process: loading parses every file."""
    if not _POLICY:
        _POLICY.append(_load())
    return _POLICY[0]


class PolicyRefused(Exception):
    """What qubesadmin raises when qrexec refuses the call (its
    QubesDaemonAccessError family, a QubesException: no OSError). Not an
    `Injected`: nothing in the code expects it."""


class PropertyRefused(PolicyRefused, AttributeError):
    """A refused property read or write: qubesadmin raises its
    QubesPropertyAccessError, an AttributeError (measured on Qubes 4.3 with
    python3-qubesadmin 4.3.35, 2026-12-22), so `getattr` and `except
    AttributeError` see it as they would on a real machine."""


Call = collections.namedtuple("Call", "method arg target outcome")


class PolicyGate:
    def __init__(self, app, source: str = MGMT, mode: str = "enforce"):
        if mode not in ("enforce", "record"):
            raise ValueError(mode)
        self.app, self.source, self.mode = app, source, mode
        self.asked: list[Call] = []
        self.refused: list[Call] = []

    def install(self, created_with=("qmcp-birth", "mcp-ai")):
        """Put the gate on the app, and give qmcp-mgmt's creates the tags
        2.0's install makes qubesd put on them."""
        self.app.policy_gate = self
        self.app.created_with = tuple(created_with)
        return self

    def sysinfo(self) -> dict:
        doms = {}
        for vm in [*self.app.domains._vms.values(), *self.app.domains._hidden.values()]:
            d, p = vm.__dict__, vm.__dict__["_props"]
            dd = p.get("default_dispvm")
            doms[d["name"]] = {
                "name": d["name"], "tags": sorted(d["tags"].raw()), "type": d["klass"],
                "template_for_dispvms": bool(p.get("template_for_dispvms")),
                "default_dispvm": getattr(dd, "name", dd), "icon": "", "internal": False,
                "power_state": d["_power"], "uuid": p["uuid"]}
        doms.setdefault("dom0", {"name": "dom0", "tags": [], "type": "AdminVM",
                                 "template_for_dispvms": False, "default_dispvm": None,
                                 "icon": "", "internal": False, "power_state": "Running",
                                 "uuid": "00000000-0000-0000-0000-000000000000"})
        doms.setdefault(self.source, {"name": self.source, "tags": ["mcp-mgmt"], "type": "AppVM",
                                      "template_for_dispvms": False, "default_dispvm": None,
                                      "icon": "", "internal": False, "power_state": "Running",
                                      "uuid": "11111111-1111-1111-1111-111111111111"})
        return {"domains": {**doms, **{f"uuid:{v['uuid']}": v for v in doms.values()}}}

    def decide(self, method: str, arg: str | None, target: str) -> str:
        """allow, deny or error, as the policy daemon would answer this call.
        A call on dom0 is a call on @adminvm; a qube the fleet no longer has is
        what qrexec makes of it (@default)."""
        target = "@adminvm" if target in ("dom0", None) else target
        try:
            req = Request(method, f"+{arg or ''}", self.source, target,
                          system_info=self.sysinfo())
        except (AccessDenied, RequestError):
            return "deny"
        for rule in policy().rules:
            if rule.is_match(req):
                return "allow" if type(rule.action).__name__ == "Allow" else "deny"
        return "deny"

    def check(self, method: str, arg: str | None, target: str) -> None:
        outcome = self.decide(method, arg, target)
        call = Call(method, arg or "", target or "dom0", outcome)
        self.asked.append(call)
        if outcome == "allow":
            return
        self.refused.append(call)
        if self.mode == "enforce":
            cls = PropertyRefused if method in ("admin.vm.property.Get", "admin.vm.property.Set") \
                else PolicyRefused
            raise cls(f"{method}+{arg or ''}: {self.source} -> {target}: denied")

    def summary(self) -> collections.Counter:
        """Refused calls by (method, argument): the targets vary, the call does not."""
        return collections.Counter((c.method, c.arg) for c in self.refused)
