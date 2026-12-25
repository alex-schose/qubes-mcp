"""`qmcp manage` and `qmcp project move --proxy` refuse an enrolled gateway:
a qube wearing the operator's use tag (`qmcp-use`) that provides network,
before they change anything, and the window refuses the same before OK. Every
test runs under the enforcing policy gate.
"""
from __future__ import annotations

import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))

from qmcp import core, fleet, gateways, guimodel as gm  # noqa: E402
from policy_gate import PolicyGate  # noqa: E402
from test_audit1_v2 import mark_scope  # noqa: E402
from test_proxies import PX, ProxyBase  # noqa: E402

WRITES = ("admin.vm.tag.Set", "admin.vm.tag.Remove", "admin.vm.feature.Set",
          "admin.vm.feature.Remove", "admin.vm.property.Set")


class EnrolledGatewayRefusals(ProxyBase):

    def setUp(self):
        super().setUp()
        a = self.app
        a.domains["debian-13"].features["qubes-firewall"] = "1"
        # The operator's router, enrolled by his tag, and given to qmcp-mgmt
        # to adopt: in scope, so a refusal must come from the command.
        a.vm("sys-ai-vpn", provides_network=True, netvm=a.domains["sys-firewall"],
             template=a.domains["debian-13"], tags={core.USE_TAG, core.ADOPT_TAG})
        mark_scope(a)

    def gate(self):
        return PolicyGate(self.app, mode="enforce").install()

    def writes(self, gate, name):
        return [c for c in gate.asked if c.target == name and c.method in WRITES]

    def test_the_fixture_is_an_enrolled_gateway(self):
        self.gate()
        self.assertIn("sys-ai-vpn", gateways.load(self.app))

    def test_manage_refuses_an_enrolled_gateway_before_any_change(self):
        gate = self.gate()
        before = set(self.app.domains._any("sys-ai-vpn").tags.raw())
        with self.assertRaisesRegex(fleet.RoleError, "provides network"):
            fleet.manage(self.app, "sys-ai-vpn")
        self.assertEqual(self.app.domains._any("sys-ai-vpn").tags.raw(), before)
        self.assertEqual(self.writes(gate, "sys-ai-vpn"), [])

    def test_manage_refuses_one_wearing_the_use_tag_in_a_proxys_form(self):
        # The badges dom0 puts on a proxy exempt it from being a gateway; a
        # guarded one is refused all the same, as a member of a slot that is
        # not a managed qube of it.
        a = self.app
        a.domains[PX].tags.add(core.USE_TAG)
        a.domains[PX].tags.add(core.GUARDED)
        gate = self.gate()
        with self.assertRaisesRegex(fleet.RoleError, "member badge of p01"):
            fleet.manage(a, PX)
        self.assertIn(core.GUARDED, a.domains._any(PX).tags.raw())
        self.assertEqual(self.writes(gate, PX), [])

    def test_move_proxy_refuses_a_qube_wearing_the_use_tag(self):
        a = self.app
        a.domains["ai-osint-w2"].tags.add(core.USE_TAG)
        gate = self.gate()
        with self.assertRaisesRegex(fleet.ProjectError, core.USE_TAG):
            fleet.move(a, "ai-osint-w2", "osint", proxy=True)
        vm = a.domains._any("ai-osint-w2")
        self.assertNotIn(core.PROXY, vm.tags.raw())
        self.assertFalse(vm._props.get("provides_network"))
        self.assertEqual(self.writes(gate, "ai-osint-w2"), [])

    def test_move_refuses_an_enrolled_gateway_in_ai_space(self):
        a = self.app
        vpn = a.domains["sys-ai-vpn"]
        for t in ("ai-managed", "mcp-ai"):
            vpn.tags.add(t)
        gate = self.gate()
        for proxy in (True, False):
            with self.subTest(proxy=proxy):
                with self.assertRaises(fleet.ProjectError):
                    fleet.move(a, "sys-ai-vpn", "osint", proxy=proxy)
        self.assertEqual(self.writes(gate, "sys-ai-vpn"), [])

    def test_move_refuses_a_proxy_wearing_the_use_tag(self):
        a = self.app
        a.domains[PX].tags.add(core.USE_TAG)
        gate = self.gate()
        with self.assertRaisesRegex(fleet.ProjectError, core.USE_TAG):
            fleet.move(a, PX, "osint", proxy=True)
        self.assertEqual(self.writes(gate, PX), [])

    def test_a_proxy_without_the_tag_is_still_moved_within_its_slot(self):
        # Teeth: the refusal is the tag's, not the proxy's.
        self.gate()
        fleet.move(self.app, "ai-osint-w2", "osint", proxy=True)
        self.assertIn(core.PROXY, self.app.domains._any("ai-osint-w2").tags.raw())


class WindowAgrees(unittest.TestCase):
    """The window's buttons, as `list` rows show the qube."""

    def row(self, **kw):
        row = {"name": "sys-ai-vpn", "state": None, "netvm": None, "gateway": True,
               "proxy": False, "badges": [core.USE_TAG]}
        row.update(kw)
        return row

    def test_manage_is_not_offered_for_a_gateway_row(self):
        node = gm.Node("qube:sys-ai-vpn", "qube", [],
                       data={**self.row(state="guarded"), "role": "gateway"})
        self.assertNotIn("manage", gm.actions(node, {}))

if __name__ == "__main__":
    unittest.main()
