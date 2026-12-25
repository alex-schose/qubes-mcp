"""qmcp-mgmt reads outside its scope only the qubes the operator
tags `qmcp-use`. A gateway outside AI space is enrolled while it wears the
tag, and its template chain is judged only as far as qmcp-mgmt can see: a
template outside scope and untagged is the operator's, which the hub cannot
manage, and is not read.
"""
from __future__ import annotations

import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))

from qmcp import fleet, gateways  # noqa: E402
from policy_gate import PolicyGate  # noqa: E402
from test_projects import ProjectBase  # noqa: E402


class UseGateways(ProjectBase):

    def setUp(self):
        super().setUp()
        a = self.app
        fw = a.domains["sys-firewall"]
        a.domains["debian-13"].features["qubes-firewall"] = "1"
        a.vm("sys-ai-net", provides_network=True, netvm=fw, template=a.domains["debian-13"],
             tags={"qmcp-use"})
        a.vm("sys-plain", provides_network=True, netvm=fw, template=a.domains["debian-13"])

    def refusal(self, name):
        return fleet.gateway_refusal({v.name: v for v in self.app.domains}, name)

    def test_an_untagged_gateway_is_refused_with_the_tag_to_add(self):
        self.assertIn("qvm-tags sys-plain add qmcp-use", self.refusal("sys-plain") or "")
        self.assertNotIn("sys-plain", gateways.load(self.app))

    def test_a_tagged_gateway_on_an_unseen_template_is_enrolled_with_no_refused_read(self):
        gate = PolicyGate(self.app, mode="enforce").install()
        self.assertIn("sys-ai-net", gateways.load(self.app))
        self.assertIsNone(self.refusal("sys-ai-net"))
        self.assertEqual([c for c in gate.refused if c.target in ("sys-ai-net", "debian-13")], [])

    def test_a_gateway_that_loses_its_tag_stops_being_enrolled(self):
        self.assertIn("sys-ai-net", gateways.load(self.app))
        self.app.domains["sys-ai-net"].tags.discard("qmcp-use")
        self.assertNotIn("sys-ai-net", gateways.load(self.app))
        self.assertNotIn("sys-ai-net", {r["name"] for r in fleet.gateway_rows(self.app)})

    def test_a_template_the_hub_manages_still_refuses(self):
        # In scope, so visible: the chain still reaches it.
        a = self.app
        a.domains["ai-debian-13"].features["qubes-firewall"] = "1"
        a.vm("sys-on-hub-tpl", provides_network=True, netvm=a.domains["sys-firewall"],
             template=a.domains["ai-debian-13"], tags={"qmcp-use"})
        self.assertIn("one the hub manages", self.refusal("sys-on-hub-tpl") or "")
        rows = {r["name"]: r for r in fleet.gateway_rows(a)}
        self.assertIn("one the hub manages", rows["sys-on-hub-tpl"]["problem"] or "")


if __name__ == "__main__":
    unittest.main()
