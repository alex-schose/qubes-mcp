"""qmcp-mgmt reads only its scope and the qubes tagged qmcp-use, but qubesd's
filtered list always holds dom0 (the line that lets it list at all names
@adminvm). So no whole-fleet pass may read dom0's tags: `core.tags_of` answers
dom0 with no tags and no call, and qubesd is never asked.
"""
from __future__ import annotations

import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))

from qmcp import budget, core, fleet, gateways, restored  # noqa: E402
from policy_gate import PolicyGate  # noqa: E402
from test_library import Base  # noqa: E402


class Dom0IsNeverRead(Base):

    def setUp(self):
        super().setUp()
        self.app.vm("dom0", klass="AdminVM") if "dom0" not in self.app.domains._vms else None
        for vm in self.app.domains._vms.values():
            if "ai-managed" in vm.__dict__["tags"]._tags:
                vm.__dict__["tags"]._tags.add("mcp-ai")

    def dom0_reads(self, gate):
        return [c for c in gate.asked if c.target == "dom0" and c.method != "admin.vm.List"]

    def test_tags_of_dom0_is_no_call(self):
        gate = PolicyGate(self.app, mode="record").install()
        self.assertEqual(core.tags_of(self.app.domains["dom0"]), set())
        self.assertEqual(self.dom0_reads(gate), [])

    def test_the_disk_sum_the_restore_check_and_the_gateways_never_read_dom0(self):
        gate = PolicyGate(self.app, mode="record").install()
        budget.persistent_sum(self.app)
        restored.hold(self.app)
        gateways.load(self.app)
        self.assertEqual(self.dom0_reads(gate), [])

    def test_a_create_passes_the_budget_under_the_enforcing_gate(self):
        self.egress("ai-net-router")
        PolicyGate(self.app, mode="enforce").install()
        # netvm null: the hub's own network is not qmcp-mgmt's to read (a
        # birth network by default is the operator's decision, open).
        r = self.call("qmcp.SpawnAIManagedQube", {"name": "ai-hub-new", "netvm": None,
                                                  "template": "ai-debian-13"})
        self.assertTrue(r["ok"], r)


class ChainsStopWhereTheListStops(Base):
    """A template chain is walked only as far as qmcp-mgmt sees: a template
    outside its scope is never read, and is no template the hub manages."""

    def setUp(self):
        super().setUp()
        self.app.vm("ai-hub-mq", template=self.app.domains["debian-13"], netvm=None,
                    tags={"ai-managed", "qmcp-proj-p00"})
        # A disposable the hub sees, of a disposable template it sees through
        # qmcp-use: that template's own template (outside scope) is no read of
        # qmcp-mgmt's. (One it cannot see at all is test_audit1_v2's.)
        self.app.vm("plain-dvm", template=self.app.domains["debian-13"],
                    template_for_dispvms=True, tags={"qmcp-use"})
        self.app.vm("disp4321", klass="DispVM", template=self.app.domains["plain-dvm"],
                    tags={"ai-managed"})
        for vm in self.app.domains._vms.values():
            if "ai-managed" in vm.__dict__["tags"]._tags:
                vm.__dict__["tags"]._tags.add("mcp-ai")
        PolicyGate(self.app, mode="enforce").install()

    def by_name(self):
        return {v.name: v for v in self.app.domains}

    def test_a_model_qube_on_a_template_outside_scope_is_judged(self):
        why = fleet.model_qube_refusal(self.by_name(), "ai-hub-mq", hub="mcp-control")
        self.assertIsNone(why, why)

    def test_dependants_of_a_template_skip_what_cannot_be_seen(self):
        # ai-hub-mq is built on debian-13, whose own template is no read of ours.
        self.assertEqual(fleet.outside_dependants(self.app, "ai-debian-13"), ["ai-dvm-g"])

    def test_a_plan_counts_what_is_built_on_a_template_without_unseen_reads(self):
        from qmcp import proposals
        self.assertIsNotNone(proposals._built_on(self.app, "ai-debian-13"))


if __name__ == "__main__":
    unittest.main()
