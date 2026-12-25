"""2.0's restore check judges only what qmcp-mgmt reaches. A dump sink
(`ai-dump`, its slot's dump badge) is outside its scope: never held, never
read for a label or a UUID, and not labelled when it is made. dom0, which
qubesd's filtered list still shows, is never read either.
"""
from __future__ import annotations

import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))

from qmcp import core, fleet, restored  # noqa: E402
from policy_gate import PolicyGate  # noqa: E402
from test_library import Base  # noqa: E402


class RestoreScopeV2(Base):

    def test_a_sink_is_not_in_the_restore_checks_scope(self):
        self.assertFalse(restored.in_scope({"ai-dump", "qmcp-dump-p01"}))
        self.assertFalse(restored.in_scope({"ai-dump"}))
        # Teeth: AI space, and a stray slot badge on a qube that is no sink.
        self.assertTrue(restored.in_scope({"ai-managed", "ai-dump"}))
        self.assertTrue(restored.in_scope({"qmcp-proj-p01"}))

    def test_a_restored_sink_is_not_held(self):
        sink = self.app.domains["ai-sink"]
        sink.tags.add("qmcp-dump-p00")
        sink.features[core.ID_FEATURE] = "00000000-0000-0000-0000-00000000abcd"   # another's
        held = restored.hold(self.app)
        self.assertNotIn("ai-sink", held.held)
        self.assertNotIn(core.QUARANTINE, sink.tags.raw())
        self.assertNotIn("ai-sink", [r["name"] for r in restored.review(self.app, None)])

    def test_a_new_sink_is_not_labelled(self):
        fleet.add_dump(self.app, "p00")
        self.assertIsNone(dict.get(self.app.domains._vms["hub-dump"].features, core.ID_FEATURE))

    def test_the_gates_pass_reads_no_sink_and_not_dom0(self):
        for vm in self.app.domains._vms.values():
            if "ai-managed" in vm.__dict__["tags"]._tags:
                vm.__dict__["tags"]._tags.add("mcp-ai")
        gate = PolicyGate(self.app, mode="record").install()
        restored.hold(self.app)
        refused = [c for c in gate.refused
                   if c.method in ("admin.vm.feature.Get", "admin.vm.property.Get")]
        self.assertEqual(refused, [])
        self.assertFalse([c for c in gate.asked if c.target in ("dom0", "ai-sink")
                          and c.method != "admin.vm.List"])


if __name__ == "__main__":
    unittest.main()
