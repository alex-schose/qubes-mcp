"""Disposables that inherit `qmcp-birth`.

qubesd puts qmcp-mgmt's `tag-created-vm-with` tags on every disposable of a
disposable template qmcp-mgmt made, whoever makes the disposable, and a
disposable gets its template's tags. So `qmcp-birth` on a disposable is no
birth of qmcp-mgmt's. One that wears nothing else that puts it in scope (its
template left AI space) is let go by the gate's pass, before the restore check
could hold it; one in AI space is a disposable of an AI template like any
other, and no unfinished create. A disposable of qmcp-mgmt's own whose birth
failed and could not be rolled back keeps its block, and `qmcp check` names it
for removal in dom0. Every test runs under the enforcing policy gate.
"""
from __future__ import annotations

import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))

from qmcp import core, fleet, projects, restored  # noqa: E402
from test_audit1_v2 import enforce  # noqa: E402
from test_library import Base  # noqa: E402

DISP = "disp4242"


class InheritedBirth(Base):

    def setUp(self):
        super().setUp()
        self.egress("ai-net-router")
        self.app.created_with = ("qmcp-birth", "mcp-ai")

    def item(self, check):
        return [f for f in fleet.check(self.app) if f.check == check]

    def tags(self, name):
        vm = self.app.domains._any(name)
        return None if vm is None else vm.tags.raw()

    def operators_disposable(self, tpl_tags, labelled=False):
        """A disposable the operator made in dom0 from a template qmcp-mgmt
        made: its template's tags, and `qmcp-birth` from qubesd."""
        a = self.app
        tpl = a.vm("old-dvm", template=a.domains["ai-debian-13"], netvm=None,
                   template_for_dispvms=True, tags=set(tpl_tags))
        return a.vm(DISP, klass="DispVM", template=tpl, netvm=None, auto_cleanup=True,
                    labelled=labelled, tags=set(tpl_tags) | {core.BIRTH_TAG})

    def test_a_disposable_of_a_template_that_left_ai_space_is_let_go(self):
        # What a revoke leaves on the template: qmcp-guarded and mcp-ai.
        self.operators_disposable({core.GUARDED, core.AI_MARKER})
        gate = enforce(self.app)
        warn = self.item(f"inherited {core.BIRTH_TAG}")
        self.assertEqual([f.status for f in warn], ["warn"])
        self.assertIn(DISP, warn[0].detail)
        self.assertEqual(self.item("unfinished creates")[0].status, "pass")
        self.assertNotIn(DISP, [r["name"] for r in restored.review(self.app, None)])
        self.assertNotIn("fail", [f.status for f in self.item("restored qubes")])
        held = restored.hold(self.app)
        self.assertEqual(held.let_go, [DISP])
        self.assertNotIn(DISP, held.held)
        t = self.tags(DISP)
        self.assertNotIn(core.BIRTH_TAG, t)
        self.assertNotIn(core.QUARANTINE, t)
        self.assertNotIn(core.HELD_MARKER, t)
        # Only qmcp-birth came off; the denying tags it inherited stay.
        self.assertLessEqual({core.GUARDED, core.AI_MARKER}, t)
        self.assertEqual([c for c in gate.asked if c.target == DISP and c.method in (
            "admin.vm.tag.Set", "admin.vm.feature.Set", "admin.vm.property.Set")], [])
        # Out of qmcp-mgmt's sight now: every later call on it is refused.
        self.assertNotIn(DISP, [v.name for v in self.app.domains])
        self.assertEqual(restored.hold(self.app).let_go, [])
        self.assertEqual(self.item(f"inherited {core.BIRTH_TAG}"), [])

    def test_a_let_go_that_does_not_read_back_is_said_and_tried_again(self):
        self.operators_disposable({core.GUARDED, core.AI_MARKER})
        enforce(self.app)
        self.app.fail.add("tag.discard:qmcp-birth")
        held = restored.hold(self.app)
        self.assertEqual([n for n, _ in held.let_go_failed], [DISP])
        self.assertNotIn(core.QUARANTINE, self.tags(DISP))
        self.app.fail.discard("tag.discard:qmcp-birth")
        self.assertEqual(restored.hold(self.app).let_go, [DISP])

    def test_a_disposable_of_an_ai_template_stays_in_ai_space_and_is_no_unfinished_create(self):
        a = self.app
        dvmt = a.domains["ai-dvm"]
        a.vm(DISP, klass="DispVM", template=dvmt, netvm=None, auto_cleanup=True,
             labelled=False, tags=dvmt.tags.raw() | {core.BIRTH_TAG})
        a.domains._any(DISP).features[core.ID_FEATURE] = str(dvmt._props["uuid"])
        enforce(a)
        self.assertEqual(self.item("unfinished creates")[0].status, "pass")
        self.assertEqual(self.item(f"inherited {core.BIRTH_TAG}"), [])
        held = restored.hold(a)
        self.assertEqual((held.let_go, held.held), ([], []))
        self.assertLessEqual({core.UMBRELLA, core.BIRTH_TAG}, self.tags(DISP))
        # A revoke takes it off with the rest, last.
        fleet.revoke(a, DISP)
        self.assertFalse({core.UMBRELLA, core.BIRTH_TAG} & self.tags(DISP))

    def test_neither_a_sink_nor_an_adoption_nor_a_block_is_let_go(self):
        for extra in ({projects.DROP_BOX}, {core.ADOPT_TAG}, {projects.BLOCKED}):
            with self.subTest(extra=extra):
                self.assertFalse(restored.inherited_birth("DispVM", {core.BIRTH_TAG} | extra))
        self.assertFalse(restored.inherited_birth("AppVM", {core.BIRTH_TAG}))
        self.assertFalse(restored.inherited_birth(None, {core.BIRTH_TAG}))
        self.assertTrue(restored.inherited_birth("DispVM", {core.BIRTH_TAG, core.GUARDED}))

    def test_a_failed_birth_that_cannot_be_rolled_back_keeps_its_block(self):
        # The stamp has put the marker and the block on when a tag removal
        # fails; the rollback cannot remove the disposable.
        enforce(self.app)
        self.app.fail.add("admin.vm.tag.Remove")
        self.app.fail.add("admin.vm.Remove")
        r = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm"})
        self.assertFalse(r.get("ok"), r)
        self.assertIn("rollback failed", r["error"])
        name = [v for v in self.app.domains._hidden][-1]
        t = self.tags(name)
        self.assertLessEqual({core.BIRTH_TAG, core.HELD_MARKER, projects.BLOCKED}, t)
        # The pass leaves it as it is; the check names it for dom0.
        self.app.fail.discard("admin.vm.Remove")
        self.app.fail.discard("admin.vm.tag.Remove")
        self.app.domains.clear_cache()
        self.assertEqual(restored.hold(self.app).let_go, [])
        self.assertIn(core.BIRTH_TAG, self.tags(name))
        item = self.item("unfinished creates")[0]
        self.assertEqual(item.status, "warn")
        self.assertIn(f"{name}: blocked", item.detail)
        self.assertIn("qvm-remove", item.detail)


if __name__ == "__main__":
    unittest.main()
