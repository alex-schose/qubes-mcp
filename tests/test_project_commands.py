"""Project commands: mid-migration, a plain create never advises the delete
that removes an un-migrated 1.x project's members; a proxy's revoke under a
long create still takes authority away."""
from __future__ import annotations

import json
import pathlib
import sys
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))

from qmcp import fleet, projects  # noqa: E402
from test_projects import LEAD, RECORDS, ProjectBase  # noqa: E402


class CreateBesideAnUnmigratedSlot(ProjectBase):
    def setUp(self):
        # As test_projects.Reenter: p01's record gone, as after a migration,
        # its lead, members and sink still wearing p01's badges.
        super().setUp()
        doc = json.loads(json.dumps(RECORDS))
        del doc["slots"]["p01"]
        self.write_records(doc)
        self.before = {n: self.tags(n) for n in (LEAD, "ai-osint-w1", "ai-osint-w2", "osint-dump")}
    def new(self):
        return fleet.create_project(self.app, "newp", "template", "ai-debian-13",
                                    networks=["none"], quota="1G")

    def test_a_create_takes_the_next_clean_slot_and_leaves_the_1x_one(self):
        self.new()
        p = projects.find(self.records(), "newp")
        self.assertNotEqual(p.slot, "p01")
        self.assertNotIn("p01", self.records())
        for name, tags in self.before.items():
            self.assertEqual(self.tags(name), tags, name)

    def test_with_no_clean_slot_it_advises_the_re_entry_never_the_delete(self):
        with mock.patch.object(projects, "free_slots", return_value=["p01"]):
            with self.assertRaises(fleet.ProjectError) as cm:
                self.new()
        msg = str(cm.exception)
        self.assertIn(f"--lead-existing {LEAD}", msg)
        self.assertNotIn("project delete p01", msg)

    def test_a_slot_left_by_a_delete_part_way_still_gets_the_delete_advice(self):
        # Teeth for the split: a slot with leftovers but no 1.x lead.
        self.app.domains[LEAD].tags.discard(projects.LEAD)
        self.app.domains[LEAD].tags.discard(projects.lead_badge("p01"))
        with mock.patch.object(projects, "free_slots", return_value=["p01"]):
            with self.assertRaises(fleet.ProjectError) as cm:
                self.new()
        self.assertIn("qmcp project delete p01 --yes", str(cm.exception))

    def test_the_delete_plan_of_such_a_slot_warns(self):
        ok, plan = fleet.delete_plan(self.app, self.records(), "p01")
        self.assertTrue(ok)
        self.assertIn("WARNING", plan)
        self.assertIn(f"--lead-existing {LEAD}", plan)



from qmcp import budget, core  # noqa: E402
from test_proxies import PX, ProxyBase  # noqa: E402


class ProxyRevokeUnderALongCreate(ProxyBase):
    """A proxy's revoke that cannot have the project locks still takes
    authority away: blocked, guarded and killed, and says to run it again."""

    def test_the_proxy_is_braked_and_the_revoke_says_to_run_again(self):
        import os
        budget.LOCK_TIMEOUT_S = 0.3
        self.app.domains[PX].__dict__["_power"] = "Running"
        held = budget.acquire_create_lock()          # a create in flight
        try:
            with self.assertRaises(fleet.RoleError) as cm:
                fleet.revoke(self.app, PX)
        finally:
            os.close(held)
        self.assertIn("run qmcp revoke", str(cm.exception))
        tags = set(self.tags(PX))
        self.assertLessEqual({core.HELD_MARKER, projects.BLOCKED, core.GUARDED}, tags)
        self.assertIn(core.UMBRELLA, tags)                       # still in sight
        self.assertEqual(self.app.domains[PX].get_power_state(), "Halted")
        # With the lock free again, the revoke finishes.
        out = fleet.revoke(self.app, PX)
        self.assertIn("revoked", out)
        self.assertNotIn(core.UMBRELLA, set(self.tags(PX)))

    def test_a_proxy_that_serves_someone_is_not_braked(self):
        import os
        budget.LOCK_TIMEOUT_S = 0.3
        client = next(n for n in ("ai-osint-w1", "ai-osint-w2") if n in self.app.domains)
        self.app.domains[client].netvm = self.app.domains[PX]
        before = set(self.tags(PX))
        held = budget.acquire_create_lock()
        try:
            with self.assertRaises(fleet.RoleError) as cm:
                fleet.revoke(self.app, PX)
        finally:
            os.close(held)
        self.assertIn("serves", str(cm.exception))
        self.assertEqual(set(self.tags(PX)), before)


if __name__ == "__main__":
    unittest.main()
