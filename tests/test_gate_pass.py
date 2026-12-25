"""The gate's pass: a create holding the lock past the pass's wait no longer
stops the restore hold; the pass's units are checked."""
from __future__ import annotations

import pathlib
import sys
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))

from qmcp import budget, core, projects, restored  # noqa: E402
from test_operator_tools import ToolsBase  # noqa: E402

FOREIGN = "6a0b0b5e-0000-4000-8000-000000000000"


def busy(*a, **kw):
    raise core.Refusal({"ok": False, "error": "a create is in progress"})


class HoldWithoutTheCreateLock(ToolsBase):
    def restore_worker(self, name="ai-osint-w9", slot="p01"):
        return self.app.vm(name, template=self.app.domains["ai-debian-13"], netvm=None,
                           tags={"ai-managed", projects.member_badge(slot)},
                           features={core.ID_FEATURE: FOREIGN})

    def test_a_restored_worker_is_held_while_a_create_holds_the_lock(self):
        self.restore_worker()
        with mock.patch.object(budget, "acquire_create_lock", side_effect=busy):
            rc, out, err = self.cli("gate", root=False)
        self.assertEqual(rc, 3, err)                 # not everything judged: said
        self.assertIn(core.QUARANTINE, self.tags("ai-osint-w9"))
        self.assertIn("ai-osint-w9: held for review", err)
        self.assertIn("wait for the next run", err)

    def test_a_qube_wearing_only_creation_tags_waits_for_the_lock(self):
        # What a create in flight looks like before its label: never judged
        # without the lock (holding it would roll the create back).
        vm = self.app.vm("ai-hub-new", template=self.app.domains["ai-debian-13"], netvm=None,
                         tags={core.BIRTH_TAG, core.AI_MARKER, core.HELD_MARKER,
                               projects.BLOCKED})
        del vm.features[core.ID_FEATURE]            # not labelled yet
        with mock.patch.object(budget, "acquire_create_lock", side_effect=busy):
            held = restored.hold(self.app)
        self.assertFalse(held.judged)
        self.assertNotIn(core.QUARANTINE, set(vm.tags))
        # With the lock it is judged as before.
        held = restored.hold(self.app)
        self.assertIn("ai-hub-new", held.held)


class PassesChecked(ToolsBase):
    """`qmcp check` names a pass timer or event daemon that does not run,
    and a pass whose last run failed."""

    def passes(self):
        from qmcp import fleet
        import policyview
        return [(f.status, f.detail) for f in fleet.check(self.app, policy_run=policyview.offline)
                if f.check == "passes"]

    def with_units(self, down=(), failed=()):
        from qmcp import fleet
        return mock.patch.multiple(fleet, TIMER_CHECK=lambda unit: unit not in down,
                                   FAILED_CHECK=lambda unit: unit in failed)

    def test_all_running_is_a_pass(self):
        with self.with_units():
            self.assertEqual([s for s, _ in self.passes()], ["pass"])

    def test_the_pass_timer_not_running_fails(self):
        with self.with_units(down=("qmcp-pass.timer",)):
            (status, detail), = self.passes()
        self.assertEqual(status, "fail")
        self.assertIn("qmcp-pass.timer is not running", detail)

    def test_a_failed_last_pass_fails(self):
        with self.with_units(failed=("qmcp-pass.service",)):
            (status, detail), = self.passes()
        self.assertEqual(status, "fail")
        self.assertIn("last run of qmcp-pass.service failed", detail)

    def test_the_event_daemon_not_running_is_amber(self):
        with self.with_units(down=("qmcp-events.service",)):
            (status, detail), = self.passes()
        self.assertEqual(status, "warn")
        self.assertIn("qmcp-events.service", detail)

    def test_cannot_tell_is_an_error_never_a_pass(self):
        from qmcp import fleet
        with mock.patch.multiple(fleet, TIMER_CHECK=lambda unit: None,
                                 FAILED_CHECK=lambda unit: None):
            statuses = [s for s, _ in self.passes()]
        self.assertIn("error", statuses)
        self.assertNotIn("pass", statuses)

    def test_the_pass_unit_counts_no_crash_as_success(self):
        unit = (HERE.parent / "deploy" / "mgmt" / "qmcp-pass.service").read_text()
        line, = [l for l in unit.splitlines() if l.startswith("SuccessExitStatus=")]
        self.assertEqual(line.split("=", 1)[1].split(), ["3"])


if __name__ == "__main__":
    unittest.main()
