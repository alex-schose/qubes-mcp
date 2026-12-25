"""2.0's revoke, run from qmcp-mgmt under the 2.0 policy (tests/policy_gate.py).

qmcp-mgmt reaches a qube only while it wears a scope tag, so `ai-managed` comes
off last: setting `default_dispvm` to none, the kill, its read-back and a
`--remove` all come before. Between the kill and that last step the hub could
otherwise start the qube again with an exec (qrexec starts its target), so
`mcp-held`, `qmcp-blocked` and `qmcp-guarded` go on first: A0 refuses every
call into a blocked qube and nothing is built on one, and A7 keeps the hub's
exec, copy and firewall writes out once the block comes off, just before
`ai-managed`. The guard stays on after the revoke, as `mcp-ai` does: it denies
AI space and grants nothing. A kill that fails stops the revoke in AI space,
blocked and guarded, where nothing reaches it.
"""
from __future__ import annotations

import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))
from unittest import mock  # noqa: E402

from qmcp import core, fleet, projects, restored  # noqa: E402
from policy_gate import PolicyGate  # noqa: E402
from test_library import Base  # noqa: E402

GUARDED, UMBRELLA = "qmcp-guarded", "ai-managed"


class RevokeV2(Base):
    def setUp(self):
        super().setUp()
        # A 2.0 fleet: every AI qube wears mcp-ai; provenance is a feature,
        # so no qmcp-owner_* badge.
        for vm in self.app.domains._vms.values():
            tags = vm.__dict__["tags"]._tags
            tags.difference_update({t for t in tags if t.startswith("qmcp-owner_")})
            if UMBRELLA in tags:
                tags.add("mcp-ai")
        self.vm = self.app.domains["ai-work"]
        self.vm.__dict__["tags"]._tags.add("qmcp-proj-p00")
        self.gate = PolicyGate(self.app).install()
        self.hub = PolicyGate(self.app, source=core.read_hub(), mode="record")

    def raw(self):
        return self.vm.tags.raw()

    def methods(self):
        return [(c.method, c.arg) for c in self.gate.asked if c.target == "ai-work"]

    def test_revoke_runs_under_the_policy(self):
        fleet.revoke(self.app, "ai-work")
        self.assertEqual(self.gate.refused, [])
        self.assertNotIn(UMBRELLA, self.raw())
        self.assertNotIn("qmcp-proj-p00", self.raw())
        self.assertEqual(self.vm.__dict__["_power"], "Halted")
        self.assertIsNone(self.vm._props["default_dispvm"])

    def test_guarded_and_mcp_ai_stay(self):
        fleet.revoke(self.app, "ai-work")
        self.assertEqual(self.raw() & {GUARDED, "mcp-ai"}, {GUARDED, "mcp-ai"})

    def test_order(self):
        fleet.revoke(self.app, "ai-work")
        seq = self.methods()
        at = seq.index
        guard_on = at(("admin.vm.tag.Set", GUARDED))
        slot_off = at(("admin.vm.tag.Remove", "qmcp-proj-p00"))
        pin = at(("admin.vm.property.Set", "default_dispvm"))
        kill = at(("admin.vm.Kill", ""))
        umbrella_off = at(("admin.vm.tag.Remove", UMBRELLA))
        self.assertLess(guard_on, slot_off)
        self.assertLess(slot_off, umbrella_off)
        self.assertLess(pin, umbrella_off)
        self.assertLess(guard_on, kill)
        self.assertLess(kill, umbrella_off)
        self.assertEqual(seq[-1], ("admin.vm.tag.Remove", UMBRELLA),
                         "nothing is asked of the qube once it left scope")

    def test_no_route_in_between_the_kill_and_the_last_step(self):
        """At the kill the hub's exec, copy and firewall write into the qube,
        and its lead's, are refused by the policy itself."""
        seen = {}
        kill = self.vm.kill

        def watched():
            for svc in ("qubes.VMShell", "qubes.Filecopy", "admin.vm.firewall.Set"):
                seen[svc] = self.hub.decide(svc, None, "ai-work")
            kill()
        self.vm.__dict__["kill"] = watched
        fleet.revoke(self.app, "ai-work")
        self.assertEqual(set(seen.values()), {"deny"}, seen)
        self.assertEqual(self.hub.decide("qubes.VMShell", None, "ai-work2"), "allow",
                         "control: the hub still reaches a managed qube")

    def test_a_kill_that_fails_leaves_it_in_ai_space_guarded(self):
        self.app.fail.add("kill")
        with self.assertRaises(fleet.RoleError) as cm:
            fleet.revoke(self.app, "ai-work")
        self.assertIn("could NOT be killed", str(cm.exception))
        self.assertIn(UMBRELLA, self.raw())
        self.assertIn(GUARDED, self.raw())
        self.assertNotIn("qmcp-proj-p00", self.raw())
        self.assertEqual(self.gate.refused, [])

    def test_no_shutdown_leaves_it_running_guarded(self):
        fleet.revoke(self.app, "ai-work", shutdown=False)
        self.assertEqual(self.vm.__dict__["_power"], "Running")
        self.assertNotIn(UMBRELLA, self.raw())
        self.assertIn(GUARDED, self.raw())
        self.assertEqual(self.gate.refused, [])

    def test_remove_happens_in_scope(self):
        fleet.revoke(self.app, "ai-work2", remove=True)
        self.assertIsNone(self.app.domains._any("ai-work2"))
        self.assertEqual(self.gate.refused, [])

    def test_a_guarded_qube_is_revoked_too(self):
        fleet.revoke(self.app, "ai-tpl-g")
        tpl = self.app.domains._any("ai-tpl-g")
        self.assertEqual(tpl.tags.raw() & {UMBRELLA, GUARDED}, {GUARDED})
        self.assertEqual(self.gate.refused, [])


class RevokeOfManyBadges(Base):
    """A revoke of a qube wearing several badges at once (a slot's, a stray
    lead's, a model qube's, a proxy's): every badge
    off, `default_dispvm` pinned and the kill made, all before `ai-managed`
    comes off, which is last; `mcp-ai` stays. Read back through the fake once
    the qube is out of qmcp-mgmt's sight. A badge that does not come off
    leaves it in AI space, blocked, killed all the same, and said."""

    BADGES = ("qmcp-proj-p00", projects.LEAD, "qmcp-lead-p03", "qmcp-model-p04", core.PROXY)

    def setUp(self):
        super().setUp()
        for vm in self.app.domains._vms.values():
            tags = vm.__dict__["tags"]._tags
            tags.difference_update({t for t in tags if t.startswith("qmcp-owner_")})
            if UMBRELLA in tags:
                tags.add("mcp-ai")
        self.vm = self.app.domains["ai-work"]
        self.vm.__dict__["tags"]._tags.update(self.BADGES)
        self.vm._props["provides_network"] = True
        self.vm._props["default_dispvm"] = self.app.domains["ai-dvm"]
        self.vm.__dict__["_power"] = "Running"
        self.gate = PolicyGate(self.app).install()

    def seq(self):
        return [(c.method, c.arg) for c in self.gate.asked if c.target == "ai-work"]

    def test_every_badge_comes_off_before_the_scope_tag(self):
        msg = fleet.revoke(self.app, "ai-work")
        self.assertIn("revoked", msg)
        self.assertEqual(self.gate.refused, [])
        vm = self.app.domains._any("ai-work")
        raw = vm.tags.raw()
        self.assertEqual(raw & (set(self.BADGES) | {UMBRELLA, core.BIRTH_TAG, core.ADOPT_TAG,
                                                    projects.BLOCKED, core.HELD_MARKER}), set())
        self.assertEqual(raw & {GUARDED, "mcp-ai"}, {GUARDED, "mcp-ai"})
        self.assertIsNone(dict.get(vm.features, core.LEAVING_FEATURE))
        self.assertIsNone(vm._props["default_dispvm"])
        self.assertEqual(vm.__dict__["_power"], "Halted")
        # Out of sight now: qubesd's filtered list no longer shows it.
        self.assertNotIn("ai-work", [v.name for v in self.app.domains])

        seq = self.seq()
        umbrella_off = seq.index(("admin.vm.tag.Remove", UMBRELLA))
        self.assertEqual(umbrella_off, len(seq) - 1, "nothing is asked once it left scope")
        for step in [("admin.vm.tag.Remove", b) for b in self.BADGES] + [
                ("admin.vm.property.Set", "default_dispvm"),
                ("admin.vm.Kill", "")]:
            with self.subTest(step=step):
                self.assertLess(seq.index(step), umbrella_off)
        # The block before any badge comes off; the slot's lead badge off
        # before the lead marker; mcp-ai is never asked to come off.
        block = seq.index(("admin.vm.tag.Set", projects.BLOCKED))
        self.assertLess(seq.index(("admin.vm.tag.Set", core.HELD_MARKER)), block)
        self.assertLess(block, min(seq.index(("admin.vm.tag.Remove", b)) for b in self.BADGES))
        self.assertLess(seq.index(("admin.vm.tag.Remove", "qmcp-lead-p03")),
                        seq.index(("admin.vm.tag.Remove", projects.LEAD)))
        self.assertNotIn(("admin.vm.tag.Remove", "mcp-ai"), seq)

    def test_a_badge_that_does_not_come_off_stops_it_in_ai_space_blocked(self):
        self.app.fail.add("tag.discard:qmcp-model-p04")
        with self.assertRaises(fleet.RoleError) as cm:
            fleet.revoke(self.app, "ai-work")
        self.assertIn("qmcp-model-p04 did not come off", str(cm.exception))
        self.assertIn("run qmcp revoke ai-work again", str(cm.exception))
        vm = self.app.domains._any("ai-work")
        raw = vm.tags.raw()
        self.assertLessEqual({UMBRELLA, GUARDED, projects.BLOCKED, core.HELD_MARKER}, raw)
        # The other badges came off, and the kill was made all the same.
        self.assertEqual(raw & set(self.BADGES), {"qmcp-model-p04"})
        self.assertEqual(vm.__dict__["_power"], "Halted")
        self.assertNotIn(("admin.vm.tag.Remove", UMBRELLA), self.seq())
        self.assertEqual(self.gate.refused, [])


class RejectV2(Base):
    """A held qube (`qmcp-quarantine` with its marker `mcp-held`) rejected from
    qmcp-mgmt: guarded first, its badges and label off while it is in scope,
    the hold, then its marker, and `ai-managed` last."""

    def setUp(self):
        super().setUp()
        vm = self.app.vm("ai-back", template=self.app.domains["ai-debian-13"],
                         tags={"ai-managed", "mcp-ai", "qmcp-proj-p00", "qmcp-quarantine",
                               "mcp-held", "operator-note"},
                         labelled=False, features={"qmcp-id": "another-uuid"})
        self.vm = vm
        self.gate = PolicyGate(self.app).install()

    def test_reject_runs_under_the_policy(self):
        restored.reject(self.app, "ai-back")
        self.assertEqual(self.gate.refused, [])
        self.assertEqual(self.vm.tags.raw(), {"mcp-ai", GUARDED, "operator-note"})
        self.assertNotIn("qmcp-id", dict.keys(self.vm.features))

    def test_a_reject_left_part_way_is_not_held_again_and_is_named(self):
        # Stopped in its last step, the hold and the label already off: the
        # block keeps everything out (A0), and a restore pass leaves it to the
        # reject, which `qmcp check` names.
        self.app.fail.add("tag.discard:qmcp-blocked")
        with self.assertRaises(Exception):
            restored.reject(self.app, "ai-back")
        self.app.fail.clear()
        self.assertTrue({UMBRELLA, projects.BLOCKED, GUARDED} <= set(self.vm.tags.raw()))
        self.assertNotIn("qmcp-quarantine", self.vm.tags.raw())
        held = restored.hold(self.app)
        self.assertNotIn("ai-back", held.held)
        self.assertNotIn("qmcp-quarantine", self.vm.tags.raw())
        items = [(f.status, f.detail) for f in fleet.check(self.app) if f.check == "left part-way"]
        self.assertIn("qmcp restored reject ai-back", items[0][1])

    def test_accept_refuses_a_reject_left_part_way(self):
        # Third audit, F1: accept would lift the hold and leave the reject's
        # block on, with no command left that finishes it.
        self.app.fail.add("feature.remove")
        with self.assertRaises(Exception):
            restored.reject(self.app, "ai-back")
        self.app.fail.clear()
        self.assertIn("qmcp-quarantine", self.vm.tags.raw())
        with self.assertRaises(restored.ReviewError) as cm:
            restored.accept(self.app, "ai-back")
        self.assertIn("qmcp restored reject ai-back", str(cm.exception))
        self.assertIn("qmcp-quarantine", self.vm.tags.raw())
        restored.reject(self.app, "ai-back")                  # it finishes
        self.assertNotIn(UMBRELLA, self.vm.tags.raw())

    def test_the_review_leaves_a_leaving_qube_to_the_check(self):
        # Third audit, F3: never "the gate's next run holds them" for a qube
        # the hold passes over.
        self.app.fail.add("tag.discard:qmcp-blocked")
        with self.assertRaises(Exception):
            restored.reject(self.app, "ai-back")
        self.app.fail.clear()
        self.assertNotIn("ai-back", [r["name"] for r in restored.review(self.app, None)])
        found = []
        restored.findings(self.app, lambda st, item, d: found.append((st, d)))
        self.assertFalse(any("ai-back" in d for _, d in found), found)
        self.app.policy_gate = None
        items = [(f.status, f.detail) for f in fleet.check(self.app) if f.check == "left part-way"]
        self.assertEqual(items[0][0], "fail", items)
        self.assertIn("qmcp restored reject ai-back", items[0][1])

    def test_order(self):
        restored.reject(self.app, "ai-back")
        seq = [(c.method, c.arg) for c in self.gate.asked if c.target == "ai-back"]
        at = seq.index
        self.assertLess(at(("admin.vm.tag.Set", GUARDED)), at(("admin.vm.tag.Remove", "qmcp-proj-p00")))
        self.assertLess(at(("admin.vm.tag.Remove", "qmcp-proj-p00")),
                        at(("admin.vm.tag.Remove", "qmcp-quarantine")))
        self.assertLess(at(("admin.vm.feature.Remove", "qmcp-id")),
                        at(("admin.vm.tag.Remove", "qmcp-quarantine")))
        self.assertLess(at(("admin.vm.tag.Set", "qmcp-blocked")),
                        at(("admin.vm.tag.Remove", "qmcp-proj-p00")))
        self.assertLess(at(("admin.vm.tag.Remove", "qmcp-quarantine")),
                        at(("admin.vm.tag.Remove", "qmcp-blocked")))
        self.assertLess(at(("admin.vm.tag.Remove", "qmcp-blocked")),
                        at(("admin.vm.tag.Remove", "mcp-held")))
        self.assertEqual(seq[-1], ("admin.vm.tag.Remove", UMBRELLA))


class LeftPartWay(Base):
    """What a revoke that stops part-way leaves (audit of the reorder,
    2026-12-20), and the second kill a revoke that went on without the lock
    owes, made while the qube is still in scope."""

    def test_a_template_whose_revoke_stopped_is_built_on_by_nobody(self):
        tpl = self.app.domains["ai-debian-13"]
        tpl.__dict__["_power"] = "Running"
        self.app.fail.add("kill")
        with self.assertRaises(fleet.RoleError) as cm:
            fleet.revoke(self.app, "ai-debian-13")
        self.assertIn("nothing is built on it", str(cm.exception))
        self.assertTrue({UMBRELLA, GUARDED, projects.BLOCKED, core.HELD_MARKER}
                        <= set(tpl.tags.raw()))
        r = self.call("qmcp.SpawnAIManagedQube",
                      {"name": "ai-hub-x", "template": "ai-debian-13", "netvm": None})
        self.assertFalse(r["ok"], r)
        self.app.fail.discard("kill")
        fleet.revoke(self.app, "ai-debian-13")               # run again: it finishes
        self.assertEqual(set(tpl.tags.raw()) & {UMBRELLA, projects.BLOCKED, core.HELD_MARKER},
                         set())

    def test_the_hub_cannot_finish_a_stopped_revoke_with_it_running(self):
        vm = self.app.domains["ai-work"]
        self.app.fail.add("kill")
        with self.assertRaises(fleet.RoleError):
            fleet.revoke(self.app, "ai-work", from_hub=True)
        self.app.fail.discard("kill")
        with self.assertRaises(fleet.RoleError) as cm:
            fleet.revoke(self.app, "ai-work", shutdown=False, from_hub=True)
        self.assertIn("kills it", str(cm.exception))
        self.assertIn(UMBRELLA, vm.tags.raw())

    def test_an_umbrella_that_does_not_come_off_is_said(self):
        vm = self.app.domains["ai-work"]
        tags = vm.__dict__["tags"]
        real = tags.discard
        tags.discard = lambda t: None if t == UMBRELLA else real(t)
        with self.assertRaises(fleet.RoleError) as cm:
            fleet.revoke(self.app, "ai-work", shutdown=False)
        self.assertIn("still wears ai-managed", str(cm.exception))

    def test_an_unlocked_revoke_kills_a_late_start_before_it_lets_go(self):
        vm = self.app.domains["ai-work"]
        gate = PolicyGate(self.app, mode="record").install()
        real_lock, first = core.acquire_qube_lock, []

        def busy_once(name, timeout=None, queue=False):
            if name == "ai-work" and not first:
                first.append(1)
                return None                         # held past the wait: goes on without it
            return real_lock(name, timeout, queue)
        real_kill = fleet._kill_if_running

        def kill_then_start_lands(v):
            out = real_kill(v)
            if not first[1:]:
                first.append(2)
                v.__dict__["_power"] = "Running"    # a start already past its check lands
            return out
        with mock.patch.object(core, "acquire_qube_lock", busy_once), \
                mock.patch.object(fleet, "_kill_if_running", kill_then_start_lands):
            msg = fleet.revoke(self.app, "ai-work")
        self.assertEqual(vm.get_power_state(), "Halted")
        self.assertIn("killed again", msg)
        seq = [(c.method, c.arg) for c in gate.asked if c.target == "ai-work"]
        kills = [i for i, c in enumerate(seq) if c[0] == "admin.vm.Kill"]
        self.assertEqual(len(kills), 2, seq)
        self.assertLess(kills[1], seq.index(("admin.vm.tag.Remove", UMBRELLA)))

    def stop_template_revoke(self):
        tpl = self.app.domains["ai-debian-13"]
        tpl.__dict__["_power"] = "Running"
        self.app.fail.add("kill")
        with self.assertRaises(fleet.RoleError):
            fleet.revoke(self.app, "ai-debian-13")
        self.app.fail.discard("kill")
        return tpl

    def test_check_names_a_revoke_left_part_way(self):
        self.stop_template_revoke()
        items = [(f.status, f.detail) for f in fleet.check(self.app) if f.check == "left part-way"]
        self.assertEqual(items[0][0], "fail", items)
        self.assertIn("qmcp revoke ai-debian-13", items[0][1])
        fleet.revoke(self.app, "ai-debian-13")
        items = [f.status for f in fleet.check(self.app) if f.check == "left part-way"]
        self.assertEqual(items, ["pass"])

    def test_the_scope_tags_go_in_the_last_step_after_the_kill(self):
        vm = self.app.domains["ai-work"]
        vm.tags.add(core.BIRTH_TAG)
        gate = PolicyGate(self.app, mode="record").install()
        fleet.revoke(self.app, "ai-work")
        seq = [(c.method, c.arg) for c in gate.asked]
        kill = max(i for i, c in enumerate(seq) if c[0] == "admin.vm.Kill")
        for t in (core.BIRTH_TAG, projects.BLOCKED, UMBRELLA):
            self.assertIn(("admin.vm.tag.Remove", t), seq[kill:], t)
            self.assertNotIn(("admin.vm.tag.Remove", t), seq[:kill], t)
        self.assertEqual(set(vm.tags.raw()) & {core.BIRTH_TAG, UMBRELLA}, set())

    def test_a_leaving_mark_that_does_not_read_is_no_instruction(self):
        # Third audit, F2: a failed read is an error, never "revoke it".
        vm = self.app.domains["ai-work"]
        real = core.leaving

        def unread(v):
            if v is vm:
                raise core.Unreadable("cannot read the leaving mark of ai-work")
            return real(v)
        with mock.patch.object(core, "leaving", unread):
            items = [(f.status, f.detail) for f in fleet.check(self.app)
                     if f.check == "left part-way"]
        self.assertIn(("error", "cannot read the leaving mark of ai-work"), items)
        self.assertFalse(any("qmcp revoke ai-work" in d for _, d in items), items)

    def test_an_umbrella_that_will_not_come_off_is_marked_again(self):
        # Fourth pass: the block and the mark come off before `ai-managed`
        # (out of scope, the mark could not), so a last removal that fails
        # puts both back, and `qmcp check` names the qube again.
        vm = self.app.domains["ai-debian-13"]
        self.app.fail.add("tag.discard:" + UMBRELLA)
        with self.assertRaises(fleet.RoleError) as cm:
            fleet.revoke(self.app, "ai-debian-13")
        self.app.fail.clear()
        self.assertIn("ai-managed could not be taken off", str(cm.exception))
        self.assertTrue({UMBRELLA, projects.BLOCKED, GUARDED} <= set(vm.tags.raw()))
        self.assertEqual(core.leaving(vm), "revoke")
        r = self.call("qmcp.SpawnAIManagedQube",
                      {"name": "ai-hub-z", "template": "ai-debian-13", "netvm": None})
        self.assertFalse(r["ok"], r)
        self.assertEqual([f.status for f in fleet.check(self.app) if f.check == "left part-way"],
                         ["fail"])

    def test_a_read_back_that_fails_is_said(self):
        # Second audit, M2: a failed read is never "nothing is left".
        vm = self.app.domains["ai-work"]
        tags = vm.__dict__["tags"]
        real_discard, real_read, off = tags.discard, core.tags_of, []
        tags.discard = lambda t: off.append(t) if t == UMBRELLA else real_discard(t)

        def read(v):
            if off:
                raise core.Unreadable("cannot read the tags of ai-work")
            return real_read(v)
        with mock.patch.object(core, "tags_of", read):
            with self.assertRaises(fleet.RoleError) as cm:
                fleet.revoke(self.app, "ai-work", shutdown=False)
        self.assertIn("could not be read back", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
