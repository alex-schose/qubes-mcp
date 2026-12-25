"""The operator tools against tests/fakequbes.py: the restore check that holds a qube back from a backup or a copy for review
(`qmcp restored`), the operator files (`qmcp settings set`), and the audit lines each leaves.

Every negative test proves its own positive first: a held qube is shown to be
reachable without the hold, a refused write is shown to happen without the
refusal, so a green suite cannot be one that tests nothing.
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import sys
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))

from qmcp import (budget, cli, core, fleet, names, opfiles, projects,  # noqa: E402
                  restored)
from fakequbes import GiB  # noqa: E402
from test_library import HUB  # noqa: E402
from test_projects import LEAD, ProjectBase  # noqa: E402

class ToolsBase(ProjectBase):
    def cli(self, *argv, root=False):
        saved = cli._app
        cli._app = lambda: self.app
        out, err = io.StringIO(), io.StringIO()
        try:
            with redirect_stdout(out), redirect_stderr(err), \
                    mock.patch("os.geteuid", return_value=0 if root else 1000):
                try:
                    rc = cli.main(list(argv))
                except SystemExit as e:
                    rc = e.code
        finally:
            cli._app = saved
        return rc, out.getvalue(), err.getvalue()

    def tags(self, name):
        return set(self.app.domains[name].tags)

    def label(self, name):
        return dict.get(self.app.domains[name].features, core.ID_FEATURE)

    def uuid(self, name):
        return self.app.domains[name]._props["uuid"]


# ======================================================================= the restore check

class Labels(ToolsBase):
    def assert_own_label(self, name):
        self.assertEqual(self.label(name), self.uuid(name), name)

    def test_every_create_labels_its_qube_with_its_own_uuid(self):
        self.egress("ai-net-router")
        r = self.call("qmcp.SpawnAIManagedQube", {"name": "ai-hub-new", "template": "ai-debian-13"})
        self.assertTrue(r["ok"], r)
        self.assert_own_label("ai-hub-new")
        # A clone arrives wearing its source's label: it gets its own.
        r = self.call("qmcp.CloneAIManagedQube", {"source": "ai-hubq", "name": "ai-hub-copy"})
        self.assertTrue(r["ok"], r)
        self.assertNotEqual(self.uuid("ai-hub-copy"), self.uuid("ai-hubq"))
        self.assert_own_label("ai-hub-copy")
        r = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm"})
        self.assertTrue(r["ok"], r)
        self.app.domains.clear_cache()
        self.assert_own_label(r["name"])

    def test_the_operator_commands_label_what_they_bring_in(self):
        a = self.app
        a.vm("plain", netvm=None, labelled=False)
        self.assertIsNone(self.label("plain"))
        fleet.manage(a, "plain")
        self.assert_own_label("plain")
        a.vm("plain2", netvm=None, labelled=False)
        fleet.guard(a, "plain2")
        self.assert_own_label("plain2")

    def test_a_badge_never_goes_on_a_qube_carrying_another_qubes_label(self):
        a = self.app
        vm = a.vm("ai-copied", netvm=None, tags={"ai-managed"}, features={core.ID_FEATURE: "x"})
        with self.assertRaises(restored.NotReviewed):
            fleet._set_tags(vm, add={"qmcp-proj-p00"})
        self.assertNotIn("qmcp-proj-p00", self.tags("ai-copied"))
        # Teeth: the same call on a labelled qube goes through.
        fleet._set_tags(a.domains["ai-hubq"], add={projects.BLOCKED})
        self.assertIn(projects.BLOCKED, self.tags("ai-hubq"))


class Hold(ToolsBase):
    def restore_worker(self, name="ai-osint-w9", slot="p01"):
        """A worker back from a backup: its badges, a label naming its old UUID."""
        return self.app.vm(name, template=self.app.domains["ai-debian-13"], netvm=None,
                           tags={"ai-managed", projects.member_badge(slot)},
                           features={core.ID_FEATURE: "6a0b0b5e-0000-4000-8000-000000000000"})

    def test_teeth_without_the_hold_a_restored_worker_is_its_leads(self):
        self.restore_worker()
        r = self.call("qmcp.LifecycleAIManaged", {"name": "ai-osint-w9", "action": "start"},
                      caller=LEAD)
        self.assertTrue(r["ok"], r)

    def test_the_gate_holds_a_restored_worker_and_keeps_its_badges(self):
        self.restore_worker()
        rc, out, err = self.cli("gate", "--json", root=False)
        self.assertIn(core.QUARANTINE, self.tags("ai-osint-w9"))
        self.assertIn("qmcp-proj-p01", self.tags("ai-osint-w9"))
        self.assertIn("ai-osint-w9: held for review", err)
        json.loads(out)                     # --json is the gate's verdicts alone
        line = self.audit_lines()[-1]
        self.assertEqual((line["service"], line["caller"], line["args"]["qube"]),
                         ("qmcp gate", "gate", "ai-osint-w9"))
        r = self.call("qmcp.LifecycleAIManaged", {"name": "ai-osint-w9", "action": "start"},
                      caller=LEAD)
        self.assertEqual(r, core.QUARANTINE_REFUSAL)

    def waits(self, lock, settle):
        for attr, value in (("HOLD_LOCK_WAIT_S", lock), ("HOLD_SETTLE_WAIT_S", settle)):
            self.addCleanup(setattr, restored, attr, getattr(restored, attr))
            setattr(restored, attr, value)

    def hold_lock_then(self, name, after, then):
        """A call holding `name`'s lock that does `then` after `after` seconds
        and then finishes."""
        fd = core.acquire_qube_lock(name, 1)

        def run():
            time.sleep(after)
            then()
            os.close(fd)
        t = threading.Thread(target=run, daemon=True)
        t.start()
        self.addCleanup(t.join, 5)
        return t

    def test_the_holds_waits_are_bounded_in_all_whatever_is_in_flight(self):
        # A call keeps the lock of every qube to be held: the pass waits for
        # qube locks only until its budget is spent, holds the rest without,
        # and settles them together, so its time does not grow with the
        # number of qubes AI space keeps busy.
        self.waits(0.4, 0.4)
        self.addCleanup(setattr, restored, "HOLD_PASS_S", restored.HOLD_PASS_S)
        restored.HOLD_PASS_S = 0.6
        pick = [vm for vm in self.app.domains if core.UMBRELLA in vm.tags.raw()
                and vm.klass == "AppVM" and core.QUARANTINE not in vm.tags.raw()][:6]
        self.assertGreaterEqual(len(pick), 4)
        fds = []
        for vm in pick:
            vm.features[core.ID_FEATURE] = "00000000-0000-0000-0000-000000000000"
            fds.append(core.acquire_qube_lock(vm.name, 1.0))
        self.addCleanup(lambda: [os.close(fd) for fd in fds if fd is not None])
        started = time.monotonic()
        held = restored.hold(self.app)
        took = time.monotonic() - started
        self.assertLess(took, 0.6 + 0.4 + 0.5)            # the budget, one settle, slack
        self.assertEqual(sorted(held.unsettled), sorted(vm.name for vm in pick))
        for vm in pick:
            self.assertIn(core.QUARANTINE, vm.tags.raw())

    def test_the_gate_runs_the_restore_check(self):
        order = []
        real_hold = restored.hold
        self.addCleanup(setattr, restored, "hold", real_hold)
        restored.hold = lambda *a, **k: (order.append("hold"), real_hold(*a, **k))[1]
        self.cli("gate", "--json", root=False)
        self.assertEqual(order, ["hold"])

    def test_a_hold_without_the_lock_on_a_qube_rejected_meanwhile_comes_off(self):
        # The reject holds the qube's lock throughout, so the pass holds
        # without it and cannot settle under it either: it still judges the
        # qube, and a qube out of AI space is never left held.
        self.restore_worker()
        real, calls = core.acquire_qube_lock, []

        def busy(name, timeout=None, queue=False):
            if name == "ai-osint-w9":
                calls.append(name)
                if len(calls) == 1:
                    restored._reject(self.app, "ai-osint-w9")
                return None
            return real(name, timeout, queue)
        with mock.patch.object(core, "acquire_qube_lock", busy):
            held = restored.hold(self.app)
        self.assertNotIn("ai-osint-w9", held.held)
        self.assertEqual(self.tags("ai-osint-w9") & {core.QUARANTINE, core.UMBRELLA}, set())

    def test_a_remove_in_flight_when_the_hold_went_on_is_reported_not_held(self):
        self.waits(0.1, 3.0)
        self.restore_worker()
        self.hold_lock_then("ai-osint-w9", 0.5, lambda: self.app.domains.__delitem__("ai-osint-w9"))
        held = restored.hold(self.app)
        self.assertEqual(held.gone, ["ai-osint-w9"])
        self.assertEqual(held.held, [])

    def test_a_remove_that_landed_before_the_hold_is_gone_not_failed(self):
        self.restore_worker()
        app = self.app

        def removed_first(tag):
            # A remove already running lands just before the hold's own write.
            app.domains.__delitem__("ai-osint-w9")
            raise RuntimeError("gone")
        self.app.domains["ai-osint-w9"].tags.add = removed_first
        held = restored.hold(self.app)
        self.assertEqual((held.gone, held.failed, held.held), (["ai-osint-w9"], [], []))

    def test_a_hold_made_without_the_lock_is_read_back_once_it_is_had(self):
        self.waits(0.1, 3.0)
        vm = self.restore_worker()
        call = self.hold_lock_then("ai-osint-w9", 0.5, lambda: vm.tags.discard(core.QUARANTINE))
        held = restored.hold(self.app)
        call.join(5)                                    # what the call did has landed
        self.assertEqual(held.held, ["ai-osint-w9"])
        self.assertIn(core.QUARANTINE, self.tags("ai-osint-w9"))

    def test_an_accept_between_the_passs_read_and_its_hold_wins(self):
        # The operator was told "accepted": the pass must not hold it after.
        vm = self.restore_worker()
        real_known, said = restored.known, []

        def known(q):
            answer = real_known(q)
            if q.name == "ai-osint-w9" and not said:
                said.append(restored.accept(self.app, "ai-osint-w9"))
            return answer
        self.addCleanup(setattr, restored, "known", real_known)
        restored.known = known
        held = restored.hold(self.app)
        self.assertIn("accepted", said[0])
        self.assertEqual(held.held, [])
        self.assertNotIn(core.QUARANTINE, self.tags("ai-osint-w9"))
        self.assertTrue(restored.labelled(vm))

    def test_an_accept_in_flight_when_the_hold_went_on_without_the_lock_wins(self):
        self.waits(0.1, 3.0)
        vm = self.restore_worker()
        call = self.hold_lock_then("ai-osint-w9", 0.5, lambda: restored.label(vm))
        held = restored.hold(self.app)
        call.join(5)
        self.assertEqual(held.held, [])
        self.assertNotIn(core.QUARANTINE, self.tags("ai-osint-w9"))

    def test_a_hold_whose_call_outlasts_both_waits_says_so(self):
        self.waits(0.1, 0.1)
        self.restore_worker()
        fd = core.acquire_qube_lock("ai-osint-w9", 1)
        self.addCleanup(os.close, fd)
        held = restored.hold(self.app)
        self.assertEqual((held.held, held.unsettled), (["ai-osint-w9"], ["ai-osint-w9"]))
        self.assertIn(core.QUARANTINE, self.tags("ai-osint-w9"))

    def test_a_reject_that_went_on_without_the_lock_says_so(self):
        self.restore_worker()
        restored.hold(self.app)
        fd = core.acquire_qube_lock("ai-osint-w9", 1)
        self.addCleanup(os.close, fd)
        self.assertIn("went on without it", restored.reject(self.app, "ai-osint-w9"))

    def test_a_hand_copy_is_held_and_an_unlabelled_badged_qube_too(self):
        self.app.clone_vm(self.app.domains["ai-hubq"], "ai-hubq-copy")
        self.app.vm("ai-tagged-by-hand", netvm=None, tags={"ai-managed"}, labelled=False)
        held = restored.hold(self.app)
        self.assertEqual(sorted(held.held), ["ai-hubq-copy", "ai-tagged-by-hand"])
        self.assertNotIn(core.QUARANTINE, self.tags("ai-hubq"))

    # A hand copy or a restore waits for the operator's review: held by the
    # pass, refused as an operand (a remove included) before and after.

    GONE_UUID = "6a0b0b5e-0000-4000-8000-000000000000"

    def hub_made(self, name="ai-hub-src"):
        return self.app.vm(name, template=self.app.domains["ai-debian-13"], netvm=None,
                           tags={"ai-managed", "qmcp-proj-p00"})

    def restore_of_gone(self, name="ai-hub-back"):
        vm = self.hub_made(name)
        vm.features[core.ID_FEATURE] = self.GONE_UUID
        return vm

    def hub_remove(self, name):
        return self.call("qmcp.LifecycleAIManaged", {"name": name, "action": "remove"})

    def test_the_hub_cannot_remove_a_hand_copy_before_the_pass_holds_it(self):
        src = self.hub_made()
        self.app.clone_vm(src, "ai-hub-src-copy")
        self.assertNotIn(core.QUARANTINE, self.tags("ai-hub-src-copy"))
        self.assertEqual(self.hub_remove("ai-hub-src-copy"), core.QUARANTINE_REFUSAL)
        self.assertIn("ai-hub-src-copy", self.app.domains)
        # The positive: a qube qmcp made, not waiting for review.
        self.hub_made("ai-hub-other")
        self.assertTrue(self.hub_remove("ai-hub-other")["ok"])

    def test_a_restore_is_refused_until_accepted_then_removable_as_any_qube(self):
        # Remove = operate: held, it is refused; once the operator accepts it,
        # the hub removes it as any qube it operates. Its lead too.
        self.restore_of_gone()
        self.assertEqual(restored.hold(self.app).held, ["ai-hub-back"])
        self.assertEqual(self.hub_remove("ai-hub-back"), core.QUARANTINE_REFUSAL)
        self.assertIn("ai-hub-back", self.app.domains)
        restored.accept(self.app, "ai-hub-back")
        self.assertTrue(self.hub_remove("ai-hub-back").get("ok"))
        self.assertNotIn("ai-hub-back", self.app.domains)
        self.restore_worker()
        restored.hold(self.app)
        r = self.call("qmcp.LifecycleAIManaged", {"name": "ai-osint-w9", "action": "remove"},
                      caller=LEAD)
        self.assertEqual(r, core.QUARANTINE_REFUSAL)
        restored.accept(self.app, "ai-osint-w9")
        r = self.call("qmcp.LifecycleAIManaged", {"name": "ai-osint-w9", "action": "remove"},
                      caller=LEAD)
        self.assertTrue(r.get("ok"), r)

    def test_a_label_that_names_no_qube_never_blocks_a_reject(self):
        for bad in ("", "not a uuid", "ZZZ"):
            self.restore_of_gone("ai-hub-back")
            self.app.domains["ai-hub-back"].features[core.ID_FEATURE] = bad
            held = restored.hold(self.app)
            self.assertEqual(held.held, ["ai-hub-back"], bad)
            restored.reject(self.app, "ai-hub-back")
            self.assertNotIn(core.QUARANTINE, self.tags("ai-hub-back"))
            del self.app.domains["ai-hub-back"]

    def test_an_accept_takes_off_a_hold_the_pass_put_on_while_it_ran(self):
        self.restore_of_gone("ai-hub-back")
        vm = self.app.domains["ai-hub-back"]
        real = restored.label

        def label_then_held(v):
            real(v)
            v.tags.add(core.QUARANTINE)                         # the pass, without the lock
        with mock.patch.object(restored, "label", label_then_held):
            restored.accept(self.app, "ai-hub-back")
        self.assertNotIn(core.QUARANTINE, vm.tags.raw())

    def test_a_hold_that_keeps_failing_the_same_way_is_logged_once(self):
        src = self.hub_made()
        self.app.clone_vm(src, "ai-hub-src-copy")
        self.app.fail.add(f"tag.add:{core.QUARANTINE}")

        def hold_lines():
            return [l for l in self.audit_lines()
                    if l["args"].get("held") and l["args"]["qube"] == "ai-hub-src-copy"]
        for _ in range(3):
            self.assertEqual([n for n, _ in restored.hold(self.app).failed], ["ai-hub-src-copy"])
        self.assertEqual([l["ok"] for l in hold_lines()], [False])
        self.app.fail.discard(f"tag.add:{core.QUARANTINE}")
        self.assertEqual(restored.hold(self.app).held, ["ai-hub-src-copy"])
        self.assertEqual([l["ok"] for l in hold_lines()], [False, True])

    def test_a_new_qube_under_the_name_of_one_that_failed_is_logged_again(self):
        # The record is the qube's, by UUID: a later qube of the same name that
        # fails the same way is another qube's failure, and gets its line.
        src = self.hub_made()
        self.app.clone_vm(src, "ai-hub-src-copy")
        self.app.fail.add(f"tag.add:{core.QUARANTINE}")

        def hold_lines():
            return [l for l in self.audit_lines()
                    if l["args"].get("held") and l["args"]["qube"] == "ai-hub-src-copy"]
        restored.hold(self.app)
        restored.hold(self.app)
        self.assertEqual(len(hold_lines()), 1)
        old = self.app.domains["ai-hub-src-copy"]
        old.__dict__["_power"] = "Halted"
        del self.app.domains["ai-hub-src-copy"]
        self.app.clone_vm(src, "ai-hub-src-copy")
        self.assertNotEqual(self.app.domains["ai-hub-src-copy"].uuid, old.__dict__["_props"]["uuid"])
        restored.hold(self.app)
        self.assertEqual(len(hold_lines()), 2)

    def test_a_qube_whose_uuid_does_not_read_logs_every_failure(self):
        src = self.hub_made()
        self.app.clone_vm(src, "ai-hub-src-copy")
        self.app.fail.add(f"tag.add:{core.QUARANTINE}")
        with mock.patch.object(restored, "_failure_key", lambda vm, name: None):
            restored.hold(self.app)
            restored.hold(self.app)
        self.assertEqual(len([l for l in self.audit_lines() if l["args"].get("held")]), 2)

    def test_a_link_or_fifo_planted_at_a_failure_record_is_never_followed(self):
        # The pass must not write through a link planted at the record or its temporary name, nor
        # block on a FIFO there. Either way the failure is logged.
        src = self.hub_made()
        self.app.clone_vm(src, "ai-hub-src-copy")
        self.app.fail.add(f"tag.add:{core.QUARANTINE}")
        vm = self.app.domains["ai-hub-src-copy"]
        path = restored._failure_path("hold", "ai-hub-src-copy", restored._uuid(vm))
        victim = pathlib.Path(self.tmp) / "victim"
        victim.write_text("precious")
        os.symlink(victim, path)
        os.symlink(victim, f"{path}.{os.getpid()}.tmp")
        restored.hold(self.app)
        self.assertEqual(victim.read_text(), "precious")
        self.assertFalse(os.path.islink(path))                # replaced, not followed
        os.unlink(path)
        os.mkfifo(path)
        restored.hold(self.app)                               # no hang on the FIFO
        lines = [l for l in self.audit_lines() if l["args"].get("held")]
        self.assertEqual(len(lines), 2)

    def test_a_failure_record_that_cannot_be_written_still_logs_every_failure(self):
        src = self.hub_made()
        self.app.clone_vm(src, "ai-hub-src-copy")
        self.app.fail.add(f"tag.add:{core.QUARANTINE}")
        with mock.patch.object(restored.os, "replace", side_effect=PermissionError(13, "x")):
            restored.hold(self.app)
            restored.hold(self.app)
        self.assertEqual(len([l for l in self.audit_lines() if l["args"].get("held")]), 2)

    def test_accept_refuses_a_disposable_born_of_its_template(self):
        name = self.app.qubesd_call("ai-dvm", "admin.vm.CreateDisposable").decode()
        self.app.domains.clear_cache()
        with self.assertRaises(restored.ReviewError):
            restored.accept(self.app, name)

    def test_a_qube_out_of_scope_is_never_held(self):
        self.app.vm("operator-thing", labelled=False)
        self.assertEqual(restored.hold(self.app).held, [])
        self.assertNotIn(core.QUARANTINE, self.tags("operator-thing"))

    def test_a_label_it_cannot_read_is_left_for_the_next_run_and_reported(self):
        self.restore_worker()
        self.app.fail.add("feature.get:ai-osint-w9")
        held = restored.hold(self.app)
        self.assertEqual(held.held, [])
        self.assertTrue(held.unread)
        self.assertNotIn(core.QUARANTINE, self.tags("ai-osint-w9"))

    def test_the_pass_waits_for_a_create_in_flight_and_holds_what_routes_all_the_same(self):
        # A create holding the lock past the wait leaves the pass partly
        # judged, but a restored worker that routes on
        # its badges is held at once.
        self.restore_worker()
        fd = budget.acquire_create_lock()
        try:
            held = restored.hold(self.app, lock_wait=0.1)
        finally:
            os.close(fd)
        self.assertFalse(held.judged)
        self.assertIn(core.QUARANTINE, self.tags("ai-osint-w9"))
        self.assertEqual(held.held, ["ai-osint-w9"])
        rc, _, err = self.cli("gate", root=False)
        self.assertIn(core.QUARANTINE, self.tags("ai-osint-w9"))

    def test_the_services_refuse_a_held_qube_as_operand_and_as_reference(self):
        self.restore_worker()
        tpl = self.app.vm("ai-tpl-back", klass="TemplateVM", tags={"ai-managed"},
                          features={core.ID_FEATURE: "other"})
        restored.hold(self.app)
        r = self.call("qmcp.CloneAIManagedQube", {"source": "ai-osint-w9", "name": "ai-hub-c"})
        self.assertEqual(r, core.QUARANTINE_REFUSAL)
        r = self.call("qmcp.SpawnAIManagedQube", {"name": "ai-hub-s", "template": tpl.name})
        self.assertEqual(r, core.QUARANTINE_REFUSAL)

    def test_a_held_lead_is_no_principal(self):
        # A held hub is refused by the rulebook (test_policy_gate HubAsCaller).
        self.app.domains[LEAD].tags.add(core.QUARANTINE)
        self.assertEqual(self.call("qmcp.ListAIManagedQubes", {}, caller=LEAD), core.NOT_AUTHORIZED)
        self.app.domains[LEAD].tags.discard(core.QUARANTINE)
        self.assertTrue(self.call("qmcp.ListAIManagedQubes", {}, caller=LEAD)["ok"])

    def test_a_disposable_qubes_made_from_a_labelled_template_is_not_held(self):
        # Qubes copies a disposable template's features to its disposables (a
        # preloaded one, one launched by hand), so their label is the
        # template's UUID. Those clean themselves up, and Qubes leaves them out
        # of backups: such a qube is known, not restored.
        name = self.app.qubesd_call("ai-dvm", "admin.vm.CreateDisposable").decode()
        self.app.domains.clear_cache()
        disp = self.app.domains[name]
        self.assertEqual(dict.get(disp.features, core.ID_FEATURE), self.uuid("ai-dvm"))
        self.assertEqual(restored.hold(self.app).held, [])
        self.assertEqual(restored.review(self.app, None), [])
        # Teeth: a named disposable (no auto_cleanup), which a backup holds,
        # is held with the same label; so is one whose label is any other UUID.
        disp.__dict__["auto_cleanup"] = False
        self.assertEqual(restored.hold(self.app).held, [name])
        disp.tags.discard(core.QUARANTINE)
        disp.__dict__["auto_cleanup"] = True
        disp.features[core.ID_FEATURE] = "6a0b0b5e-0000-4000-8000-000000000000"
        self.assertEqual(restored.hold(self.app).held, [name])
        # And one whose template is no labelled one is held.
        disp.tags.discard(core.QUARANTINE)
        disp.features[core.ID_FEATURE] = self.uuid("ai-dvm")
        self.app.domains["ai-dvm"].features[core.ID_FEATURE] = "other"
        self.assertIn(name, restored.hold(self.app).held)

    def test_a_create_never_lifts_a_hold(self):
        from qmcp import birth
        vm = self.app.vm("ai-held-child", netvm=None, tags={"ai-managed", core.QUARANTINE})
        with self.assertRaises(RuntimeError):
            birth.stamp(birth.TagIO.for_vm(vm), set(), "qmcp-proj-p00")
        self.assertIn(core.QUARANTINE, self.tags("ai-held-child"))

    def test_a_held_template_is_refused_as_a_leads_or_an_approved_one(self):
        tpl = self.app.vm("ai-tpl-back", klass="TemplateVM", tags={"ai-managed"},
                          features={core.ID_FEATURE: "other"})
        restored.hold(self.app)
        with self.assertRaises(fleet.ProjectError):
            fleet._lead_template(self.app, tpl.name)
        with self.assertRaises(fleet.ProjectError):
            fleet._check_templates(self.app, [tpl.name])
        # Teeth: the same calls take a template that is not held.
        fleet._lead_template(self.app, "ai-debian-13")
        self.assertEqual(fleet._check_templates(self.app, ["ai-debian-13"]), ["ai-debian-13"])

    def test_a_lead_change_refuses_a_held_one_before_changing_anything(self):
        self.app.domains[LEAD].tags.add(core.QUARANTINE)
        before = pathlib.Path(projects.PROJECTS_PATH).read_text()
        for call in (lambda: fleet.remove_lead(self.app, "osint"),
                     lambda: fleet.set_lead(self.app, "osint", "template", "ai-debian-13",
                                            keep_old=True)):
            with self.assertRaises((fleet.ProjectError, fleet.RoleError)):
                call()
        self.assertEqual(pathlib.Path(projects.PROJECTS_PATH).read_text(), before)

    def test_a_lead_firewall_or_model_change_refuses_a_held_lead(self):
        # Teeth: the same change goes through while the lead is not held.
        fleet.set_lead_firewall(self.app, "osint", model="192.0.2.5:443")
        lead = self.app.domains[LEAD]
        lead.tags.add(core.QUARANTINE)
        model = self.app.vm("ai-hub-model", template=self.app.domains["debian-13"], netvm=None,
                            tags={"ai-managed", "qmcp-proj-p00"})
        before = (pathlib.Path(projects.PROJECTS_PATH).read_text(), lead.netvm,
                  frozenset(model.tags))
        for kw in ({"model": "192.0.2.6:443"}, {"accept_current": True},
                   {"rules": ["action=accept proto=tcp dsthost=192.0.2.6 dstports=443-443"]},
                   {"model_qube": "ai-hub-model"}):
            with self.assertRaises(fleet.ProjectError, msg=kw) as cm:
                fleet.set_lead_firewall(self.app, "osint", **kw)
            self.assertIn(fleet.HELD_WHY, str(cm.exception))
        self.assertEqual((pathlib.Path(projects.PROJECTS_PATH).read_text(), lead.netvm,
                          frozenset(model.tags)), before)
        # Taking a model qube away only takes authority, and leaves the lead alone.
        fleet.set_lead_firewall(self.app, "osint", model_qube="none")

    def test_a_lead_from_a_clone_or_promotion_refuses_a_held_template(self):
        # The new lead's template joins the approved list, as create's does.
        tpl = self.app.vm("ai-tpl-back", klass="TemplateVM", tags={"ai-managed"},
                          features={core.ID_FEATURE: "other"})
        self.app.vm("ai-hubr", template=tpl, netvm=None, tags={"ai-managed", "qmcp-proj-p00"})
        restored.hold(self.app)
        before = pathlib.Path(projects.PROJECTS_PATH).read_text()
        for source, name in (("clone", "ai-osint-lead2"), ("promote", None)):
            with self.assertRaises(fleet.ProjectError, msg=source) as cm:
                fleet.set_lead(self.app, "osint", source, "ai-hubr", lead_netvm="none",
                               keep_old=True, lead_name=name)
            self.assertIn(fleet.HELD_WHY, str(cm.exception))
        self.assertEqual(pathlib.Path(projects.PROJECTS_PATH).read_text(), before)
        # Teeth: once the template is accepted the same promotion approves it.
        restored.accept(self.app, "ai-tpl-back")
        fleet.set_lead(self.app, "osint", "promote", "ai-hubr", lead_netvm="none", keep_old=True)
        self.assertIn("ai-tpl-back", projects.find(projects.load(), "osint").templates)

    def test_a_lead_from_a_clone_or_promotion_refuses_a_template_waiting_for_review(self):
        # Not held yet (the gate's next pass would hold it): built on now, the
        # lead would escape that review.
        tpl = self.app.vm("ai-tpl-back", klass="TemplateVM", tags={"ai-managed"},
                          features={core.ID_FEATURE: "other"})
        self.app.vm("ai-hubr", template=tpl, netvm=None, tags={"ai-managed", "qmcp-proj-p00"})
        before = pathlib.Path(projects.PROJECTS_PATH).read_text()
        for source, name in (("clone", "ai-osint-lead2"), ("promote", None)):
            with self.assertRaises(fleet.ProjectError, msg=source) as cm:
                fleet.set_lead(self.app, "osint", source, "ai-hubr", lead_netvm="none",
                               keep_old=True, lead_name=name)
            self.assertIn(fleet.WAITS_WHY, str(cm.exception))
        self.assertEqual(pathlib.Path(projects.PROJECTS_PATH).read_text(), before)
        self.assertNotIn("ai-osint-lead2", self.app.domains)

    def test_a_clone_reads_its_template_again_under_the_locks(self):
        # Held after the plan read it (here: while the old lead was demoted):
        # the clone is refused before it is made.
        tpl = self.app.vm("ai-tpl-c", klass="TemplateVM", tags={"ai-managed"})
        self.app.vm("ai-hubr", template=tpl, netvm=None, tags={"ai-managed", "qmcp-proj-p00"})
        real = fleet._demote_lead

        def demote(*a, **kw):
            out = real(*a, **kw)
            tpl.tags.add(core.QUARANTINE)
            return out
        with mock.patch.object(fleet, "_demote_lead", demote):
            with self.assertRaises(fleet.ProjectError) as cm:
                fleet.set_lead(self.app, "osint", "clone", "ai-hubr", lead_netvm="none",
                               keep_old=True, lead_name="ai-osint-lead2")
        self.assertIn(fleet.HELD_WHY, str(cm.exception))
        self.assertNotIn("ai-osint-lead2", self.app.domains)

    def test_a_promotion_reads_its_template_again_under_the_locks(self):
        tpl = self.app.vm("ai-tpl-c", klass="TemplateVM", tags={"ai-managed"})
        self.app.vm("ai-hubr", template=tpl, netvm=None, tags={"ai-managed", "qmcp-proj-p00"})
        real = fleet._demote_lead

        def demote(*a, **kw):
            out = real(*a, **kw)
            tpl.tags.add(core.QUARANTINE)
            return out
        with mock.patch.object(fleet, "_demote_lead", demote):
            with self.assertRaises(fleet.ProjectError) as cm:
                fleet.set_lead(self.app, "osint", "promote", "ai-hubr", lead_netvm="none",
                               keep_old=True)
        self.assertIn(fleet.HELD_WHY, str(cm.exception))
        self.assertEqual(self.app.domains["ai-hubr"].tags.raw() & {"qmcp-lead"}, set())

    def test_a_dump_sink_refuses_a_default_template_waiting_for_review(self):
        tpl = self.app.vm("ai-tpl-d", klass="TemplateVM", tags={"ai-managed"},
                          features={core.ID_FEATURE: "other"})
        self.app.default_template = tpl
        with self.assertRaises(fleet.ProjectError) as cm:
            fleet.add_dump(self.app, "p00")
        self.assertIn(fleet.WAITS_WHY, str(cm.exception))
        self.assertNotIn("hub-dump", self.app.domains)
        restored.hold(self.app)
        with self.assertRaises(fleet.ProjectError) as cm:
            fleet.add_dump(self.app, "p00")
        self.assertIn(fleet.HELD_WHY, str(cm.exception))
        # Teeth: an accepted template takes the sink.
        restored.accept(self.app, "ai-tpl-d")
        fleet.add_dump(self.app, "p00")
        self.assertIn("hub-dump", self.app.domains)

    def test_no_badge_goes_on_a_badged_qube_with_no_label_before_the_gate_holds_it(self):
        vm = self.app.vm("ai-nolabel", netvm=None, tags={"ai-managed", "qmcp-proj-p00"},
                         labelled=False)
        with self.assertRaises(restored.NotReviewed):
            fleet._set_tags(vm, add={"qmcp-proj-p01"}, remove={"qmcp-proj-p00"})
        self.assertIsNone(self.label("ai-nolabel"))
        self.assertEqual(self.tags("ai-nolabel") & {"qmcp-proj-p00", "qmcp-proj-p01"},
                         {"qmcp-proj-p00"})
        # Teeth: a qube with no badge is labelled afresh and badged.
        plain = self.app.vm("ai-plain", netvm=None, tags=set(), labelled=False)
        fleet._set_tags(plain, add={"ai-managed"})
        self.assertEqual(self.label("ai-plain"), self.uuid("ai-plain"))

    def test_the_operator_commands_refuse_a_held_qube(self):
        self.restore_worker()
        g = self.app.vm("ai-g-back", netvm=None, tags={"ai-managed", "qmcp-guarded"},
                        features={core.ID_FEATURE: "other"})
        restored.hold(self.app)
        for call in (lambda: fleet.manage(self.app, "ai-g-back"),
                     lambda: fleet.guard(self.app, "ai-osint-w9")):
            with self.assertRaises(fleet.RoleError):
                call()
        with self.assertRaises(fleet.ProjectError):
            fleet._move(fleet.Report(), self.app, "ai-osint-w9", "p00", True)
        self.assertEqual(g.get_power_state(), "Halted")


class Review(ToolsBase):
    def back(self, name, tags):
        return self.app.vm(name, netvm=None, tags=set(tags) | {"ai-managed"},
                           features={core.ID_FEATURE: "old"})

    def test_review_says_what_each_came_back_as_and_whether_it_agrees(self):
        self.app.domains[LEAD].features[core.ID_FEATURE] = "old"     # the recorded lead, restored
        self.back("ai-old-lead", {"qmcp-lead", "qmcp-lead-p01"})
        self.back("ai-gone-w", {"qmcp-proj-p09"})
        self.back("ai-hubq2", {"qmcp-proj-p00"})
        rows = {r["name"]: r for r in restored.review(self.app, self.records())}
        self.assertEqual((rows[LEAD]["role"], rows[LEAD]["agrees"]), ("lead of p01", True))
        self.assertFalse(rows["ai-old-lead"]["agrees"])
        self.assertIn(f"names {LEAD} as lead", rows["ai-old-lead"]["why"][0])
        self.assertEqual(rows["ai-gone-w"]["why"], ["no project holds p09"])
        self.assertTrue(rows["ai-hubq2"]["agrees"])
        self.assertEqual(rows["ai-hubq2"]["label"], "another qube's")
        self.assertNotIn("ai-osint-w1", rows)

    def test_accept_labels_first_then_lifts_the_hold_and_keeps_the_badges(self):
        self.back("ai-x", {"qmcp-proj-p00"})
        restored.hold(self.app)
        self.app.fail.add("feature.set")
        with self.assertRaises(Exception):
            restored.accept(self.app, "ai-x")
        self.assertIn(core.QUARANTINE, self.tags("ai-x"))
        self.app.fail.discard("feature.set")
        restored.accept(self.app, "ai-x")
        self.assertEqual(self.label("ai-x"), self.uuid("ai-x"))
        self.assertEqual(self.tags("ai-x") - {"created-by-dom0"}, {"ai-managed", "qmcp-proj-p00"})
        self.assertEqual(restored.hold(self.app).held, [])

    def test_reject_takes_the_routed_badges_off_before_the_hold(self):
        self.back("ai-y", {"qmcp-proj-p01"})
        restored.hold(self.app)
        self.app.fail.add("tag.discard:" + core.QUARANTINE)
        with self.assertRaises(Exception):
            restored.reject(self.app, "ai-y")
        # 2.0: ai-managed comes off last, after the hold, so a hold that does
        # not come off leaves it held and in AI space, its routed badge gone.
        self.assertEqual(self.tags("ai-y") & {"ai-managed", "qmcp-proj-p01", core.QUARANTINE},
                         {core.QUARANTINE, "ai-managed"})
        self.app.fail.discard("tag.discard:" + core.QUARANTINE)
        restored.reject(self.app, "ai-y")
        self.assertFalse(restored.in_scope(self.tags("ai-y")))

    def test_the_hold_comes_off_last_whatever_sorts_after_it(self):
        # `qmcp-zz` sorts after `qmcp-quarantine`: a removal that took the
        # hold off with the rest would take it off first, and a failure on the
        # next badge would leave the qube unheld with a badge still on.
        if names.INSTANCE is not None:
            self.skipTest("instance N strips only its badge grammar, and none of its badges "
                          "sorts after N-quarantine")
        zz = core.QUARANTINE.replace("quarantine", "zz")
        self.back("ai-w", {"qmcp-proj-p01", zz})
        restored.hold(self.app)
        self.app.fail.add("tag.discard:" + zz)
        with self.assertRaises(Exception):
            restored.reject(self.app, "ai-w")
        self.assertIn(core.QUARANTINE, self.tags("ai-w"))

    def test_revoke_refuses_a_held_qube(self):
        self.back("ai-rv", set())
        restored.hold(self.app)
        with self.assertRaises(fleet.RoleError) as cm:
            fleet.revoke(self.app, "ai-rv")
        self.assertIn("reject it instead", str(cm.exception))
        self.assertIn(core.QUARANTINE, self.tags("ai-rv"))

    def test_a_label_that_cannot_be_read_is_never_none_waiting(self):
        def check():
            out = []
            restored.findings(self.app, lambda *f: out.append(f))
            return out
        # Teeth: a fleet with every label its own passes.
        self.assertEqual(check(), [("pass", "restored qubes", "none waiting for review")])
        self.app.fail.add("feature.get:ai-osint-w1")
        self.assertEqual([f[0] for f in check()], ["error"])

    def test_reject_refuses_the_hub_and_its_stop_stays(self):
        # The hub is the hub by its file: a reject would strip the gate's stop
        # and leave it a caller. Accept keeps the stop.
        hub = self.app.domains[HUB]
        for t in (projects.BLOCKED, core.QUARANTINE):
            hub.tags.add(t)
        hub.features[core.ID_FEATURE] = "old"
        before = set(hub.tags.raw())
        with self.assertRaisesRegex(restored.ReviewError, "is the hub"):
            restored.reject(self.app, HUB)
        self.assertEqual(set(hub.tags.raw()), before)
        rc, _, err = self.cli("restored", "reject", HUB)
        self.assertEqual(rc, 1, err)
        self.assertIn("qmcp restored accept", err)

    def test_reject_refuses_while_the_hub_file_does_not_read(self):
        self.back("ai-a", {"qmcp-proj-p00"})
        restored.hold(self.app)
        os.unlink(core.HUB_PATH)
        with self.assertRaisesRegex(restored.ReviewError, "may be the hub"):
            restored.reject(self.app, "ai-a")
        self.assertIn(core.QUARANTINE, self.app.domains["ai-a"].tags.raw())

    def test_accept_and_reject_refuse_a_qube_not_waiting(self):
        for name in ("ai-osint-w1", "personal"):
            for act in (restored.accept, restored.reject):
                with self.assertRaises(restored.ReviewError, msg=(name, act.__name__)):
                    act(self.app, name)

    def test_accept_all_and_the_audit_lines(self):
        for n in ("ai-a", "ai-b"):
            self.back(n, {"qmcp-proj-p00"})
        restored.hold(self.app)
        rc, out, _ = self.cli("restored", "list", "--json", root=False)
        self.assertEqual(sorted(r["name"] for r in json.loads(out) if r["held"]), ["ai-a", "ai-b"])
        before = len(self.audit_lines())
        rc, out, _ = self.cli("restored", "accept", "--all")
        self.assertEqual(rc, 0, out)
        self.assertEqual(restored.review(self.app, {}), [])
        # One line per qube it accepted, naming it: `--all` alone names none.
        lines = self.audit_lines()[before:]
        self.assertEqual([(x["service"], x["args"], x["ok"]) for x in lines],
                         [("qmcp restored accept", {"qubes": [n], "all": True}, True)
                          for n in ("ai-a", "ai-b")])
        rc, out, _ = self.cli("restored", "accept", "--all")
        self.assertEqual((rc, out.strip()), (0, "nothing is held"))
        self.assertEqual(self.audit_lines()[-1]["args"], {"qubes": [], "all": True})

    def test_accept_all_never_says_nothing_is_held_over_a_qube_it_cannot_read(self):
        for n in ("ai-a", "ai-b"):
            self.back(n, {"qmcp-proj-p00"})
        restored.hold(self.app)
        self.app.fail.add("tag.List:ai-b")
        rc, out, err = self.cli("restored", "accept", "--all")
        self.app.fail.clear()
        self.assertEqual(rc, 1, err)
        self.assertIn("ai-a: accepted", out)
        self.assertIn("ai-b cannot be read now", err)
        self.assertIn(core.QUARANTINE, self.app.domains["ai-b"].tags.raw())
        # And with nothing else held: refused, never "nothing is held".
        self.app.fail.add("tag.List:ai-b")
        rc, out, err = self.cli("restored", "accept", "--all")
        self.app.fail.clear()
        self.assertEqual(rc, 1)
        self.assertNotIn("nothing is held", out)

    def test_operator_lines_hold_every_option_and_say_how_many_names_were_cut(self):
        def line(*argv):
            return cli.operator_line(cli.build_parser().parse_args(list(argv)))
        names = [f"ai-q{i}" for i in range(40)]
        qubes = line("restored", "accept", *names)[1]["qubes"]
        self.assertEqual(qubes, names[:32] + ["and 8 more"])
        self.assertEqual(line("restored", "accept", *names[:32])[1]["qubes"], names[:32])

    def test_unreadable_records_make_agreement_not_known_never_no(self):
        self.back("ai-n", {"qmcp-proj-p01"})
        [row] = restored.review(self.app, None)
        self.assertEqual((row["agrees"], row["why"]), (None, None))
        pathlib.Path(projects.PROJECTS_PATH).write_text("{not json")
        rc, out, err = self.cli("restored", "list", "--json", root=False)
        self.assertEqual(rc, 0)
        self.assertIn("cannot be read", err)
        self.assertEqual([(r["agrees"], r["why"]) for r in json.loads(out)], [(None, None)])

    def test_a_held_qube_whose_label_is_its_own_is_still_listed_and_checked(self):
        # An accept that labelled it and stopped before lifting the hold.
        self.app.domains["ai-hubq"].tags.add(core.QUARANTINE)
        [row] = restored.review(self.app, self.records())
        self.assertEqual((row["name"], row["held"], row["label"]), ("ai-hubq", True, "its own"))
        out = []
        restored.findings(self.app, lambda *a: out.append(a))
        self.assertEqual([o[0] for o in out], ["warn"])
        restored.accept(self.app, "ai-hubq")
        self.assertNotIn(core.QUARANTINE, self.tags("ai-hubq"))

    def test_reject_removes_the_label_and_manage_then_labels_it_afresh(self):
        self.back("ai-r", {"qmcp-proj-p00"})
        restored.hold(self.app)
        restored.reject(self.app, "ai-r")
        self.assertIsNone(self.label("ai-r"))
        fleet.manage(self.app, "ai-r")
        self.assertEqual(self.label("ai-r"), self.uuid("ai-r"))
        self.assertEqual(restored.hold(self.app).held, [])

    def test_manage_and_guard_refuse_a_badged_copy_not_yet_held(self):
        g = self.back("ai-g", {"qmcp-guarded"})
        for act in (fleet.manage, fleet.guard):
            with self.assertRaises(fleet.RoleError, msg=act.__name__) as cm:
                act(self.app, "ai-g")
            self.assertIn("missing or another qube's", str(cm.exception))
        # A badged qube with no label at all is refused the same way.
        self.app.vm("ai-nolabel", netvm=None, tags={"ai-managed", "qmcp-guarded"}, labelled=False)
        with self.assertRaises(fleet.RoleError):
            fleet.manage(self.app, "ai-nolabel")
        self.assertEqual(self.label("ai-g"), "old")         # never laundered
        # Teeth: a plain qube with another qube's label is the operator's to bring in.
        self.app.vm("plain-old", netvm=None, features={core.ID_FEATURE: "old"})
        fleet.manage(self.app, "plain-old")
        self.assertEqual(self.label("plain-old"), self.uuid("plain-old"))
        del g

    def test_accept_takes_exactly_the_names_given(self):
        for n in ("ai-a", "ai-b", "ai-c"):
            self.back(n, {"qmcp-proj-p00"})
        restored.hold(self.app)
        rc, out, _ = self.cli("restored", "accept", "ai-a", "ai-b")
        self.assertEqual(rc, 0, out)
        self.assertEqual([r["name"] for r in restored.review(self.app, None)], ["ai-c"])
        line = self.audit_lines()[-1]
        self.assertEqual((line["args"]["qubes"], line["args"]["all"]), (["ai-a", "ai-b"], False))
        rc, _, err = self.cli("restored", "accept", "ai-c", "--all")
        self.assertNotEqual(rc, 0)
        self.assertIn(core.QUARANTINE, self.tags("ai-c"))

    def test_the_check_items(self):
        out = []
        restored.findings(self.app, lambda *a: out.append(a))
        self.assertEqual([o[0] for o in out], ["pass"])
        self.back("ai-z", {"qmcp-proj-p00"})
        out = []
        restored.findings(self.app, lambda *a: out.append(a))
        self.assertEqual([o[0] for o in out], ["fail"])
        restored.hold(self.app)
        out = []
        restored.findings(self.app, lambda *a: out.append(a))
        self.assertEqual([o[0] for o in out], ["warn"])


# ======================================================================= operator files

class Setup(ToolsBase):
    """`qmcp setup` on a fresh qmcp-mgmt: what the base wrote is taken away
    first, so each test starts with no hub file, caps or records."""

    def setUp(self):
        super().setUp()
        for path in (core.HUB_PATH, budget.CAP_PATH, budget.PRIVATE_CAP_PATH,
                     projects.PROJECTS_PATH):
            if os.path.lexists(path):
                os.unlink(path)

    def test_a_fresh_qmcp_mgmt_is_set_up_once_with_the_hub_written_last(self):
        from qmcp import names
        order = []
        real, real_save = opfiles._write, projects.save

        def track(path, text, mode=0o600):
            order.append(os.path.basename(path))
            return real(path, text, mode)

        def track_save(records, path=None):
            order.append("projects.json")
            return real_save(records, path)
        with mock.patch.object(opfiles, "_write", track), \
                mock.patch.object(projects, "save", track_save):
            rc, out, err = self.cli("setup", "--pool-cap", "900G", "--private-cap", "5G")
        self.assertEqual(rc, 0, err)
        self.assertEqual(core.read_hub(), names.HUB)
        self.assertEqual(budget.read_cap(), 900 * GiB)
        self.assertEqual(budget.read_private_cap(), 5 * GiB)
        self.assertTrue(os.path.exists(projects.PROJECTS_PATH))
        self.assertEqual(set(projects.load()) - {"p00"}, set())
        self.assertEqual(order, ["projects.json", "pool-cap", "private-cap",
                                 os.path.basename(core.HUB_PATH)])
        self.assertIn(f"hub: {names.HUB}", out)
        line = self.audit_lines()[-1]
        self.assertEqual((line["caller"], line["service"], line["ok"]),
                         ("operator", "qmcp setup", True))
        # Once: the caps then change with settings set, and nothing is rewritten.
        rc, out, err = self.cli("setup", "--pool-cap", "1T", "--private-cap", "1G")
        self.assertEqual(rc, 1)
        self.assertIn("set up already", err)
        self.assertIn("nothing was changed", err)
        self.assertEqual(budget.read_cap(), 900 * GiB)

    def test_a_run_cut_short_writes_no_hub_and_is_finished_by_running_it_again(self):
        real = opfiles._write

        def no_room(path, text, mode=0o600):
            if path == budget.PRIVATE_CAP_PATH:
                raise OSError(28, "No space left")
            return real(path, text, mode)
        with mock.patch.object(opfiles, "_write", no_room):
            rc, out, err = self.cli("setup", "--pool-cap", "900G", "--private-cap", "5G")
        self.assertEqual(rc, 1)
        self.assertIn("run qmcp setup again", err)
        self.assertIn(f"pool-cap: {900 * GiB}", out)
        self.assertIsNone(core.read_hub())
        rc, out, err = self.cli("setup", "--pool-cap", "900G", "--private-cap", "5G")
        self.assertEqual(rc, 0, err)
        self.assertIsNotNone(core.read_hub())

    def test_a_hub_file_that_names_no_hub_grants_nothing_and_setup_writes_it_again(self):
        from qmcp import names
        hub = pathlib.Path(core.HUB_PATH)
        for shape in ("empty", "garbage", "other", "dangling"):
            with self.subTest(shape):
                if os.path.lexists(hub):
                    hub.unlink()
                if shape == "dangling":
                    hub.symlink_to(hub.with_name("no-such-file"))
                else:
                    hub.write_text({"empty": "", "garbage": "!!\n",
                                    "other": "ai-osint-lead\n"}[shape])
                self.assertIsNone(core.read_hub())          # no caller is the hub
                rc, out, err = self.cli("setup", "--pool-cap", "900G", "--private-cap", "5G")
                self.assertEqual(rc, 0, err)
                self.assertFalse(hub.is_symlink())
                self.assertEqual(core.read_hub(), names.HUB)

    def test_records_already_there_are_kept_and_bad_sizes_change_nothing(self):
        projects.save({})
        before = pathlib.Path(projects.PROJECTS_PATH).stat().st_mtime_ns
        for argv in (("--pool-cap", "900G", "--private-cap", "1000G"),
                     ("--pool-cap", "x", "--private-cap", "1G"),
                     # Below the disk the fixture's AI space already holds.
                     ("--pool-cap", "1K", "--private-cap", "1K")):
            rc, _, err = self.cli("setup", *argv)
            self.assertEqual(rc, 1, argv)
            self.assertIn("nothing was changed", err)
            self.assertIsNone(core.read_hub())
        rc, out, err = self.cli("setup", "--pool-cap", "900G", "--private-cap", "1G")
        self.assertEqual(rc, 0, err)
        self.assertNotIn("projects.json", out)
        self.assertEqual(pathlib.Path(projects.PROJECTS_PATH).stat().st_mtime_ns, before)


class OpFiles(ToolsBase):
    def test_settings_set_writes_each_part_and_refuses_what_the_command_would(self):
        opfiles.settings_set(self.app, pool_cap="900G", private_cap="5G")
        self.assertEqual(budget.read_cap(), 900 * GiB)
        self.assertEqual(budget.read_private_cap(), 5 * GiB)
        opfiles.settings_set(self.app, birth_egress="ai-net-router")
        self.assertEqual(pathlib.Path(fleet.birth.BIRTH_EGRESS_PATH).read_text(), "ai-net-router\n")
        opfiles.settings_set(self.app, birth_egress="none")
        self.assertFalse(os.path.exists(fleet.birth.BIRTH_EGRESS_PATH))
        for kw in ({}, {"pool_cap": "1K"}, {"pool_cap": "x"}, {"birth_egress": "personal"},
                   {"birth_egress": "../etc"}):
            with self.assertRaises(opfiles.OpFilesError, msg=kw):
                opfiles.settings_set(self.app, **kw)
        self.assertEqual(budget.read_cap(), 900 * GiB)

    def test_settings_set_says_what_it_wrote_before_a_failure_and_names_a_busy_lock(self):
        real = opfiles._write
        calls = []

        def second_fails(path, text, mode=0o600):
            calls.append(path)
            if len(calls) == 2:
                raise OSError(28, "No space left")
            return real(path, text, mode)
        with mock.patch.object(opfiles, "_write", second_fails):
            rc, out, err = self.cli("settings", "set", "--pool-cap", "900G", "--private-cap", "5G")
        self.assertEqual(rc, 1)
        self.assertEqual(out.splitlines(), [f"pool-cap: {900 * GiB}"])
        self.assertIn("private-cap could not be written (OSError)", err)
        self.assertNotIn("nothing was changed", err)
        self.assertEqual(budget.read_cap(), 900 * GiB)
        with projects.Locked():
            # Another command holds the records' lock; this one gives up soon.
            with mock.patch.object(projects.Locked.__init__, "__defaults__", (None, 0.1)):
                rc, out, err = self.cli("settings", "set", "--pool-cap", "800G")
        self.assertEqual(rc, 1)
        self.assertIn("another qmcp project command holds the lock; nothing was changed", err)
        self.assertNotIn("RuntimeError", err)
        self.assertEqual(budget.read_cap(), 900 * GiB)

    def test_birth_egress_whose_lookup_fails_is_not_a_missing_qube(self):
        self.app.fail_reads("lookup:ai-net-router", "fail")
        with self.assertRaises(opfiles.OpFilesError) as cm:
            opfiles.settings_set(self.app, birth_egress="ai-net-router")
        self.assertEqual(self.app.failed["lookup:ai-net-router"], 1)
        self.assertIn("cannot be read", str(cm.exception))
        self.assertNotIn("is not an enrolled gateway", str(cm.exception))
        self.assertFalse(os.path.exists(fleet.birth.BIRTH_EGRESS_PATH))
        self.app.fail.add("tag.List:ai-net-router")
        with self.assertRaisesRegex(opfiles.OpFilesError, "cannot be read") as cm:
            opfiles.settings_set(self.app, birth_egress="ai-net-router")
        self.assertNotIn("is not an enrolled gateway", str(cm.exception))
        self.assertFalse(os.path.exists(fleet.birth.BIRTH_EGRESS_PATH))
        self.app.fail.discard("tag.List:ai-net-router")
        opfiles.settings_set(self.app, birth_egress="ai-net-router")          # the control

    def test_birth_egress_refuses_a_held_gateway(self):
        self.app.domains["ai-net-router"].tags.add(core.QUARANTINE)
        with self.assertRaises(opfiles.OpFilesError) as cm:
            opfiles.settings_set(self.app, birth_egress="ai-net-router")
        self.assertIn("held", str(cm.exception))

    def test_the_cli_lines(self):
        rc, out, _ = self.cli("settings", "set", "--pool-cap", "800G")
        self.assertEqual(rc, 0, out)
        line = self.audit_lines()[-1]
        self.assertEqual((line["service"], line["args"]["pool_cap"]), ("qmcp settings set", "set"))
        before = len(self.audit_lines())
        self.cli("settings", "--json", root=False)
        self.cli("restored", "list", root=False)
        self.assertEqual(len(self.audit_lines()), before)

class UsageText(unittest.TestCase):
    def test_the_modules_usage_names_every_command(self):
        import argparse
        usage = cli.__doc__.split("\n\n")[1]
        words = set(usage.replace("|", " ").replace("/", " ").split())
        parser = cli.build_parser()
        sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
        self.assertEqual(sorted(set(sub.choices) - words), [])


if __name__ == "__main__":
    unittest.main()


class RunAsOneUser(ToolsBase):
    """qmcp-mgmt runs everything as one user: root would leave files that
    user cannot open, so the command refuses root before it does anything."""

    def test_the_command_refuses_root(self):
        rc, out, err = self.cli("settings", root=True)
        self.assertEqual(rc, 1)
        self.assertIn("never as root", err)
        self.assertEqual(out, "")
