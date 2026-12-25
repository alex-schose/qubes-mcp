"""The services, the funnel and the hub server: regression tests. Every
test here failed on the tree before its fix, and runs against tests/fakequbes.py
and the policy gate, as test_projects.py and test_library.py do.
"""
from __future__ import annotations

import pathlib
import sys
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))

from qmcp import budget, core, fleet, gateways, projects, services  # noqa: E402
from test_projects import LEAD, ProjectBase  # noqa: E402


class LeadReplacedUnderItsName(ProjectBase):
    """A principal is bound to the lead qube that sent the call (its
    UUID), not to its name, which `qmcp project lead` reuses."""

    def _replace_lead(self):
        rep = fleet.set_lead(self.app, "osint", "template", "ai-debian-13", lead_netvm="none")
        self.assertIn("p01: lead ai-osint-lead (created)", list(rep))

    def test_a_create_waiting_on_the_create_lock_is_refused_after_the_lead_changed(self):
        real = budget.acquire_create_lock
        state = {"done": False}
        old = self.app.domains[LEAD].uuid

        def waiting(*a, **kw):
            if not state["done"]:
                state["done"] = True
                self._replace_lead()
                self.assertNotEqual(self.app.domains[LEAD].uuid, old)
            return real(*a, **kw)

        with mock.patch.object(services.budget, "acquire_create_lock", waiting):
            r = self.lcall("qmcp.SpawnAIManagedQube",
                           {"name": "ai-osint-planted", "template": "ai-debian-13",
                            "netvm": None})
        self.assertTrue(state["done"])
        self.assertEqual(r, core.NOT_AUTHORIZED)
        self.assertIsNone(self.app.domains._any("ai-osint-planted"))

    def test_a_request_still_arriving_when_the_lead_changed_is_refused(self):
        real = core.read_request

        def slow_read(stream, *a, **kw):
            # The old lead's request is still being read (up to 15 s) while
            # the operator replaces it under the same name.
            self._replace_lead()
            return real(stream, *a, **kw)

        with mock.patch.object(core, "read_request", slow_read):
            r = self.lcall("qmcp.SpawnAIManagedQube",
                           {"name": "ai-osint-planted", "template": "ai-debian-13",
                            "netvm": None})
        self.assertEqual(r, core.NOT_AUTHORIZED)
        self.assertIsNone(self.app.domains._any("ai-osint-planted"))

    def test_the_new_lead_itself_is_a_principal(self):
        self._replace_lead()
        self.app.domains[LEAD].start()
        self.assertTrue(self.lcall("qmcp.ListAIManagedQubes")["ok"])

    def test_the_lead_unchanged_still_creates(self):
        r = self.lcall("qmcp.SpawnAIManagedQube",
                       {"name": "ai-osint-fine", "template": "ai-debian-13", "netvm": None})
        self.assertTrue(r["ok"], r)


class ARealLeadUnderLoad(ProjectBase):
    """Measured on the box (2026-12-23): under 8 + 16 held calls a real lead was answered
    "caller is not a qmcp principal". The only paths to that answer for a lead
    whose record and badges agree are a record file that does not read (no
    writer ran) and a qubesd read of its badges that failed, which
    `core.principal` turned into that answer (the same run's GetPoolStats
    failed three qubesd reads the same way). A failed read is no answer about
    who the caller is: it is refused as a read that failed."""

    def test_a_failed_badge_read_is_a_read_failure_not_a_verdict(self):
        self.app.fail_reads("admin.vm.tag.List", "fail")
        r = self.lcall("qmcp.ListAIManagedQubes")
        self.assertEqual(r, {"ok": False, "error": "read failed"})
        self.assertNotEqual(r, core.NOT_AUTHORIZED)
        # The read is not sticky: the next call is a principal's.
        self.assertTrue(self.lcall("qmcp.ListAIManagedQubes")["ok"])

    def test_a_failed_uuid_read_is_a_read_failure_too(self):
        for pattern in ("fail", "ok fail"):     # at the call's start, and with the badges
            self.app.fail_reads("admin.vm.property.Get", pattern)
            r = self.lcall("qmcp.ListAIManagedQubes")
            self.assertEqual(r, {"ok": False, "error": "read failed"}, pattern)

    def test_a_state_changing_call_refused_so_is_not_logged(self):
        # Refused before the caller is known to be a principal: changes
        # nothing, and is not on the log (it would let a caller fill it).
        self.app.fail_reads("admin.vm.tag.List", "fail")
        before = len(self.audit_lines())
        r = self.lcall("qmcp.LifecycleAIManaged", {"name": "ai-osint-w1", "action": "start"})
        self.assertEqual(r, {"ok": False, "error": "read failed"})
        self.assertEqual(len(self.audit_lines()), before)

    def test_records_that_do_not_read_bind_nothing_and_refuse_the_lead(self):
        pathlib.Path(projects.PROJECTS_PATH).write_text("{not json")
        self.assertIs(core.sender_uuid(self.app, LEAD, "mcp-control"), core.SENDER_UNREAD)
        self.assertEqual(self.lcall("qmcp.ListAIManagedQubes"), {"ok": False, "error": "read failed"})

    def test_records_unread_at_the_start_and_read_later_still_refuse(self):
        # The records fail for the sender's read and read again by the time
        # the caller is checked: the start's failed read is still no answer.
        real = projects.load
        calls = []

        def load(*a, **kw):
            calls.append(1)
            if len(calls) == 1:
                raise projects.ProjectsUnreadable("torn")
            return real(*a, **kw)
        with mock.patch.object(projects, "load", side_effect=load):
            r = self.lcall("qmcp.ListAIManagedQubes")
        self.assertEqual(r, {"ok": False, "error": "read failed"})
        self.assertGreater(len(calls), 1)               # read again, and refused anyway
        self.assertTrue(self.lcall("qmcp.ListAIManagedQubes")["ok"])

    def test_a_domain_list_that_does_not_read_ends_no_p00_chain(self):
        class Broken:
            def __iter__(self):
                raise core.Unreadable("list")
        with mock.patch.object(self.app, "domains", Broken()):
            self.assertEqual(gateways.usable_names(self.app), frozenset())

    def test_badges_that_do_not_agree_are_still_no_principal(self):
        self.app.domains[LEAD].tags.discard("qmcp-lead-p01")
        self.assertEqual(self.lcall("qmcp.ListAIManagedQubes"), core.NOT_AUTHORIZED)

    def test_a_caller_no_record_names_costs_no_qubesd_read(self):
        self.app.vm("ai-rogue", tags={"ai-managed", "qmcp-lead", "qmcp-lead-p05"})
        self.app.calls.clear()
        self.assertEqual(self.lcall("qmcp.ListAIManagedQubes", lead="ai-rogue"),
                         core.NOT_AUTHORIZED)
        self.assertEqual(self.app.calls, [])


class AuditErrorIsClipped(unittest.TestCase):
    """No text a caller or a qube controls puts a long line on the log."""

    def test_the_audit_error_is_clipped_whatever_the_service(self):
        call = core.Call("qmcp.X")
        self.assertEqual(len(core._audit_error(call, {"error": "x" * 100000})),
                         core.AUDIT_ERROR_MAX + len("...(clipped)"))
        self.assertEqual(core._audit_error(call, {"error": "short"}), "short")
        self.assertIsNone(core._audit_error(call, {"ok": True}))


class DisposableNetworkIsExplicit(ProjectBase):
    """A disposable of a template whose netvm follows the global
    default followed it too (qubesd copies only explicit properties)."""

    def setUp(self):
        super().setUp()
        router = self.app.domains["ai-net-router"]
        self.app.default_netvm = router             # an enrolled gateway, so the create passes
        dvmt = self.app.domains["ai-dvm"]
        self.assertIn("netvm", dvmt.__dict__["_defaults"])
        self.assertEqual(dvmt._props["netvm"], router)

    def test_a_kept_disposable_does_not_follow_the_global_default(self):
        r = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm", "keep": True})
        self.assertTrue(r["ok"], r)
        disp = self.app.domains._any(r["name"])
        self.assertFalse(disp.property_is_default("netvm"))
        self.assertEqual(disp._props["netvm"].name, "ai-net-router")
        # The global default moves; the disposable does not.
        self.app.default_netvm = self.app.domains["sys-firewall"]
        self.assertEqual(disp._props["netvm"].name, "ai-net-router")

    def test_the_fake_copies_only_explicit_properties(self):
        # Teeth for the fake itself: what qubesd does (measured).
        name = self.app.qubesd_call("ai-dvm", "admin.vm.CreateDisposable").decode()
        self.assertTrue(self.app.domains._any(name).property_is_default("netvm"))
        dvmt = self.app.domains["ai-dvm"]
        dvmt.__dict__["_defaults"].discard("netvm")
        name = self.app.qubesd_call("ai-dvm", "admin.vm.CreateDisposable").decode()
        self.assertFalse(self.app.domains._any(name).property_is_default("netvm"))


class DisposableQubesMadeIsRemovable(ProjectBase):
    """A disposable Qubes makes itself copies its template's features, its
    label included: it waits for no review, so the hub removes it as any qube
    it operates."""

    def setUp(self):
        super().setUp()
        dvmt = self.app.domains["ai-dvm"]
        # The operator launches a disposable of it from the Qubes menu:
        # Qubes' CreateDisposable, not qmcp's service.
        self.disp = self.app.qubesd_call("ai-dvm", "admin.vm.CreateDisposable").decode()
        self.app.domains.clear_cache()
        vm = self.app.domains._any(self.disp)
        self.assertEqual(dict.get(vm.features, "qmcp-id"), dvmt.uuid)

    def test_the_hub_removes_a_disposable_qubes_made_itself(self):
        r = self.call("qmcp.LifecycleAIManaged", {"name": self.disp, "action": "remove"})
        self.assertEqual(r, {"ok": True})
        self.assertIsNone(self.app.domains._any(self.disp))

    def test_one_whose_template_label_is_not_the_templates_is_refused(self):
        # Teeth: the same disposable with a label naming no qube it was born
        # of waits for review, and is refused.
        dict.__setitem__(self.app.domains._any(self.disp).features, "qmcp-id", "other")
        r = self.call("qmcp.LifecycleAIManaged", {"name": self.disp, "action": "remove"})
        self.assertEqual(r, core.QUARANTINE_REFUSAL)
        self.assertIsNotNone(self.app.domains._any(self.disp))

    def test_a_disposable_qmcp_made_is_still_removable(self):
        r = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm", "keep": True})
        self.assertTrue(r["ok"], r)
        self.app.domains.clear_cache()
        r = self.call("qmcp.LifecycleAIManaged", {"name": r["name"], "action": "remove"})
        self.assertTrue(r["ok"], r)


class CloneOnAnotherInstancesTemplate(ProjectBase):
    """A clone's base template is refused when another instance
    reaches or holds it, as a spawn's template is (`core.reference`)."""

    def test_a_clone_of_a_qube_on_a_template_instance_2_manages_is_refused(self):
        tpl = self.app.domains["ai-debian-13"]
        tpl.tags.add("i2-managed")
        spawn = self.call("qmcp.SpawnAIManagedQube",
                          {"name": "ai-hub-x", "template": "ai-debian-13", "netvm": None})
        self.assertFalse(spawn["ok"])
        r = self.call("qmcp.CloneAIManagedQube", {"source": "ai-work2", "name": "ai-hub-copy"})
        self.assertEqual(r, {"ok": False,
                             "error": "the source's template belongs to another qmcp instance"})
        self.assertIsNone(self.app.domains._any("ai-hub-copy"))

    def test_another_instances_hold_marker_is_refused_too(self):
        self.app.domains["ai-debian-13"].tags.update({"mcp-held", "i2-quarantine"})
        r = self.call("qmcp.CloneAIManagedQube", {"source": "ai-work2", "name": "ai-hub-copy"})
        self.assertFalse(r["ok"])
        self.assertIsNone(self.app.domains._any("ai-hub-copy"))

    def test_a_qube_wearing_another_instances_badge_is_not_operated(self):
        self.app.domains["ai-work2"].tags.add("i2-managed")
        r = self.call("qmcp.CloneAIManagedQube", {"source": "ai-work2", "name": "ai-hub-copy"})
        self.assertEqual(r, core.FOREIGN_REFUSAL)
        r = self.call("qmcp.LifecycleAIManaged", {"name": "ai-work2", "action": "start"})
        self.assertEqual(r, core.FOREIGN_REFUSAL)

    def test_a_clone_on_a_template_of_this_instance_alone_still_lands(self):
        r = self.call("qmcp.CloneAIManagedQube", {"source": "ai-work2", "name": "ai-hub-copy"})
        self.assertTrue(r["ok"], r)


class NoDeadDispVMBranches(ProjectBase):
    """SPAWN_KLASSES has no DispVM since 2.0, so no spawn branch may
    test for one; the module says how many services it has."""

    def test_the_spawn_has_no_dispvm_branch(self):
        import inspect
        self.assertNotIn("DispVM", services.SPAWN_KLASSES | services.LEAD_SPAWN_KLASSES)
        for fn in (services.svc_spawn, services._spawn_template):
            src = inspect.getsource(fn)
            self.assertNotIn('== "DispVM"', src, fn.__name__)
            self.assertNotIn("klass=DispVM", src, fn.__name__)

    def test_a_dispvm_spawn_is_refused_on_its_class(self):
        r = self.call("qmcp.SpawnAIManagedQube",
                      {"name": "ai-hub-d", "template": "ai-dvm", "klass": "DispVM"})
        self.assertEqual(r["error"], f"klass must be one of: {sorted(services.SPAWN_KLASSES)}")

    def test_the_module_counts_its_services(self):
        words = {11: "eleven", 12: "twelve", 13: "thirteen"}
        self.assertIn(f"the {words[len(services.SERVICES)]} qmcp.* qrexec services",
                      services.__doc__)


if __name__ == "__main__":
    unittest.main()
