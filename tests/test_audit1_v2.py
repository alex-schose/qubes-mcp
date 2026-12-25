"""Regressions on the operator side, each run
under the enforcing policy gate, so qmcp-mgmt sees only what qubesd lists for
it: its scope and the gateways the operator tagged qmcp-use (never a
TemplateVM).
"""
from __future__ import annotations

import pathlib
import sys
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))

from qmcp import birth, core, fleet, gateways, projects, proposals, restored  # noqa: E402
from policy_gate import PolicyGate  # noqa: E402
from test_library import Base  # noqa: E402
from test_projects import ProjectBase  # noqa: E402
import fakequbes  # noqa: E402
from qmcp import budget  # noqa: E402


def mark_scope(app):
    for vm in app.domains._vms.values():
        if "ai-managed" in vm.__dict__["tags"]._tags:
            vm.__dict__["tags"]._tags.add("mcp-ai")


class ChainCutAtAnUnseenDisposableTemplate(ProjectBase):
    """A named-disposable gateway's disposable template is an AppVM with a
    template of its own: a chain cut there is unknown, never short."""

    def setUp(self):
        super().setUp()
        a = self.app
        a.domains["ai-debian-13"].features["qubes-firewall"] = "1"
        a.vm("op-dvm", template=a.domains["ai-debian-13"], template_for_dispvms=True)
        a.vm("sys-fw-disp", klass="DispVM", template=a.domains["op-dvm"],
             provides_network=True, netvm=a.domains["sys-firewall"], tags={"qmcp-use"})
        mark_scope(a)

    def test_the_gateway_is_refused_until_its_disposable_template_is_seen(self):
        PolicyGate(self.app, mode="enforce").install()
        why = fleet.gateway_refusal({v.name: v for v in self.app.domains}, "sys-fw-disp")
        self.assertIn("op-dvm", str(why))
        self.assertIn("qmcp-use", str(why))

    def test_once_it_is_tagged_the_managed_template_above_refuses_it(self):
        self.app.domains["op-dvm"].tags.add("qmcp-use")
        PolicyGate(self.app, mode="enforce").install()
        why = fleet.gateway_refusal({v.name: v for v in self.app.domains}, "sys-fw-disp")
        self.assertIn("one the hub manages", str(why))

    def test_a_template_with_such_a_dependant_is_not_managed_from_a_proposal(self):
        PolicyGate(self.app, mode="enforce").install()
        with self.assertRaises(core.Unreadable):
            fleet.outside_dependants(self.app, "ai-debian-13")
        self.assertIsNone(proposals._built_on(self.app, "ai-debian-13"))


class ATemplatesUnseenDependantsAreSaid(ProjectBase):
    def test_a_manage_says_qmcp_cannot_see_them(self):
        mark_scope(self.app)
        PolicyGate(self.app, mode="enforce").install()
        req = {"type": "qube-manage", "title": "t", "qube": "ai-tpl-g"}
        why = proposals.second_tick(self.app, proposals.normalise(req, "ai-"), self.records())
        self.assertTrue(any("not tagged qmcp-use" in w for w in why), why)


class UseIsTheOperatorsTag(ProjectBase):
    """qmcp-use is no qmcp badge: never held, never stripped, never stray."""

    def setUp(self):
        super().setUp()
        a = self.app
        a.vm("sys-ai-net", labelled=False, provides_network=True,
             netvm=a.domains["sys-firewall"], template=a.domains["debian-13"],
             tags={"qmcp-use"})
        mark_scope(a)

    def test_the_vocabulary(self):
        self.assertFalse(restored.in_scope({core.USE_TAG}))
        self.assertFalse(birth.controlled(core.USE_TAG))
        self.assertFalse(birth.removable(core.USE_TAG))

    def test_the_restore_check_leaves_a_use_gateway_alone(self):
        PolicyGate(self.app, mode="enforce").install()
        held = restored.hold(self.app)
        self.assertNotIn("sys-ai-net", held.held)
        self.assertNotIn("sys-ai-net", [f for f, *_ in held.failed] if held.failed else [])
        self.assertNotIn("sys-ai-net", [r["name"] for r in restored.review(self.app, None)])
        self.assertNotIn(restored.HOLD, self.app.domains._any("sys-ai-net").tags.raw())

    def test_a_revoke_keeps_it_and_a_second_revoke_is_refused(self):
        self.app.domains["ai-work2"].tags.add(core.USE_TAG)
        PolicyGate(self.app, mode="enforce").install()
        self.assertIn("revoked", fleet.revoke(self.app, "ai-work2"))
        vm = self.app.domains._any("ai-work2")
        self.assertEqual(sorted(vm.tags.raw() & {core.USE_TAG, core.UMBRELLA}), [core.USE_TAG])
        with self.assertRaisesRegex(fleet.RoleError, "outside qmcp's scope"):
            fleet.revoke(self.app, "ai-work2")


class ARevokeLeftPartWay(Base):
    def test_the_block_goes_back_with_its_marker(self):
        mark_scope(self.app)
        PolicyGate(self.app, mode="enforce").install()
        self.app.fail.add("tag.discard:ai-managed")
        with self.assertRaises(fleet.RoleError):
            fleet.revoke(self.app, "ai-work2")
        t = self.app.domains._any("ai-work2").tags.raw()
        self.assertIn(projects_blocked(), t)
        self.assertIn(core.HELD_MARKER, t)


def projects_blocked():
    from qmcp import projects
    return projects.BLOCKED


def enforce(app):
    mark_scope(app)
    return PolicyGate(app, mode="enforce").install()


class TheBirthBlockComesFirstAndOffLast(ProjectBase):
    """A create puts the marker and the block on before anything of
    ours, and takes them off, then `qmcp-birth`, once its stamp is whole."""

    def seq(self, fn):
        gate = enforce(self.app)
        n = len(gate.asked)
        r = fn()
        return r, [(c.method.split(".")[-1], c.arg) for c in gate.asked[n:]
                   if c.method in ("admin.vm.tag.Set", "admin.vm.tag.Remove")]

    def check(self, r, seq, badge):
        self.assertTrue(r["ok"], r)
        self.assertEqual(seq[:2], [("Set", core.HELD_MARKER), ("Set", birth.BLOCKED)])
        self.assertEqual(seq[-3:], [("Remove", birth.BLOCKED), ("Remove", core.HELD_MARKER),
                                    ("Remove", core.BIRTH_TAG)])
        self.assertLess(seq.index(("Set", "ai-managed")), seq.index(("Set", badge)))

    def test_a_hub_spawn(self):
        self.egress("ai-net-router")
        r, seq = self.seq(lambda: self.call("qmcp.SpawnAIManagedQube",
                                            {"name": "ai-hub-o1", "template": "ai-debian-13"}))
        self.check(r, seq, "qmcp-proj-p00")

    def test_a_lead_spawn(self):
        r, seq = self.seq(lambda: self.lcall("qmcp.SpawnAIManagedQube",
                                             {"name": "ai-osint-o2", "template": "ai-debian-13"}))
        self.check(r, seq, "qmcp-proj-p01")


class TheDisposableTemplateFlagComesAfterTheStamp(Base):
    """A qube becomes a disposable template only once it is in AI space,
    where A1's deny on its disposables covers it."""

    def setUp(self):
        super().setUp()
        self.egress("ai-net-router")
        self.seen = []
        real = fakequbes.FakeApp._admin

        def spy(app, method, arg, dest, *a, **k):
            if method == "admin.vm.property.Set" and arg == "template_for_dispvms":
                self.seen.append(set(app.domains._any(dest).tags.raw()))
            return real(app, method, arg, dest, *a, **k)
        fakequbes.FakeApp._admin = spy
        self.addCleanup(setattr, fakequbes.FakeApp, "_admin", real)

    def check(self, r):
        self.assertTrue(r["ok"], r)
        self.assertTrue(self.seen)
        for tags in self.seen:
            self.assertIn("ai-managed", tags)
        self.assertTrue(core.is_dvmt(self.app.domains[r["name"]]))

    def test_a_spawn(self):
        self.check(self.call("qmcp.SpawnAIManagedQube", {"name": "ai-hub-t1",
                   "template": "ai-debian-13", "klass": "DispVMTemplate"}))

    def test_a_clone(self):
        self.check(self.call("qmcp.CloneAIManagedQube", {"source": "ai-dvm", "name": "ai-hub-t2"}))


class AQubeGoneMidWalkIsSkipped(Base):
    """qubesd refuses qmcp-mgmt a qube that left its sight as it fails a
    read; one it no longer lists is gone, and a count skips it."""

    def run_sum(self, drop):
        enforce(self.app)
        real = core.tags_of
        state = {"n": 0}

        def racing(vm):
            state["n"] += 1
            if state["n"] == 1 and drop:
                self.app.domains._drop("ai-work2")
            return real(vm)
        budget.tags_of = racing
        self.addCleanup(setattr, budget, "tags_of", real)
        return budget.persistent_sum(self.app)

    def test_a_removed_qube_is_skipped(self):
        self.run_sum(True)

    def test_a_listed_qube_that_does_not_read_is_still_unreadable(self):
        self.app.fail.add("tag.List:ai-work2")
        with self.assertRaises(core.Unreadable) as cm:
            self.run_sum(False)
        self.assertNotIsInstance(cm.exception, core.Gone)


class ClonesSayWhyInWords(Base):
    """A clone qmcp-mgmt cannot make is refused in words."""

    def test_a_disposable_is_not_cloned(self):
        self.egress("ai-net-router")
        enforce(self.app)
        r = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm", "keep": True})
        self.app.domains.clear_cache()
        r2 = self.call("qmcp.CloneAIManagedQube", {"source": r["name"], "name": "ai-hub-cd"})
        self.assertEqual(r2["error"], "a disposable is not cloned; spawn a new disposable")

    def test_a_template_outside_scope_is_named_as_such_tagged_qmcp_use_or_not(self):
        enforce(self.app)
        r = self.call("qmcp.CloneAIManagedQube", {"source": "ai-on-operator-tpl", "name": "ai-hub-c9"})
        self.assertEqual(r["error"], "the source's template is outside AI space")
        # qmcp-use lends no template: the same refusal, and nothing made.
        self.app.domains._vms["debian-13"].__dict__["tags"]._tags.add("qmcp-use")
        r = self.call("qmcp.CloneAIManagedQube", {"source": "ai-on-operator-tpl", "name": "ai-hub-c9"})
        self.assertEqual(r["error"], "the source's template is outside AI space")
        self.assertNotIn("ai-hub-c9", self.app.domains._vms)


class AnUnreadableBirthEgressIsNoUnset(Base):
    """A birth-egress file that exists and does not read refuses a create
    as one that could not be resolved, never as "not set"."""

    def test_it_refuses_as_unresolved(self):
        path = pathlib.Path(birth.BIRTH_EGRESS_PATH)
        path.write_bytes(b"\xff\xfe")
        r = self.call("qmcp.SpawnAIManagedQube", {"name": "ai-hub-e1", "template": "ai-debian-13"})
        self.assertFalse(r["ok"])
        self.assertNotIn("no birth egress is set", r["error"])
        self.assertEqual(birth.resolve_egress(self.app, None, False), (None, "unresolved"))

    def test_no_file_is_unset(self):
        pathlib.Path(birth.BIRTH_EGRESS_PATH).unlink(missing_ok=True)
        self.assertEqual(birth.resolve_egress(self.app, None, False), (None, "unset"))


class ASinkStaysInQmcpMgmtsSight(Base):
    """R1-1 (review of C-5's fix): a new dump sink keeps `qmcp-birth`, so a
    project delete and the rollbacks can still strip and remove it. Where a
    sink sits relative to scope is the operator's open question."""

    def test_the_sink_keeps_qmcp_birth(self):
        self.app.created_with = ("qmcp-birth", "mcp-ai")
        enforce(self.app)
        fleet.add_dump(self.app, "p00")
        self.assertIn("hub-dump", [v.name for v in self.app.domains])


class CheckNamesAnUnfinishedCreate(ProjectBase):
    """A qmcp-mgmt that died mid-create leaves the qube blocked; the check
    names it."""

    def test_it_is_named(self):
        self.app.vm("disp1001", klass="DispVM", template=self.app.domains["ai-dvm"],
                    tags={"ai-managed", core.HELD_MARKER, birth.BLOCKED})
        found = [f for f in fleet.check(self.app) if f.check == "unfinished creates"]
        self.assertEqual(found[0].status, "warn")
        self.assertIn("disp1001", found[0].detail)

    def test_none_is_a_pass(self):
        found = [f for f in fleet.check(self.app) if f.check == "unfinished creates"]
        self.assertEqual(found[0].status, "pass")


class TheNetworkIsBoundedByCodeNotByThePolicy(Base):
    """The policy lets qmcp-mgmt set a new qube's netvm to any name (it
    bounds the qube written, never the value), so under the gate it is
    qmcp-mgmt's own egress check that refuses an operator network."""

    def test_the_gate_lets_any_name_through(self):
        gate = enforce(self.app)
        self.assertEqual(gate.decide("admin.vm.property.Set", "netvm", "ai-work"), "allow")

    def test_the_code_refuses_a_network_that_is_not_enrolled(self):
        self.egress("ai-net-router")
        enforce(self.app)
        r = self.call("qmcp.SpawnAIManagedQube", {"name": "ai-hub-m1", "template": "ai-debian-13",
                                                   "netvm": "sys-firewall"})
        self.assertFalse(r["ok"])
        self.assertNotIn("ai-hub-m1", self.app.domains._vms)

    def test_without_the_check_the_gate_would_let_it_land(self):
        # The positive control: the fake no longer refuses what qubesd sets.
        self.egress("ai-net-router")
        from qmcp import services
        real = (services._birth_netvm, services._recheck)
        services._birth_netvm = lambda *a, **k: "sys-firewall"
        services._recheck = lambda *a, **k: None
        self.addCleanup(lambda: (setattr(services, "_birth_netvm", real[0]),
                                 setattr(services, "_recheck", real[1])))
        enforce(self.app)
        r = self.call("qmcp.SpawnAIManagedQube", {"name": "ai-hub-m1", "template": "ai-debian-13"})
        self.assertTrue(r["ok"], r)
        self.assertEqual(self.app.domains._vms["ai-hub-m1"]._props["netvm"].name, "sys-firewall")


class ADeniedDeviceListReadsAsInterfaces(Base):
    def test_a_list_that_does_not_read_as_interfaces_fails_the_copy(self):
        self.app.domains._vms["ai-work"].__dict__["_denied"][:] = ["u03***"]
        with self.assertRaises(RuntimeError):
            birth._denied(self.app, "ai-work")


class CheckTakesQmcpUseForNoStrayBadge(ProjectBase):
    """C-3: `qmcp-use` is the operator's own tag outside AI space, never a
    stray qmcp badge."""

    def test_it_is_no_stray_badge(self):
        self.app.domains._vms["debian-13"].__dict__["tags"]._tags.add("qmcp-use")
        found = [f for f in fleet.check(self.app) if f.check == "stray badges"]
        self.assertEqual(found[0].status, "pass", found[0].detail)


class QmcpUseIsShownAndNeverCopied(ProjectBase):
    """C-3's follow-through: `qmcp list` still shows `qmcp-use` (the window
    reads it there), and a copy never takes it."""

    def test_list_shows_it(self):
        self.app.domains._vms["debian-13"].__dict__["tags"]._tags.add("qmcp-use")
        rows = {r["name"]: r for r in fleet.listing(self.app, everything=True)}
        self.assertIn("qmcp-use", rows["debian-13"]["badges"] or [])

    def test_a_copy_does_not_take_it(self):
        self.assertFalse(birth.operators("qmcp-use"))


class ATemplateTaggedQmcpUseIsNoTemplate(ProjectBase):
    """qmcp-use enrolls gateways only: a TemplateVM the operator tagged with
    it (as 1.2 lent one) is out of qmcp-mgmt's sight, so a spawn on it, the
    hub's or a lead's, an AppVM or a standalone, costs and says what a
    missing template does, even where the project approves it."""

    def setUp(self):
        super().setUp()
        self.egress("ai-net-router")
        recs = projects.load()
        p = projects.by_label(recs, "osint")
        # Both approved, so a lead's refusal is the reference's, as the hub's.
        p.templates = tuple(p.templates) + ("debian-13", "no-such-tpl")
        projects.save(recs)
        self.app.domains._vms["debian-13"].__dict__["tags"]._tags.add("qmcp-use")

    def spawn(self, caller, name, template="debian-13", klass="AppVM"):
        req = {"name": name, "template": template, "klass": klass}
        return (self.lcall if caller == "lead" else self.call)("qmcp.SpawnAIManagedQube", req)

    def test_the_control_spawns_on_a_template_in_ai_space(self):
        enforce(self.app)
        self.assertTrue(self.spawn("hub", "ai-hub-c1", template="ai-debian-13")["ok"])

    def test_no_spawn_builds_on_it(self):
        gate = enforce(self.app)
        for caller, prefix in (("hub", "ai-hub-u"), ("lead", "ai-osint-u")):
            for klass in ("AppVM", "StandaloneVM"):
                with self.subTest(caller=caller, klass=klass):
                    n = len(gate.asked)
                    r1 = self.spawn(caller, f"{prefix}{klass[0]}", klass=klass)
                    a = len(gate.asked) - n
                    n = len(gate.asked)
                    r2 = self.spawn(caller, f"{prefix}{klass[0]}", template="no-such-tpl",
                                    klass=klass)
                    self.assertFalse(r1["ok"])
                    self.assertNotIn("debian-13", r1["error"])
                    self.assertEqual((r1["error"], a), (r2["error"], len(gate.asked) - n))
                    self.assertNotIn(f"{prefix}{klass[0]}", self.app.domains._vms)

    def test_qmcp_mgmt_reads_nothing_of_it(self):
        gate = enforce(self.app)
        self.spawn("hub", "ai-hub-u1")
        self.assertEqual([c for c in gate.asked
                          if c.target == "debian-13" and c.outcome == "allow"], [])


class OneUnseenDisposableTemplatePoisonsNothingElse(ProjectBase):
    """R1-2: a disposable on a disposable template qmcp-mgmt cannot see leaves
    unknown only whether a TemplateVM (that template's own) is built on; every
    other question about the fleet keeps its answer."""

    def setUp(self):
        super().setUp()
        a = self.app
        a.vm("op-dvm", template=a.domains["debian-13"], template_for_dispvms=True)
        a.vm("sys-fw-disp", klass="DispVM", template=a.domains["op-dvm"],
             provides_network=True, netvm=a.domains["sys-firewall"], tags={"qmcp-use"})
        enforce(a)

    def test_an_appvm_is_answered(self):
        self.assertEqual(fleet.outside_dependants(self.app, "ai-work2"), [])
        self.assertEqual(proposals._built_on(self.app, "ai-work2"), (0, []))

    def test_a_template_stays_unknown(self):
        with self.assertRaises(core.Unreadable):
            fleet.outside_dependants(self.app, "ai-tpl-g")


class ALeadIsBlockedUntilItsLastBadge(ProjectBase):
    """R1-3: a new lead keeps its birth block until its slot's lead badge is
    on; only then do the block and `qmcp-birth` come off."""

    def test_the_order(self):
        self.app.created_with = ("qmcp-birth", "mcp-ai")
        enforce(self.app)
        seq = []
        FT = type(self.app.domains["ai-work"].tags)
        oa, od = FT.add, FT.discard
        FT.add = lambda s, t: (seq.append(("+", t)), oa(s, t))[1]
        FT.discard = lambda s, t: (seq.append(("-", t)), od(s, t))[1]
        self.addCleanup(lambda: (setattr(FT, "add", oa), setattr(FT, "discard", od)))
        fleet.create_project(self.app, "res", "template", "ai-debian-13", templates=["ai-dvm"],
                             networks=["ai-net-router", "none"], quota="5G",
                             lead_netvm="ai-net-router", model="api.example.org:443")
        self.assertEqual(seq[:2], [("+", core.HELD_MARKER), ("+", birth.BLOCKED)])
        self.assertEqual(seq[-3:], [("-", birth.BLOCKED), ("-", core.HELD_MARKER),
                                    ("-", core.BIRTH_TAG)])
        self.assertLess(seq.index(("+", "qmcp-lead-p03")), seq.index(("-", birth.BLOCKED)))


class UnfinishedCreatesSpareSinksAndAdoptions(ProjectBase):
    """R1-5: a dump sink keeps `qmcp-birth` and an adopted qube is the
    operator's: neither is an unfinished create; one left before its block
    is said not to be blocked."""

    def item(self):
        return [f for f in fleet.check(self.app) if f.check == "unfinished creates"][0]

    def test_a_sink_and_an_adoption_pass(self):
        self.app.vm("ai-sink2", netvm=None, tags={"qmcp-birth", "ai-dump", "qmcp-dump-p01"})
        self.app.vm("op-adopt", netvm=None, tags={"qmcp-adopt", "qmcp-birth"})
        self.assertEqual(self.item().status, "pass", self.item().detail)

    def test_one_before_its_block_is_said_as_such(self):
        self.app.vm("ai-hub-half", netvm=None, tags={"qmcp-birth"})
        self.assertIn("ai-hub-half: NOT blocked", self.item().detail)


class ALeadIsNeverCopiedFromADisposableTemplate(ProjectBase):
    """R1-7: a disposable template is refused as a lead's source, in words,
    before anything is made, so no lead silently loses the flag."""

    def test_it_is_refused(self):
        self.app.domains._vms["ai-work2"]._props["template_for_dispvms"] = True
        with self.assertRaises(fleet.ProjectError) as cm:
            fleet.create_project(self.app, "res", "clone", "ai-work2", templates=["ai-dvm"],
                                 networks=["ai-net-router", "none"], quota="5G",
                                 lead_netvm="ai-net-router", model="api.example.org:443")
        self.assertIn("not a template", str(cm.exception))
        self.assertNotIn("ai-res-lead", self.app.domains._vms)


class EverythingGoesOnBeforeTheBlockComesOff(Base):
    """R1-3: a flag or `provides_network` a create sets after its stamp is on
    before the block comes off, which is a create's last step."""

    def order(self, fn):
        self.egress("ai-net-router")
        self.app.created_with = ("qmcp-birth", "mcp-ai")
        gate = enforce(self.app)
        n = len(gate.asked)
        r = fn()
        self.assertTrue(r["ok"], r)
        seq = [(c.method, c.arg) for c in gate.asked[n:]]
        return seq, seq.index(("admin.vm.tag.Remove", birth.BLOCKED))

    def test_a_spawned_disposable_template(self):
        seq, off = self.order(lambda: self.call("qmcp.SpawnAIManagedQube", {
            "name": "ai-hub-t1", "template": "ai-debian-13", "klass": "DispVMTemplate"}))
        self.assertLess(seq.index(("admin.vm.property.Set", "template_for_dispvms")), off)

    def test_a_cloned_disposable_template(self):
        seq, off = self.order(lambda: self.call("qmcp.CloneAIManagedQube",
                                                {"source": "ai-dvm", "name": "ai-hub-t2"}))
        self.assertLess(seq.index(("admin.vm.property.Set", "template_for_dispvms")), off)

    def test_a_proxy(self):
        seq, off = self.order(lambda: self.call("qmcp.SpawnAIManagedQube", {
            "name": "ai-hub-px", "template": "ai-debian-13", "provides_network": True}))
        self.assertLess(seq.index(("admin.vm.property.Set", "provides_network")), off)


class ADisposableOnAnUnseenTemplateIsStillNoCloneSource(Base):
    """R1-6: a disposable is never cloned, said so even when its disposable
    template is one qmcp-mgmt cannot see."""

    def test_the_phrase(self):
        a = self.app
        a.vm("op-dvm", template=a.domains["debian-13"], template_for_dispvms=True)
        a.vm("disp77", klass="DispVM", template=a.domains["op-dvm"], netvm=None,
             tags={"ai-managed", "qmcp-proj-p00"})
        enforce(a)
        r = self.call("qmcp.CloneAIManagedQube", {"source": "disp77", "name": "ai-hub-d7"})
        self.assertEqual(r.get("error"), "a disposable is not cloned; spawn a new disposable")


class ADisposableIsBornInScopeAndLeavesTheBirthTag(Base):
    """Measured on Qubes 4.3: qubesd gives a disposable qmcp-mgmt makes its
    tag-created-vm-with tags; the stamp takes `qmcp-birth` off last."""

    def test_the_birth_tag_comes_and_goes(self):
        self.egress("ai-net-router")
        self.app.created_with = ("qmcp-birth", "mcp-ai")
        gate = enforce(self.app)
        r = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm"})
        self.assertTrue(r["ok"], r)
        self.assertIn(("admin.vm.tag.Remove", core.BIRTH_TAG, r["name"]),
                      [(c.method, c.arg, c.target) for c in gate.asked])
        self.assertNotIn(core.BIRTH_TAG, self.app.domains._any(r["name"]).tags.raw())


class ARefusedPropertyIsAnAttributeError(Base):
    """Measured on Qubes 4.3: qubesadmin raises QubesPropertyAccessError,
    an AttributeError, for a refused property read or write; the gate does
    the same, so code that skips an AttributeError behaves as on the box."""

    def test_a_refused_write(self):
        # A gateway given for use: qmcp-mgmt reads it and writes nothing.
        self.app.domains._vms["sys-firewall"].__dict__["tags"]._tags.add("qmcp-use")
        enforce(self.app)
        with self.assertRaises(AttributeError):
            self.app.domains["sys-firewall"].memory = 512


class ADeleteRefusesASinkOutOfSight(ProjectBase):
    """R2-1: a recorded sink qmcp-mgmt cannot see (one without `qmcp-birth`,
    as a sink from before 2.0) may still wear the slot's dump badge; a delete
    refuses before it changes anything, so the slot is never reused with a
    dialog-free copy into the old sink."""

    def test_nothing_changes(self):
        a = self.app
        a.created_with = ("qmcp-birth", "mcp-ai")
        mark_scope(a)
        sink = a.domains._any("osint-dump")
        sink.tags.discard("qmcp-birth")         # a 1.x sink before migration step 3
        before = {k: (v.label, v.lead, v.dump) for k, v in self.records().items()}
        enforce(a)
        with self.assertRaises(fleet.ProjectError) as cm:
            fleet.delete_project(a, "osint")
        self.assertIn("qvm-tags osint-dump add qmcp-birth", str(cm.exception))
        self.assertIn("nothing was changed", str(cm.exception))
        self.assertEqual({k: (v.label, v.lead, v.dump) for k, v in self.records().items()},
                         before)
        self.assertIn("qmcp-dump-p01", sink.tags.raw())
        # The plan, which the window shows first, refuses with the same words.
        runs, plan = fleet.delete_plan(a, projects.load(), "osint")
        self.assertFalse(runs)
        self.assertIn("qmcp project delete osint --sink-removed", plan)

    def test_a_lookup_that_fails_is_no_sink_out_of_sight(self):
        a = self.app
        a.created_with = ("qmcp-birth", "mcp-ai")
        mark_scope(a)
        enforce(a)
        real = fleet._vm

        def flaky(app, name):
            if name == "osint-dump":
                raise core.Unreadable("the list did not read")
            return real(app, name)
        with mock.patch.object(fleet, "_vm", flaky):
            runs, plan = fleet.delete_plan(a, projects.load(), "osint", sink_removed=True)
            self.assertFalse(runs)
            self.assertIn("could not be looked up", plan)
            self.assertNotIn("--sink-removed", plan)
            with self.assertRaises(fleet.ProjectError) as cm:
                fleet.delete_project(a, "osint", sink_removed=True)
        self.assertIn("try again", str(cm.exception))
        self.assertIsNotNone(projects.find(self.records(), "osint"))

    def test_a_sink_its_badge_already_off_still_leaves_sight(self):
        # Review 3: one without the slot's dump badge (taken off by hand) is
        # no holder of the slot's badges, and still loses qmcp-birth.
        a = self.app
        a.created_with = ("qmcp-birth", "mcp-ai")
        mark_scope(a)
        a.domains._any("osint-dump").tags.discard("qmcp-dump-p01")
        enforce(a)
        rep = fleet.delete_project(a, "osint")
        self.assertIn("p01: free", rep)
        self.assertNotIn("qmcp-birth", a.domains._any("osint-dump").tags.raw())

    def test_a_birth_tag_that_stays_is_a_failure_naming_the_step(self):
        a = self.app
        a.created_with = ("qmcp-birth", "mcp-ai")
        mark_scope(a)
        enforce(a)
        a.fail.add("tag.discard:qmcp-birth")
        rep = fleet.delete_project(a, "osint")
        self.assertTrue(any("qvm-tags osint-dump del qmcp-birth" in l for l in rep.failed),
                        list(rep))

    def test_a_sink_wearing_another_badge_names_the_dom0_step(self):
        a = self.app
        a.created_with = ("qmcp-birth", "mcp-ai")
        mark_scope(a)
        a.domains._any("osint-dump").tags.add("qmcp-proj-p01")    # the operator's mistake
        gate = enforce(a)
        try:
            report = " ".join(fleet.delete_project(a, "osint"))
        except fleet.ProjectError as e:
            report = " ".join(getattr(e, "report", [str(e)]))
        self.assertIn("qvm-tags osint-dump del qmcp-proj-p01", report)
        self.assertIn("qvm-tags osint-dump del qmcp-birth", report)
        self.assertIn("NOT reusable", report)
        self.assertNotIn("could NOT strip", report)
        self.assertEqual([c for c in gate.refused if c.target == "osint-dump"], [])
        tags = a.domains._any("osint-dump").tags.raw()
        self.assertNotIn("qmcp-dump-p01", tags)
        self.assertIn("ai-dump", tags)


class ASinkTheOperatorRemovedIsForgotten(ProjectBase):
    """R3-3: qmcp-mgmt cannot tell a removed sink from one out of sight; the
    operator's --sink-removed lets a delete finish and free the slot."""

    def test_the_delete_frees_the_slot(self):
        a = self.app
        a.created_with = ("qmcp-birth", "mcp-ai")
        mark_scope(a)
        del a.domains["osint-dump"]
        enforce(a)
        runs, plan = fleet.delete_plan(a, projects.load(), "osint", sink_removed=True)
        self.assertTrue(runs, plan)
        self.assertIn("forgets its dump sink osint-dump", plan)
        rep = fleet.delete_project(a, "osint", sink_removed=True)
        self.assertIn("p01: free", rep)
        self.assertTrue(any("osint-dump was not in qmcp's sight: forgotten" in l for l in rep), rep)
        self.assertIsNone(projects.find(self.records(), "osint"))

    def test_a_sink_in_sight_is_kept_whatever_the_flag(self):
        a = self.app
        a.created_with = ("qmcp-birth", "mcp-ai")
        mark_scope(a)
        enforce(a)
        rep = fleet.delete_project(a, "osint", sink_removed=True)
        self.assertFalse(any("forgotten" in l for l in rep), rep)
        self.assertIn("osint-dump", a.domains._vms)
        self.assertEqual(sorted(a.domains._any("osint-dump").tags.raw()), ["ai-dump", "mcp-ai"])


class AFinishedSinkIsRolledBackOutOfSight(ProjectBase):
    """R3-4: a create that fails after its sink is finished cannot remove it
    (the policy refuses); the rollback takes the dump badge and qmcp-birth off
    and names the dom0 step, and a retry's refusal says what to remove."""

    def test_a_lead_that_fails_leaves_the_sink_badgeless(self):
        a = self.app
        a.created_with = ("qmcp-birth", "mcp-ai")
        mark_scope(a)
        enforce(a)
        a.fail.add("tag.add:qmcp-lead-p03")
        with self.assertRaises(Exception) as cm:
            fleet.create_project(a, "res", "template", "ai-debian-13", networks=["none"],
                                 quota="1G", dump=True)
        self.assertIn("res-dump", a.domains._vms)
        self.assertEqual(sorted(a.domains._any("res-dump").tags.raw()), ["ai-dump", "mcp-ai"])
        self.assertIn("qvm-remove res-dump", " ".join(cm.exception.report))
        self.assertIsNone(projects.find(self.records(), "res"))
        a.fail.discard("tag.add:qmcp-lead-p03")
        with self.assertRaises(fleet.ProjectError) as cm:
            fleet.create_project(a, "res", "template", "ai-debian-13", networks=["none"],
                                 quota="1G", dump=True)
        self.assertIn("qvm-remove res-dump", str(cm.exception))

    def test_a_sink_whose_birth_tag_stays_is_said_to_stay_in_sight(self):
        a = self.app
        a.created_with = ("qmcp-birth", "mcp-ai")
        mark_scope(a)
        enforce(a)
        fleet.add_dump(a, "p00")
        a.fail.add("tag.discard:qmcp-birth")
        left = fleet._undo_sink(a, "p00", "hub-dump")
        self.assertIn("lost p00's badge but keeps qmcp-birth", left)
        self.assertNotIn("qmcp-dump-p00", a.domains._any("hub-dump").tags.raw())

    def test_a_sink_that_does_not_look_up_is_not_called_out_of_sight(self):
        real = fleet._vm

        def flaky(app, name):
            if name == "res-dump":
                raise core.Unreadable("the list did not read")
            return real(app, name)
        with mock.patch.object(fleet, "_vm", flaky):
            left = fleet._undo_sink(self.app, "p03", "res-dump")
        self.assertIn("could not be looked up", left)
        self.assertNotIn("out of qmcp's sight", left)

    def test_ai_dump_goes_on_last(self):
        a = self.app
        a.created_with = ("qmcp-birth", "mcp-ai")
        mark_scope(a)
        gate = enforce(a)
        fleet.add_dump(a, "p00")
        sets = [c.arg for c in gate.asked if c.method == "admin.vm.tag.Set" and c.target == "hub-dump"]
        self.assertEqual(sets[-1], "ai-dump", sets)


class AnUnreadLeavingIsNoUnfinishedCreate(ProjectBase):
    """R2-5: a qube whose revoke state does not read is reported as such,
    never also as an unfinished create to remove."""

    def test_it(self):
        vm = self.app.vm("ai-hub-half", netvm=None, tags={"qmcp-birth"})
        real = core.leaving

        def failing(q):
            if q.name == "ai-hub-half":
                raise core.Unreadable("the qmcp-leaving feature of ai-hub-half does not read")
            return real(q)
        core.leaving = failing
        self.addCleanup(setattr, core, "leaving", real)
        items = {(f.check, f.status): f.detail for f in fleet.check(self.app)}
        self.assertEqual(items.get(("unfinished creates", "pass")), "none")
        self.assertIn(("left part-way", "error"), items)
        del vm


class ASinkIsSeenNeverRemoved(ProjectBase):
    """qmcp-mgmt sees a dump sink and AI dumps into it;
    qmcp-mgmt never removes it or runs anything in it (the policy), and a
    deleted project's kept sink leaves its sight last."""

    def sink(self):
        self.app.created_with = ("qmcp-birth", "mcp-ai")
        fleet.add_dump(self.app, "p00")
        return self.app.domains._any("hub-dump")

    def test_the_policy_refuses_its_remove(self):
        self.sink()
        enforce(self.app)
        with self.assertRaises(Exception):
            self.app.qubesd_call("hub-dump", "admin.vm.Remove")
        with self.assertRaises(Exception):
            self.app.qubesd_call("hub-dump", "admin.vm.tag.Remove", "ai-dump")
        self.assertIn("hub-dump", self.app.domains._vms)

    def test_a_live_sink_is_no_stray_badge(self):
        self.sink()
        enforce(self.app)
        item = [f for f in fleet.check(self.app) if f.check == "stray badges"][0]
        self.assertEqual(item.status, "pass", item.detail)

    def test_a_deleted_projects_sink_leaves_sight(self):
        a = self.app
        a.created_with = ("qmcp-birth", "mcp-ai")
        mark_scope(a)
        sink = a.domains._any("osint-dump")
        sink.tags.add("mcp-ai")
        sink.tags.add("qmcp-birth")
        enforce(a)
        rep = fleet.delete_project(a, "osint")
        self.assertIn("p01: free", rep)
        self.assertEqual(sorted(sink.tags.raw()), ["ai-dump", "mcp-ai"])
        self.assertIn("osint-dump", a.domains._vms)


class TheGateSortedFailures(ProjectBase):
    """Defects the enforcing gate turned up in code written for 1.x: an
    operator qube outside qmcp-mgmt's sight answered as gone, read as no, or
    named with the wrong reason."""

    def test_a_router_out_of_sight_is_named_not_enrolled(self):
        a = self.app
        a.vm("op-fw", template=a.domains["ai-debian-13"], netvm=a.domains["sys-firewall"],
             tags={"qmcp-adopt"})
        enforce(a)
        for f in (fleet.manage, fleet.guard):
            with self.assertRaises(fleet.RoleError) as cm:
                f(a, "op-fw")
            self.assertIn("sys-firewall, which is not an enrolled gateway", str(cm.exception))
        self.assertNotIn("ai-managed", a.domains._any("op-fw").tags.raw())

    def test_a_revoke_finds_no_proxy_out_of_sight(self):
        a = self.app
        vm = a.vm("ai-hub-off", template=a.domains["ai-debian-13"],
                  netvm=a.domains["sys-firewall"], tags={"ai-managed", "mcp-ai"})
        enforce(a)
        self.assertEqual(fleet._off_a_proxy(vm, "ai-hub-off"), (None, None))

    def test_an_upstream_out_of_sight_is_never_no(self):
        a = self.app
        a.domains["sys-firewall"].tags.add(gateways.WHONIX_GATEWAY_TAG)
        enforce(a)
        rows = {r["name"]: r for r in fleet.gateway_rows(a)}
        row = rows["ai-net-router"]
        self.assertEqual(row["upstream"], "sys-firewall")
        self.assertEqual(row["upstream_ignores_firewall"], fleet.UNREADABLE)

    def test_an_adopted_qube_wears_mcp_ai_before_ai_managed(self):
        a = self.app
        a.vm("op-y", template=a.domains["ai-debian-13"], netvm=None, tags={"qmcp-adopt"})
        a.vm("op-z", template=a.domains["ai-debian-13"], netvm=None, tags={"qmcp-adopt"})
        gate = enforce(a)
        fleet.manage(a, "op-y")
        fleet.guard(a, "op-z")
        for name in ("op-y", "op-z"):
            sets = [c.arg for c in gate.asked if c.method == "admin.vm.tag.Set"
                    and c.target == name]
            self.assertLess(sets.index("mcp-ai"), sets.index("ai-managed"), sets)
            self.assertIn("mcp-ai", a.domains._any(name).tags.raw())

    def test_a_lead_template_outside_ai_space_says_how_to_bring_one_in(self):
        a = self.app
        enforce(a)
        for tagged in (False, True):        # qmcp-use lends no template
            if tagged:
                a.domains._vms["debian-13"].__dict__["tags"]._tags.add("qmcp-use")
            with self.subTest(tagged=tagged), self.assertRaises(fleet.ProjectError) as cm:
                fleet.create_project(a, "res", "template", "debian-13", networks=["none"],
                                     quota="1G")
            self.assertIn("no TemplateVM named 'debian-13' in AI space", str(cm.exception))
            self.assertIn("adopt the clone", str(cm.exception))
            self.assertNotIn("ai-res-lead", a.domains._vms)

    def test_a_refused_power_read_is_na(self):
        a = self.app
        enforce(a)
        vm = a.domains._any("personal")
        self.assertEqual(vm.get_power_state(), "NA")


class TheHoldWearsItsMarker(ProjectBase):
    """g2-R3: a hold puts `mcp-held` on before `qmcp-quarantine`, so every
    other instance's AI space and hub stay out of a held qube (policy N); an
    accept takes it off after the hold, unless the gate's block wears it."""

    def back(self, name="ai-back", extra=()):
        return self.app.vm(name, netvm=None,
                           tags={"ai-managed", "mcp-ai", "qmcp-proj-p00", *extra},
                           features={core.ID_FEATURE: "someone-else"})

    def test_hold_then_accept(self):
        self.back()
        gate = enforce(self.app)
        restored.hold(self.app)
        sets = [c.arg for c in gate.asked if c.method == "admin.vm.tag.Set"
                and c.target == "ai-back"]
        self.assertLess(sets.index(core.HELD_MARKER), sets.index(core.QUARANTINE), sets)
        restored.accept(self.app, "ai-back")
        tags = set(self.app.domains["ai-back"].tags)
        self.assertNotIn(core.QUARANTINE, tags)
        self.assertNotIn(core.HELD_MARKER, tags)

    def test_a_blocked_qube_keeps_the_marker(self):
        self.back(extra=(projects.BLOCKED, core.HELD_MARKER))
        enforce(self.app)
        restored.hold(self.app)
        restored.accept(self.app, "ai-back")
        tags = set(self.app.domains["ai-back"].tags)
        self.assertNotIn(core.QUARANTINE, tags)
        self.assertIn(core.HELD_MARKER, tags)


class AnAdoptionIsNoRestore(ProjectBase):
    """g2-R2: `qmcp-adopt` is the operator's own tag, put on in dom0: the
    restore check neither holds such a qube nor makes manage refuse it."""

    def test_it(self):
        a = self.app
        a.vm("op-new", template=a.domains["ai-debian-13"], netvm=None, tags={"qmcp-adopt"},
             features={core.ID_FEATURE: "from-somewhere"})
        enforce(a)
        self.assertEqual(restored.hold(a).held, [])
        fleet.manage(a, "op-new")
        self.assertIn("ai-managed", a.domains._any("op-new").tags.raw())


if __name__ == "__main__":
    unittest.main()
