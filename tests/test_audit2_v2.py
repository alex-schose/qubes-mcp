"""Regressions in scope, holds and stamps, each run under the enforcing
policy gate: qmcp-mgmt sees and changes only what qubesd lists for it, so a
step taken after the qube left its scope is refused here as it is on a box.
"""
from __future__ import annotations

import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))


from qmcp import birth, core, fleet, projects, restored  # noqa: E402
from policy_gate import PolicyGate  # noqa: E402
from test_audit1_v2 import enforce, mark_scope  # noqa: E402
from test_library import Base  # noqa: E402
from test_proxies import ProxyBase  # noqa: E402
from test_projects import ProjectBase  # noqa: E402
from test_proxies import PX  # noqa: E402

ANOTHER = "00000000-0000-0000-0000-00000000abcd"


def raw(app, name) -> set:
    vm = app.domains._any(name)
    return set(vm.__dict__["tags"]._tags)


def feature(app, name, key):
    return dict.get(app.domains._any(name).features, key)


def writes_refused(gate) -> list:
    """The refused calls that change something: a refused read of a qube out
    of scope is what the scope is for."""
    return [c for c in gate.refused if not c.method.endswith((".List", ".Get", ".GetAll"))]


class TheLastScopeTagComesOffLast(Base):
    """Revoke and reject let go of a qube in scope only by qmcp-adopt or
    qmcp-birth: everything that needs sight first, that tag last."""

    def setUp(self):
        super().setUp()
        mark_scope(self.app)

    def test_a_revoke_of_an_adopted_qube_finishes(self):
        self.app.domains._any("personal").__dict__["tags"]._tags.add(core.ADOPT_TAG)
        gate = PolicyGate(self.app).install()
        self.assertIn("revoked", fleet.revoke(self.app, "personal", shutdown=False))
        left = raw(self.app, "personal")
        self.assertFalse(left & {core.ADOPT_TAG, core.HELD_MARKER, projects.BLOCKED})
        self.assertIn(core.GUARDED, left)
        self.assertIsNone(feature(self.app, "personal", core.LEAVING_FEATURE))
        self.assertEqual(writes_refused(gate), [])
        # Out of sight now, which is the end: no "run it again" it could not follow.
        with self.assertRaisesRegex(fleet.RoleError, "no qube named"):
            fleet.revoke(self.app, "personal", shutdown=False)

    def test_a_revoke_of_a_create_residue_finishes(self):
        a = self.app
        a.vm("ai-resid", template=a.domains["ai-debian-13"], netvm=None,
             tags={core.BIRTH_TAG, core.AI_MARKER})
        gate = PolicyGate(a).install()
        self.assertIn("revoked", fleet.revoke(a, "ai-resid", shutdown=False))
        self.assertFalse(raw(a, "ai-resid") & {core.BIRTH_TAG, core.HELD_MARKER,
                                               projects.BLOCKED})
        self.assertIsNone(feature(a, "ai-resid", core.LEAVING_FEATURE))
        self.assertEqual(writes_refused(gate), [])

    def test_a_reject_of_a_held_create_residue_finishes(self):
        a = self.app
        a.vm("ai-resid", template=a.domains["ai-debian-13"], netvm=None, labelled=False,
             tags={core.BIRTH_TAG, core.AI_MARKER})
        gate = PolicyGate(a).install()
        self.assertIn("ai-resid", restored.hold(a).held)
        self.assertIn("taken out of AI space", restored.reject(a, "ai-resid"))
        self.assertFalse(raw(a, "ai-resid") & {core.BIRTH_TAG, core.HELD_MARKER,
                                               projects.BLOCKED, core.QUARANTINE})
        self.assertIsNone(feature(a, "ai-resid", core.LEAVING_FEATURE))
        self.assertEqual(writes_refused(gate), [])


class AHoldPutOnDuringTheLetGoComesOff(Base):
    """Moved: a hold can no longer land during the let-go, since a revoke
    and a reject hold the create lock the restore pass needs
    (`test_audit2b_v2.NoHoldLandsDuringTheLetGo`, with a real pass)."""


class AClientHeldForItsNetwork(ProxyBase):
    """A client held only because its proxy is held is not accepted while
    the proxy is: a start of it would boot the held proxy first."""

    def setUp(self):
        super().setUp()
        a = self.app
        a.domains["ai-osint-w1"]._props["netvm"] = a.domains[PX]
        dict.__setitem__(a.domains[PX].features, core.ID_FEATURE, ANOTHER)
        mark_scope(a)
        self.gate = PolicyGate(a).install()

    def tags(self, name):
        return raw(self.app, name)

    def test_accept_refuses_it_and_changes_nothing(self):
        restored.hold(self.app)
        before = set(self.tags("ai-osint-w1"))
        with self.assertRaisesRegex(restored.ReviewError, f"held for its network.*{PX}"):
            restored.accept(self.app, "ai-osint-w1")
        self.assertEqual(set(self.tags("ai-osint-w1")), before)
        self.assertIn(core.QUARANTINE, before)
        self.assertEqual(self.gate.refused, [])

    def test_the_review_row_says_why(self):
        restored.hold(self.app)
        rows = {r["name"]: r for r in restored.review(self.app, None)}
        self.assertIn(PX, rows["ai-osint-w1"]["held_for"])
        self.assertIsNone(rows[PX]["held_for"])

    def test_accepting_the_proxy_releases_it(self):
        restored.hold(self.app)
        self.assertIn("ai-osint-w1", restored.accept(self.app, PX))
        self.assertNotIn(core.QUARANTINE, self.tags("ai-osint-w1"))


class RejectStripsWhatRevokeStrips(Base):
    """A reject takes off what qmcp-mgmt may take off (`birth.removable`),
    never the operator's qmcp-use, and reports a refused removal."""

    def setUp(self):
        super().setUp()
        mark_scope(self.app)
        vm = self.app.domains["ai-work"]
        vm.__dict__["tags"]._tags |= {core.USE_TAG, core.GUARDED, "qmcp-proj-p00"}
        dict.__setitem__(vm.features, core.ID_FEATURE, ANOTHER)
        self.gate = PolicyGate(self.app).install()
        self.assertIn("ai-work", restored.hold(self.app).held)

    def test_a_qube_wearing_qmcp_use_is_rejected_and_keeps_it(self):
        self.assertIn("taken out of AI space", restored.reject(self.app, "ai-work"))
        left = raw(self.app, "ai-work")
        self.assertIn(core.USE_TAG, left)
        self.assertFalse(left & {core.UMBRELLA, core.QUARANTINE, core.HELD_MARKER,
                                 projects.BLOCKED, "qmcp-proj-p00"})
        self.assertEqual(writes_refused(self.gate), [])

    def test_a_refused_removal_is_reported_and_leaves_it_held(self):
        self.app.fail.add("tag.discard:qmcp-proj-p00")
        with self.assertRaisesRegex(restored.ReviewError, "qmcp-proj-p00"):
            restored.reject(self.app, "ai-work")
        left = raw(self.app, "ai-work")
        self.assertLessEqual({core.QUARANTINE, core.HELD_MARKER, projects.BLOCKED,
                              core.UMBRELLA}, left)
        self.app.fail.discard("tag.discard:qmcp-proj-p00")
        self.assertIn("taken out of AI space", restored.reject(self.app, "ai-work"))


class ACrossingMoveWearsTheMarker(ProjectBase):
    """mcp-held goes on before the move's block and off after it."""

    def test_marker_order(self):
        gate = enforce(self.app)
        fleet.move(self.app, "ai-hubq", "osint", confirm=True)
        writes = [(c.method.rsplit(".", 1)[1], c.arg) for c in gate.asked
                  if c.target == "ai-hubq" and c.method in ("admin.vm.tag.Set",
                                                            "admin.vm.tag.Remove")
                  and c.arg in (core.HELD_MARKER, projects.BLOCKED)]
        self.assertEqual(writes, [("Set", core.HELD_MARKER), ("Set", projects.BLOCKED),
                                  ("Remove", projects.BLOCKED), ("Remove", core.HELD_MARKER)])
        self.assertFalse(raw(self.app, "ai-hubq") & {core.HELD_MARKER, projects.BLOCKED})
        self.assertIn("qmcp-proj-p01", raw(self.app, "ai-hubq"))
        self.assertEqual(gate.refused, [])


class AnInheritedBirthWithABadgeStaysInSight(unittest.TestCase):
    """A disposable wearing qmcp-birth and a badge the rulebook routes on (or
    the hold) is not let go: out of sight, nothing could take that badge off."""

    def test_the_vocabulary(self):
        base = {core.BIRTH_TAG, core.GUARDED, core.AI_MARKER}
        self.assertTrue(restored.inherited_birth("DispVM", base))
        for extra in ("qmcp-proj-p01", "qmcp-lead-p01", projects.LEAD, "qmcp-model-p02",
                      "qmcp-dump-p03", core.PROXY, core.QUARANTINE):
            with self.subTest(extra):
                self.assertFalse(restored.inherited_birth("DispVM", base | {extra}))


class AnInheritedBirthWithABadgeIsNamed(Base):

    def test_the_pass_keeps_it_and_the_check_names_it(self):
        a = self.app
        a.created_with = ("qmcp-birth", "mcp-ai")
        tpl = a.vm("old-dvm", template=a.domains["ai-debian-13"], netvm=None,
                   template_for_dispvms=True, tags={core.GUARDED, core.AI_MARKER})
        a.vm("disp4243", klass="DispVM", template=tpl, netvm=None, auto_cleanup=True,
             tags={core.GUARDED, core.AI_MARKER, core.BIRTH_TAG, "qmcp-proj-p01"})
        enforce(a)
        held = restored.hold(a)
        self.assertNotIn("disp4243", held.let_go)
        self.assertIn(core.BIRTH_TAG, raw(a, "disp4243"))
        named = [f for f in fleet.check(a) if "disp4243" in (f.detail or "")]
        self.assertTrue(named)


class AStampRequiresTheMarker(Base):
    """Every create relies on qmcp-mgmt's tag-created-vm-with for mcp-ai: a
    child without it fails its stamp and is rolled back."""

    def spawn(self, created_with):
        self.egress("ai-net-router")
        mark_scope(self.app)
        PolicyGate(self.app).install(created_with=created_with)
        return self.call("qmcp.SpawnAIManagedQube", {"name": "ai-hub-m1",
                                                     "template": "ai-debian-13"})

    def test_without_it_the_create_is_rolled_back(self):
        r = self.spawn(("qmcp-birth",))
        self.assertFalse(r["ok"])
        self.assertIn("rolled back", r["error"])
        self.assertIsNone(self.app.domains._any("ai-hub-m1"))

    def test_with_it_the_create_succeeds(self):
        r = self.spawn(("qmcp-birth", "mcp-ai"))
        self.assertTrue(r["ok"], r)
        self.assertIn(core.AI_MARKER, raw(self.app, "ai-hub-m1"))

    def test_the_stamp_itself_refuses(self):
        tags = {core.BIRTH_TAG}
        io = birth.TagIO(lambda: set(tags), tags.add, tags.discard)
        with self.assertRaisesRegex(RuntimeError, core.AI_MARKER):
            birth.stamp(io, set(), None)
        self.assertNotIn(core.UMBRELLA, tags)



class NoRelayIntoAQube(unittest.TestCase):
    """qmcp-mgmt never runs a principal's command in another qube: no
    service relays one, so a guarded qube is reached by hand only
    (`qmcp manage`, then `qmcp guard`)."""

    def test_no_service_relays_a_command(self):
        from qmcp import services
        self.assertNotIn("qmcp.WindowRun", services.SERVICES)

    def test_the_window_offers_no_open_or_seal(self):
        from qmcp import guimodel
        node = guimodel.Node("q:ai-tpl-g", "qube", (),
                             {"name": "ai-tpl-g", "state": "guarded", "role": "template",
                              "badges": [core.UMBRELLA, core.GUARDED]})
        got = guimodel.actions(node, {})
        self.assertFalse({"open", "seal"} & got, got)
        self.assertIn("manage", got)


class AnOutOfScopeQubeNamesTheAdoptStep(Base):
    """qmcp-mgmt cannot tell a qube outside its scope from no qube: manage
    and guard say how one joins it."""

    def setUp(self):
        super().setUp()
        mark_scope(self.app)
        PolicyGate(self.app).install()

    def test_manage_and_guard_name_qvm_tags(self):
        for act in (lambda: fleet.manage(self.app, "personal"),
                    lambda: fleet.guard(self.app, "personal")):
            with self.assertRaisesRegex(fleet.RoleError,
                                        r"qvm-tags personal add qmcp-adopt` in dom0"):
                act()
        self.assertNotIn(core.ADOPT_TAG, raw(self.app, "personal"))

    def test_revoke_says_only_that_there_is_no_such_qube(self):
        with self.assertRaises(fleet.RoleError) as cm:
            fleet.revoke(self.app, "personal", shutdown=False)
        self.assertNotIn("qmcp-adopt", str(cm.exception))

    def test_the_windows_add_form_gives_the_dom0_line(self):
        # The form lists only what qmcp-mgmt sees, so it says how a qube joins.
        from qmcp import guimodel
        self.assertIn(f"qvm-tags QUBE add {core.ADOPT_TAG}", guimodel.ADD_INTRO)
        rows = [{"name": "personal", "state": None, "badges": [core.ADOPT_TAG]},
                {"name": "ai-work", "state": "managed", "badges": [core.UMBRELLA]}]
        self.assertEqual(guimodel.outside_choices(rows), ["personal"])


class ProxyRowsOfferMove(Base):
    """A project proxy moves like the other members (`qmcp project move`
    judges where), so its row offers Move."""

    def test_a_proxy_row_offers_move(self):
        from qmcp import guimodel
        for role, klass, want in (("proxy", "AppVM", True), ("proxy", "StandaloneVM", True),
                                  ("worker", "AppVM", True), ("gateway", "AppVM", False)):
            with self.subTest(role=role, klass=klass):
                node = guimodel.Node("q:x", "qube", (),
                                     {"name": "x", "state": "managed", "role": role,
                                      "klass": klass, "badges": [core.UMBRELLA],
                                      "power": "Halted"})
                self.assertEqual("move" in guimodel.actions(node, {}), want)


if __name__ == "__main__":
    unittest.main()
