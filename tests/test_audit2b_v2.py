"""More regressions, each
run under the enforcing policy gate (qmcp-mgmt sees and changes only what
qubesd lists for it, as on a box).
"""
from __future__ import annotations

import os
import pathlib
import shutil
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))

from unittest import mock  # noqa: E402

from qmcp import budget, core, fleet, gateways, projects, restored  # noqa: E402
from policy_gate import PolicyGate  # noqa: E402
import policyview  # noqa: E402
from test_audit1_v2 import mark_scope  # noqa: E402
from test_library import Base  # noqa: E402
from test_projects import ProjectBase  # noqa: E402


def raw(app, name) -> set:
    return set(app.domains._any(name).__dict__["tags"]._tags)


def feature(app, name, key):
    return dict.get(app.domains._any(name).features, key)


def writes_refused(gate) -> list:
    return [c for c in gate.refused if not c.method.endswith((".List", ".Get", ".GetAll"))]


class NoHoldLandsDuringTheLetGo(Base):
    """A revoke and a reject hold the create lock from before the
    qube's lock to their last scope tag. The restore pass, which holds it
    for its whole run, cannot judge (and hold) the qube once its block is
    off, so no qube leaves qmcp-mgmt's sight held."""

    def setUp(self):
        super().setUp()
        mark_scope(self.app)
        for attr, value in (("HOLD_LOCK_WAIT_S", 0.05), ("HOLD_SETTLE_WAIT_S", 0.05)):
            self.addCleanup(setattr, restored, attr, getattr(restored, attr))
            setattr(restored, attr, value)
        self.passes = []

    def pass_at_the_last_tag(self, name, last):
        """Run a real restore pass right before `last` comes off `name`:
        the moment between the last read and the last scope tag."""
        tags = self.app.domains._any(name).__dict__["tags"]
        real = type(tags).discard
        test = self

        def discard(this, t):
            if t == last and this is tags:
                test.passes.append(restored.hold(test.app, lock_wait=0.2))
            real(this, t)
        return mock.patch.object(type(tags), "discard", discard)

    def test_a_revoke_of_an_unlabelled_qube_leaves_sight_unheld(self):
        a = self.app
        a.vm("ai-unlab", template=a.domains["ai-debian-13"], netvm=None, labelled=False,
             tags={core.UMBRELLA, core.AI_MARKER})
        gate = PolicyGate(a).install()
        with self.pass_at_the_last_tag("ai-unlab", core.UMBRELLA):
            out = fleet.revoke(a, "ai-unlab", shutdown=False)
        self.assertEqual(len(self.passes), 1)
        self.assertFalse(self.passes[0].judged)        # the create lock was the revoke's
        self.assertIn("revoked", out)
        self.assertFalse(raw(a, "ai-unlab") & {core.QUARANTINE, core.HELD_MARKER, core.UMBRELLA,
                                               projects.BLOCKED})
        self.assertEqual(writes_refused(gate), [])

    def test_a_reject_leaves_sight_unheld(self):
        a = self.app
        a.vm("ai-resid", template=a.domains["ai-debian-13"], netvm=None, labelled=False,
             tags={core.BIRTH_TAG, core.AI_MARKER})
        gate = PolicyGate(a).install()
        self.assertIn("ai-resid", restored.hold(a).held)
        with self.pass_at_the_last_tag("ai-resid", core.BIRTH_TAG):
            out = restored.reject(a, "ai-resid")
        self.assertIn("taken out of AI space", out)
        self.assertFalse(self.passes[0].judged)
        self.assertFalse(raw(a, "ai-resid") & {core.QUARANTINE, core.HELD_MARKER,
                                               core.BIRTH_TAG, projects.BLOCKED})
        self.assertEqual(writes_refused(gate), [])

    def test_without_the_create_lock_it_stops_in_sight_blocked_and_guarded(self):
        a = self.app
        gate = PolicyGate(a).install()
        self.addCleanup(setattr, budget, "LOCK_TIMEOUT_S", budget.LOCK_TIMEOUT_S)
        budget.LOCK_TIMEOUT_S = 0.2
        fd = budget.acquire_create_lock()
        try:
            with self.assertRaisesRegex(fleet.RoleError, "create lock could not be had") as cm:
                fleet.revoke(a, "ai-work2", shutdown=False)
        finally:
            os.close(fd)
        self.assertNotIn("revoked", str(cm.exception))
        self.assertIn("run qmcp revoke ai-work2 again", str(cm.exception))
        left = raw(a, "ai-work2")
        self.assertTrue({core.UMBRELLA, projects.BLOCKED, core.GUARDED} <= left, left)
        self.assertEqual(feature(a, "ai-work2", core.LEAVING_FEATURE), "revoke")
        # Run again with the lock free: it finishes.
        self.assertIn("revoked", fleet.revoke(a, "ai-work2", shutdown=False))
        self.assertFalse(raw(a, "ai-work2") & {core.UMBRELLA, projects.BLOCKED})
        self.assertEqual(writes_refused(gate), [])

    def test_the_lock_order_is_create_then_qube(self):
        order = []
        real_create, real_qube = budget.acquire_create_lock, core.acquire_qube_lock
        self.addCleanup(setattr, budget, "acquire_create_lock", real_create)
        self.addCleanup(setattr, core, "acquire_qube_lock", real_qube)
        budget.acquire_create_lock = lambda *a, **kw: order.append("create") or real_create(*a, **kw)
        core.acquire_qube_lock = lambda *a, **kw: order.append("qube") or real_qube(*a, **kw)
        PolicyGate(self.app).install()
        fleet.revoke(self.app, "ai-work2", shutdown=False)
        self.assertEqual(order[:2], ["create", "qube"])


class WindowLeftovers(Base):
    """A 1.x window badge left on a qube grants nothing and is stripped
    as any badge: 2.0 has no windows."""

    def setUp(self):
        super().setUp()
        mark_scope(self.app)

    def test_a_revoke_takes_the_badges_off_and_kills_in_one_run(self):
        vm = self.app.domains["ai-work2"]
        vm.__dict__["tags"]._tags |= {core.GUARDED, core.OPEN, core.OPEN_FW}
        vm.start()
        gate = PolicyGate(self.app).install()
        out = fleet.revoke(self.app, "ai-work2")
        self.assertIn("revoked", out)
        self.assertIn("killed", out)
        self.assertNotIn("seal", out)
        self.assertEqual(vm._power, "Halted")
        self.assertFalse(raw(self.app, "ai-work2") & {core.OPEN, core.OPEN_FW, core.UMBRELLA})
        self.assertEqual(writes_refused(gate), [])

    def test_a_manage_takes_them_off_and_names_no_seal(self):
        vm = self.app.domains["ai-tpl-g"]
        vm.__dict__["tags"]._tags.add(core.OPEN)
        gate = PolicyGate(self.app).install()
        out = fleet.manage(self.app, "ai-tpl-g")
        self.assertNotIn("seal", out)
        self.assertFalse(raw(self.app, "ai-tpl-g") & {core.OPEN, core.GUARDED})
        self.assertEqual(writes_refused(gate), [])

    def test_a_badge_is_no_window_to_the_listing_and_the_check_names_it(self):
        # A 1.x badge grants nothing, and check names it amber with the
        # command that takes it off.
        self.app.domains["ai-tpl-g"].__dict__["tags"]._tags.add(core.OPEN)
        PolicyGate(self.app).install()
        rows = {r["name"]: r for r in fleet.listing(self.app)}
        self.assertNotIn("open", rows["ai-tpl-g"])
        found = {f.check: f for f in fleet.check(self.app, policy_run=policyview.offline)}
        status, detail = found["1.x badges"].status, found["1.x badges"].detail
        self.assertEqual(status, "warn")
        self.assertIn("grant nothing now", detail)
        self.assertIn(f"{core.OPEN} or {core.OPEN_FW} on ai-tpl-g: qmcp manage NAME", detail)
        self.assertNotIn("open windows", found)


class TheCheckAsksNoGuessedHub(Base):
    """A hub file that does not read makes the policy behaviour item an
    error; no claim is asked about a default hub name."""

    def test_the_behaviour_item_is_an_error_and_nothing_is_asked(self):
        import test_policyread as tp
        lib = pathlib.Path(self.tmp) / "lib-policy"
        (lib / "share").mkdir(parents=True)
        body = (tp.POLICY / "30-qmcp.policy").read_bytes()
        for name in ("30-qmcp.policy", "instance.py"):
            (lib / "share" / name).write_bytes((tp.POLICY / name).read_bytes())
        fake = tp.Fake({"30-qmcp": tp.get_reply(body)})

        def run(argv, data=b""):
            if argv[0].endswith("qubesdb-read"):
                return b"qmcp-mgmt\n"
            return fake(argv, data)
        PolicyGate(self.app).install()
        with mock.patch.object(core, "read_hub", return_value=None):
            found = {f.check: f for f in fleet.check(self.app, lib_dir=str(lib),
                                                     policy_run=run)}
        self.assertEqual(found["policy behaviour"].status, "error")
        self.assertIn("hub file does not read", found["policy behaviour"].detail)
        self.assertFalse([c for c in fake.calls if c[0].startswith("policy.EvalSimple+")])


class AnUnqualifiedGatewayIsNoBirthNetwork(ProjectBase):
    """An enrolled gateway that stopped qualifying (here a Whonix
    gateway the operator tagged `qmcp-use`) is refused as a create's
    network, by the hub's and a lead's, and again under the create lock."""

    def setUp(self):
        super().setUp()
        mark_scope(self.app)
        self.gate = PolicyGate(self.app).install()

    def anon(self):
        self.app.domains["ai-net-router"].__dict__["tags"]._tags.add(gateways.WHONIX_GATEWAY_TAG)

    def spawn(self, **req):
        req.setdefault("name", "ai-hub-new")
        req.setdefault("template", "ai-debian-13")
        return self.call("qmcp.SpawnAIManagedQube", req)

    def test_the_control_spawns_on_it(self):
        self.egress("ai-net-router")
        self.assertTrue(self.spawn()["ok"])

    def test_the_hubs_configured_egress_is_refused(self):
        self.egress("ai-net-router")
        self.anon()
        self.assertTrue(gateways.is_enrolled(self.app, "ai-net-router"))   # still enrolled
        self.assertFalse(gateways.usable(self.app, "ai-net-router"))
        self.assertEqual(self.spawn()["error"], "birth egress could not be resolved")
        self.assertEqual(self.spawn(netvm="ai-net-router")["error"],
                         "netvm must be an enrolled gateway")
        self.assertNotIn("ai-hub-new", self.app.domains)

    def test_a_leads_project_network_is_refused_before_the_create_lock(self):
        self.anon()
        taken = []
        real = budget.acquire_create_lock
        with mock.patch.object(budget, "acquire_create_lock",
                               lambda *a, **kw: taken.append(1) or real(*a, **kw)):
            r = self.lcall("qmcp.SpawnAIManagedQube", {"name": "ai-osint-w3",
                                                       "template": "ai-debian-13"})
        self.assertEqual(r["error"], "birth egress could not be resolved")
        self.assertEqual(taken, [])
        self.assertNotIn("ai-osint-w3", self.app.domains)

    def test_one_that_stops_qualifying_while_the_call_waits_is_refused(self):
        self.egress("ai-net-router")
        real = budget.acquire_create_lock

        def meanwhile(*a, **kw):
            self.anon()
            return real(*a, **kw)
        with mock.patch.object(budget, "acquire_create_lock", meanwhile):
            r = self.spawn()
            self.assertFalse(r["ok"], r)
            self.assertNotIn("ai-hub-new", self.app.domains)
            # A lead's: refused by the recheck under the lock, in its own
            # words, before the birth network is worked out again.
            self.app.domains["ai-net-router"].__dict__["tags"]._tags.discard(
                gateways.WHONIX_GATEWAY_TAG)
            r = self.lcall("qmcp.SpawnAIManagedQube", {"name": "ai-osint-w3",
                                                       "template": "ai-debian-13"})
        self.assertEqual(r["error"], "netvm must be an enrolled gateway")
        self.assertNotIn("ai-osint-w3", self.app.domains)

    def test_a_read_that_fails_is_not_usable(self):
        with mock.patch.object(fleet, "gateway_refusal", side_effect=RuntimeError("qubesd")):
            self.assertFalse(gateways.usable(self.app, "ai-net-router"))
        with mock.patch.object(fleet, "gateway_refusal", side_effect=core.Unreadable("x")):
            self.assertEqual(gateways.usable_names(self.app), frozenset())


INSTALLER = HERE.parent / "deploy" / "mgmt" / "install-in-template.sh"


class TheInstallerDropsUnitsItNoLongerShips(unittest.TestCase):
    """C-4: a qmcp-* unit an earlier release installed in the template and
    this one does not ship is disabled, then removed; this release's units
    and anyone else's are left alone. The installer's own block runs, with
    its unit directory in a temporary one and systemctl a stub."""

    def setUp(self):
        import tempfile
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        text = INSTALLER.read_text()
        self.block = text[text.index("# stale-units:begin"):text.index("# stale-units:end")]
        self.units = text.split('UNITS="', 1)[1].split('"', 1)[0].split()

    def run_block(self):
        import subprocess
        units, bindir = self.tmp / "units", self.tmp / "bin"
        bindir.mkdir()
        log = self.tmp / "systemctl.log"
        stub = bindir / "systemctl"
        stub.write_text(f'#!/bin/sh\necho "$*" >> {log}\n')
        stub.chmod(0o755)
        script = (f"set -eu\nUNITDIR={units}\nUNITS=\"{' '.join(self.units)}\"\n"
                  + self.block)
        r = subprocess.run(["sh", "-c", script], capture_output=True, text=True,
                           env={"PATH": f"{bindir}:/usr/bin:/bin",
                                "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(r.returncode, 0, r.stderr)
        return (log.read_text().split("\n")[:-1] if log.exists() else []), r.stdout

    def test_the_list_is_what_the_release_ships(self):
        shipped = sorted(p.name for p in INSTALLER.parent.iterdir()
                         if p.name.startswith("qmcp-") and p.suffix in (".service", ".timer"))
        self.assertEqual(sorted(self.units), shipped)

    def test_a_stale_unit_is_disabled_then_removed(self):
        units = self.tmp / "units"
        units.mkdir()
        keep = list(self.units) + ["other.service", "qmcpx.timer"]
        # The refresh's units are an earlier 2.0 build's.
        for name in keep + ["qmcp-gate.timer", "qmcp-gate.service", "qmcp-seal.service",
                            "qmcp-refresh.timer", "qmcp-refresh.service"]:
            (units / name).write_text("")
        calls, out = self.run_block()
        self.assertEqual(sorted(calls), ["disable qmcp-gate.service", "disable qmcp-gate.timer",
                                         "disable qmcp-refresh.service",
                                         "disable qmcp-refresh.timer",
                                         "disable qmcp-seal.service"])
        self.assertEqual(sorted(p.name for p in units.iterdir()), sorted(keep))
        self.assertIn("removed qmcp-seal.service", out)

    def test_nothing_stale_does_nothing(self):
        (self.tmp / "units").mkdir()
        self.assertEqual(self.run_block(), ([], ""))

    def test_a_disable_that_fails_stops_the_install(self):
        import subprocess
        units, bindir = self.tmp / "units", self.tmp / "bin"
        units.mkdir()
        bindir.mkdir()
        (units / "qmcp-gate.timer").write_text("")
        (bindir / "systemctl").write_text("#!/bin/sh\nexit 1\n")
        (bindir / "systemctl").chmod(0o755)
        script = f"set -eu\nUNITDIR={units}\nUNITS=\"{' '.join(self.units)}\"\n" + self.block
        r = subprocess.run(["sh", "-c", script], capture_output=True, text=True,
                           env={"PATH": f"{bindir}:/usr/bin:/bin",
                                "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue((units / "qmcp-gate.timer").exists())



class TheHubOutOfSight(unittest.TestCase):
    """qmcp-mgmt cannot see the hub (it is in none of its scope tags): the
    check's hub item passes on that, and fails only on a hub in scope."""

    def test_a_hub_qmcp_mgmt_cannot_see_passes(self):
        import tempfile
        from qmcp import core, fleet
        from fakequbes import FakeApp
        with tempfile.TemporaryDirectory() as d:
            hubfile = os.path.join(d, "hub")
            with open(hubfile, "w") as fh:
                fh.write("mcp-control\n")
            app = FakeApp()
            with mock.patch.object(core, "HUB_PATH", hubfile):
                found = [f for f in fleet.check(app, lib_dir=d, rpc_dir=d,
                                                 policy_run=policyview.offline)
                         if f.check == "hub"]
        self.assertEqual([f.status for f in found], ["pass"])

    def test_a_hub_file_naming_another_hub_than_the_policy_fails(self):
        import tempfile
        from qmcp import core, fleet
        from fakequbes import FakeApp
        with tempfile.TemporaryDirectory() as d:
            hubfile = os.path.join(d, "hub")
            with open(hubfile, "w") as fh:
                fh.write("mcp-control-7\n")
            with mock.patch.object(core, "HUB_PATH", hubfile):
                found = [f for f in fleet.check(FakeApp(), lib_dir=d, rpc_dir=d,
                                                 policy_run=policyview.offline)
                         if f.check == "hub"]
        self.assertEqual([f.status for f in found], ["fail"])
        self.assertIn("mcp-control-7", found[0].detail)


class TheRevokeBrakesAtOnce(Base):
    """A create in flight holds the create lock until its reply: a revoke
    takes authority away within BRAKE_WAIT_S all the same, and lets go of the
    qube once the lock is free."""

    def test_the_block_lands_before_the_create_lock_is_free(self):
        import threading
        import time
        mark_scope(self.app)
        PolicyGate(self.app).install()
        vm = self.app.domains["ai-work2"]
        vm.start()
        tags = vm.__dict__["tags"]
        real, first = type(tags).add, []

        def add(this, t):
            if this is tags and not first:
                first.append(time.monotonic())
            real(this, t)
        fd = budget.acquire_create_lock()               # a create in flight
        released = []

        def release():
            time.sleep(1.0)
            released.append(time.monotonic())
            os.close(fd)
        with mock.patch.object(fleet, "BRAKE_WAIT_S", 0.2), \
                mock.patch.object(budget, "LOCK_TIMEOUT_S", 5), \
                mock.patch.object(type(tags), "add", add):
            t = threading.Thread(target=release)
            t.start()
            try:
                out = fleet.revoke(self.app, "ai-work2")
            finally:
                t.join()
        self.assertTrue(first and released)
        self.assertLess(first[0], released[0])          # the brake did not wait
        self.assertNotIn("ai-work2", [v.name for v in self.app.domains])   # out of sight
        self.assertIn("revoked", out)

    def revoke_while_a_create_runs(self, *args, meanwhile=None, **kw):
        """`fleet.revoke` while another holder keeps the create lock for 0.6 s:
        the brake runs without it, the let-go once it is free. `meanwhile`
        runs while the lock is still held, after the brake."""
        import threading
        import time
        fd = budget.acquire_create_lock()

        def release():
            time.sleep(0.6)
            if meanwhile is not None:
                meanwhile()
            os.close(fd)
        t = threading.Thread(target=release)
        with mock.patch.object(fleet, "BRAKE_WAIT_S", 0.1), \
                mock.patch.object(budget, "LOCK_TIMEOUT_S", 5):
            t.start()
            try:
                return fleet.revoke(self.app, *args, **kw)
            finally:
                t.join()

    def test_the_hub_revoke_of_a_guarded_qube_left_running_finishes(self):
        self.app.domains["ai-work2"].tags.add("qmcp-guarded")
        mark_scope(self.app)
        PolicyGate(self.app).install()
        self.app.domains["ai-work2"].start()
        out = self.revoke_while_a_create_runs("ai-work2", shutdown=False, from_hub=True)
        self.assertIn("revoked", out)
        self.assertNotIn("ai-work2", [v.name for v in self.app.domains])

    def test_a_remove_qubes_refuses_still_lets_go_and_says_so(self):
        mark_scope(self.app)
        PolicyGate(self.app).install()
        self.app.domains["ai-work2"].start()
        with mock.patch.object(fleet, "_remove_qube", return_value="Qubes refused it"):
            with self.assertRaises(fleet.RoleError) as e:
                self.revoke_while_a_create_runs("ai-work2", remove=True)
        self.assertIn("NOT removed", str(e.exception))
        self.assertIn("killed", str(e.exception))           # the first run's report
        self.assertNotIn("guarded: qmcp removes", str(e.exception))
        self.assertNotIn("ai-work2", [v.name for v in self.app.domains])

    def test_the_kill_is_still_reported(self):
        mark_scope(self.app)
        PolicyGate(self.app).install()
        self.app.domains["ai-work2"].start()
        out = self.revoke_while_a_create_runs("ai-work2")
        self.assertIn("killed", out)
        self.assertNotIn("ai-work2", [v.name for v in self.app.domains])

    def test_manage_meanwhile_is_refused_and_the_revoke_finishes(self):
        mark_scope(self.app)
        PolicyGate(self.app).install()
        self.app.domains["ai-work2"].start()
        said = []

        def manage():
            try:
                fleet.manage(self.app, "ai-work2")
            except fleet.RoleError as e:
                said.append(str(e))
        self.revoke_while_a_create_runs("ai-work2", meanwhile=manage)
        self.assertTrue(said and "has not finished" in said[0], said)
        self.assertNotIn("ai-work2", [v.name for v in self.app.domains])

    def test_a_qube_changed_meanwhile_stays_in_sight(self):
        mark_scope(self.app)
        PolicyGate(self.app).install()
        self.app.domains["ai-work2"].start()

        def unguard():                                   # as a hand edit in dom0 would
            self.app.domains["ai-work2"].__dict__["tags"].discard(core.GUARDED)
        with self.assertRaisesRegex(fleet.RoleError, "changed before it could leave"):
            self.revoke_while_a_create_runs("ai-work2", meanwhile=unguard)
        self.assertIn("ai-work2", [v.name for v in self.app.domains])

    def test_a_name_made_again_meanwhile_is_not_let_go(self):
        mark_scope(self.app)
        PolicyGate(self.app).install()
        self.app.domains["ai-work2"].start()

        def remake():                                    # same name, another qube
            self.app.domains["ai-work2"].__dict__["uuid"] = "00000000-0000-4000-8000-000000000000"
        with self.assertRaisesRegex(fleet.RoleError, "changed before it could leave"):
            self.revoke_while_a_create_runs("ai-work2", meanwhile=remake)
        self.assertIn("ai-work2", [v.name for v in self.app.domains])


if __name__ == "__main__":
    unittest.main()
