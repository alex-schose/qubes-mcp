"""The policy gate on the fake (tests/policy_gate.py) decides as the 2.0 policy does.

The port's suites run qmcp's code against the fake with this gate on, so a gate
that allowed everything would pass every one of them. These cases pin that it
refuses what section M refuses and allows what it grants, and that a refused
write never lands.
"""
from __future__ import annotations

import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from fakequbes import standard_fleet  # noqa: E402
from policy_gate import PolicyGate, PolicyRefused  # noqa: E402


def _fleet():
    app = standard_fleet()
    gate = PolicyGate(app).install()
    return app, gate


class Gate(unittest.TestCase):
    def test_scope_reads_and_writes_allowed(self):
        app, gate = _fleet()
        vm = app.domains["ai-work"]
        self.assertIn("ai-managed", vm.tags)
        vm.tags.add("qmcp-guarded")
        vm.features["service.x"] = "1"
        vm.memory = 800
        self.assertEqual(gate.refused, [])
        self.assertIn(("admin.vm.tag.Set", "qmcp-guarded", "ai-work", "allow"), gate.asked)

    def test_outside_scope_is_no_qube(self):
        """qubesd filters admin.vm.List by policy: a qube outside scope and use
        is not listed, and looking it up fails as for a missing name."""
        app, gate = _fleet()
        names = {vm.name for vm in app.domains}
        self.assertIn("ai-work", names)
        self.assertIn("dom0", names)
        for name in ("personal", "sys-firewall", "mcp-control", "ai-sink", "debian-13"):
            self.assertNotIn(name, names)
            self.assertNotIn(name, app.domains)
            with self.assertRaises(KeyError):
                app.domains[name]

    def test_outside_scope_refused_and_nothing_lands(self):
        """A handle taken before the gate (a stale one, or a name guessed into
        a raw call) still gets every call refused."""
        app = standard_fleet()
        personal = app.domains["personal"]
        gate = PolicyGate(app).install()
        with self.assertRaises(PolicyRefused):
            personal.tags.add("ai-managed")
        self.assertNotIn("ai-managed", personal.tags.raw())
        with self.assertRaises(PolicyRefused):
            personal.netvm
        with self.assertRaises(PolicyRefused):
            personal.features["x"] = "1"
        self.assertNotIn("x", dict.keys(personal.features))

    def test_tag_set_is_an_allowlist(self):
        app, gate = _fleet()
        vm = app.domains["ai-work"]
        for tag in ("qmcp-owner_ai-lead", "qmcp-tombstone_x", "qmcp-use", "qmcp-birth",
                    "mcp-mgmt"):
            with self.subTest(tag=tag), self.assertRaises(PolicyRefused):
                vm.tags.add(tag)
            self.assertNotIn(tag, vm.tags.raw())

    def test_no_global_property_read(self):
        """Section M grants no admin.property.* at all: qmcp-mgmt reads no
        global setting, the default network included."""
        app, gate = _fleet()
        for name in ("default_netvm", "default_dispvm", "default_template", "updatevm"):
            with self.subTest(name=name), self.assertRaises(PolicyRefused):
                getattr(app, name)
        self.assertEqual(len(gate.refused), 4)

    def test_create_gets_birth_tags_and_stays_in_scope(self):
        app, gate = _fleet()
        vm = app.add_new_vm("AppVM", "ai-hub-new", "red", template="ai-debian-13")
        self.assertEqual(vm.tags.raw(), {"qmcp-birth", "mcp-ai"})
        vm.netvm = None                         # in scope through qmcp-birth
        self.assertEqual(gate.refused, [])

    def test_no_exec_into_any_qube(self):
        app, gate = _fleet()
        app.domains["ai-work"].netvm = None     # in scope: a write goes through
        self.assertEqual(gate.refused, [])
        new = app.add_new_vm("AppVM", "ai-hub-new", "red", template="ai-debian-13")
        for vm in (app.domains["ai-work"], new):
            with self.subTest(vm=vm.name), self.assertRaises(PolicyRefused):
                vm.run_service("qubes.VMShell")

    def test_record_mode_lets_calls_through(self):
        app = standard_fleet()
        personal = app.domains["personal"]
        gate = PolicyGate(app, mode="record").install()
        personal.tags.add("x-tag")
        self.assertIn("x-tag", personal.tags.raw())
        self.assertEqual(gate.summary(), {("admin.vm.tag.Set", "x-tag"): 1})

    def test_no_gate_no_checks(self):
        app = standard_fleet()
        app.domains["personal"].tags.add("x-tag")
        app.default_template
        self.assertIsNone(app.policy_gate)


class HubAsCaller(unittest.TestCase):
    """The services know the hub by its name alone (`core.principal` reads no
    tag of it: it is outside qmcp-mgmt's scope), so the rulebook is what
    refuses a stopped or held hub. Asked of qrexec's parser with the hub as
    the source."""

    def decide(self, badge):
        app = standard_fleet()
        hub = app.domains["mcp-control"]
        if badge:
            hub.tags.add(badge)
        gate = PolicyGate(app)
        gate.source = "mcp-control"
        base = gate.sysinfo

        def sysinfo():
            s = base()
            m = {"name": "qmcp-mgmt", "tags": ["mcp-mgmt"], "type": "AppVM",
                 "template_for_dispvms": False, "default_dispvm": None, "icon": "",
                 "internal": False, "power_state": "Running",
                 "uuid": "22222222-2222-2222-2222-222222222222"}
            s["domains"]["qmcp-mgmt"] = s["domains"]["uuid:" + m["uuid"]] = m
            return s
        gate.sysinfo = sysinfo
        return gate.decide("qmcp.ListAIManagedQubes", None, "qmcp-mgmt")

    def test_the_hub_reaches_its_services(self):
        self.assertEqual(self.decide(None), "allow")              # the positive control

    def test_a_stopped_or_held_hub_is_refused_by_the_rulebook(self):
        for badge in ("qmcp-blocked", "qmcp-quarantine"):
            with self.subTest(badge):
                self.assertEqual(self.decide(badge), "deny")


if __name__ == "__main__":
    unittest.main()
