"""Instances: one naming table, the code's names agree
with the policy renderer's, and no instance takes another's qube.

The whole suite also runs as a second instance (`tests/instance_run.py`);
this module pins the table itself, which that run takes for granted.
"""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE.parent / "policy"))
sys.path.insert(0, str(HERE))

import instance as renderer  # noqa: E402
from qmcp import core, fleet, names  # noqa: E402
import policyview  # noqa: E402
from test_audit1_v2 import enforce  # noqa: E402
from test_projects import ProjectBase  # noqa: E402

#: Every name the library takes from the table, as `module.NAME`.
CONSTANTS = ("core.UMBRELLA", "core.GUARDED", "core.QUARANTINE", "core.BIRTH_TAG",
             "core.ADOPT_TAG", "core.USE_TAG", "core.PROXY", "core.ID_FEATURE",
             "core.LEAVING_FEATURE",
             "core.HELD_MARKER", "core.AI_MARKER",
             "projects.LEAD", "projects.DROP_BOX", "projects.BLOCKED",
             "birth.HELD", "birth.BLOCKED", "birth.DEFAULT_NAME_PREFIX",
             "names.MGMT", "names.MGMT_TPL", "names.HUB", "names.POLICY_FILE")
#: The features: the renderer never sees them (features are no qrexec
#: argument), so the table alone decides them.
FEATURES = ("core.ID_FEATURE", "core.LEAVING_FEATURE")

_DUMP = ("import json, sys; sys.path.insert(0, sys.argv[1]);"
         "from qmcp import birth, core, names, projects;"
         "out = {k: eval(k) for k in sys.argv[2:]};"
         "out['projects.member_badge(p03)'] = projects.member_badge('p03');"
         "out['projects.lead_badge(p03)'] = projects.lead_badge('p03');"
         "out['projects.dump_badge(p03)'] = projects.dump_badge('p03');"
         "out['projects.model_badge(p03)'] = projects.model_badge('p03');"
         "print(json.dumps(out))")


def table(instance: str | None) -> dict:
    """The library's names as instance `instance` loads them, in a fresh
    process: the table is read once, at import."""
    env = {k: v for k, v in os.environ.items() if k != names.ENV}
    if instance is not None:
        env[names.ENV] = instance
    out = subprocess.run([sys.executable, "-I", "-B", "-c", _DUMP, str(HERE.parent / "mgmt"),
                          *CONSTANTS], capture_output=True, text=True, env=env, check=True)
    return json.loads(out.stdout)


class TheTable(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.default = table("")
        cls.lab = table("lab")

    def test_the_default_instance_keeps_1x_names(self):
        d = self.default
        self.assertEqual((d["core.UMBRELLA"], d["projects.DROP_BOX"], d["core.GUARDED"],
                          d["projects.lead_badge(p03)"], d["names.MGMT"], d["names.HUB"],
                          d["names.POLICY_FILE"], d["birth.DEFAULT_NAME_PREFIX"],
                          d["core.ID_FEATURE"], d["core.LEAVING_FEATURE"]),
                         ("ai-managed", "ai-dump", "qmcp-guarded", "qmcp-lead-p03", "qmcp-mgmt",
                          "mcp-control", "30-qmcp", "ai-", "qmcp-id", "qmcp-leaving"))

    def test_every_tag_and_qube_name_is_the_renderers(self):
        # A tag or qube the library names differently from the policy file
        # would be a rule on a name nothing wears, or a write the policy refuses.
        for key, value in self.default.items():
            if key in FEATURES or key in ("birth.DEFAULT_NAME_PREFIX", "names.POLICY_FILE"):
                continue
            with self.subTest(key):
                if key.startswith("names."):
                    want = renderer.QUBES[value].format(n="lab")
                else:
                    want = renderer._tag(value, "lab")
                self.assertEqual(self.lab[key], want)

    def test_the_rest_carries_the_instance_name(self):
        lab = self.lab
        self.assertEqual(lab["birth.DEFAULT_NAME_PREFIX"], "lab-")
        self.assertEqual(lab["names.POLICY_FILE"], "30-qmcp-lab")
        for key in FEATURES:
            self.assertEqual(lab[key], "lab-" + self.default[key][len("qmcp-"):])
        # The shared markers are never renamed.
        self.assertEqual((lab["core.HELD_MARKER"], lab["core.AI_MARKER"]), ("mcp-held", "mcp-ai"))

    def test_the_name_rules_are_the_renderers(self):
        self.assertEqual(names.NAME_RE.pattern, renderer.NAME_RE.pattern)
        self.assertEqual(names.RESERVED, renderer.RESERVED)


class WhichInstance(unittest.TestCase):
    def test_from_the_qubes_own_name(self):
        for qube, want in (("qmcp-mgmt", None), ("qmcp-mgmt-tpl", None),
                           ("qmcp-mgmt-lab", "lab"), ("qmcp-mgmt-tpl-lab", "lab"),
                           ("dom0", None), ("ai-alex-dev", None), ("", None)):
            with self.subTest(qube):
                self.assertEqual(names.resolve(env={}, own_qube=lambda: qube), want)

    def test_a_qmcp_mgmt_name_that_is_no_instance_refuses_to_load(self):
        for qube in ("qmcp-mgmt-Lab", "qmcp-mgmt-ai", "qmcp-mgmt-toolongname", "qmcp-mgmt-",
                     "qmcp-mgmt-tpl-", "qmcp-mgmt-1ab"):
            with self.subTest(qube), self.assertRaises(names.InstanceError):
                names.resolve(env={}, own_qube=lambda: qube)

    def test_the_tests_override_wins_and_is_checked(self):
        self.assertEqual(names.resolve(env={names.ENV: "lab"}, own_qube=lambda: "qmcp-mgmt"), "lab")
        self.assertIsNone(names.resolve(env={names.ENV: ""}, own_qube=lambda: "qmcp-mgmt-lab"))
        with self.assertRaises(names.InstanceError):
            names.resolve(env={names.ENV: "tpl"})

    def test_a_library_of_another_instance_is_refused_by_the_policy_check(self):
        from qmcp import policyread
        with self.assertRaises(policyread.PolicyReadError):
            policyread.instance_of("qmcp-mgmt-other" if names.INSTANCE != "other"
                                   else "qmcp-mgmt")


class AnotherInstancesBadges(unittest.TestCase):
    """`names.foreign`, from the default instance (this process) and from
    instance lab (a fresh one)."""

    def test_seen_from_the_default_instance(self):
        if names.INSTANCE is not None:
            self.skipTest("written for the default instance")
        for tag in ("lab-managed", "lab-dump", "lab-lead-p03", "lab-proj-p00", "lab-blocked",
                    "lab-use", "lab-owner_x", "work-quarantine"):
            with self.subTest(tag):
                self.assertTrue(names.foreign(tag))
        for tag in ("ai-managed", "ai-dump", "qmcp-lead-p03", "qmcp-blocked", "qmcp-use",
                    "mcp-ai", "mcp-held", "mcp-mgmt", "anon-vm", "whonix-updatevm",
                    "qmcp-open", "operator-note", "created-by-dom0",
                    "anon-gateway", "work"):
            with self.subTest(tag):
                self.assertFalse(names.foreign(tag))

    def test_seen_from_instance_lab(self):
        code = ("import sys, json; sys.path.insert(0, sys.argv[1]); from qmcp import names;"
                "print(json.dumps({t: names.foreign(t) for t in sys.argv[2:]}))")
        tags = ("ai-managed", "ai-dump", "qmcp-lead-p03", "qmcp-blocked", "qmcp-use",
                "lab-managed", "lab-lead-p03", "mcp-ai", "qmcp-open")
        env = dict(os.environ, **{names.ENV: "lab"})
        got = json.loads(subprocess.run([sys.executable, "-I", "-B", "-c", code,
                                         str(HERE.parent / "mgmt"), *tags], env=env,
                                        capture_output=True, text=True, check=True).stdout)
        self.assertEqual({t for t, f in got.items() if f},
                         {"ai-managed", "ai-dump", "qmcp-lead-p03", "qmcp-blocked", "qmcp-use"})


@unittest.skipIf(names.INSTANCE is not None, "the fixtures name the other instance as lab")
class NoQubeOfTwoInstances(ProjectBase):
    """A qube is one instance's: `manage` and `guard` refuse one that wears
    another instance's badges, before any write, and `qmcp check` fails on
    one in scope."""

    def test_manage_and_guard_refuse_before_any_write(self):
        a = self.app
        a.vm("op-x", template=a.domains["ai-debian-13"], netvm=None,
             tags={core.ADOPT_TAG, "lab-proj-p02"})
        gate = enforce(a)
        for act in (fleet.manage, fleet.guard):
            with self.subTest(act.__name__):
                with self.assertRaises(fleet.RoleError) as cm:
                    act(a, "op-x")
                self.assertIn("lab-proj-p02", str(cm.exception))
        writes = [c for c in gate.asked if c.target == "op-x"
                  and c.method.rsplit(".", 1)[-1] in ("Set", "Remove", "Add", "Kill", "Start")]
        self.assertEqual(writes, [])

    def test_a_qube_the_operator_gave_both_instances_use_tags_is_shared(self):
        a = self.app
        a.vm("op-y", template=a.domains["ai-debian-13"], netvm=None,
             tags={core.ADOPT_TAG, "operator-note", "anon-vm"})
        enforce(a)
        fleet.manage(a, "op-y")
        self.assertIn(core.UMBRELLA, a.domains["op-y"].tags.raw())

    def test_check_fails_on_a_qube_in_scope_with_another_instances_badge(self):
        a = self.app
        a.domains["ai-work2"].tags.add("lab-blocked")
        f = {x.check: x for x in fleet.check(a, policy_run=policyview.offline)}
        self.assertEqual(f["instances"].status, "fail")
        self.assertIn("ai-work2 (lab-blocked)", f["instances"].detail)

    def test_check_passes_a_gateway_both_instances_use(self):
        a = self.app
        a.domains["ai-net-router"].tags.add("lab-use")
        a.domains["sys-firewall"].tags.update({core.USE_TAG, "lab-use"})
        f = {x.check: x for x in fleet.check(a, policy_run=policyview.offline)}
        self.assertEqual(f["instances"].status, "fail")    # ai-net-router is in scope
        a.domains["ai-net-router"].tags.discard("lab-use")
        f = {x.check: x for x in fleet.check(a, policy_run=policyview.offline)}
        self.assertEqual(f["instances"].status, "pass")    # sys-firewall is only used

    # -- the end-of-phase audit, 2026-12-22 -----------------------------------

    def test_another_instances_qube_is_never_built_on(self):
        # A template in this AI space that is also in lab's (or
        # held by lab) is lab's AI's to edit: refused as a reference.
        a = self.app
        for tags in ({"ai-managed", "lab-managed", "mcp-ai"}, {"ai-managed", "mcp-ai", "mcp-held"},
                     {"ai-managed", "mcp-ai", "lab-quarantine"}):
            name = "tpl-x" + str(len(a.domains._vms))
            a.vm(name, klass="TemplateVM", tags=tags)
            with self.subTest(sorted(tags)):
                with self.assertRaises(core.Refusal):
                    core.reference(a, name, "template", self.hub_principal())
        a.vm("tpl-ours", klass="TemplateVM", tags={"ai-managed", "mcp-ai"})
        core.reference(a, "tpl-ours", "template", self.hub_principal())
        # A template both instances' operators tagged qmcp-use is in neither
        # AI space: no reference at all.
        a.vm("tpl-shared", klass="TemplateVM", tags={core.USE_TAG, "lab-use"})
        with self.assertRaises(core.Refusal):
            core.reference(a, "tpl-shared", "template", self.hub_principal())

    def hub_principal(self):
        return core.principal(self.app, core.read_hub())

    def test_another_instances_router_is_no_gateway(self):
        # A proxy in lab's AI space, or a router on lab's template.
        a = self.app
        fw = a.domains["sys-firewall"]
        a.vm("sys-lab-proxy", provides_network=True, netvm=fw, template=a.domains["debian-13"],
             tags={core.USE_TAG, "lab-managed", "lab-proxy", "lab-proj-p01"},
             features={"qubes-firewall": "1"})
        a.vm("tpl-lab", klass="TemplateVM", tags={core.USE_TAG, "lab-managed"})
        a.vm("sys-on-lab-tpl", provides_network=True, netvm=fw, template=a.domains["tpl-lab"],
             tags={core.USE_TAG}, features={"qubes-firewall": "1"})
        by = {v.name: v for v in a.domains}
        self.assertIn("another qmcp instance", fleet.gateway_refusal(by, "sys-lab-proxy") or "")
        self.assertIn("another qmcp instance", fleet.gateway_refusal(by, "sys-on-lab-tpl") or "")
        f = {x.check: x for x in fleet.check(a, policy_run=policyview.offline)}
        self.assertEqual(f["instances"].status, "fail")
        self.assertIn("sys-lab-proxy", f["instances"].detail)

    def test_a_child_born_in_another_instances_sight_is_refused(self):
        # A disposable takes its template's tags in one call.
        from qmcp import birth
        for arrived in ({"mcp-ai", core.BIRTH_TAG, "lab-managed"},
                        {"mcp-ai", core.BIRTH_TAG, "mcp-held"}):
            tags = set(arrived)
            io = birth.TagIO(lambda: set(tags), tags.add, tags.discard)
            with self.subTest(sorted(arrived)), self.assertRaises(RuntimeError):
                birth.stamp(io, set(), None)
            self.assertEqual(tags, arrived)           # nothing written

    def test_another_instances_hold_keeps_its_marker(self):
        # The marker is shared; lab's hold still needs it.
        from qmcp import restored
        a = self.app
        vm = a.vm("ai-x", template=a.domains["ai-debian-13"], netvm=None,
                  tags={core.UMBRELLA, core.QUARANTINE, "mcp-held", "lab-quarantine"})
        restored._release(vm)
        self.assertIn("mcp-held", vm.tags.raw())
        self.assertNotIn(core.QUARANTINE, vm.tags.raw())

    def test_guard_takes_authority_from_a_crossed_qube_in_scope(self):
        # Guard only lowers authority, so it is not refused on a
        # qube already in AI space; manage (which widens) still is.
        a = self.app
        a.vm("ai-crossed", template=a.domains["ai-debian-13"], netvm=None,
             tags={core.UMBRELLA, "lab-adopt"})
        fleet.guard(a, "ai-crossed")
        self.assertIn(core.GUARDED, a.domains["ai-crossed"].tags.raw())
        with self.assertRaises(fleet.RoleError):
            fleet.manage(a, "ai-crossed")

    def test_a_copy_carries_no_other_instances_features(self):
        self.assertTrue(names.foreign_feature("lab-leaving"))
        self.assertTrue(names.foreign_feature("lab-id"))
        self.assertFalse(names.foreign_feature(core.ID_FEATURE))
        self.assertFalse(names.foreign_feature("lab-other"))


class AuditNames(unittest.TestCase):
    """The end-of-phase audit's naming findings, 2026-12-22."""

    def run_as(self, instance, code):
        env = dict(os.environ, **{names.ENV: instance})
        out = subprocess.run([sys.executable, "-I", "-B", "-c",
                              "import sys, json; sys.path.insert(0, sys.argv[1]);" + code,
                              str(HERE.parent / "mgmt")], env=env, capture_output=True,
                             text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout)

    def test_sink_names_carry_the_instance(self):
        # Two instances' default sinks never share a name.
        code = ("from qmcp import names, proposals;"
                "print(json.dumps([names.sink_name('osint'), names.sink_name(None),"
                " proposals._default_sink('p00'), proposals._default_sink('osint')]))")
        self.assertEqual(self.run_as("", code), ["osint-dump", "hub-dump", "hub-dump",
                                                 "osint-dump"])
        self.assertEqual(self.run_as("lab", code), ["osint-dump-lab", "hub-dump-lab",
                                                    "hub-dump-lab", "osint-dump-lab"])

    def test_an_instance_named_tpl_something_passes_the_policy_check(self):
        # Only qmcp-mgmt-tpl and qmcp-mgmt-tpl-N are templates.
        code = ("from qmcp import policyread"
                "\nr = [policyread.instance_of('qmcp-mgmt-tplx')]\n"
                "try:\n    policyread.instance_of('qmcp-mgmt-tpl-tplx'); r.append('no')\n"
                "except policyread.PolicyReadError: r.append('refused')\n"
                "print(json.dumps(r))")
        self.assertEqual(self.run_as("tplx", code), ["tplx", "refused"])

    def test_an_operator_tag_in_the_namespace_is_no_badge(self):
        # Instance lab's `lab-vpn` is the operator's, never stripped or held on.
        code = ("from qmcp import birth, restored;"
                "print(json.dumps([birth.removable('lab-vpn'),"
                " restored.in_scope({'lab-use', 'lab-vpn'}), birth.removable('lab-proj-p03')]))")
        self.assertEqual(self.run_as("lab", code), [False, False, True])
        for word in ("whonix", "sdwdate", "hub"):
            with self.subTest(word), self.assertRaises(names.InstanceError):
                names.check(word)

    def test_an_unreadable_own_name_is_no_instance(self):
        # qubesdb there but silent never means the default instance.
        import unittest.mock as mock
        failed = subprocess.CompletedProcess([], 1, b"", b"")
        with mock.patch.object(names.subprocess, "run", return_value=failed):
            with self.assertRaises(names.InstanceError):
                names._own_qube()
        with mock.patch.object(names.subprocess, "run", side_effect=FileNotFoundError):
            self.assertEqual(names._own_qube(), "")

    def test_foreign_reads_no_long_or_reserved_word_as_an_instance(self):
        if names.INSTANCE is not None:
            self.skipTest("written for the default instance")
        self.assertFalse(names.foreign("networking-proxy"))
        self.assertFalse(names.foreign("whonix-use"))
        self.assertTrue(names.foreign("lab-proxy"))


if __name__ == "__main__":
    unittest.main()
