"""2.0's copy: a clone, or a standalone made from a template, sets only the
properties 30-qmcp.policy names for qmcp-mgmt, and its notes; every other
property stays at its default (`kernel`, `kernelopts`, `virt_mode`, `guivm`,
`audiovm`, `management_dispvm`, ...). It keeps its source's denied devices
through Qubes' add-only call, never the property. It copies none of the
operator's own tags; `anon-vm` comes back with the stamp, and
`whonix-updatevm` onto a TemplateVM only, as stock Qubes' clone keeps both.
What a 1.x copy carried and this one leaves out is said in the reply.
"""
from __future__ import annotations

import pathlib
import re
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))

from qmcp import birth, core  # noqa: E402
from policy_gate import PolicyGate, PolicyRefused  # noqa: E402
from test_library import Base  # noqa: E402

from qmcp import names  # noqa: E402

POLICY = HERE.parent / "policy" / f"{names.POLICY_FILE}.policy"


def policy_props() -> set:
    """The properties a policy line lets qmcp-mgmt set."""
    out = set()
    for line in POLICY.read_text().splitlines():
        m = re.match(r"admin\.vm\.property\.Set\s+\+(\S+)\s+qmcp-mgmt\s+\S+\s+allow", line)
        if m:
            out.add(m.group(1))
    return out


class CopyV2(Base):

    def setUp(self):
        super().setUp()
        self.egress("ai-net-router")
        for vm in self.app.domains._vms.values():
            tags = vm.__dict__["tags"]._tags
            if "ai-managed" in tags:
                tags.add("mcp-ai")
        self.gate = PolicyGate(self.app, mode="record").install()

    def fill(self, source, name, standalone=False):
        src = self.app.domains[source]
        klass = "StandaloneVM" if standalone else src.klass
        vm = birth.create_copy(self.app, src, name, klass, "red", standalone=standalone)
        left = birth.fill_copy(self.app, vm, src, standalone=standalone)
        return vm, left

    def refused(self, *methods):
        return [c for c in self.gate.refused if c.method in methods]

    def test_the_copy_list_is_the_policys(self):
        self.assertEqual(set(birth.COPY_PROPS), policy_props())
        self.assertEqual(len(birth.COPY_PROPS), 18)

    def test_a_clone_sets_only_what_the_policy_names(self):
        src = self.app.domains["ai-work"]
        for prop, value in (("kernel", "6.99-custom"), ("virt_mode", "pv"),
                            ("guivm", self.app.domains._vms["sys-firewall"]),
                            ("management_dispvm", self.app.domains._vms["default-dvm"]),
                            ("memory", 777)):
            src.__dict__["_props"][prop] = value
            src.__dict__["_defaults"].discard(prop)
        vm, left = self.fill("ai-work", "ai-hub-c1")
        self.assertEqual(self.refused("admin.vm.property.Set"), [])
        self.assertEqual(vm.__dict__["_props"]["memory"], 777)          # in the list: copied
        self.assertNotEqual(vm.__dict__["_props"]["kernel"], "6.99-custom")
        self.assertNotEqual(vm.__dict__["_props"]["virt_mode"], "pv")
        for prop in ("kernel", "virt_mode", "guivm", "management_dispvm"):
            self.assertIn(prop, left)
        self.assertNotIn("memory", left)

    def test_a_copy_leaves_out_the_features_no_release_reads(self):
        # 1.x's and an earlier build's, of this instance and another: the
        # operator unsets them, and a clone must not bring them back.
        src = self.app.domains["ai-work"]
        own = core.ID_FEATURE[:-len("id")]
        leftovers = [own + "owner", own + "owner-kept", own + "services",
                     "lab-owner", "lab-services"]
        for key in leftovers + ["service.cups", "lab-other"]:
            dict.__setitem__(src.features, key, "1")
        vm, _ = self.fill("ai-work", "ai-hub-c2")
        got = dict(vm.features.items())
        for key in leftovers:
            self.assertNotIn(key, got)
        self.assertEqual((got.get("service.cups"), got.get("lab-other")), ("1", "1"))
        self.assertTrue(names.leftover_feature("qmcp-owner"))
        self.assertFalse(names.leftover_feature("whonix-services"))

    def test_a_standalone_takes_only_the_listed_template_values(self):
        tpl = self.app.domains["ai-debian-13"]
        tpl.__dict__["_props"]["kernel"] = "6.99-custom"
        tpl.__dict__["_defaults"].discard("kernel")
        tpl.__dict__["_props"]["vcpus"] = 3
        vm, left = self.fill("ai-debian-13", "ai-hub-s1", standalone=True)
        self.assertEqual(self.refused("admin.vm.property.Set"), [])
        self.assertEqual(vm.__dict__["_props"]["vcpus"], 3)
        self.assertNotEqual(vm.__dict__["_props"]["kernel"], "6.99-custom")
        self.assertIn("kernel", left)

    def test_denied_devices_are_added_never_set(self):
        src = self.app.domains["ai-work"]
        src.__dict__["_denied"] = ["u03****", "b******"]
        vm, _ = self.fill("ai-work", "ai-hub-c2")
        self.assertEqual(sorted(vm.__dict__["_denied"]), ["b******", "u03****"])
        self.assertEqual(self.refused("admin.vm.device.denied.Add",
                                      "admin.vm.device.denied.List"), [])
        self.assertFalse([c for c in self.gate.asked
                          if c.method == "admin.vm.property.Set" and c.arg == "devices_denied"])
        self.assertFalse([c for c in self.gate.asked
                          if c.method == "admin.vm.device.denied.Remove"])

    def test_a_denied_list_that_does_not_read_back_fails_the_copy(self):
        src = self.app.domains["ai-work"]
        src.__dict__["_denied"] = ["u03****"]
        self.app.fail.add("admin.vm.device.denied.Add")
        with self.assertRaises(Exception):
            self.fill("ai-work", "ai-hub-c3")

    def test_a_denied_add_that_does_not_land_fails_the_copy(self):
        src = self.app.domains["ai-work"]
        src.__dict__["_denied"] = ["u03****"]
        real = self.app.qubesd_call

        def lost(dest, method, arg=None, payload=None):
            if method == "admin.vm.device.denied.Add":
                return b""                                   # answered, nothing added
            return real(dest, method, arg, payload)
        self.app.qubesd_call = lost
        with self.assertRaisesRegex(RuntimeError, "denied devices did not read back"):
            self.fill("ai-work", "ai-hub-c7")

    def test_an_appvm_clone_does_not_get_whonix_updatevm(self):
        self.app.domains["ai-work"].tags.add("whonix-updatevm")
        vm, _ = self.fill("ai-work", "ai-hub-c8")
        self.assertNotIn("whonix-updatevm", vm.tags.raw())

    def test_no_operator_tag_is_copied_and_the_reply_says_so(self):
        src = self.app.domains["ai-work"]
        self.assertIn("operator-note", src.tags.raw())
        vm, left = self.fill("ai-work", "ai-hub-c4")
        self.assertNotIn("operator-note", vm.tags.raw())
        self.assertIn("the operator's tags", left)
        self.assertEqual(self.refused("admin.vm.tag.Set"), [])
        self.app.policy_gate = None       # a create still looks the hub up (item 6)
        r = self.call("qmcp.CloneAIManagedQube", {"source": "ai-work", "name": "ai-hub-c5"})
        self.assertTrue(r["ok"], r)
        self.assertIn("the operator's tags", r["not_copied"])
        self.assertNotIn("operator-note", r["not_copied"])    # never a tag's name

    def test_whonix_updatevm_goes_onto_a_template_only(self):
        tpl = self.app.domains["ai-debian-13"]
        tpl.tags.add("whonix-updatevm")
        vm, _ = self.fill("ai-debian-13", "ai-hub-t1")
        self.assertIn("whonix-updatevm", vm.tags.raw())
        st, _ = self.fill("ai-debian-13", "ai-hub-s2", standalone=True)
        self.assertNotIn("whonix-updatevm", st.tags.raw())

    def test_a_copy_with_nothing_left_out_says_nothing(self):
        src = self.app.domains["ai-work"]
        src.tags.discard("operator-note")
        self.app.policy_gate = None       # a create still looks the hub up (item 6)
        r = self.call("qmcp.CloneAIManagedQube", {"source": "ai-work", "name": "ai-hub-c6"})
        self.assertTrue(r["ok"], r)
        self.assertNotIn("not_copied", r)


class CopyWritesOnlyIntoABirth(Base):
    """A volume copy writes only into a qube being born: the policy lets
    qmcp-mgmt's CloneTo through on `qmcp-birth` alone, and its CloneFrom on
    `ai-managed`, never a guarded qube's private volume. Every copy path ends
    in `birth.fill_copy`, the one volume copy in the library."""

    def setUp(self):
        super().setUp()
        self.egress("ai-net-router")
        for vm in self.app.domains._vms.values():
            tags = vm.__dict__["tags"]._tags
            if "ai-managed" in tags:
                tags.add("mcp-ai")
        self.gate = PolicyGate(self.app).install()
        seen, check = self.seen, self.gate.check = [], self.gate.check

        def watch(method, arg, target):
            if method == "admin.vm.volume.CloneTo":
                vm = self.app.domains._vms.get(target) or self.app.domains._hidden.get(target)
                seen.append((target, set(vm.__dict__["tags"].raw())))
            return check(method, arg, target)
        self.gate.check = watch

    def fill(self, source, name, standalone=False):
        src = self.app.domains[source]
        klass = "StandaloneVM" if standalone else src.klass
        vm = birth.create_copy(self.app, src, name, klass, "red", standalone=standalone)
        birth.fill_copy(self.app, vm, src, standalone=standalone)
        return vm

    def test_every_copy_writes_into_a_qube_being_born(self):
        self.fill("ai-work", "ai-hub-c1")
        self.fill("ai-debian-13", "ai-hub-s1", standalone=True)
        self.fill("ai-debian-13", "ai-hub-t1")
        self.assertEqual(self.gate.refused, [])
        self.assertTrue(self.seen)
        for target, tags in self.seen:
            self.assertIn("qmcp-birth", tags, target)
            self.assertNotIn("ai-managed", tags, target)

    def test_no_copy_overwrites_a_finished_qube(self):
        src = self.app.domains["ai-work"]
        for name in ("ai-debian-13", "ai-work"):
            target = self.app.domains[name]
            with self.assertRaises(PolicyRefused):
                target.volumes["root"].clone(src.volumes["root"])

    def test_no_copy_reads_a_guarded_qubes_private_volume(self):
        tpl = self.app.domains["ai-debian-13"]
        tpl.__dict__["tags"]._tags.add("qmcp-guarded")
        self.fill("ai-debian-13", "ai-hub-s2", standalone=True)     # its root: allowed
        vm = birth.create_copy(self.app, tpl, "ai-hub-t2", "TemplateVM", "red")
        with self.assertRaises(PolicyRefused):
            vm.volumes["private"].clone(tpl.volumes["private"])

    def test_a_copy_never_carries_tag_created_vm_with(self):
        """The policy refuses qmcp-mgmt that feature (its tags would go on
        whatever the carrier creates), so a copy skips it rather than fail."""
        src = self.app.domains["ai-work"]
        # Set as the operator would, in dom0: past the gate.
        dict.__setitem__(src.features, "tag-created-vm-with", "qmcp-birth")
        dict.__setitem__(src.features, "service.foo", "1")
        vm = self.fill("ai-work", "ai-hub-c3")
        self.assertEqual(self.gate.refused, [])
        self.assertNotIn("tag-created-vm-with", dict(vm.features.items()))
        self.assertEqual(vm.features.get("service.foo"), "1")

    def test_birth_holds_the_only_volume_copy(self):
        # A call that copies: qubesadmin's clone methods, or the raw Admin API
        # call. policyread names the services only as questions for qrexec.
        lib = HERE.parent / "mgmt" / "qmcp"
        call = r"\.clone\(|clone_vm\(|qubesd_call\([^)]*volume\.Clone"
        hits = sorted(f.name for f in lib.glob("*.py") if re.search(call, f.read_text()))
        self.assertEqual(hits, ["birth.py"])
        mutant = 'app.qubesd_call(vm.name, "admin.vm.volume.CloneTo", "private")'
        self.assertRegex(mutant, call)


if __name__ == "__main__":
    unittest.main()
