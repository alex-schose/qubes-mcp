"""2.0's disposables: no named DispVM. `admin.vm.Create.DispVM` takes any
disposable template as its argument, the operator's too, so 30-qmcp.policy
grants it to nobody; a disposable is Qubes' own CreateDisposable, whose
target is the disposable template, in scope. One that must outlive a run is
kept with `keep`, which turns `auto_cleanup` off before its stamp; Qubes
names it `dispNNNN`. PCI devices are never read: qmcp-mgmt has no device
method (the operator attaches by hand), so a hub's manage proposal no longer
asks what a qube holds.
"""
from __future__ import annotations

import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))

from policy_gate import PolicyGate  # noqa: E402
from test_library import Base  # noqa: E402

LIB = HERE.parent / "mgmt" / "qmcp"


class DisposablesV2(Base):

    def setUp(self):
        super().setUp()
        self.egress("ai-net-router")

    def test_the_policy_grants_no_named_dispvm(self):
        gate = PolicyGate(self.app, mode="record")
        self.assertEqual(gate.decide("admin.vm.Create.DispVM", "ai-dvm", "dom0"), "deny")
        self.assertEqual(gate.decide("admin.vm.CreateInPool.DispVM", "ai-dvm", "dom0"), "deny")

    def test_a_spawn_of_klass_dispvm_is_refused_before_anything(self):
        before = set(self.app.domains._vms)
        r = self.call("qmcp.SpawnAIManagedQube", {"name": "ai-hub-d", "template": "ai-dvm",
                                                   "klass": "DispVM"})
        self.assertFalse(r.get("ok"), r)
        self.assertIn("klass must be one of", r["error"])
        self.assertNotIn("DispVM", r["error"].split("[")[1].replace("DispVMTemplate", ""))
        self.assertEqual(set(self.app.domains._vms), before)
        self.assertFalse([c for c in self.app.calls if c[1].startswith("admin.vm.Create.DispVM")])

    def test_a_kept_disposable_has_auto_cleanup_off_before_its_stamp(self):
        r = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm", "keep": True})
        self.assertTrue(r.get("ok"), r)
        vm = self.app.domains._any(r["name"])
        self.assertIs(vm.__dict__["auto_cleanup"], False)
        self.assertIn("ai-managed", vm.tags.raw())

    def test_a_disposable_is_cleaned_up_by_default(self):
        r = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm"})
        self.assertTrue(r.get("ok"), r)
        self.assertIs(self.app.domains._any(r["name"]).__dict__["auto_cleanup"], True)

    def test_keep_must_be_a_boolean(self):
        r = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm", "keep": "yes"})
        self.assertFalse(r.get("ok"), r)
        self.assertEqual(r["error"], "keep must be true or false")

    def test_a_keep_that_does_not_read_back_rolls_back(self):
        self.app.fail.add("set.auto_cleanup")
        r = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm", "keep": True})
        self.assertFalse(r.get("ok"), r)
        self.assertIn("rolled back", r["error"])

    def test_a_keep_that_qubesd_does_not_apply_rolls_back(self):
        # The write answers, the value stays on: the read-back decides.
        real = self.app.qubesd_call

        def swallow(dest, method, arg=None, payload=None, *a, **k):
            if method == "admin.vm.property.Set" and arg == "auto_cleanup":
                return b""
            return real(dest, method, arg, payload, *a, **k)
        self.app.qubesd_call = swallow
        r = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm", "keep": True})
        self.assertFalse(r.get("ok"), r)
        self.assertIn("keep failed (rolled back)", r["error"])

    def test_no_pci_read_is_left(self):
        found = [f"{p.name}:{n}" for p in sorted(LIB.glob("*.py"))
                 for n, line in enumerate(p.read_text().splitlines(), 1)
                 if "device.pci" in line.split("#", 1)[0] or "pci_devices(" in line.split("#", 1)[0]]
        self.assertEqual(found, [])


from test_projects import ProjectBase  # noqa: E402


class LeadDisposablesV2(ProjectBase):

    def test_a_lead_cannot_spawn_a_named_dispvm(self):
        r = self.lcall("qmcp.SpawnAIManagedQube", {"name": "ai-osint-d9", "klass": "DispVM",
                                                    "template": "ai-dvm"})
        self.assertFalse(r.get("ok"), r)
        self.assertIn("klass must be one of", r["error"])
        self.assertNotIn("ai-osint-d9", self.app.domains)


if __name__ == "__main__":
    unittest.main()
