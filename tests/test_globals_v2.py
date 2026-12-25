"""2.0 reads no global setting: 30-qmcp.policy grants qmcp-mgmt no
admin.property.* at all, and nothing on dom0. A dump sink is built on Qubes'
default template by qubesd itself (a create with no template), and its
review is asked of the template the new sink reads, when that template is in
scope: one outside it is the operator's.
"""
from __future__ import annotations

import pathlib
import re
import sys
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))

import policyview  # noqa: E402
from qmcp import core, fleet  # noqa: E402
from test_library import Base  # noqa: E402

LIB = HERE.parent / "mgmt" / "qmcp"
GLOBALS = ("default_netvm", "default_dispvm", "default_template", "management_dispvm",
           "updatevm", "clockvm", "default_guivm", "default_audiovm", "default_kernel",
           "default_pool", "default_qrexec_timeout", "default_shutdown_timeout")


class NoGlobalReads(Base):

    def test_the_library_names_no_global_setting_on_app(self):
        found = []
        pat = re.compile(r"\bapp\.(" + "|".join(GLOBALS) + r")\b")
        for path in sorted(LIB.glob("*.py")):
            for n, line in enumerate(path.read_text().splitlines(), 1):
                code = line.split("#", 1)[0]
                if pat.search(code):
                    found.append(f"{path.name}:{n}")
        self.assertEqual(found, [])

    def test_a_dump_sink_reads_no_global_and_lands_on_the_default_template(self):
        fleet.add_dump(self.app, "p00")
        sink = self.app.domains._vms["hub-dump"]
        self.assertEqual(sink.__dict__["_props"]["template"].name, "debian-13")
        self.assertEqual(self.app.global_reads, [])

    def test_a_project_with_a_sink_reads_no_global(self):
        fleet.create_project(self.app, "osint", "template", "ai-debian-13", networks=["none"],
                             quota="10G", lead_netvm="none", dump=True)
        self.assertIn("osint-dump", self.app.domains._vms)
        self.assertEqual(self.app.global_reads, [])

    def test_check_reads_no_global(self):
        fleet.check(self.app, policy_run=policyview.offline)
        self.assertEqual(self.app.global_reads, [])

    def test_a_default_template_outside_scope_is_the_operators(self):
        # debian-13 wears nothing of ours: no review is asked of it.
        self.assertNotIn("ai-managed", self.app.domains["debian-13"].tags.raw())
        fleet.add_dump(self.app, "p00")
        self.assertIn("hub-dump", self.app.domains._vms)

    def test_a_lead_that_fails_after_the_sink_strips_the_sink(self):
        def boom(*a, **kw):
            raise fleet.ProjectError("the lead failed")
        with mock.patch.object(fleet, "_make_lead", boom):
            with self.assertRaisesRegex(fleet.ProjectError, "the lead failed"):
                fleet.create_project(self.app, "osint", "template", "ai-debian-13",
                                     networks=["none"], quota="10G", lead_netvm="none", dump=True)
        # qmcp-mgmt never removes a drop box: the empty sink is left without
        # the slot's badge or qmcp-birth, for the operator to remove.
        tags = self.app.domains._any("osint-dump").tags.raw()
        self.assertIn("ai-dump", tags)
        self.assertFalse({"qmcp-dump-p01", "qmcp-birth"} & set(tags), tags)

    def test_a_held_default_template_in_scope_refuses_the_sink(self):
        tpl = self.app.vm("ai-tpl-d", klass="TemplateVM", tags={"ai-managed", core.QUARANTINE})
        self.app.default_template = tpl
        with self.assertRaisesRegex(fleet.ProjectError, "held for your review"):
            fleet.add_dump(self.app, "p00")
        self.assertNotIn("hub-dump", self.app.domains._vms)

    def test_no_default_template_refuses_the_sink(self):
        self.app.default_template = None
        with self.assertRaises(fleet.ProjectError):
            fleet.add_dump(self.app, "p00")
        self.assertNotIn("hub-dump", self.app.domains._vms)


if __name__ == "__main__":
    unittest.main()
