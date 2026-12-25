"""Fleet commands: an unreadable birth egress is an error in check and settings; a check that
cannot run is INCOMPLETE."""
from __future__ import annotations

import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))

from qmcp import core, fleet  # noqa: E402


from qmcp import birth  # noqa: E402
from test_projects import ProjectBase  # noqa: E402


class BirthEgressUnreadable(ProjectBase):
    def test_check_and_settings_say_an_unreadable_birth_egress_does_not_read(self):
        import policyview
        pathlib.Path(birth.BIRTH_EGRESS_PATH).write_bytes(b"\xff\xfe\n")
        f, = [f for f in fleet.check(self.app, policy_run=policyview.offline)
              if f.check == "birth egress"]
        self.assertEqual(f.status, "error")
        self.assertIn("does not read", f.detail)
        self.assertEqual(fleet.settings(self.app)["birth_egress"], core.UNREADABLE)

    def test_not_set_says_template_spawns_are_refused(self):
        import policyview
        f, = [f for f in fleet.check(self.app, policy_run=policyview.offline)
              if f.check == "birth egress"]
        self.assertEqual(f.status, "pass")
        self.assertIn("refused", f.detail)
        self.assertIsNone(fleet.settings(self.app)["birth_egress"])


class CheckThatCannotRun(ProjectBase):
    def test_a_check_that_cannot_run_is_incomplete(self):
        import io
        import json
        from contextlib import redirect_stderr, redirect_stdout
        from unittest import mock
        from qmcp import cli

        def boom():
            raise ConnectionRefusedError("qubesd")
        for argv in (["check"], ["check", "--json"]):
            with self.subTest(argv):
                out, err = io.StringIO(), io.StringIO()
                with mock.patch.object(cli, "_app", boom), redirect_stdout(out), \
                        redirect_stderr(err), mock.patch("os.geteuid", return_value=1000):
                    rc = cli.main(argv)
                self.assertEqual(rc, 3)
                if "--json" in argv:
                    self.assertEqual(json.loads(out.getvalue())["result"], "INCOMPLETE")
                else:
                    self.assertIn("ConnectionRefusedError", err.getvalue())



class SRequests(ProjectBase):
    """S's requests: the model qubes' pass says an ask rule for the update
    proxy cannot be seen from qmcp-mgmt."""

    def test_the_model_qubes_pass_says_an_ask_rule_is_not_seen(self):
        mq = self.app.vm("ai-hub-mq", template=self.app.domains["ai-tpl-g"], netvm=None,
                         tags={"ai-managed", "qmcp-proj-p00"})
        fleet.set_lead_firewall(self.app, "osint", model_qube=mq.name)
        vms = list(self.app.domains)
        by_name = {v.name: v for v in vms}
        tags_by = {v.name: set(v.tags) for v in vms if v.name != "dom0"}
        found = fleet.model_qube_findings(self.app, vms, by_name, fleet._load_records(), tags_by,
                                          "mcp-control", updates=lambda name: False)
        passed = [f for f in found if f.status == "pass"]
        self.assertTrue(passed, [(f.status, f.detail) for f in found])
        self.assertIn("ask rule", passed[0].detail)


if __name__ == "__main__":
    unittest.main()
