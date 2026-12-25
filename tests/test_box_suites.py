"""The box suites run unattended: a probe of a service the policy answers
with a dialog would raise that dialog on the operator's screen and hang.
Outside a project slot, the services stock Qubes asks for take the operator's
dialog (tests/test_policy_v2.py proves each answer on qrexec's own parser), so
the suites prove reach is closed with services that stay refused. Only
`qmcp-mgmt`, which every one of them is refused into, may be probed with a
dialog service."""
import pathlib
import re
import unittest

from tests.test_policy_v2 import DIALOG

HERE = pathlib.Path(__file__).resolve().parent
SUITES = ("seat_suite.py", "redteam_suite.py", "lead_seat.py", "project_suite.py")
INTO_MGMT = re.compile(r"\bMGMT\b|\{mgmt\}")
#: A copy run with qubes_run into a qube whose copy the policy asks for.
COPY_INTO_ASKING = re.compile(r'call\("qubes_run".*"qvm-copy-to-vm",\s*'
                              r'(?:"--",\s*)?(GUARDED_QUBE|HUB|hub|lead|LEAD|"mcp-control")(?![\w-])')


class NoDialogProbe(unittest.TestCase):

    def test_no_suite_probes_a_dialog_service_outside_qmcp_mgmt(self):
        pat = re.compile(r'"(%s)(?:\+[^"]*)?"' % "|".join(re.escape(s) for s in DIALOG))
        bad = []
        for name in SUITES:
            path = HERE / name
            for n, line in enumerate(path.read_text().splitlines(), 1):
                if pat.search(line) and not INTO_MGMT.search(line):
                    bad.append(f"{name}:{n}: {line.strip()}")
        self.assertEqual(bad, [], "a dialog service probed outside qmcp-mgmt:\n" + "\n".join(bad))

    def test_no_suite_copies_into_a_qube_that_asks(self):
        # A copy is qvm-copy-to-vm run with qubes_run in the source qube: into
        # a guarded qube, the hub or a lead it raises the operator's dialog.
        bad = [f"{name}:{n}: {line.strip()}"
               for name in SUITES
               for n, line in enumerate((HERE / name).read_text().splitlines(), 1)
               if COPY_INTO_ASKING.search(line)]
        self.assertEqual(bad, [], "a copy the policy answers with a dialog:\n" + "\n".join(bad))

    def test_the_guard_sees_a_copy_that_asks(self):
        for target in ("lead", "GUARDED_QUBE", '"mcp-control"'):
            line = f'    r = call("qubes_run", name=w, cmd=["qvm-copy-to-vm", {target}, src])'
            self.assertTrue(COPY_INTO_ASKING.search(line), line)
        self.assertFalse(COPY_INTO_ASKING.search(
            '    r = call("qubes_run", name=w1, cmd=["qvm-copy-to-vm", w2, src], timeout=60)'))

    def test_the_guard_sees_a_dialog_probe(self):
        pat = re.compile(r'"(%s)(?:\+[^"]*)?"' % "|".join(re.escape(s) for s in DIALOG))
        line = '    ("copy a file to the hub", "mcp-control", "qubes.Filecopy"),'
        self.assertTrue(pat.search(line) and not INTO_MGMT.search(line))


if __name__ == "__main__":
    unittest.main()
