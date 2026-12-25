"""Deploy wiring: every behaviour-critical deploy file is pinned to what the
design says, and the installed VERSION is readable whatever root's umask."""
from __future__ import annotations

import ast
import configparser
import os
import pathlib
import re
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
DEPLOY = ROOT / "deploy" / "mgmt"
LIB = ROOT / "mgmt" / "qmcp"
INSTALLER = DEPLOY / "install-in-template.sh"


def unit(name: str) -> configparser.ConfigParser:
    cp = configparser.ConfigParser(strict=False, interpolation=None)
    cp.optionxform = str
    cp.read_string((DEPLOY / name).read_text())
    return cp


def constant(module: str, name: str) -> str:
    tree = ast.parse((LIB / f"{module}.py").read_text())
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == name
                                                for t in node.targets):
            return ast.literal_eval(node.value)
    raise KeyError(f"{module}.{name}")


class Units(unittest.TestCase):
    def test_the_pass_runs_every_15_s_and_is_the_gate(self):
        t = unit("qmcp-pass.timer")
        self.assertEqual(t["Timer"]["OnUnitActiveSec"], "15s")      # the restore and expiry bound
        self.assertEqual(t["Timer"]["OnBootSec"], "10s")
        s = unit("qmcp-pass.service")["Service"]
        self.assertEqual((s["ExecStart"], s["User"], s["Type"]),
                         ("/usr/bin/qmcp gate", "user", "oneshot"))
        self.assertEqual(s["SuccessExitStatus"].split(), ["3"])    # a crash (1) is a failure
        self.assertLessEqual(int(s["TimeoutStartSec"]), 60)

    def test_the_event_daemon(self):
        s = unit("qmcp-events.service")["Service"]
        self.assertEqual((s["ExecStart"], s["User"], s["Restart"]),
                         ("/usr/bin/qmcp-events", "user", "always"))
        self.assertEqual(unit("qmcp-events.service")["Install"]["WantedBy"], "multi-user.target")

    def test_no_unit_runs_in_the_template(self):
        for name in ("qmcp-pass.service", "qmcp-events.service", "qmcp-audit.service"):
            self.assertEqual(unit(name)["Unit"]["ConditionPathExists"],
                             "!/run/qubes/this-is-templatevm", name)


class BindDirs(unittest.TestCase):
    STATE = ("/etc/qmcp", "/var/lib/qmcp", "/var/log/qmcp")

    def binds(self):
        return re.findall(r"^binds\+=\( '([^']+)' \)$", (DEPLOY / "50_qmcp.conf").read_text(),
                          re.M)

    def test_exactly_the_three_state_directories(self):
        self.assertEqual(sorted(self.binds()), sorted(self.STATE))

    def test_every_persistent_record_lies_under_one(self):
        paths = [constant("projects", "PROJECTS_PATH"), constant("proposals", "PROPOSALS_DIR"),
                 constant("audit", "LOG_PATH"), constant("audit", "DROPPED_PATH"),
                 constant("audit", "MODE_PATH"),
                 constant("audit", "KEEP_DAYS_PATH"), constant("core", "HUB_PATH"),
                 constant("budget", "CAP_PATH"), constant("budget", "PRIVATE_CAP_PATH"),
                 constant("birth", "NAME_PREFIX_PATH"), constant("birth", "BIRTH_EGRESS_PATH")]
        for p in paths:
            self.assertTrue(any(p.startswith(d + "/") for d in self.binds()), p)


class Installer(unittest.TestCase):
    def text(self):
        return INSTALLER.read_text()

    def test_it_enables_the_two_timers_and_the_event_daemon(self):
        line, = [l for l in self.text().splitlines() if l.startswith("systemctl enable ")]
        self.assertEqual(sorted(line.split()[2:]),
                         sorted(["qmcp-pass.timer", "qmcp-audit.timer", "qmcp-events.service"]))

    def test_it_refuses_passwordless_root(self):
        self.assertRegex(self.text(), r"runuser -u user -- sudo -n true .*\n\s+echo .*\n\s+exit 1")

    def test_it_makes_the_state_directories_the_binds_need(self):
        lines = self.text().splitlines()
        i = next(i for i, l in enumerate(lines) if l.startswith("install -d -m 0700 -o user"))
        made = (lines[i] + " " + lines[i + 1]).replace("\\", " ").split()
        for d in BindDirs.STATE:
            self.assertIn(d, made)

    def test_version_is_readable_whatever_roots_umask(self):
        lines = [l for l in self.text().splitlines() if '"$LIB/VERSION"' in l]
        self.assertTrue(lines)
        with tempfile.TemporaryDirectory() as tmp:
            src, lib = pathlib.Path(tmp, "src"), pathlib.Path(tmp, "lib")
            src.mkdir()
            lib.mkdir()
            (src / "pyproject.toml").write_text('version = "9.9.9"\n')
            script = f'set -eu\numask 077\nSRC={src}\nLIB={lib}\n' + "\n".join(lines) + "\n"
            r = subprocess.run(["sh", "-c", script], capture_output=True, text=True,
                               env={"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1"})
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual((lib / "VERSION").read_text(), "9.9.9\n")
            self.assertEqual(os.stat(lib / "VERSION").st_mode & 0o777, 0o644)


if __name__ == "__main__":
    unittest.main()
