"""The audit log: the RAM log is bounded at every write, by the size
/run really has; the dropped-line count survives a restart."""
from __future__ import annotations

import datetime
import json
import os
import pathlib
import sys
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))

from qmcp import audit  # noqa: E402
from test_audit_modes import ModeBase  # noqa: E402


class RamBound(ModeBase):
    """qmcp-mgmt's /run measured 68.1 MiB (size=69736k); the RAM log
    must never be able to fill it, within an hour or ever."""

    def ram_files(self):
        d = audit.ram_dir()
        return {n: os.path.getsize(os.path.join(d, n)) for n in os.listdir(d)
                if os.path.isfile(os.path.join(d, n))}

    def test_the_bound_follows_the_size_of_run(self):
        with mock.patch.object(audit, "_fs_bytes", return_value=69736 * 1024):
            rotate_at, keep = audit.ram_bounds()
        self.assertLessEqual(keep, 69736 * 1024 // 2)
        # The live log at its rotate size takes a thirty-second of the bound.
        self.assertLessEqual(32 * rotate_at, keep)
        # A large /run keeps the stated constants.
        with mock.patch.object(audit, "_fs_bytes", return_value=10 * 1024 ** 3):
            self.assertEqual(audit.ram_bounds(),
                             (audit.RAM_ROTATE_AT_BYTES, audit.RAM_KEEP_BYTES))
        self.assertEqual(32 * audit.RAM_ROTATE_AT_BYTES, audit.RAM_KEEP_BYTES)

    def test_a_flood_between_hourly_runs_stays_inside_the_bound(self):
        # A /run of 64 KiB: the bound is 32 KiB and the rotate size 1 KiB. Far
        # more than that written with no hourly run in between stays inside it.
        self.set_install("ram")
        audit._ram_dir_ready()
        with mock.patch.object(audit, "_fs_bytes", return_value=64 * 1024):
            rotate_at, keep = audit.ram_bounds()
            self.assertEqual((rotate_at, keep), (1024, 32 * 1024))
            stamps = iter(range(10 ** 6))

            base = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)

            def aside(path, tries=3):
                # Distinct names in rotate()'s own form, without waiting a
                # second per rotation.
                when = base + datetime.timedelta(seconds=next(stamps))
                return path + "." + when.strftime("%Y%m%dT%H%M%SZ")
            with mock.patch.object(audit, "_free_aside", side_effect=aside):
                for i in range(600):
                    self.assertTrue(audit.audit(
                        "qmcp.SetPropertyAIManaged", "mcp-control",
                        {"qube": "ai-osint-w1", "property": "memory", "n": i}, True))
        files = self.ram_files()
        written = 600 * 150
        self.assertGreater(written, 2 * keep)            # the flood is real
        self.assertLessEqual(sum(files.values()), keep + rotate_at + 2048, files)
        self.assertLessEqual(files[audit.RAM_LOG], rotate_at + 512)
        # The removals were said on the RAM log itself, never on disk.
        self.assertFalse([l for l in self.disk() if l["service"] == audit.REMOVE_SERVICE])
        d = audit.ram_dir()
        lines = [json.loads(l) for n in os.listdir(d) if n.startswith(audit.RAM_LOG)
                 for l in open(os.path.join(d, n)).read().splitlines() if l]
        self.assertTrue([l for l in lines if l["service"] == audit.REMOVE_SERVICE])
        self.assertIsNone(audit.dropped())

    def test_two_writers_that_saw_a_log_past_its_size_rotate_it_once(self):
        audit._ram_dir_ready()
        live = audit.ram_path()
        for _ in range(5):
            audit._audit("x", "c", {}, True, path=live)
        size = os.path.getsize(live)
        self.assertIsNotNone(audit.rotate(live, "rotate", over=size - 1))
        self.assertIsNone(audit.rotate(live, "rotate", over=size - 1))
        self.assertEqual(len(audit.rotated(live)), 1)



class DroppedSurvives(ModeBase):
    """The count of lines not written is kept where a restart of
    qmcp-mgmt does not erase it, and on /run only when that cannot be written."""

    def test_the_marker_is_kept_off_run(self):
        src = (HERE.parent / "mgmt" / "qmcp" / "audit.py").read_text()
        self.assertIn('DROPPED_PATH = "/var/lib/qmcp/audit-dropped"', src)

    def test_a_restart_clearing_run_keeps_the_count(self):
        import shutil
        from qmcp import core
        audit._note_dropped()
        audit._note_dropped()
        # A restart: /run/qmcp is made again, empty.
        shutil.rmtree(core.RUN_DIR)
        os.makedirs(os.path.join(core.RUN_DIR, "state"))
        self.assertEqual(audit.dropped()[0], 2)

    def test_a_marker_that_cannot_be_written_falls_back_to_run_and_both_count(self):
        audit._note_dropped()
        real = audit._open_run

        def full(path, flags=os.O_RDONLY):
            if path == audit.DROPPED_PATH and flags & os.O_RDWR:
                raise OSError(28, "No space left on device")
            return real(path, flags)
        with mock.patch.object(audit, "_open_run", side_effect=full):
            audit._note_dropped()
        self.assertTrue(os.path.exists(audit.dropped_fallback()))
        count, first = audit.dropped()
        self.assertEqual(count, 2)
        self.assertEqual(sorted(audit.dropped_paths()),
                         sorted([audit.DROPPED_PATH, audit.dropped_fallback()]))

    def test_check_names_every_marker_to_remove(self):
        from qmcp import fleet
        import policyview
        pathlib.Path(audit.dropped_fallback()).write_text('{"count": 3, "first": "x"}\n')
        f, = [f for f in fleet.check(self.app, policy_run=policyview.offline)
              if f.check == "audit lines lost"]
        self.assertEqual(f.status, "fail")
        self.assertIn("3 line(s)", f.detail)
        self.assertIn(audit.dropped_fallback(), f.detail)


class ErrorClipped(unittest.TestCase):
    """S's request 4: a backstop clip on an audit line's error text."""

    def test_a_long_error_is_clipped_and_says_so(self):
        import json, tempfile, os
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "log")
            self.assertTrue(audit._audit("svc", "operator", {}, False, "x" * 10000, path=p))
            rec = json.loads(open(p).read().splitlines()[-1])
            self.assertTrue(rec["error"].endswith("[clipped: 10000 characters]"))
            self.assertLess(len(rec["error"]), audit.ERROR_MAX_CHARS + 40)
            self.assertTrue(audit._audit("svc", "operator", {}, False, "short", path=p))
            self.assertEqual(json.loads(open(p).read().splitlines()[-1])["error"], "short")


if __name__ == "__main__":
    unittest.main()
