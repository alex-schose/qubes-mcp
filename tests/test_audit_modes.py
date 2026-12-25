"""Offline suite for where audit lines go, and for the log's rotation and
retention.

- **Mode**: the install's one mode (`/etc/qmcp/audit-mode`) sends every line
  to the log, to the RAM log, or nowhere; an unreadable mode file is RAM.
- **Rotation and retention**: the hourly run rotates the log by day or size
  and removes rotated logs by age only; it rotates the RAM log past its size
  and removes its oldest rotated files past the RAM bound, never the live
  log; it writes a line only for what it did, and an unreadable setting
  removes nothing. A rotation killed part-way never stops the next, and
  `qmcp check` fails while the timer does not run.
- **Wiring**: the timer and service, the tmpfiles line, the template
  installer, pinned.
"""
from __future__ import annotations

import datetime
import io
from contextlib import redirect_stdout
import json
import os
import pathlib
import sys
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))

from qmcp import audit, cli, fleet, services  # noqa: E402
from test_library import HUB  # noqa: E402
from test_projects import LEAD  # noqa: E402
from test_proposals import PBase  # noqa: E402

DEPLOY = HERE.parent / "deploy" / "mgmt"


def lines_of(path) -> list:
    p = pathlib.Path(path)
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()] if p.exists() else []


class ModeBase(PBase):
    def set_install(self, word):
        pathlib.Path(audit.MODE_PATH).write_text(word + "\n")

    def disk(self):
        return lines_of(audit.LOG_PATH)

    def ram(self):
        return lines_of(audit.ram_path())

    def services_of(self, lines):
        return [l["service"] for l in lines]


# ======================================================================= the services' lines

class ServiceLines(ModeBase):
    def test_install_mode_none_writes_nothing_and_never_refuses_for_the_log(self):
        self.set_install("none")
        counter = pathlib.Path(audit.ram_dir()).parent / "calls" / f"{HUB}{audit.REFUSED_SUFFIX}"
        day = audit._periods()[0]
        counter.write_text(json.dumps({"day": day, "lines": audit.AUDIT_LINES_PER_DAY}))
        r = self.call("qmcp.SetPropertyAIManaged", {"name": "ai-work2", "property": "memory",
                                                    "value": 900})
        self.assertTrue(r["ok"], r)                       # no budget: nothing is written
        self.assertEqual(self.disk(), [])
        self.assertEqual(audit.ram_logs(), [])

    def test_install_mode_ram_and_an_unreadable_mode_file_go_to_the_install_ram_log(self):
        for word in ("ram", "garbage"):
            self.set_install(word)
            r = self.call("qmcp.SetPropertyAIManaged", {"name": "ai-work2", "property": "memory",
                                                        "value": 900 if word == "ram" else 901})
            self.assertTrue(r["ok"], r)
        self.assertEqual(self.disk(), [])
        self.assertEqual(len(self.ram()), 2)

    def test_the_budget_covers_ram_lines(self):
        self.set_install("ram")
        counter = pathlib.Path(audit.ram_dir()).parent / "calls" / f"{LEAD}{audit.REFUSED_SUFFIX}"
        counter.write_text(json.dumps({"day": audit._periods()[0],
                                       "lines": audit.AUDIT_LINES_PER_DAY}))
        r = self.lcall("qmcp.SetPropertyAIManaged", {"name": "ai-osint-w1", "property": "memory",
                                                     "value": 900})
        self.assertEqual(r, {"ok": False, "error": services.NO_AUDIT_BUDGET})
        # Its one capped line goes to the install's RAM log, not the disk.
        self.assertEqual(self.services_of(self.ram()), [audit.CAPPED_SERVICE])
        self.assertEqual(self.disk(), [])


# ======================================================================= rotation and retention

class Retention(ModeBase):
    def now(self):
        return datetime.datetime.now(datetime.timezone.utc)

    def write_log(self, first_ts, n=2):
        """A log of `n` lines whose first is dated `first_ts`."""
        pathlib.Path(audit.LOG_PATH).write_text("")
        for i in range(n):
            audit._audit("qmcp.x", "operator", {"i": i}, True, path=audit.LOG_PATH)
        lines = pathlib.Path(audit.LOG_PATH).read_text().splitlines()
        rec = json.loads(lines[0])
        rec["ts"] = first_ts
        out = [json.dumps(rec, sort_keys=True, separators=(",", ":"))] + lines[1:]
        pathlib.Path(audit.LOG_PATH).write_text("\n".join(out) + "\n")

    def rotated_file(self, days_ago, size=10):
        when = self.now() - datetime.timedelta(days=days_ago)
        path = pathlib.Path(audit.LOG_PATH + "." + when.strftime("%Y%m%dT%H%M%SZ"))
        path.write_bytes(b"x" * size)
        return path

    def test_a_log_from_an_earlier_day_is_rotated(self):
        yesterday = (self.now() - datetime.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.write_log(yesterday)
        lines, ok = audit.auto_rotate()
        self.assertTrue(ok, lines)
        self.assertTrue(lines[0].startswith("rotated"), lines)
        self.assertEqual(len(audit.rotated()), 1)
        first = self.disk()[0]
        self.assertEqual((first["service"], first["caller"]), (audit.ROTATE_SERVICE, "rotate"))
        self.assertEqual(len(self.disk()), 1)
        # The next hour, the same day: only the anchor, nothing due.
        lines, ok = audit.auto_rotate()
        self.assertEqual((lines, ok), ([], True))
        self.assertEqual(len(audit.rotated()), 1)

    def test_a_log_holding_only_an_earlier_days_anchor_is_not_rotated(self):
        # A quiet day: the log is only the anchor of yesterday's rotation.
        yesterday = (self.now() - datetime.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.write_log(yesterday, n=1)
        lines = pathlib.Path(audit.LOG_PATH).read_text().splitlines()
        rec = json.loads(lines[0])
        rec["service"] = audit.ROTATE_SERVICE
        pathlib.Path(audit.LOG_PATH).write_text(json.dumps(rec) + "\n")
        self.assertEqual(audit.auto_rotate(), ([], True))
        self.assertEqual(audit.rotated(), [])

    def test_a_log_of_today_is_not_rotated_until_it_is_past_the_size(self):
        self.write_log(audit._utc_now_iso())
        self.assertEqual(audit.auto_rotate(), ([], True))
        saved = audit.ROTATE_AT_BYTES
        audit.ROTATE_AT_BYTES = 10
        self.addCleanup(setattr, audit, "ROTATE_AT_BYTES", saved)
        lines, ok = audit.auto_rotate()
        self.assertTrue(lines and lines[0].startswith("rotated"), lines)

    def test_rotated_logs_are_removed_by_age_never_by_size(self):
        old = self.rotated_file(91)
        young_and_huge = self.rotated_file(10, size=5 * 1024 * 1024)
        decoy = pathlib.Path(audit.LOG_PATH + ".bak")
        decoy.write_text("not ours")
        lines, ok = audit.auto_rotate()
        self.assertTrue(ok, lines)
        self.assertFalse(old.exists())
        self.assertTrue(young_and_huge.exists())
        self.assertTrue(decoy.exists())
        last = self.disk()[-1]
        self.assertEqual((last["service"], last["args"]["removed"], last["args"]["keep_days"]),
                         (audit.REMOVE_SERVICE, [old.name], 90))

    def test_the_setting_decides_and_one_that_does_not_read_removes_nothing(self):
        old = self.rotated_file(40)
        pathlib.Path(audit.KEEP_DAYS_PATH).write_text("60\n")
        self.assertEqual(audit.auto_rotate(), ([], True))
        self.assertTrue(old.exists())
        pathlib.Path(audit.KEEP_DAYS_PATH).write_text("off\n")
        self.assertEqual(audit.auto_rotate(), ([], True))
        self.assertTrue(old.exists())
        for bad in ("0\n", "abc\n", "36501\n", "-5\n", ""):
            pathlib.Path(audit.KEEP_DAYS_PATH).write_text(bad)
            lines, ok = audit.auto_rotate()
            self.assertFalse(ok, bad)
            self.assertTrue(old.exists(), bad)
        self.assertEqual(self.disk(), [])               # no run above did anything
        pathlib.Path(audit.KEEP_DAYS_PATH).write_text("30\n")
        audit.auto_rotate()
        self.assertFalse(old.exists())

    def test_a_quiet_run_writes_nothing(self):
        self.write_log(audit._utc_now_iso())
        before = pathlib.Path(audit.LOG_PATH).read_bytes()
        self.rotated_file(5)
        self.assertEqual(audit.auto_rotate(), ([], True))
        self.assertEqual(pathlib.Path(audit.LOG_PATH).read_bytes(), before)

    def test_no_rotation_in_mode_ram_or_none_but_removal_goes_on(self):
        yesterday = (self.now() - datetime.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        for word in ("ram", "none"):
            self.write_log(yesterday)
            old = self.rotated_file(100)
            self.set_install(word)
            lines, ok = audit.auto_rotate()
            self.assertTrue(ok, lines)
            self.assertEqual(audit.rotated(), [], word)          # the old one removed, none made
            self.assertFalse(old.exists())
            self.assertFalse(any(l["service"] == audit.ROTATE_SERVICE for l in self.disk()), word)

    def test_a_rotation_by_hand_rotates_the_installs_own_log(self):
        # In mode ram that is its RAM log, and the disk log is left alone;
        # in mode none, or a mode that does not read, there is nothing to rotate.
        import os
        self.write_log(audit._utc_now_iso())
        disk = pathlib.Path(audit.LOG_PATH).read_bytes()
        for word in ("none", "x"):
            self.set_install(word)
            rc, _, err = self.cli("audit", "rotate")
            self.assertEqual(rc, 1, word)
            self.assertIn("nothing was rotated", err)
        self.set_install("ram")
        rc, out, err = self.cli("audit", "rotate")
        self.assertEqual(rc, 0, err)
        self.assertIn(os.path.dirname(audit.ram_path()), out)
        self.assertEqual(pathlib.Path(audit.LOG_PATH).read_bytes(), disk)
        self.assertEqual([l["service"] for l in self.ram()][:1], [audit.ROTATE_SERVICE])
        self.assertEqual(audit.rotated(), [])
        self.set_install("disk")
        self.assertEqual(self.cli("audit", "rotate")[0], 0)
        self.assertEqual(len(audit.rotated()), 1)

    def test_a_rotation_by_hand_that_fails_says_so_and_leaves_the_log(self):
        from unittest import mock
        self.write_log(audit._utc_now_iso())
        self.set_install("disk")
        disk = pathlib.Path(audit.LOG_PATH).read_bytes()
        with mock.patch.object(audit.os, "link", side_effect=FileExistsError(17, "File exists")):
            rc, out, err = self.cli("audit", "rotate")
        self.assertEqual(rc, 1)
        self.assertIn("not rotated: File exists; the log's content is unchanged", err)
        self.assertNotIn("Traceback", err)
        self.assertEqual(pathlib.Path(audit.LOG_PATH).read_bytes(), disk)
        self.assertEqual(audit.rotated(), [])

    def test_a_rotation_whose_rename_fails_leaves_no_second_name_on_the_log(self):
        from unittest import mock
        import os
        self.write_log(audit._utc_now_iso())
        self.set_install("disk")
        disk = pathlib.Path(audit.LOG_PATH).read_bytes()
        with mock.patch.object(audit.os, "rename", side_effect=OSError(5, "Input/output error")):
            rc, _, err = self.cli("audit", "rotate")
        self.assertEqual(rc, 1)
        self.assertIn("not rotated", err)
        self.assertEqual(pathlib.Path(audit.LOG_PATH).read_bytes(), disk)
        self.assertEqual(audit.rotated(), [])
        self.assertEqual(os.stat(audit.LOG_PATH).st_nlink, 1)

    def test_a_rotation_whose_undo_fails_too_names_the_second_name(self):
        from unittest import mock
        self.write_log(audit._utc_now_iso())
        self.set_install("disk")
        import re
        real_unlink = audit.os.unlink

        def unlink(p, *a, **kw):
            if re.search(r"\.\d{8}T\d{6}Z$", str(p)):        # the aside only
                raise OSError(1, "Operation not permitted")
            return real_unlink(p, *a, **kw)
        with mock.patch.object(audit.os, "rename", side_effect=OSError(5, "Input/output error")), \
                mock.patch.object(audit.os, "unlink", unlink):
            rc, _, err = self.cli("audit", "rotate")
        self.assertEqual(rc, 1)
        self.assertIn("is still a second name of the live log: remove it", err)

    def test_tail_of_a_log_that_does_not_read_raises_even_for_none(self):
        from unittest import mock
        self.write_log(audit._utc_now_iso())
        with mock.patch.object(audit, "_open_run", side_effect=PermissionError(13, "x")):
            for n in (0, 5):
                with self.assertRaises(PermissionError):
                    audit.tail(n)

    def test_the_command_runs_quietly(self):
        rc, out, err = self.cli("audit", "rotate", "--auto")
        self.assertEqual((rc, out), (0, ""), err)


# ======================================================================= settings, status, check

class RamRetention(ModeBase):
    def test_the_ram_log_rotates_by_size_and_the_oldest_rotated_go_first(self):
        import os
        from unittest import mock
        self.set_install("ram")
        audit._ram_dir_ready()
        d = audit.ram_dir()
        live = audit.ram_path()
        base = os.path.basename(live)
        pathlib.Path(live).write_text("x" * 300 + "\n")
        for stamp in ("20261001T000000Z", "20261002T000000Z", "20261003T000000Z"):
            pathlib.Path(f"{live}.{stamp}").write_text("y" * 400)
        with mock.patch.object(audit, "RAM_ROTATE_AT_BYTES", 200), \
                mock.patch.object(audit, "RAM_KEEP_BYTES", 1000):
            lines, ok = audit.auto_rotate()
        self.assertTrue(ok, lines)
        left = sorted(os.listdir(d))
        # The live log was rotated (its new self holds only the anchor), and
        # rotated files went oldest first: every one removed is older than
        # every one left, and the one just rotated stays.
        self.assertIn(base, left)
        gone = [l.split()[1].rstrip(":") for l in lines if l.startswith("removed ")]
        kept = [n for n in left if n.startswith(base + ".")]
        self.assertIn(f"{base}.20261001T000000Z", gone)
        self.assertTrue(all(g < k for g in gone for k in kept), (gone, kept))
        self.assertTrue(any(k > f"{base}.20261003T000000Z" for k in kept), kept)
        # Within the bound, plus the one line that says what was removed, on
        # the install's log after the sweep; the next write's sweep counts it.
        last = pathlib.Path(live).read_bytes().splitlines(keepends=True)[-1]
        self.assertEqual(json.loads(last)["service"], audit.REMOVE_SERVICE)
        self.assertLessEqual(sum(os.path.getsize(os.path.join(d, n)) for n in left),
                             1000 + len(last))

    def test_a_live_ram_log_is_never_removed(self):
        import os
        from unittest import mock
        audit._ram_dir_ready()
        live = audit.ram_path()
        pathlib.Path(live).write_text("z" * 5000 + "\n")
        with mock.patch.object(audit, "RAM_ROTATE_AT_BYTES", 10 ** 9), \
                mock.patch.object(audit, "RAM_KEEP_BYTES", 10):
            audit.auto_rotate()
        self.assertTrue(os.path.exists(live))


class PlantedLinks(ModeBase):
    """Nothing written to the RAM log's directory follows a link planted in it."""

    def test_a_link_planted_as_the_log_is_never_followed(self):
        import os
        audit._ram_dir_ready()
        target = self.tmp / "elsewhere"
        target.write_text("keep\n")
        os.symlink(target, audit.ram_path())
        self.set_install("ram")
        audit.audit("qmcp.SetPropertyAIManaged", "mcp-control", {"qube": "ai-osint-w1"}, True)
        self.assertEqual(target.read_text(), "keep\n")

    def test_the_sweep_skips_what_it_cannot_remove_and_goes_on(self):
        import os
        from unittest import mock
        audit._ram_dir_ready()
        live = audit.ram_path()
        pathlib.Path(live).write_text("x\n")
        os.mkdir(f"{live}.20261001T000000Z")                 # planted, cannot be unlinked
        pathlib.Path(f"{live}.20261002T000000Z").write_text("y" * 500)
        with mock.patch.object(audit, "RAM_KEEP_BYTES", 10):
            lines, ok = audit.auto_rotate()
        self.assertFalse(ok)
        self.assertFalse(os.path.exists(f"{live}.20261002T000000Z"), lines)


class ClockBack(ModeBase):
    def test_the_budget_and_the_cap_count_on_the_clock_since_boot(self):
        # The wall clock is never read for them: stepped back it gives no
        # fresh share, stepped forward and corrected it locks no one out. A
        # new day, or hour, is 86,400 (3,600) s of the clock since boot.
        boot = [1000.0]
        saved = audit._boot_clock
        self.addCleanup(setattr, audit, "_boot_clock", saved)
        audit._boot_clock = lambda: boot[0]
        path = str(self.tmp / "c.refused")
        for _ in range(audit.AUDIT_LINES_PER_DAY):
            audit.spend(path)
        self.assertFalse(audit.budget_left(path))
        with mock.patch.object(audit, "_utc_now_iso", lambda: "1999-01-01T00:00:00Z"):
            self.assertFalse(audit.budget_left(path))
            self.assertTrue(audit.budget_spent(path))
        boot[0] += 86400
        self.assertTrue(audit.budget_left(path))
        cap = str(self.tmp / "h.refused")
        for _ in range(audit.REFUSALS_PER_HOUR):
            self.assertTrue(audit.take_refusal(cap))
        self.assertFalse(audit.take_refusal(cap))
        boot[0] += 3600
        self.assertTrue(audit.take_refusal(cap))


class TailByCaller(ModeBase):
    def test_tail_keeps_the_last_n_of_one_caller(self):
        audit.audit("qmcp manage", "operator", {"qube": "ai-work2"}, True)
        for i in range(30):
            audit.audit("qmcp.SetPropertyAIManaged", HUB, {"name": "ai-work2"}, True)
        last = audit.tail(10)
        self.assertNotIn("operator", {r["caller"] for r in last})
        mine = audit.tail(10, caller="operator")
        self.assertEqual([r["caller"] for r in mine], ["operator"])
        self.assertEqual(len(audit.tail(5, caller=HUB)), 5)
        self.assertEqual(audit.tail(10, caller="nobody"), [])
        self.assertEqual(audit.tail(0, caller=HUB), [])

    @staticmethod
    def _whole_file_tail(n, path, caller=None):
        # 1.0.1's tail, which read the whole log: the oracle.
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                lines = [s for s in (ln.strip() for ln in f) if s]
        except FileNotFoundError:
            return []
        out = []
        for line in (lines if caller is not None else lines[-n:]):
            try:
                rec = json.loads(line)
            except (ValueError, RecursionError):
                rec = {"unparseable": line[:200]}
            if caller is not None and (not isinstance(rec, dict) or rec.get("caller") != caller):
                continue
            out.append(rec)
        return out[-n:] if n > 0 else []

    def test_tail_from_the_end_gives_what_reading_the_whole_log_gave(self):
        import random
        rnd = random.Random(1002)
        pieces = [b'{"caller": "a", "seq": 1}', b'{"caller": "b", "seq": 2}', b"torn {",
                  "\u00e9\u4e2d\U0001f600".encode(), b"\xff\xfe bad utf-8", b"", b"   ",
                  b"x\ry", b"\r", b"[1]", b'{"caller": "a", "s": "\xc3\xa9"}']
        path = str(self.tmp / "oracle.log")
        for trial in range(200):
            data = b"".join(rnd.choice(pieces) + rnd.choice([b"\n", b"\r\n", b"", b"\n\n"])
                            for _ in range(rnd.randint(0, 40)))
            pathlib.Path(path).write_bytes(data)
            block = rnd.choice([1, 2, 3, 7, 64, 65536])
            for n in (0, 1, 3, 10, 100):
                for caller in (None, "a", "b", "z"):
                    with mock.patch.object(audit, "_lines_from_the_end",
                                           lambda f, _b=block, _real=audit._lines_from_the_end:
                                           _real(f, _b)):
                        got = audit.tail(n, path, caller=caller)
                    self.assertEqual(got, self._whole_file_tail(n, path, caller),
                                     (trial, block, n, caller, data))

    def test_tail_reads_only_as_far_back_as_it_needs(self):
        for _ in range(3000):
            audit.audit("qmcp.SetPropertyAIManaged", HUB, {"name": "ai-work2"}, True)
        size = os.path.getsize(audit.LOG_PATH)
        self.assertGreater(size, 4 * 65536)
        read = []
        real_open = open

        class Counted:
            # Every byte or character handed out, by read() or by iteration.
            def __init__(self, f):
                self._f = f

            def __getattr__(self, k):
                return getattr(self._f, k)

            def __enter__(self):
                return self

            def __exit__(self, *a):
                self._f.close()

            def read(self, k=-1):
                b = self._f.read(k)
                read.append(len(b))
                return b

            def __iter__(self):
                for line in self._f:
                    read.append(len(line))
                    yield line

        real_fdopen = os.fdopen

        def counting_open(*a, **kw):
            return Counted(real_fdopen(*a, **kw))
        with mock.patch.object(audit.os, "fdopen", counting_open):
            self.assertEqual(len(audit.tail(10)), 10)
        self.assertGreater(sum(read), 0)
        self.assertLessEqual(sum(read), 65536)

    def test_the_command_refuses_a_caller_that_is_no_name(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), mock.patch("sys.stderr", err):
            rc = cli.main(["audit", "tail", "5", "--caller", "a b"])
        self.assertEqual(rc, 2)
        self.assertIn("--caller wants a caller's name", err.getvalue())


class StaleRotation(ModeBase):
    def test_a_rotation_killed_part_way_never_stops_the_next(self):
        pathlib.Path(audit.LOG_PATH + audit.ROTATING_SUFFIX).write_text("half\n")
        found = [(f.status, f.detail) for f in fleet.check(self.app)
                 if f.check == "audit retention"]
        self.assertTrue(any("stopped part-way" in d for _, d in found), found)
        aside = audit.rotate()
        self.assertTrue(os.path.exists(aside))
        self.assertFalse(os.path.exists(audit.LOG_PATH + audit.ROTATING_SUFFIX))
        self.assertEqual(self.disk()[0]["service"], audit.ROTATE_SERVICE)

    def test_an_earlier_builds_files_are_named_as_leftovers_not_as_logs(self):
        def items():
            return [(f.check, f.status, f.detail) for f in fleet.check(self.app)
                    if f.check in ("leftovers", "audit retention") and f.status != "pass"]
        self.assertEqual([i for i in items() if i[0] == "leftovers"], [])
        lib = pathlib.Path(audit.DROPPED_PATH).parent
        lib.mkdir(parents=True, exist_ok=True)
        (lib / "removed").mkdir()
        (lib / "removed" / "some-uuid").write_text("x")
        (lib / "audit-clock").write_text("1\n")
        pathlib.Path(audit.LOG_PATH + ".pad").write_text("\0" * 16)
        pathlib.Path(audit.LOG_PATH + ".1").write_text("{}\n")   # another tool's rotation
        found = items()
        [left] = [d for c, s, d in found if c == "leftovers"]
        for name in ("removed", "audit-clock", os.path.basename(audit.LOG_PATH) + ".pad", "rm -rf"):
            self.assertIn(name, left)
        self.assertNotIn("replaced-labels", left)
        retention = " ".join(d for c, s, d in found if c == "audit retention")
        self.assertIn(os.path.basename(audit.LOG_PATH) + ".1", retention)
        self.assertNotIn(".pad", retention)

    def test_check_fails_while_the_audit_timer_does_not_run(self):
        def timer():
            return [f.status for f in fleet.check(self.app) if f.check == "audit timer"]
        self.assertEqual(timer(), [])                      # running: no item
        saved = fleet.TIMER_CHECK
        self.addCleanup(setattr, fleet, "TIMER_CHECK", saved)
        fleet.TIMER_CHECK = lambda unit=None: unit != audit.AUDIT_TIMER
        self.assertEqual(timer(), ["fail"])
        fleet.TIMER_CHECK = lambda unit=None: None         # cannot tell: an error, never a pass
        self.assertEqual(timer(), ["error"])


class SettingsStatusCheck(ModeBase):
    def finding(self, name):
        found = [f for f in fleet.check(self.app) if f.check == name]
        return found[0] if found else None

    def test_keep_days_is_set_checked_and_shown(self):
        rc, out, err = self.cli("settings", "set", "--audit-keep-days", "30")
        self.assertEqual(rc, 0, err)
        self.assertEqual(pathlib.Path(audit.KEEP_DAYS_PATH).read_text(), "30\n")
        self.assertEqual(self.disk()[-1]["args"]["audit_keep_days"], "30")
        for bad in ("0", "abc", "36501", "1.5"):
            rc, _, err = self.cli("settings", "set", "--audit-keep-days", bad)
            self.assertEqual(rc, 1, bad)
            self.assertIn("nothing was changed", err)
        self.assertEqual(pathlib.Path(audit.KEEP_DAYS_PATH).read_text(), "30\n")
        rc, _, _ = self.cli("settings", "set", "--audit-keep-days", "off")
        self.assertEqual(audit.keep_days(), "off")
        rc, out, _ = self.cli("settings", "--json")
        doc = json.loads(out)
        self.assertEqual((doc["audit_mode"], doc["audit_keep_days"]), ("disk", "off"))

    def test_status_answers_every_part_and_none_for_what_does_not_read(self):
        from qmcp import guimodel as gm
        self.call("qmcp.SetPropertyAIManaged", {"name": "ai-work2", "property": "memory",
                                                "value": 900})
        rc, out, _ = self.cli("audit", "status", "--json", root=False)
        self.assertEqual(rc, 0)
        doc = json.loads(out)
        self.assertEqual(set(doc), {k for k, _ in gm.AUDIT_STATUS_FIELDS})
        self.assertEqual(doc["principals"], 3)                  # the hub and two leads
        self.assertEqual(doc["needed_bytes"], 3 * audit.AUDIT_LINES_PER_DAY * audit.LINE_BYTES * 90)
        self.assertEqual([b["caller"] for b in doc["budgets"]], [HUB])
        self.assertEqual(doc["budgets"][0]["lines_today"], 1)
        self.assertIsInstance(doc["free_bytes"], int)
        counter = pathlib.Path(audit.ram_dir()).parent / "calls" / f"{HUB}{audit.REFUSED_SUFFIX}"
        counter.write_text("[not an object")
        doc = json.loads(self.cli("audit", "status", "--json", root=False)[1])
        self.assertIsNone(doc["budgets"][0]["lines_today"])
        pathlib.Path(audit.MODE_PATH).write_text("bogus\n")
        pathlib.Path(audit.KEEP_DAYS_PATH).write_text("bogus\n")
        doc = json.loads(self.cli("audit", "status", "--json", root=False)[1])
        self.assertEqual((doc["mode"], doc["keep_days"]), (None, None))

    def test_check_names_the_modes(self):
        self.assertEqual(self.finding("audit mode").status, "pass")
        self.set_install("none")
        self.assertEqual(self.finding("audit mode").status, "warn")
        self.set_install("what")
        self.assertEqual(self.finding("audit mode").status, "fail")

    def test_check_judges_retention(self):
        saved = audit.free_bytes
        self.addCleanup(setattr, audit, "free_bytes", saved)
        audit.free_bytes = lambda path=None: 10 * 1024 ** 4
        self.assertEqual(self.finding("audit retention").status, "pass")
        audit.free_bytes = lambda path=None: 1024
        f = self.finding("audit retention")
        self.assertEqual(f.status, "warn")
        self.assertIn("3 principal(s)", f.detail)
        pathlib.Path(audit.KEEP_DAYS_PATH).write_text("off\n")
        self.assertEqual(self.finding("audit retention").status, "warn")
        pathlib.Path(audit.KEEP_DAYS_PATH).write_text("nope\n")
        self.assertEqual(self.finding("audit retention").status, "fail")

# ======================================================================= the wiring

class Wiring(unittest.TestCase):
    def keys(self, name):
        out = {}
        for line in (DEPLOY / name).read_text().splitlines():
            if line and not line.startswith(("#", "[")) and "=" in line:
                k, v = line.split("=", 1)
                out.setdefault(k.strip(), []).append(v.strip())
        return out

    def test_the_timer_runs_the_rotation_every_hour(self):
        """A rotation "the timer runs" needs the line that runs it: pinned."""
        svc = self.keys("qmcp-audit.service")
        self.assertEqual(svc["ExecStart"], ["/usr/bin/qmcp audit rotate --auto"])
        self.assertEqual(svc["Type"], ["oneshot"])
        timer = self.keys("qmcp-audit.timer")
        self.assertEqual(timer["OnCalendar"], ["hourly"])
        self.assertEqual(timer["Persistent"], ["true"])
        install = (DEPLOY / "install-in-template.sh").read_text()
        for word in ("qmcp-audit.service", "qmcp-audit.timer"):
            self.assertIn(word, install)
        self.assertIn("systemctl enable", install)
        # And the command it runs exists with that option.
        ns = cli.build_parser().parse_args(["audit", "rotate", "--auto"])
        self.assertTrue(ns.auto)

    def test_tmpfiles_declares_the_ram_logs_directory(self):
        rows = {tuple(line.split()[:2]) for line in
                (DEPLOY / "qmcp-tmpfiles.conf").read_text().splitlines()
                if line.strip() and not line.startswith("#")}
        self.assertIn(("d", "/run/qmcp/audit"), rows)
        self.assertEqual(audit.RAM_SUBDIR, "audit")


if __name__ == "__main__":
    unittest.main()
