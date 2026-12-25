"""Opens in qmcp's state directories: /run/qmcp's subdirectories, the
proposal store and the RAM log.

Every file qmcp opens there opens no link, never blocks on a FIFO and is
refused unless it is a plain file; what it writes goes to the file, never
through a name. Each test plants a link, a dangling link and a FIFO at the one
name a function opens, and runs the real function under a watchdog, so a FIFO
that would block fails the test instead of hanging it."""
from __future__ import annotations

import os
import pathlib
import sys
import threading
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))

from qmcp import audit, core, projects, proposals  # noqa: E402
from test_library import Base  # noqa: E402


def within(seconds, fn, *a, **kw):
    """fn's result, or AssertionError when it is still running after `seconds`."""
    box = {}

    def run():
        try:
            box["value"] = fn(*a, **kw)
        except BaseException as e:      # noqa: BLE001 — reported to the caller
            box["error"] = e
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(seconds)
    if t.is_alive():
        raise AssertionError(f"{getattr(fn, '__name__', fn)} blocked")
    if "error" in box:
        raise box["error"]
    return box.get("value")


class Planted(Base):
    def setUp(self):
        super().setUp()
        self.victim = self.tmp / "victim"
        self.victim.write_text("precious")
        os.chmod(self.victim, 0o640)

    def plants(self, path):
        """Yield, for each planted kind, after putting it at `path`."""
        path = pathlib.Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        for kind in ("link", "dangling", "fifo"):
            if path.is_symlink() or path.exists():
                path.unlink()
            if kind == "link":
                os.symlink(self.victim, path)
            elif kind == "dangling":
                os.symlink(self.tmp / "made-through-a-link", path)
            else:
                os.mkfifo(path)
            yield kind
        if path.is_symlink() or path.exists():
            path.unlink()

    def untouched(self, kind):
        self.assertEqual(self.victim.read_text(), "precious", kind)
        self.assertEqual(self.victim.stat().st_mode & 0o7777, 0o640, kind)
        self.assertFalse((self.tmp / "made-through-a-link").exists(), kind)

    # ------------------------------------------------------------ the audit
    def test_the_dropped_counter(self):
        for kind in self.plants(audit.DROPPED_PATH):
            within(5, audit._note_dropped)          # best-effort: never raises
            self.untouched(kind)
            self.assertIn(within(5, audit.dropped), ((None, None), None), kind)

    def test_a_callers_counter(self):
        calls = os.path.join(core.RUN_DIR, "calls")
        for kind in self.plants(os.path.join(calls, "ai-x" + audit.REFUSED_SUFFIX)):
            within(5, audit.counters, calls)
            self.untouched(kind)

    def test_a_ram_log(self):
        audit._ram_dir_ready()
        log = audit.ram_path()
        for kind in self.plants(log):
            with self.assertRaises(OSError):             # a link or FIFO is no log
                within(5, audit.tail, 5, log)
            self.untouched(kind)

    def test_an_append_to_a_ram_log(self):
        # Every operator line that goes to RAM is appended here: a link or FIFO
        # at the log is no log, and the line is counted as not written.
        audit._ram_dir_ready()
        log = audit.ram_path()
        for kind in self.plants(log):
            within(5, audit.audit, "qmcp settings set", "operator", {}, True, path=log)
            self.untouched(kind)

    def test_a_rotation_chmods_the_file_it_holds_never_a_name(self):
        # The aside is the inode the rotation holds: a link put at its name
        # between the link and the chmod must not have the victim's mode changed.
        path = audit.ram_path()
        audit._ram_dir_ready()
        audit.audit("qmcp settings set", "operator", {}, True, path=path)
        real_link = os.link

        def link_then_swap(src, dst, *a, **kw):
            real_link(src, dst, *a, **kw)
            os.unlink(dst)
            os.symlink(self.victim, dst)
        with mock.patch.object(audit.os, "link", link_then_swap):
            try:
                audit.rotate(path)
            except OSError:
                pass
        self.untouched("swapped aside")

    # ------------------------------------------------------------ the locks
    def test_the_records_and_proposals_locks(self):
        for path, enter in ((projects.LOCK_PATH, lambda: projects.Locked(timeout=0.1)),
                            (proposals.LOCK_PATH, lambda: proposals._Locked(0.1))):
            for kind in self.plants(path):
                lock = enter()
                try:
                    within(5, lock.__enter__)
                    lock.__exit__(None, None, None)
                except Exception:                    # refused
                    pass
                self.untouched(kind)

    # ------------------------------------------------------------ the store
    def test_a_proposal_file_and_its_claim(self):
        store = pathlib.Path(proposals.PROPOSALS_DIR)
        store.mkdir(parents=True, exist_ok=True)
        for kind in self.plants(store / "000001.json"):
            self.assertRaises(OSError, within, 5, proposals._read_bytes,
                              str(store / "000001.json"))
            self.untouched(kind)
        for kind in self.plants(store / "000001.accepting"):
            entry = proposals.Entry(1)
            within(5, proposals._probe_claim, entry, str(store / "000001.accepting"),
                   str(store / "000001.decision"))
            self.untouched(kind)


if __name__ == "__main__":
    unittest.main()
