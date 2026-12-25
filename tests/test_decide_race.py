"""An accept's decision appears whole or not at all.

`accept` writes its decision after the store's lock is let go (the claim keeps
other accepts and rejects out), so a reader that lists the store while the
decision is being written must never find the file without its bytes: an empty
or partial decision reads as "failed, decision unreadable", and a `reject` that
finds one replaces it (`_redecide`) with `failed`, after the command ran and
the operator was told `accepted` (seen as a rare failure of
test_interleave's accept-x-reject under load).

The test steps through every os call `_decide` makes and, before each, lists
the store and runs `reject`: every listing must show the proposal as being
accepted or as accepted, every reject must be refused, and the proposal must
end accepted with no `.unreadable` file beside it.
"""
from __future__ import annotations

import pathlib
import sys
import types
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))

from qmcp import proposals  # noqa: E402
from test_proposals import PBase  # noqa: E402

STEPS = ("open", "write", "fsync", "link", "replace", "rename", "close", "unlink")


class DecisionIsAtomic(PBase):
    def _stepping(self, probe):
        """Run `probe(step)` before every os call `_decide` makes."""
        real_os, real_decide = proposals.os, proposals._decide

        class Stepping(types.ModuleType):
            def __getattr__(self, name):
                attr = getattr(real_os, name)
                if name not in STEPS:
                    return attr

                def step(*a, **kw):
                    probe(name)
                    return attr(*a, **kw)
                return step

        def decide(*a, **kw):
            proposals.os = Stepping("os")
            try:
                return real_decide(*a, **kw)
            finally:
                proposals.os = real_os
        proposals._decide = decide
        self.addCleanup(setattr, proposals, "_decide", real_decide)
        self.addCleanup(setattr, proposals, "os", real_os)
        return real_os

    def test_a_reject_during_the_accepts_decision_is_refused(self):
        pid = self.submit({"type": "qube-revoke", "title": "t", "qube": "ai-work2"})["id"]
        seen, rejects = [], []
        real_os = None

        def probe(step):
            saved = proposals.os
            proposals.os = real_os            # the reader runs as another process would
            try:
                e = next(x for x in proposals.entries() if x.id == pid)
                seen.append((step, e.state(0) if not e.decided or e.decision else "UNREADABLE",
                             e.problem))
                try:
                    rejects.append((step, proposals.reject(pid)))
                except proposals.Refused as r:
                    rejects.append((step, f"refused: {r}"))
            finally:
                proposals.os = saved
        real_os = self._stepping(probe)
        ok, report = self.accept(pid, yes=True)
        self.assertTrue(seen, "no os call was stepped through: the guard tests nothing")
        self.assertTrue(ok, report)
        bad = [s for s in seen if s[1] not in (proposals.ACCEPTING, "accepted")]
        self.assertFalse(bad, f"a reader saw the decision half-written: {bad}")
        closed = [r for r in rejects if not r[1].startswith("refused")]
        self.assertFalse(closed, f"a reject closed a proposal whose accept was writing its "
                                 f"decision: {closed}")
        e = next(x for x in proposals.entries() if x.id == pid)
        self.assertEqual(e.decision["state"], "accepted")
        names = sorted(p.name for p in self.store().iterdir())
        self.assertEqual(names, [f"{pid:06d}.decision", f"{pid:06d}.json"],
                         "a reject replaced the decision, or a temporary file was left")


if __name__ == "__main__":
    unittest.main()
