"""What a create tells its caller about a name inside its own space.

A name in the caller's space is (i) free, (ii) taken by a qube the caller may
see, (iii) taken by a qube in qmcp-mgmt's sight but not the caller's, or (iv)
taken by a qube outside qmcp-mgmt's sight, which only qubesd sees and refuses.
The caller may learn (ii), which it can list anyway. It must not tell (iii)
from (iv): with a refusal that comes before the name (a bad network), all four
answer byte for byte the same; with a good network, (iii) and (iv) do.

Runs against tests/fakequbes.py with the policy gate installed, so qmcp-mgmt's
domain list is filtered by the policy the way qubesd filters admin.vm.List.
The fake refuses any taken name on a create, as qubesd does.
"""
from __future__ import annotations

import json
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "dom0"))
sys.path.insert(0, str(HERE))

from policy_gate import PolicyGate  # noqa: E402
from qmcp import audit, budget, core, projects  # noqa: E402
from test_audit1_v2 import mark_scope  # noqa: E402
from test_projects import LEAD, ProjectBase  # noqa: E402

HUB_CALLER = "mcp-control"

#: Per seat: the caller, a clone source in reach, a clone source whose
#: network is refused, and the four names in its space.
SEATS = {
    "hub": dict(caller=HUB_CALLER, source="ai-hubq", bad_source="ai-hubq-up",
                free="ai-hub-free", seen="ai-hub-seen", mgmt_only="ai-hub-lent",
                unseen="ai-hub-opq"),
    "lead": dict(caller=LEAD, source="ai-osint-w1", bad_source="ai-osint-up",
                 free="ai-osint-free", seen="ai-osint-w2", mgmt_only="ai-osint-moved",
                 unseen="ai-osint-opq"),
}
CASES = ("free", "seen", "mgmt_only", "unseen")


class NameAnswers(ProjectBase):
    def setUp(self):
        super().setUp()
        a = self.app
        tpl, fw = a.domains["ai-debian-13"], a.domains["sys-firewall"]
        # (ii) for the hub: a qube of its own in its space.
        a.vm("ai-hub-seen", template=tpl, netvm=None, tags={"ai-managed", "qmcp-proj-p00"})
        # (iii) for the hub: lent to AI space (qmcp-use), outside the hub's sight.
        a.vm("ai-hub-lent", template=tpl, netvm=None, tags={"qmcp-use"})
        # (iii) for the lead: a qube named in its space that the operator moved
        # to another project.
        a.vm("ai-osint-moved", template=tpl, netvm=None, tags={"ai-managed", "qmcp-proj-p02"})
        # (iv): no tag of ours, an operator's qube or one revoked after AI made it.
        a.vm("ai-hub-opq", netvm=fw)
        a.vm("ai-osint-opq", netvm=fw)
        # Clone sources whose network is refused: on the untagged upstream.
        a.vm("ai-hubq-up", template=tpl, netvm=fw, tags={"ai-managed", "qmcp-proj-p00"})
        a.vm("ai-osint-up", template=tpl, netvm=fw, tags={"ai-managed", "qmcp-proj-p01"})
        mark_scope(a)
        PolicyGate(a).install()

    # ------------------------------------------------------------- helpers
    def exists(self, name):
        return self.app.domains._any(name) is not None

    def spawn(self, seat, name, netvm):
        return self.call("qmcp.SpawnAIManagedQube",
                         {"name": name, "template": "ai-debian-13", "netvm": netvm},
                         caller=SEATS[seat]["caller"])

    def clone(self, seat, source, name):
        return self.call("qmcp.CloneAIManagedQube", {"source": source, "name": name},
                         caller=SEATS[seat]["caller"])

    def answers(self, seat, make):
        """{case: (raw reply bytes, created?)} for the four names of `seat`."""
        out = {}
        for case in CASES:
            name = SEATS[seat][case]
            before = self.exists(name)
            reply = make(name)
            out[case] = (json.dumps(reply, sort_keys=True), not before and self.exists(name))
        return out

    def assert_fixture(self):
        """The four cases are what they claim, read through the gate."""
        for seat in SEATS:
            s = SEATS[seat]
            self.assertFalse(self.exists(s["free"]))
            for case in ("seen", "mgmt_only", "unseen"):
                self.assertTrue(self.exists(s[case]), s[case])
            self.assertIn(s["seen"], self.app.domains)
            self.assertIn(s["mgmt_only"], self.app.domains)        # qmcp-mgmt sees it
            self.assertNotIn(s["unseen"], self.app.domains)        # only qubesd does

    # ------------------------------------------------------- bad network
    def test_a_bad_network_answers_the_same_for_every_name_spawn(self):
        self.assert_fixture()
        for seat in SEATS:
            got = self.answers(seat, lambda n, seat=seat: self.spawn(seat, n, "no-such-net"))
            self.assertEqual(len({reply for reply, _ in got.values()}), 1, (seat, got))
            self.assertFalse(any(made for _, made in got.values()), got)
            self.assertNotIn("already exists", got["seen"][0])

    def test_a_refused_source_network_answers_the_same_for_every_name_clone(self):
        self.assert_fixture()
        for seat in SEATS:
            src = SEATS[seat]["bad_source"]
            got = self.answers(seat, lambda n, seat=seat, src=src: self.clone(seat, src, n))
            self.assertEqual(len({reply for reply, _ in got.values()}), 1, (seat, got))
            self.assertFalse(any(made for _, made in got.values()), got)

    # ------------------------------------------------------ good network
    def test_a_good_network_spawn_hides_whose_qube_holds_the_name(self):
        self.assert_fixture()
        for seat in SEATS:
            s = SEATS[seat]
            got = self.answers(seat, lambda n, seat=seat: self.spawn(seat, n, None))
            self.assertEqual(got["mgmt_only"], got["unseen"], (seat, got))
            self.assertEqual(json.loads(got["unseen"][0]), {"ok": False, "error": "create failed"})
            self.assertEqual(json.loads(got["seen"][0]),
                             {"ok": False, "error": f"qube '{s['seen']}' already exists"})
            self.assertEqual(json.loads(got["free"][0]), {"ok": True, "name": s["free"]})
            self.assertEqual([c for c in CASES if got[c][1]], ["free"])

    def test_a_good_network_clone_hides_whose_qube_holds_the_name(self):
        self.assert_fixture()
        for seat in SEATS:
            s = SEATS[seat]
            got = self.answers(seat, lambda n, seat=seat: self.clone(seat, s["source"], n))
            self.assertEqual(got["mgmt_only"], got["unseen"], (seat, got))
            self.assertEqual(json.loads(got["unseen"][0]), {"ok": False, "error": "clone failed"})
            self.assertEqual(json.loads(got["seen"][0]),
                             {"ok": False, "error": f"qube '{s['seen']}' already exists"})
            self.assertTrue(json.loads(got["free"][0])["ok"], got)
            self.assertEqual([c for c in CASES if got[c][1]], ["free"])

    # -------------------------------------------- refused under the lock
    def lock_time_refusal(self, seat, make, error):
        """A refusal made under the create lock (the pool cap, a quota)
        answers the free name and both kinds of taken name alike: a name the
        caller cannot see is judged only after it."""
        got = self.answers(seat, make)
        same = {got[c] for c in ("free", "mgmt_only", "unseen")}
        self.assertEqual(len(same), 1, (seat, got))
        self.assertEqual(json.loads(got["free"][0]), {"ok": False, "error": error})
        self.assertFalse(any(made for _, made in got.values()), got)

    def test_the_pool_cap_answers_the_same_for_every_unseen_name(self):
        self.assert_fixture()
        pathlib.Path(budget.CAP_PATH).write_text("1")
        for seat in SEATS:
            s = SEATS[seat]
            self.lock_time_refusal(seat, lambda n, seat=seat: self.spawn(seat, n, None),
                                   budget.ERR_CAP_EXCEEDED)
            self.lock_time_refusal(seat, lambda n, seat=seat, s=s: self.clone(seat, s["source"], n),
                                   budget.ERR_CAP_EXCEEDED)

    def test_a_quota_answers_the_same_for_every_unseen_name(self):
        self.assert_fixture()
        doc = json.loads(pathlib.Path(projects.PROJECTS_PATH).read_text())
        doc["slots"]["p01"]["quota"] = 1
        self.write_records(doc)
        s = SEATS["lead"]
        self.lock_time_refusal("lead", lambda n: self.spawn("lead", n, None),
                               budget.ERR_QUOTA_EXCEEDED)
        self.lock_time_refusal("lead", lambda n: self.clone("lead", s["source"], n),
                               budget.ERR_QUOTA_EXCEEDED)

    # ------------------------------------------------ audit and budget
    def footprint(self):
        """Lines per log (the disk log and every RAM log) and the
        callers' counters."""
        run = pathlib.Path(core.RUN_DIR)
        chains = {"disk": pathlib.Path(audit.LOG_PATH)}
        ram = run / audit.RAM_SUBDIR
        if ram.is_dir():
            chains.update({f.name: f for f in ram.iterdir() if f.suffix == ".log"})
        lines = {k: (len(f.read_text().splitlines()) if f.exists() else 0)
                 for k, f in chains.items()}
        counters = {f.name: json.loads(f.read_text() or "{}")
                    for f in (run / "calls").glob("*" + audit.REFUSED_SUFFIX)}
        return lines, counters

    def delta(self, make):
        before = self.footprint()
        reply = make()
        after = self.footprint()
        lines = {k: after[0].get(k, 0) - before[0].get(k, 0)
                 for k in set(before[0]) | set(after[0])}
        line = self.audit_lines()[-1] if lines.get("disk") else None
        return reply, {k: v for k, v in lines.items() if v}, after[1], line

    def test_an_unseen_name_leaves_the_same_audit_line_and_spends_alike(self):
        for seat in SEATS:
            s = SEATS[seat]
            for make in (lambda n: self.spawn(seat, n, None),
                         lambda n: self.clone(seat, s["source"], n)):
                seen = []
                for case in ("mgmt_only", "unseen"):
                    reply, lines, counters, _ = self.delta(lambda: make(s[case]))
                    self.assertFalse(reply["ok"])
                    seen.append((reply, lines))
                    mine = counters[s["caller"] + audit.REFUSED_SUFFIX]
                    # A refusal: counted under the hourly cap, never against
                    # the day's budget for changes.
                    self.assertNotIn("lines", mine, (seat, case, mine))
                self.assertEqual(seen[0], seen[1], seat)
                where = seen[0][1]
                self.assertEqual(sum(where.values()), 1, (seat, where))
                self.assertEqual(list(where), ["disk"], where)

    def test_the_disk_lines_for_a_hidden_holder_differ_only_in_the_name(self):
        for seat in SEATS:
            s = SEATS[seat]
            got = []
            for case in ("mgmt_only", "unseen"):
                self.spawn(seat, s[case], None)
                line = dict(self.audit_lines()[-1])
                for k in ("ts", "error_class"):
                    line.pop(k)
                line["args"] = dict(line["args"], name=None)
                got.append(line)
            self.assertEqual(got[0], got[1], seat)

    # --------------------------------------------- the hub into a project
    def test_a_hub_clone_of_a_member_hides_whose_qube_holds_the_name(self):
        # The hub's clone of a member is named in that project's space; the
        # hub can list the project, so only a qube outside it is hidden.
        a = self.app
        a.vm("ai-osint-lent", template=a.domains["ai-debian-13"], netvm=None, tags={"qmcp-use"})
        mark_scope(a)
        names = {"free": "ai-osint-new", "seen": "ai-osint-w2",
                 "mgmt_only": "ai-osint-lent", "unseen": "ai-osint-opq"}
        self.assertIn("ai-osint-lent", a.domains)
        self.assertNotIn("ai-osint-opq", a.domains)
        got = {c: self.clone("hub", "ai-osint-w1", n) for c, n in names.items()}
        self.assertEqual(got["mgmt_only"], got["unseen"])
        self.assertEqual(got["unseen"], {"ok": False, "error": "clone failed"})
        self.assertEqual(got["seen"], {"ok": False, "error": "qube 'ai-osint-w2' already exists"})
        self.assertTrue(got["free"]["ok"], got)

    def test_the_qubes_holding_the_names_are_left_alone(self):
        for seat in SEATS:
            for case in ("mgmt_only", "unseen"):
                name = SEATS[seat][case]
                # The raw tags, past the gate: qmcp-mgmt may not read (iv)'s.
                raw = lambda: sorted(self.app.domains._any(name).__dict__["tags"].raw())  # noqa: E731
                before = raw()
                self.spawn(seat, name, None)
                self.clone(seat, SEATS[seat]["source"], name)
                self.assertEqual(raw(), before)


if __name__ == "__main__":
    unittest.main()
