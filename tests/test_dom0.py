"""Offline suite for the library (dom0/qmcp, run in qmcp-mgmt) against
tests/fakequbes.py.

Every security property the design claims for the services and the operator
commands, with teeth: where a defect is being closed, the test first shows the
fake can reproduce the dangerous behaviour, then that the library does not let
it through.
"""
from __future__ import annotations

import fcntl
import io
import json
import os
import pathlib
import shutil
import sys
import threading
import time
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "dom0"))
sys.path.insert(0, str(HERE))

import policyview  # noqa: E402
from qmcp import audit, birth, budget, core, firewall, fleet, projects, proposals, services  # noqa: E402
import fakequbes  # noqa: E402
import scratch  # noqa: E402
from fakequbes import GiB, SECRET, standard_fleet  # noqa: E402

HUB = "mcp-control"


def _records(path=None):
    """The audit lines of `path` (the live log by default), parsed."""
    p = pathlib.Path(audit.LOG_PATH if path is None else path)
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


def state(vm) -> str | None:
    """'managed', 'guarded', or None outside AI space, as the role checks read it."""
    tags = core.tags_of(vm)
    if core.UMBRELLA not in tags:
        return None
    return "guarded" if core.is_guarded(vm, tags) else "managed"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = scratch.tempdir(self, "qmcp-dom0-")
        self._saved = []
        for mod, attr, value in [
            (core, "HUB_PATH", self.tmp / "hub"),
            (audit, "DROPPED_PATH", str(self.tmp / "lib" / "audit-dropped")),
            (core, "RUN_DIR", self.tmp / "run"),
            (budget, "CAP_PATH", self.tmp / "pool-cap"),
            (budget, "PRIVATE_CAP_PATH", self.tmp / "private-cap"),
            (budget, "LOCK_PATH", self.tmp / "run" / "state" / "create.lock"),
            (budget, "LOCK_TIMEOUT_S", 0.5),
            (core, "QUBE_WAIT_S", 0.3),
            (core, "OPERATOR_WAIT_S", 0.3),
            (fleet, "MOVE_SETTLE_S", 0.0),
            (birth, "NAME_PREFIX_PATH", self.tmp / "name-prefix"),
            (birth, "BIRTH_EGRESS_PATH", self.tmp / "birth-egress"),
            (audit, "LOG_PATH", self.tmp / "audit.log"),
            (audit, "MODE_PATH", self.tmp / "audit-mode"),
            (audit, "KEEP_DAYS_PATH", self.tmp / "audit-keep-days"),
            (services, "DISPOSE_WAIT_S", 0.01),
            (projects, "PROJECTS_PATH", self.tmp / "projects.json"),
            (projects, "LOCK_PATH", self.tmp / "run" / "projects.lock"),
            (proposals, "PROPOSALS_DIR", self.tmp / "proposals"),
            (proposals, "LOCK_PATH", self.tmp / "run" / "state" / "proposals.lock"),
            (proposals, "BUS_DIR", self.tmp / "no-session"),
            (fleet, "PERSIST_FLAG", self.tmp / "run" / "custom-persist"),
            (fleet, "RW_CONFIG", self.tmp / "rw-config"),
        ]:
            self._saved.append((mod, attr, getattr(mod, attr)))
            setattr(mod, attr, value if isinstance(value, float) else str(value))
        # The audit timer runs, as in an installed qmcp-mgmt: `qmcp check`
        # judges it, and this host has no systemd unit to ask.
        self._saved.append((fleet, "TIMER_CHECK", fleet.TIMER_CHECK))
        fleet.TIMER_CHECK = lambda unit: True
        # and no unit of qmcp-mgmt's is failed.
        self._saved.append((fleet, "FAILED_CHECK", fleet.FAILED_CHECK))
        fleet.FAILED_CHECK = lambda unit: False
        self.addCleanup(self._restore)
        (self.tmp / "run" / "calls").mkdir(parents=True)
        (self.tmp / "run" / "qubes").mkdir()
        (self.tmp / "run" / "state").mkdir()
        (self.tmp / "run" / "audit").mkdir()
        for d in ("run", "run/calls", "run/qubes", "run/state", "run/audit"):  # as tmpfiles does
            os.chmod(self.tmp / d, 0o700)
        # An installed qmcp-mgmt: dom0 turned custom-persist on, and /rw/config
        # holds the stock comment-only rc.local and nothing else.
        (self.tmp / "run" / "custom-persist").touch()
        (self.tmp / "rw-config").mkdir()
        (self.tmp / "rw-config" / "rc.local").write_text("#!/bin/sh\n\n# stock: comments only\n")
        (self.tmp / "lib").mkdir()                  # /var/lib/qmcp, as tmpfiles makes it
        (self.tmp / "proposals").mkdir(mode=0o700)
        (self.tmp / "audit.log").touch(mode=0o600)  # as the installer leaves it
        for f in ("create.lock", "create.queue", "proposals.lock"):                # tmpfiles declares them
            (self.tmp / "run" / "state" / f).touch(mode=0o600)
        (self.tmp / "hub").write_text(HUB + "\n")
        (self.tmp / "pool-cap").write_text(str(1000 * GiB) + "\n")
        (self.tmp / "private-cap").write_text(str(20 * GiB) + "\n")
        # As the installer leaves every operator file, whatever the umask
        # (dom0's is 0077): `qmcp check` fails on one not every user can read.
        for f in ("hub", "pool-cap", "private-cap"):
            os.chmod(self.tmp / f, 0o644)
        self.app = standard_fleet()
        # As after the operator enrolled the fleet's AI router (its qmcp-use
        # tag, set in dom0): the fixtures assume a working fleet.
        self.enroll("ai-net-router")

    def _restore(self):
        for mod, attr, value in reversed(self._saved):
            setattr(mod, attr, value)

    def call(self, service, req=None, caller=HUB, raw=None, app=None):
        out = io.StringIO()
        data = raw if raw is not None else json.dumps(req or {}).encode()
        rc = services.main(service, stdin=io.BytesIO(data),
                           environ={"QREXEC_REMOTE_DOMAIN": caller} if caller else {},
                           app_factory=lambda: app or self.app, out=out)
        reply = json.loads(out.getvalue())
        self.assertEqual(rc, 0 if reply.get("ok") else 1)
        return reply

    def audit_lines(self):
        p = pathlib.Path(audit.LOG_PATH)
        return [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []

    def logged(self):
        """The audit lines of calls, without the one each cap leaves."""
        return [l for l in self.audit_lines() if l["service"] != audit.CAPPED_SERVICE]

    def capped(self):
        return [(l["caller"], l["args"]["cap"]) for l in self.audit_lines()
                if l["service"] == audit.CAPPED_SERVICE]

    def enroll(self, name):
        """Enroll `name` as the operator does in dom0: its qmcp-use tag. The
        qube must provide network for it to count."""
        self.app.domains[name].tags.add(core.USE_TAG)

    def egress(self, name):
        pathlib.Path(birth.BIRTH_EGRESS_PATH).write_text(name + "\n")

    def tags(self, name):
        self.app.domains.clear_cache()
        return set(self.app.domains[name].tags)


class TempDirs(unittest.TestCase):
    """Every suite built on Base leaves nothing in the temp dir, whatever the
    outcome of its test."""

    def _outcome_of(self, body):
        seen = {}

        class Inner(Base):
            def runTest(inner):
                seen["tmp"] = inner.tmp
                body(inner)

        result = unittest.TestResult()
        Inner().run(result)
        return seen["tmp"], result

    def test_a_failed_test_leaves_no_temp_dir(self):
        def body(t):
            t.fail("on purpose")
        tmp, result = self._outcome_of(body)
        self.assertEqual((len(result.failures), result.errors), (1, []))
        self.assertFalse(tmp.exists())

    def test_an_errored_test_leaves_no_temp_dir(self):
        def body(t):
            raise RuntimeError("on purpose")
        tmp, result = self._outcome_of(body)
        self.assertEqual((result.failures, len(result.errors)), ([], 1))
        self.assertFalse(tmp.exists())

    def test_a_tree_left_unwritable_is_still_removed(self):
        def body(t):
            os.chmod(t.tmp / "run" / "qubes", 0o000)
            os.chmod(t.tmp / "run", 0o500)
        tmp, result = self._outcome_of(body)
        self.assertTrue(result.wasSuccessful(), result.errors)
        self.assertFalse(tmp.exists())

    def test_a_link_out_of_the_tree_is_not_followed(self):
        outside = scratch.tempdir(self, "qmcp-outside-")
        (outside / "keep").write_text("x")
        os.chmod(outside, 0o500)
        self.addCleanup(os.chmod, outside, 0o700)

        def body(t):
            os.symlink(outside, t.tmp / "out")
            os.chmod(t.tmp, 0o500)               # forces the second pass
        tmp, result = self._outcome_of(body)
        self.assertTrue(result.wasSuccessful(), result.errors)
        self.assertFalse(tmp.exists())
        self.assertEqual(((outside / "keep").read_text(), oct(os.stat(outside).st_mode & 0o777)),
                         ("x", "0o500"))


# ======================================================================= funnel

class Funnel(Base):
    def test_caller_must_be_the_hub(self):
        for caller in (None, "", "ai-work", "dom0 ", "personal"):
            r = self.call("qmcp.ListAIManagedQubes", caller=caller)
            self.assertEqual(r, core.NOT_AUTHORIZED, caller)

    def test_no_hub_file_means_no_hub(self):
        (self.tmp / "hub").unlink()
        self.assertEqual(self.call("qmcp.ListAIManagedQubes"), core.NOT_AUTHORIZED)
        (self.tmp / "hub").write_text("not a name!\n")
        self.assertEqual(self.call("qmcp.ListAIManagedQubes"), core.NOT_AUTHORIZED)

    def test_request_cap_before_parse(self):
        big = json.dumps({"name": "ai-work", "pad": "x" * core.MAX_REQUEST_BYTES}).encode()
        r = self.call("qmcp.SetPropertyAIManaged", raw=big)
        self.assertEqual(r["error"], "request too large")
        # Refused before the caller is checked, so it changes nothing and is not
        # audited: AI space must not be able to fill the log.
        self.assertEqual(self.audit_lines(), [])

    def test_invalid_json_is_not_echoed(self):
        r = self.call("qmcp.GetPropertyAIManaged", raw=b'{"name": "SECRET-ish')
        self.assertEqual(r, {"ok": False, "error": "invalid JSON input"})
        r = self.call("qmcp.GetPropertyAIManaged", raw=b'["a list"]')
        self.assertEqual(r["error"], "request must be a JSON object")

    def test_unknown_service(self):
        self.assertEqual(self.call("qmcp.Nope")["error"], "unknown service")

    def test_concurrency_cap(self):
        held = [core.acquire_call_slot(HUB) for _ in range(core.MAX_CONCURRENT_CALLS)]
        try:
            self.assertEqual(self.call("qmcp.ListAIManagedQubes")["error"],
                             "too many concurrent calls")
        finally:
            for fd in held:
                os.close(fd)
        self.assertTrue(self.call("qmcp.ListAIManagedQubes")["ok"])

    def test_runtime_dir_missing_fails_closed(self):
        shutil.rmtree(self.tmp / "run")
        self.assertEqual(self.call("qmcp.ListAIManagedQubes")["error"],
                         "qmcp runtime directory unavailable")

    def test_audit_carries_caller_never_value(self):
        self.call("qmcp.SetPropertyAIManaged", {"name": "ai-work", "property": "memory", "value": 777})
        line = self.audit_lines()[-1]
        self.assertEqual((line["caller"], line["service"], line["v"]), (HUB, "qmcp.SetPropertyAIManaged", 2))
        self.assertEqual(line["args"], {"name": "ai-work", "property": "memory"})
        self.assertNotIn("777", json.dumps({k: v for k, v in line.items() if k != "ts"}))

    def test_two_rotations_in_one_second_keep_both_logs(self):
        # The rotated name is the time to the second, exactly as retention
        # matches it: a second rotation within that second waits for the next
        # one rather than failing at the link or taking another name.
        self.call("qmcp.SetPropertyAIManaged", {"name": "ai-work", "property": "memory", "value": 777})
        first = audit.rotate()
        self.call("qmcp.SetPropertyAIManaged", {"name": "ai-work", "property": "memory", "value": 778})
        frozen = os.path.basename(first).rsplit(".", 1)[1]
        import datetime
        real = datetime.datetime
        calls = []

        class Clock(real):
            @classmethod
            def now(cls, tz=None):
                calls.append(1)
                t = real.strptime(frozen, "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
                if len(calls) == 1:   # still the first rotation's second
                    return t.replace(microsecond=990000)
                return t + datetime.timedelta(seconds=1)
        with mock.patch.object(datetime, "datetime", Clock), \
                mock.patch("time.sleep") as nap:
            second = audit.rotate()
        nap.assert_called_once()
        self.assertNotEqual(first, second)
        for aside in (first, second):
            self.assertRegex(os.path.basename(aside), r"\.\d{8}T\d{6}Z$")
        names = [n for n, _ in audit.rotated()]
        self.assertIn(os.path.basename(first), names)
        self.assertIn(os.path.basename(second), names)
        self.assertEqual(len(_records(first)), 1)
        self.assertEqual(len(_records(second)), 2)

    def test_a_rotation_never_leaves_the_log_missing(self):
        # A writer finding no file at the log's name would start a fresh log
        # without the line naming the file it continues.
        self.call("qmcp.SetPropertyAIManaged", {"name": "ai-work", "property": "memory", "value": 777})
        seen, real_link, real_rename = [], os.link, os.rename

        def watch(fn):
            def call(*a, **kw):
                seen.append(os.path.exists(audit.LOG_PATH))
                out = fn(*a, **kw)
                seen.append(os.path.exists(audit.LOG_PATH))
                return out
            return call
        with mock.patch.object(audit.os, "link", watch(real_link)), \
                mock.patch.object(audit.os, "rename", watch(real_rename)):
            aside = audit.rotate()
        self.assertTrue(seen and all(seen), seen)
        self.assertEqual(len(_records(aside)), 1)
        self.call("qmcp.SetPropertyAIManaged", {"name": "ai-work", "property": "memory", "value": 778})
        self.assertEqual(len(_records()), 2)
        self.assertFalse(os.path.exists(audit.LOG_PATH + ".rotating"))

    def test_a_counter_rewrite_cut_short_keeps_its_counts(self):
        path = os.path.join(self.tmp, "c.refused")
        pathlib.Path(path).write_text('{"day": "2026-10-18", "lines": 12345, "unlogged": 7}\n')
        # The new, shorter record written over the start, the truncate never run.
        pathlib.Path(path).write_text('{"day": "2026-10-18", "lines": 9}\n' + "345, \"x\": 7}\n")
        self.assertEqual(audit._update(path, lambda rec: rec["lines"]), 9)

    def test_reads_are_not_audited(self):
        self.call("qmcp.ListAIManagedQubes")
        self.call("qmcp.GetPropertyAIManaged", {"name": "ai-work", "property": "memory"})
        self.assertEqual(self.audit_lines(), [])

    def test_an_audit_write_that_fails_is_counted_and_check_fails(self):
        # A write that fails with room on the disk (here: the log is a
        # directory) does not undo the call, which already ran; it is counted
        # where a full /var cannot reach, and qmcp check fails until removed.
        (self.tmp / "logdir").mkdir()
        audit.LOG_PATH = str(self.tmp / "logdir")
        for value in (500, 600):
            r = self.call("qmcp.SetPropertyAIManaged",
                          {"name": "ai-work", "property": "memory", "value": value})
            self.assertEqual(r, {"ok": True})
        count, first = audit.dropped()
        self.assertEqual(count, 2)
        self.assertTrue(first)
        found = {f.check: f for f in fleet.check(self.app,
                                                 policy_run=policyview.offline)}
        self.assertEqual(found["audit lines lost"].status, "fail")
        self.assertIn("2 line(s) could not be written", found["audit lines lost"].detail)
        os.unlink(audit.DROPPED_PATH)
        self.assertIsNone(audit.dropped())

    def counter(self, caller=HUB):
        return os.path.join(core.RUN_DIR, "calls", caller + audit.REFUSED_SUFFIX)

    def test_refusals_past_the_hourly_cap_are_counted_not_logged(self):
        # A compromised principal must not fill the log's disk to the floor
        # with refusals that change nothing: past the cap they are counted, on
        # tmpfs, and qmcp check names the caller.
        bad = {"name": "ai-work", "property": "no-such", "value": 1}
        with mock.patch.object(audit, "REFUSALS_PER_HOUR", 3):
            for _ in range(5):
                self.assertFalse(self.call("qmcp.SetPropertyAIManaged", bad)["ok"])
            self.assertEqual(len(self.logged()), 3)
            # The first call past the cap leaves one line, the second none:
            # the counter is on tmpfs, the log keeps that calls were withheld.
            self.assertEqual(self.capped(), [(HUB, "hour")])
            found = {f.check: f for f in fleet.check(self.app,
                                                     policy_run=policyview.offline)}
            self.assertEqual(found["calls not logged"].status, "warn")
            self.assertIn(f"{HUB}: 2 call(s) past 3 in an hour", found["calls not logged"].detail)
            # A change is logged whatever the count.
            r = self.call("qmcp.SetPropertyAIManaged",
                          {"name": "ai-work", "property": "memory", "value": 700})
            self.assertEqual(r, {"ok": True})
            self.assertEqual(len(self.logged()), 4)
            self.assertIsNone(audit.dropped())

    def test_a_write_that_landed_before_it_raised_is_always_logged(self):
        key = sorted(services.FEATURE_KEYS)[0]
        with mock.patch.object(audit, "REFUSALS_PER_HOUR", 0):
            for fail, service, req in (
                    ("set.memory.landed", "qmcp.SetPropertyAIManaged",
                     {"name": "ai-work", "property": "memory", "value": 701}),
                    ("feature.set.landed", "qmcp.SetFeatureAIManaged",
                     {"name": "ai-work", "feature": key, "value": "7"})):
                with self.subTest(fail):
                    self.app.fail.add(fail)
                    n = len(self.audit_lines())
                    self.assertFalse(self.call(service, req)["ok"])
                    self.app.fail.discard(fail)
                    self.assertEqual(len(self.audit_lines()), n + 1)

    def test_a_failed_call_that_created_nothing_is_capped_whatever_raised(self):
        # The cap keys on what landed, not on whether an exception was behind
        # the refusal: a malformed field that raises, or a qubesd call dom0
        # refused, is as cheap to repeat as a plain refusal.
        key = sorted(services.FEATURE_KEYS)[0]
        self.app.fail.add("feature.set")
        with mock.patch.object(audit, "REFUSALS_PER_HOUR", 0):
            r = self.call("qmcp.SetFeatureAIManaged", {"name": "ai-work", "feature": key, "value": "1"})
            self.assertEqual(r, {"ok": False, "error": "feature.Set failed"})
            r = self.call("qmcp.SpawnAIManagedQube", {"name": "ai-hub-x", "template": "ai-debian-13",
                                                      "klass": []})
            self.assertFalse(r["ok"])
        self.assertEqual(self.logged(), [])
        self.assertEqual(audit.unlogged_refusals(os.path.dirname(self.counter()))[0][:2], (HUB, 2))

    def test_a_set_to_the_value_already_there_is_capped_and_still_answers_ok(self):
        # A successful call that changes nothing is as cheap to repeat as a
        # refusal: capped. A real change, and a pin of a default, still log.
        vm = self.app.domains["ai-work"]
        vm.label = "gray"
        vm.__dict__["_defaults"].discard("label")
        key = sorted(services.FEATURE_KEYS)[0]
        vm.features[key] = "1"
        with mock.patch.object(audit, "REFUSALS_PER_HOUR", 0):
            for _ in range(3):
                self.assertEqual(self.call("qmcp.SetPropertyAIManaged",
                                           {"name": "ai-work", "property": "label", "value": "gray"}),
                                 {"ok": True})
                self.assertTrue(self.call("qmcp.SetFeatureAIManaged",
                                          {"name": "ai-work", "feature": key, "value": "1"})["ok"])
            self.assertEqual(self.logged(), [])
            r = self.call("qmcp.SetPropertyAIManaged",
                          {"name": "ai-work", "property": "label", "value": "blue"})
            self.assertEqual(r, {"ok": True})
            vm.__dict__["_defaults"].add("memory")
            r = self.call("qmcp.SetPropertyAIManaged",
                          {"name": "ai-work", "property": "memory", "value": vm.memory})
            self.assertEqual(r, {"ok": True})
        self.assertEqual([l["args"].get("property") for l in self.logged()], ["label", "memory"])
        self.assertEqual(audit.unlogged_refusals(os.path.dirname(self.counter()))[0][:2], (HUB, 6))

    def test_an_accepted_shut_down_and_kill_are_logged_past_the_cap(self):
        # Nothing changes without its line: what dom0 carried out is logged.
        vm = self.app.domains["ai-work"]
        with mock.patch.object(audit, "REFUSALS_PER_HOUR", 0):
            vm.start()
            self.assertEqual(self.call("qmcp.LifecycleAIManaged",
                                       {"name": "ai-work", "action": "shutdown"}), {"ok": True})
            vm.start()
            self.assertEqual(self.call("qmcp.LifecycleAIManaged",
                                       {"name": "ai-work", "action": "kill"}), {"ok": True})
        self.assertEqual([l["args"]["action"] for l in self.audit_lines()], ["shutdown", "kill"])

    def test_the_cap_is_per_caller_and_per_hour(self):
        a, b = self.counter("ai-lead-a"), self.counter("ai-lead-b")
        with mock.patch.object(audit, "REFUSALS_PER_HOUR", 2):
            got = [audit.take_refusal(a, "2026-10-16T10:00:00Z") for _ in range(3)]
            self.assertEqual(got, [True, True, False])
            self.assertTrue(audit.take_refusal(b, "2026-10-16T10:00:01Z"))
            # The next hour logs again; what was withheld stays counted.
            self.assertTrue(audit.take_refusal(a, "2026-10-16T11:00:00Z"))
        self.assertEqual(audit.unlogged_refusals(os.path.dirname(a)),
                         [("ai-lead-a", 1, "2026-10-16T10:00:00Z")])

    def test_a_counter_that_cannot_be_kept_logs_the_line(self):
        # The cap only withholds a line it has counted.
        with mock.patch.object(audit, "REFUSALS_PER_HOUR", 0):
            self.assertTrue(audit.take_refusal(str(self.tmp / "no" / "dir" / "x.refused")))
        # One that does not read: the cap logs the line; the budget, a gate,
        # refuses; qmcp check names it.
        p = self.counter()
        pathlib.Path(p).write_text("not json")
        with mock.patch.object(audit, "REFUSALS_PER_HOUR", 0):
            self.assertTrue(audit.take_refusal(p))
        self.assertIsNone(audit.budget_left(p))
        self.assertEqual(audit.unlogged_refusals(os.path.dirname(p))[0][:2], (HUB, None))

    def test_a_counter_the_services_cannot_keep_fails_check(self):
        # It refuses that principal's every change (the budget fails closed),
        # so the check fails on it, by its content. In qmcp-mgmt one user
        # writes and reads it, so its mode is no finding.
        p = pathlib.Path(self.counter())
        p.write_text("{")
        self.assertIsNone(audit.budget_left(str(p)))
        r = self.call("qmcp.SetPropertyAIManaged",
                      {"name": "ai-work", "property": "memory", "value": 777})
        self.assertEqual(r, {"ok": False, "error": services.NO_AUDIT_COUNTER})
        found = {f.check: f for f in fleet.check(self.app,
                                                 policy_run=policyview.offline)}
        self.assertEqual(found["audit counter"].status, "fail")
        self.assertIn("every change of that principal but a kill is refused",
                      found["audit counter"].detail)
        p.write_text("{}")
        found = {f.check: f for f in fleet.check(self.app,
                                                 policy_run=policyview.offline)}
        self.assertNotIn("audit counter", found)

    def test_a_caller_past_its_daily_budget_is_refused_and_the_others_go_on(self):
        # One principal spends only its own share: past it, a change is
        # refused before it acts and not logged; a kill goes on; another
        # caller is untouched; check names the caller.
        vm = self.app.domains["ai-work"]
        with mock.patch.object(audit, "AUDIT_LINES_PER_DAY", 2):
            for value in (500, 600):
                self.assertEqual(self.call("qmcp.SetPropertyAIManaged",
                                           {"name": "ai-work", "property": "memory", "value": value}),
                                 {"ok": True})
            r = self.call("qmcp.SetPropertyAIManaged",
                          {"name": "ai-work", "property": "memory", "value": 700})
            self.assertEqual(r, {"ok": False, "error": services.NO_AUDIT_BUDGET})
            self.assertEqual(vm.memory, 600)
            self.assertEqual(len(self.logged()), 2)
            self.assertEqual(self.capped(), [(HUB, "day")])
            self.call("qmcp.SetPropertyAIManaged",
                      {"name": "ai-work", "property": "memory", "value": 800})
            self.assertEqual(self.capped(), [(HUB, "day")])            # once a day
            # Past the budget a kill still acts, its line under the hourly cap.
            with mock.patch.object(audit, "REFUSALS_PER_HOUR", 1):
                for n in range(3):
                    vm.start()
                    self.assertEqual(self.call("qmcp.LifecycleAIManaged",
                                               {"name": "ai-work", "action": "kill"}), {"ok": True})
                    self.assertEqual(vm.get_power_state(), "Halted")
            self.assertEqual(len(self.logged()), 3)            # one kill logged, two counted
            found = {f.check: f for f in fleet.check(self.app,
                                                     policy_run=policyview.offline)}
            self.assertEqual(found["audit budget spent"].status, "warn")
            self.assertIn(f"{HUB}: 2 line(s) today", found["audit budget spent"].detail)
            self.assertIn(f"{HUB}: 2 call(s) past {audit.REFUSALS_PER_HOUR} in an hour", found["calls not logged"].detail)
            self.assertIn("2 change(s) refused", found["audit budget spent"].detail)
            # The cap's lines do not spend the budget, and another caller has its own.
            other = self.counter("ai-osint-lead")
            self.assertTrue(audit.budget_left(other))

    def test_lines_of_calls_that_changed_nothing_do_not_spend_the_budget(self):
        with mock.patch.object(audit, "AUDIT_LINES_PER_DAY", 1):
            for _ in range(3):
                self.assertFalse(self.call("qmcp.SetPropertyAIManaged",
                                           {"name": "ai-work", "property": "no-such", "value": 1})["ok"])
            self.assertEqual(self.call("qmcp.SetPropertyAIManaged",
                                       {"name": "ai-work", "property": "memory", "value": 555}),
                             {"ok": True})
        self.assertEqual(len(self.audit_lines()), 4)

    def test_check_reads_a_counter_under_its_lock(self):
        # A writer truncates before it writes: an unlocked read could catch the
        # gap and report a counter that does not read.
        import threading
        p = self.counter()
        audit.spend(p)
        stop, torn = threading.Event(), []

        def writer():
            while not stop.is_set():
                audit.spend(p)
        t = threading.Thread(target=writer)
        t.start()
        try:
            for _ in range(2000):
                rec = dict(audit.counters(os.path.dirname(p))).get(HUB)
                if not rec or "lines" not in rec:       # unreadable, or caught empty
                    torn.append(rec)
        finally:
            stop.set()
            t.join()
        self.assertEqual(torn, [])

    def test_the_budget_is_per_utc_day(self):
        p = self.counter()
        with mock.patch.object(audit, "AUDIT_LINES_PER_DAY", 1):
            audit.spend(p, "2026-10-16T23:59:00Z")
            self.assertFalse(audit.budget_left(p, "2026-10-16T23:59:30Z"))
            self.assertTrue(audit.budget_left(p, "2026-10-17T00:00:01Z"))

    def test_a_refusal_before_the_principal_check_is_not_audited(self):
        r = self.call("qmcp.SetPropertyAIManaged",
                      {"name": "ai-work", "property": "memory", "value": 500}, caller="personal")
        self.assertEqual(r, core.NOT_AUTHORIZED)
        self.assertEqual(self.audit_lines(), [])
        self.assertIsNone(audit.dropped())

    def test_internal_error_is_opaque(self):
        self.app.fail.add("property_list")
        r = self.call("qmcp.GetPropertyAIManaged", {"name": "ai-work", "property": "memory"})
        self.assertEqual(r, {"ok": False, "error": "read failed"})


# ======================================================================= reads

class Reads(Base):
    def test_list_is_ai_space_only(self):
        r = self.call("qmcp.ListAIManagedQubes")
        names = {q["name"]: q for q in r["qubes"]}
        self.assertEqual(set(names), {"ai-debian-13", "ai-tpl-g", "ai-net-router", "ai-gw-unbadged",
                                      "ai-work", "ai-work2", "ai-on-operator-tpl", "ai-dvm", "ai-dvm-g"})
        self.assertFalse(names["ai-work"]["guarded"])
        self.assertFalse(names["ai-debian-13"]["guarded"])    # a managed template
        self.assertTrue(names["ai-tpl-g"]["guarded"])
        self.assertTrue(names["ai-gw-unbadged"]["guarded"])   # a gateway is guarded, badge or not
        self.assertEqual(names["ai-work"]["template"], "ai-debian-13")
        self.assertEqual(names["ai-on-operator-tpl"]["template"], "<out-of-scope>")
        self.assertNotIn("debian-13", json.dumps(r).replace("ai-debian-13", ""))

    def test_get_property_scope(self):
        self.assertEqual(self.call("qmcp.GetPropertyAIManaged", {"name": "personal", "property": "memory"}),
                         core.NOT_FOUND)
        self.assertEqual(self.call("qmcp.GetPropertyAIManaged", {"name": "no-such", "property": "memory"}),
                         core.NOT_FOUND)
        r = self.call("qmcp.GetPropertyAIManaged", {"name": "ai-tpl-g", "property": "memory"})
        self.assertTrue(r["ok"])                              # guarded qubes are readable
        r = self.call("qmcp.GetPropertyAIManaged", {"name": "ai-net-router", "property": "netvm"})
        self.assertEqual(r["value"], "<out-of-scope>")
        r = self.call("qmcp.GetPropertyAIManaged", {"name": "ai-work", "property": "default_dispvm"})
        self.assertEqual(r["value"], "<out-of-scope>")
        # every VM-valued property takes the same path, the gui and audio qubes too.
        work = self.app.domains["ai-work"]
        for prop in ("guivm", "audiovm", "management_dispvm"):
            work._props[prop] = self.app.domains["personal"]
            r = self.call("qmcp.GetPropertyAIManaged", {"name": "ai-work", "property": prop})
            self.assertEqual(r["value"], "<out-of-scope>", prop)

    def test_tags_read_shows_only_badges(self):
        r = self.call("qmcp.GetPropertyAIManaged", {"name": "ai-work", "property": "tags"})
        self.assertEqual(r["value"], ["ai-managed"])
        r = self.call("qmcp.GetPropertyAIManaged", {"name": "ai-tpl-g", "property": "tags"})
        self.assertEqual(r["value"], sorted(["ai-managed", "qmcp-guarded"]))

    def test_only_qubesd_properties_are_read(self):
        for prop in ("app", "qubesd_call", "__class__", "_props", "tags_x", "Memory"):
            r = self.call("qmcp.GetPropertyAIManaged", {"name": "ai-work", "property": prop})
            self.assertFalse(r["ok"], prop)
            self.assertIn("does not exist", r["error"])

    def test_power_state(self):
        r = self.call("qmcp.GetPropertyAIManaged", {"name": "ai-work", "property": "power_state"})
        self.assertEqual(r["value"], "Running")

    def test_pool_stats(self):
        r = self.call("qmcp.GetPoolStats")
        self.assertTrue(r["ok"])
        used = r["ai_managed_bytes_used"]
        # privates of every AI-space qube + roots of the two AI templates
        self.assertEqual(used, 9 * 2 * GiB + 2 * 10 * GiB)
        self.assertEqual(r["ai_managed_bytes_headroom"], 1000 * GiB - used)
        (self.tmp / "pool-cap").unlink()
        self.assertEqual(self.call("qmcp.GetPoolStats")["error"], budget.ERR_CAP_MISSING)


# ======================================================================= writes

class Writes(Base):
    def setp(self, name, prop, value):
        return self.call("qmcp.SetPropertyAIManaged", {"name": name, "property": prop, "value": value})

    def test_operator_only_properties(self):
        # default_dispvm is no longer settable; nor are template/name/provides_network.
        for prop in ("template", "name", "default_dispvm", "provides_network", "autostart",
                     "kernel", "template_for_dispvms", "guivm"):
            self.assertEqual(self.setp("ai-work", prop, "ai-work2")["error"], "property not settable", prop)

    def test_netvm_only_to_null(self):
        self.assertIn("operator-only", self.setp("ai-work", "netvm", "ai-net-router")["error"])
        self.assertEqual(self.setp("ai-work", "netvm", None), {"ok": True})
        self.assertIsNone(self.app.domains["ai-work"].netvm)

    def test_int_means_int(self):
        for bad in (True, 1.5, "512", -1, 0):
            self.assertIn("positive integer", self.setp("ai-work", "memory", bad)["error"], bad)
        self.assertEqual(self.setp("ai-work", "memory", 512), {"ok": True})
        self.assertEqual(self.app.domains["ai-work"].memory, 512)

    def test_label(self):
        self.assertIn("label must be", self.setp("ai-work", "label", "pink")["error"])
        self.assertEqual(self.setp("ai-work", "label", "red"), {"ok": True})

    def test_guarded_and_out_of_scope(self):
        self.assertEqual(self.setp("ai-tpl-g", "memory", 512), core.GUARDED_REFUSAL)
        self.assertEqual(self.setp("ai-gw-unbadged", "memory", 512), core.GUARDED_REFUSAL)
        self.assertEqual(self.setp("personal", "memory", 512), core.NOT_FOUND)
        self.assertEqual(self.setp("no-such-qube", "memory", 512), core.NOT_FOUND)
        # The hub operates the templates it manages.
        self.assertEqual(self.setp("ai-debian-13", "memory", 512), {"ok": True})

    def test_caller_is_never_its_own_object(self):
        # Only on a misconfigured fleet (the hub tagged into AI space).
        self.app.domains["mcp-control"].tags.add("ai-managed")
        self.assertEqual(self.setp("mcp-control", "memory", 512), core.NOT_FOUND)

    def feat(self, key, value="1", name="ai-work"):
        return self.call("qmcp.SetFeatureAIManaged", {"name": name, "feature": key, "value": value})

    def test_feature_allowlist(self):
        # preload-dispvm-max is the case that motivated the allowlist.
        for key in ("preload-dispvm-max", "internal", "guivm", "audiovm", "gui-allow-fullscreen",
                    "qrexec", "service.", "vm-config.", "service.a b", "qmcp-anything",
                    "a-key-qubes-adds-next-year"):
            self.assertEqual(self.feat(key)["error"], "feature not settable", key)
        self.assertEqual(self.feat("service.cups", True), {"ok": True, "feature": "service.cups", "value": "1"})
        self.assertEqual(self.feat("service.cups", False)["value"], "")
        self.assertEqual(self.feat("vm-config.x", 5)["value"], "5")
        self.assertTrue(self.feat("menu-items", "firefox.desktop")["ok"])
        self.assertIn("removal is operator-only", self.feat("service.cups", None)["error"])
        self.assertIn("removal is operator-only", self.feat("service.cups", "x" * 5000)["error"])
        self.assertEqual(self.feat("service.cups", True, name="ai-tpl-g"), core.GUARDED_REFUSAL)

    def life(self, name, action):
        return self.call("qmcp.LifecycleAIManaged", {"name": name, "action": action})

    def test_lifecycle(self):
        self.assertIn("action must be", self.life("ai-work", "destroy")["error"])
        self.assertEqual(self.life("ai-work2", "start"), {"ok": True})
        self.assertEqual(self.life("ai-work2", "pause"), {"ok": True})
        self.assertEqual(self.life("ai-work2", "unpause"), {"ok": True})
        self.assertEqual(self.life("ai-work2", "kill"), {"ok": True})
        self.assertEqual(self.life("ai-tpl-g", "start"), core.GUARDED_REFUSAL)
        self.assertEqual(self.life("personal", "kill"), core.NOT_FOUND)

    def test_remove_is_a_real_remove(self):
        self.assertEqual(self.life("ai-work", "remove")["error"], "action failed")   # running
        self.assertEqual(self.life("ai-work2", "remove"), {"ok": True})
        self.assertNotIn("ai-work2", self.app.domains)

    def qube_lock_files(self, name):
        path = core.qube_lock_path(name)
        return [p for p in (path, core.queue_path(path)) if os.path.exists(p)]

    def seed_qube_locks(self, name):
        os.close(core.acquire_qube_lock(name, 1))
        self.assertEqual(len(self.qube_lock_files(name)), 2)

    def test_the_gates_pass_sweeps_the_lock_files_of_names_that_are_gone(self):
        """A disposable that qubesd removes itself after a kill never passes
        through qmcp's own remove: the gate's pass sweeps its files, leaves a
        file a call holds, and never touches a qube's that exists."""
        import fcntl
        from qmcp import cli
        d = pathlib.Path(core.RUN_DIR) / core.QUBE_LOCK_SUBDIR
        for f in ("disp9.lock", "disp9.queue", "ai-work.lock", "ai-work.queue",
                  "disp10.lock", "disp11.queue", "not a name.lock"):
            (d / f).touch()
        held = os.open(d / "disp10.lock", os.O_RDWR)
        self.addCleanup(os.close, held)
        fcntl.flock(held, fcntl.LOCK_EX)
        self.assertEqual(core.sweep_qube_locks(self.app), 2)       # disp9, disp11
        self.assertEqual(sorted(os.listdir(d)),
                         sorted(["ai-work.lock", "ai-work.queue", "disp10.lock", "not a name.lock"]))
        fcntl.flock(held, fcntl.LOCK_UN)
        self.assertEqual(core.sweep_qube_locks(self.app), 1)       # disp10, now free
        self.assertNotIn("disp10.lock", os.listdir(d))
        # A list that cannot be read sweeps nothing.
        (d / "disp12.lock").touch()
        self.app.fail_reads("admin.vm.List", "fail")
        self.assertEqual(core.sweep_qube_locks(self.app), 0)
        self.assertIn("disp12.lock", os.listdir(d))
        # The restore check's timer runs `qmcp gate`, which sweeps first.
        self.assertIn("core.sweep_qube_locks(_app())", pathlib.Path(cli.__file__).read_text())
        self.assertIn("ExecStart=/usr/bin/qmcp gate",
                      (pathlib.Path(__file__).parent.parent / "deploy" / "mgmt"
                       / "qmcp-pass.service").read_text())

    def test_a_call_slot_is_never_made_through_a_link(self):
        target = self.tmp / "elsewhere"
        target.write_text("")
        os.symlink(target, pathlib.Path(core.RUN_DIR) / "calls" / "ai-link-lead.0")
        with self.assertRaises(core.Refusal) as cm:
            core.acquire_call_slot("ai-link-lead", limit=1)
        self.assertEqual(cm.exception.payload["error"], "qmcp runtime directory unavailable")

    def test_the_sweep_takes_a_gone_callers_call_locks_and_never_a_counter(self):
        """A lead removed by hand, then its project deleted, left
        `calls/<lead>.0` until boot (the box, 2026-10-18). The pass removes a
        gone caller's call slots and acting lock with its turnstile; it never
        removes a counter (`.refused`, the caller's day of the audit budget), a
        live qube's file, the hub's, the leads' pool or a file a call holds,
        and nothing at all while the hub file or qubesd's list does not read."""
        import fcntl
        calls = pathlib.Path(core.RUN_DIR) / "calls"
        self.app.vm("ai-x.0", netvm=None, tags={"ai-managed"})
        counter = '{"day": "2026-10-18", "lines": 19999}\n'
        gone = ["ai-gone-lead.0", "ai-gone-lead.3", "ai-gone-lead.acting",
                "ai-gone-lead.acting.queue", "ai-x.0"]
        kept = ["ai-gone-lead.refused", "ai-work.0", "ai-work.refused", "ai-x.0.0",
                "@leads.0", "ai-held.0", "ai-gone-lead.99", "ghost-hub.0", "ghost-hub.acting"]
        for f in gone + kept:
            (calls / f).write_text(counter if f.endswith(".refused") else "")
        held = os.open(calls / "ai-held.0", os.O_RDWR)
        self.addCleanup(os.close, held)
        fcntl.flock(held, fcntl.LOCK_EX)
        # The hub, as /etc/qmcp/hub names it, even while qubesd does not list it
        # (the instance's hub is ghost-hub here, so the file is read as the hub).
        from qmcp import names
        patcher = mock.patch.object(names, "HUB", "ghost-hub")
        patcher.start()
        self.addCleanup(patcher.stop)
        pathlib.Path(core.HUB_PATH).write_text("ghost-hub\n")
        # Unreadable first: no hub file, then no list, then a list without dom0.
        os.unlink(core.HUB_PATH)
        self.assertEqual(core.sweep_qube_locks(self.app), 0)
        pathlib.Path(core.HUB_PATH).write_text("ghost-hub\n")
        self.app.fail_reads("admin.vm.List", "fail")
        self.assertEqual(core.sweep_qube_locks(self.app), 0)
        with mock.patch.object(self.app, "qubesd_call", return_value=b"ai-work class=AppVM"):
            self.assertEqual(core.sweep_qube_locks(self.app), 0)
        self.assertEqual(sorted(os.listdir(calls)), sorted(gone + kept))
        # Readable: ai-gone-lead and ai-x go (two callers), the rest stay.
        self.assertEqual(core.sweep_qube_locks(self.app), 2)
        self.assertEqual(sorted(os.listdir(calls)), sorted(kept))
        self.assertEqual((calls / "ai-gone-lead.refused").read_text(), counter)
        # The held slot goes once it is free; the counter still stays.
        fcntl.flock(held, fcntl.LOCK_UN)
        self.assertEqual(core.sweep_qube_locks(self.app), 1)
        self.assertNotIn("ai-held.0", os.listdir(calls))
        self.assertIn("ai-gone-lead.refused", os.listdir(calls))

    def test_the_sweep_leaves_an_acting_lock_held_shared_or_exclusive(self):
        """A call still holds its caller's acting lock shared, and a drain
        holds it exclusively: either way the pass leaves it, and removes it
        once it is let go."""
        acting = core.acting_lock_path("ai-gone-actor")
        for take in (lambda: core.hold_acting("ai-gone-actor", 1),
                     lambda: core.drain_caller("ai-gone-actor", 1)):
            fd = take()
            self.assertIsNotNone(fd)
            try:
                self.assertEqual(core.sweep_qube_locks(self.app), 0)
                self.assertTrue(os.path.exists(acting))
            finally:
                os.close(fd)
            self.assertEqual(core.sweep_qube_locks(self.app), 1)
            self.assertFalse(os.path.exists(acting))
            self.assertFalse(os.path.exists(core.queue_path(acting)))

    def test_a_removed_qubes_lock_files_go_with_it(self):
        # The lock itself goes under the one the call holds; another qube's stay.
        self.seed_qube_locks("ai-work2")
        self.seed_qube_locks("ai-work")
        self.assertEqual(self.life("ai-work2", "remove"), {"ok": True})
        self.assertEqual(self.qube_lock_files("ai-work2"), [])
        self.assertEqual(len(self.qube_lock_files("ai-work")), 2)

    def test_a_failed_remove_keeps_the_qubes_lock_files(self):
        self.seed_qube_locks("ai-work")
        self.assertEqual(self.life("ai-work", "remove")["error"], "action failed")   # running
        self.assertEqual(len(self.qube_lock_files("ai-work")), 2)

    def test_a_turnstile_in_use_is_left_and_the_remove_still_succeeds(self):
        self.seed_qube_locks("ai-work2")
        queue = core.queue_path(core.qube_lock_path("ai-work2"))
        fd = os.open(queue, os.O_RDWR)
        self.addCleanup(os.close, fd)
        r = {}
        # Held by "another process" only once the call is past it.
        real = core.retire_qube_locks

        def retire(name, held=()):
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            r["left"] = real(name, held)
            return r["left"]
        with mock.patch.object(core, "retire_qube_locks", retire):
            self.assertEqual(self.life("ai-work2", "remove"), {"ok": True})
        self.assertEqual(self.qube_lock_files("ai-work2"), [queue])
        self.assertEqual([p for p, _ in r["left"]], [queue])

    def test_a_rolled_back_create_and_a_disposable_remove_their_lock_files(self):
        for remove in (services._remove, services._dispose):
            with self.subTest(remove.__name__):
                self.app.vm("ai-hub-gone", template=self.app.domains["ai-debian-13"],
                            netvm=None, tags={"ai-managed"})
                self.seed_qube_locks("ai-hub-gone")
                self.assertTrue(remove(self.app, "ai-hub-gone"))
                self.assertEqual(self.qube_lock_files("ai-hub-gone"), [])


# ======================================================================= creates

class Creates(Base):
    def spawn(self, **req):
        req.setdefault("name", "ai-hub-new")
        req.setdefault("template", "ai-debian-13")
        return self.call("qmcp.SpawnAIManagedQube", req)

    def test_name_outside_namespace_is_refused_before_any_lookup(self):
        # No host lookup at all, so the refusal cannot depend on what exists.
        for svc, req in (("qmcp.SpawnAIManagedQube", {"name": "personal", "template": "ai-debian-13"}),
                         ("qmcp.CloneAIManagedQube", {"name": "vault", "source": "ai-work"})):
            self.app.domains.lookups = 0
            r = self.call(svc, req)
            self.assertIn("reserved for AI-created qubes", r["error"])
            self.assertEqual(self.app.domains.lookups, 0, svc)

    def test_spawn_birth(self):
        self.egress("ai-net-router")
        r = self.spawn()
        self.assertEqual(r, {"ok": True, "name": "ai-hub-new"})
        vm = self.app.domains["ai-hub-new"]
        # The hub's AppVMs join p00, its own slot.
        self.assertEqual(self.tags("ai-hub-new"), {"ai-managed", "mcp-ai", "qmcp-proj-p00"})
        self.assertEqual(vm.netvm.name, "ai-net-router")
        self.assertIsNone(vm.default_dispvm)     # the add_new_vm default was default-dvm
        # Pinned, not following a default: a qube left on the global default
        # would move when the operator changes it.
        self.assertFalse(vm.property_is_default("netvm"))
        self.assertFalse(vm.property_is_default("default_dispvm"))
        self.assertTrue(self.audit_lines()[-1]["ok"])

    def test_birth_egress_chain(self):
        # No birth egress set: refused, saying so, nothing created; the hub's
        # own network, enrolled or not, is never read.
        self.app.domains["mcp-control"]._props["netvm"] = self.app.domains["ai-net-router"]
        r = self.spawn()
        self.assertEqual(r["error"], services.NO_BIRTH_EGRESS)
        self.assertNotIn("ai-hub-new", self.app.domains)
        # The hub's overview says so: no birth egress, never the hub's own network.
        self.assertIsNone(self.call("qmcp.GetPoolStats")["birth_egress"])
        # Set to a gateway that is not enrolled: refused, and not reported.
        self.egress("sys-firewall")
        self.assertEqual(self.spawn()["error"], "birth egress could not be resolved")
        self.assertIsNone(self.call("qmcp.GetPoolStats")["birth_egress"])
        # Set to an enrolled one: that is the answer, and the overview names it.
        self.egress("ai-net-router")
        self.assertEqual(self.call("qmcp.GetPoolStats")["birth_egress"], "ai-net-router")
        self.assertTrue(self.spawn()["ok"])
        self.assertEqual(self.app.domains["ai-hub-new"].netvm.name, "ai-net-router")

    def test_explicit_netvm(self):
        self.egress("ai-net-router")
        self.assertEqual(self.spawn(name="ai-hub-n1", netvm=None)["ok"], True)
        self.assertIsNone(self.app.domains["ai-hub-n1"].netvm)
        self.assertTrue(self.spawn(name="ai-hub-n8", netvm="ai-net-router")["ok"])
        # A gateway that is not enrolled is refused, inside AI space or not,
        # judged from the registry alone, before any lookup.
        lookups = self.app.domains.lookups
        self.assertEqual(self.spawn(name="ai-hub-n3", netvm="ai-gw-unbadged")["error"],
                         "netvm must be an enrolled gateway")
        r = self.spawn(name="ai-hub-n4", netvm="sys-firewall")
        self.assertEqual(r["error"], "netvm must be an enrolled gateway")
        # Enrolled but no longer qualifying (in AI space unguarded): refused as
        # one that is not enrolled.
        self.enroll("ai-gw-unbadged")
        self.assertEqual(self.spawn(name="ai-hub-n5", netvm="ai-gw-unbadged")["error"],
                         "netvm must be an enrolled gateway")
        # An enrolled one that qualifies must still be the answer the birth
        # chain gives (here the configured birth egress).
        self.app.domains["ai-gw-unbadged"].tags.add(core.GUARDED)
        self.app.domains["ai-gw-unbadged"].features["qubes-firewall"] = "1"
        self.assertEqual(self.spawn(name="ai-hub-n5", netvm="ai-gw-unbadged")["error"],
                         "netvm must match the inherited birth egress")
        self.assertNotIn("ai-hub-n3", self.app.domains)
        # The hub's own network, enrolled, is still no answer: birth egress is.
        self.enroll("sys-firewall")
        self.app.domains["sys-firewall"].features["qubes-firewall"] = "1"
        self.assertEqual(self.spawn(name="ai-hub-n6", netvm="sys-firewall")["error"],
                         "netvm must match the inherited birth egress")
        self.assertTrue(self.spawn(name="ai-hub-n7", netvm="ai-net-router")["ok"])
        self.assertGreater(self.app.domains.lookups, lookups)    # the spawns themselves look up

    def test_template_references(self):
        self.egress("ai-net-router")
        r = self.spawn(template="debian-13")
        self.assertEqual(r["error"], "template must reference an ai-managed qube")
        self.assertTrue(self.spawn(name="ai-hub-from-guarded", template="ai-tpl-g")["ok"])
        self.assertNotIn("qmcp-guarded", self.tags("ai-hub-from-guarded"))
        self.assertIn("must be a TemplateVM", self.spawn(name="ai-hub-x", template="ai-work")["error"])

    def test_dispvm_template_and_dispvm(self):
        self.egress("ai-net-router")
        r = self.spawn(name="ai-hub-mydvm", klass="DispVMTemplate")
        self.assertTrue(r["ok"], r)
        vm = self.app.domains["ai-hub-mydvm"]
        self.assertEqual((vm.klass, vm.template_for_dispvms), ("AppVM", True))
        self.assertEqual(self.tags("ai-hub-mydvm"), {"ai-managed", "mcp-ai"})
        # No named disposable: klass DispVM is refused before anything is read.
        self.assertIn("klass must be one of", self.spawn(name="ai-hub-d1", klass="DispVM",
                                                         template="ai-dvm-g")["error"])
        self.assertNotIn("ai-hub-d1", self.app.domains)

    def test_restrictions_are_inherited(self):
        # Whonix's marker is carried to a child; v0.9.16's egress lock is no
        # longer read by anything (no network moves), so a create strips it.
        self.egress("ai-net-router")
        tpl = self.app.domains["ai-debian-13"]
        tpl.tags.add("anon-vm")
        tpl.tags.add("qmcp-egress-locked_ai-net-router")
        self.assertTrue(self.spawn()["ok"])
        self.assertEqual(self.tags("ai-hub-new"), {"ai-managed", "mcp-ai", "anon-vm",
                                                   "qmcp-proj-p00"})

    def test_a_restriction_added_while_the_call_waits_reaches_the_child(self):
        # The template's tags are read under the create lock, right before
        # the create: an `anon-vm` put on while the call waited is carried.
        self.egress("ai-net-router")
        tpl = self.app.domains["ai-debian-13"]
        real = budget.acquire_create_lock

        def slow_lock(*a, **kw):
            tpl.tags.add("anon-vm")
            return real(*a, **kw)
        with mock.patch.object(budget, "acquire_create_lock", slow_lock):
            self.assertTrue(self.spawn()["ok"])
        self.assertIn("anon-vm", self.tags("ai-hub-new"))

    def test_private_size(self):
        self.egress("ai-net-router")
        for bad in (True, 1.5, "1", 0, -5):
            self.assertIn("private_size", self.spawn(private_size=bad)["error"], bad)
        self.assertEqual(self.spawn(private_size=21 * GiB)["error"], budget.ERR_PRIVATE_TOO_LARGE)
        self.assertTrue(self.spawn(private_size=8 * GiB)["ok"])
        self.assertEqual(self.app.domains["ai-hub-new"].volumes["private"].size, 8 * GiB)
        self.app.fail.add("resize")
        r = self.spawn(name="ai-hub-big", private_size=8 * GiB)
        self.assertEqual(r, {"ok": True, "name": "ai-hub-big", "warning": "private_resize_failed"})

    def test_pool_cap(self):
        self.egress("ai-net-router")
        (self.tmp / "pool-cap").write_text(str(10 * GiB))
        self.assertEqual(self.spawn()["error"], budget.ERR_CAP_EXCEEDED)
        self.assertNotIn("ai-hub-new", self.app.domains)

    def test_collision_inside_namespace(self):
        self.egress("ai-net-router")
        self.app.vm("ai-hub-taken", tags={"ai-managed"})
        self.assertEqual(self.spawn(name="ai-hub-taken")["error"], "qube 'ai-hub-taken' already exists")

    def test_the_hub_names_only_inside_its_own_space(self):
        # A name says who owns a qube: the hub's are ai-hub-..., judged on
        # the name alone, before anything is looked up.
        self.egress("ai-net-router")
        lookups = self.app.domains.lookups
        for name in ("ai-work", "ai-new", "ai-hubx-new", "ai-hub-"):
            r = self.spawn(name=name)
            self.assertFalse(r["ok"], name)
            self.assertIn("ai-hub-", r["error"], name)
        self.assertEqual(self.app.domains.lookups, lookups)

    def test_a_failed_create_that_made_a_qube_is_logged_past_the_cap(self):
        # It made something in dom0, rolled back or not: never withheld.
        self.egress("ai-net-router")
        with mock.patch.object(audit, "REFUSALS_PER_HOUR", 0):
            self.app.fail.add("tag.add")
            self.assertEqual(self.spawn()["error"], "birth stamp failed (rolled back)")
            self.app.fail.add("remove")
            self.assertIn("rollback failed", self.spawn(name="ai-hub-stuck")["error"])
            self.app.fail.clear()
            # A disposable's stamp goes through qubesd directly.
            self.app.fail.add("admin.vm.tag.Set")
            r = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm"})
            self.assertEqual(r["error"], "birth stamp failed (rolled back)")
        lines = self.audit_lines()
        self.assertEqual([(l["service"], l["ok"]) for l in lines],
                         [("qmcp.SpawnAIManagedQube", False)] * 2
                         + [("qmcp.SpawnDisposableAIManaged", False)])

    def test_rollback_is_reported_truthfully(self):
        # "rolled back" only when the qube is really gone.
        self.egress("ai-net-router")
        self.app.fail.add("tag.add")
        r = self.spawn()
        self.assertEqual(r["error"], "birth stamp failed (rolled back)")
        self.assertNotIn("ai-hub-new", self.app.domains)
        self.app.fail.add("remove")
        r = self.spawn(name="ai-hub-stuck")
        self.assertEqual(r["error"], "birth stamp failed and rollback failed: "
                                     "qube 'ai-hub-stuck' needs manual cleanup in dom0")
        self.assertIn("ai-hub-stuck", self.app.domains)
        self.app.fail.clear()
        self.app.fail.add("set.netvm")
        self.assertEqual(self.spawn(name="ai-hub-n")["error"], "netvm assignment failed (rolled back)")

    def test_a_failed_disposable_template_flag_rolls_back(self):
        # the flag comes after the stamp; its failure removes the qube.
        self.egress("ai-net-router")
        self.app.fail.add("set.template_for_dispvms")
        r = self.spawn(name="ai-hub-d", klass="DispVMTemplate")
        self.assertFalse(r["ok"])
        self.assertTrue(r["error"].startswith("disposable template") and
                        r["error"].endswith("failed (rolled back)"), r["error"])
        self.assertNotIn("ai-hub-d", self.app.domains)

    def test_no_exception_text_reaches_the_caller(self):
        # Inject a failure carrying SECRET into every step there is.
        self.egress("ai-net-router")
        steps = ["add_new_vm", "clone_vm", "tag.add", "set.netvm", "set.default_dispvm",
                 "set.template_for_dispvms", "resize", "remove", "feature.set", "set.memory",
                 "start", "kill", "admin.vm.CreateDisposable", "admin.vm.tag.Set",
                 "admin.vm.property.Set", "property_list"]
        replies = []
        for step in steps:
            self.app.fail = {step}
            replies += [
                self.spawn(name="ai-hub-s1", private_size=4 * GiB, klass="DispVMTemplate"),
                self.call("qmcp.CloneAIManagedQube", {"source": "ai-work2", "name": "ai-hub-c1"}),
                self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm"}),
                self.call("qmcp.SetFeatureAIManaged", {"name": "ai-work2", "feature": "service.x", "value": 1}),
                self.call("qmcp.SetPropertyAIManaged", {"name": "ai-work2", "property": "memory", "value": 9}),
                self.call("qmcp.LifecycleAIManaged", {"name": "ai-work2", "action": "start"}),
                self.call("qmcp.GetPropertyAIManaged", {"name": "ai-work2", "property": "memory"}),
            ]
            self.app = standard_fleet()
        self.assertTrue(replies)
        for r in replies:
            self.assertNotIn(SECRET, json.dumps(r))
            self.assertNotIn("Injected", json.dumps(r))

    # -------------------------------------------------------------- clone

    def test_fake_clone_copies_tags(self):
        # Teeth: the platform behaviour the strip exists for must be reproduced.
        src = self.app.domains["ai-work"]
        copy = self.app.clone_vm(src, "ai-raw")
        self.assertIn("operator-note", copy.tags)

    def clone(self, source="ai-work", name="ai-hub-clone"):
        return self.call("qmcp.CloneAIManagedQube", {"source": source, "name": name})

    def test_clone_strips_and_restamps(self):
        src = self.app.domains["ai-work"]
        for t in ("ai-full", "qmcp-guarded-not-really",
                  "qmcp-egress-locked_ai-net-router"):
            src.tags.add(t)
        r = self.clone()
        self.assertEqual(r, {"ok": True, "name": "ai-hub-clone",
                             "not_copied": ["the operator's tags"]})
        # ai-work is in no slot, so its clone joins none (a clone lands where
        # its source is); the operator's own tag is not copied, and the
        # reply says so without naming it.
        self.assertEqual(self.tags("ai-hub-clone"), {"ai-managed", "mcp-ai"})
        vm = self.app.domains["ai-hub-clone"]
        self.assertEqual(vm.netvm.name, "ai-net-router")   # the source answers for itself
        self.assertIsNone(vm.default_dispvm)

    def test_clone_needs_a_managed_source(self):
        self.assertEqual(self.clone(source="ai-tpl-g"), core.GUARDED_REFUSAL)
        self.assertEqual(self.clone(source="ai-dvm-g"), core.GUARDED_REFUSAL)
        self.assertEqual(self.clone(source="personal"), core.NOT_FOUND)
        self.assertEqual(self.clone(source="ai-gw-unbadged"), core.GUARDED_REFUSAL)

    def test_clone_a_managed_template(self):
        # The hub builds templates; a cloned template stays off the network.
        r = self.clone(source="ai-debian-13", name="ai-hub-tpl-dev")
        self.assertTrue(r["ok"], r)
        vm = self.app.domains["ai-hub-tpl-dev"]
        self.assertEqual(vm.klass, "TemplateVM")
        self.assertIsNone(vm.netvm)
        self.assertEqual(state(vm), "managed")

    def test_clone_from_a_source_on_an_outside_network(self):
        self.app.domains["ai-work2"]._props["netvm"] = self.app.domains["sys-firewall"]
        self.assertEqual(self.clone(source="ai-work2")["error"], "birth egress could not be resolved")

    # -------------------------------------------------------------- disposables

    def test_fake_disposable_inherits_template_tags(self):
        name = self.app.qubesd_call("ai-dvm-g", "admin.vm.CreateDisposable").decode()
        self.assertIn("qmcp-guarded", self.app.domains._hidden[name].tags)

    def test_spawn_disposable(self):
        r = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm-g"})
        self.assertTrue(r["ok"], r)
        name = r["name"]
        self.assertEqual(self.tags(name), {"ai-managed", "mcp-ai"})
        vm = self.app.domains[name]
        self.assertIsNone(vm.netvm)
        self.assertIsNone(vm.default_dispvm)
        self.assertEqual(state(vm), "managed")
        r = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm"})
        self.app.domains.clear_cache()
        self.assertEqual(self.app.domains[r["name"]].netvm.name, "ai-net-router")

    def test_spawn_disposable_refusals(self):
        r = self.call("qmcp.SpawnDisposableAIManaged", {"template": "default-dvm"})
        self.assertEqual(r["error"], "template must reference an ai-managed qube")
        r = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-work"})
        self.assertIn("must be a disposable template", r["error"])

    def test_disposable_rollback(self):
        self.app.fail.add("admin.vm.tag.Set")
        r = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm"})
        self.assertEqual(r["error"], "birth stamp failed (rolled back)")
        self.assertEqual(self.app.domains._hidden, {})
        self.app.fail.add("admin.vm.Remove")
        r = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm"})
        self.assertIn("rollback failed", r["error"])


class Standalones(Base):
    """A StandaloneVM made from a template (0.9.27), and every copy dom0 makes:
    built in its own order, so nothing of ours is on it before its stamp."""

    def setUp(self):
        super().setUp()
        self.egress("ai-net-router")
        tpl = self.app.domains["ai-tpl-g"]
        tpl.volumes["root"].size = 20 * GiB
        tpl.__dict__["_root"] = {"/usr/bin/tool": b"v1"}
        tpl.__dict__["_devices"] = ["pci:00_1f.3"]
        tpl._props["memory"] = 800
        for key, value in (("qrexec", "1"), ("preload-dispvm", "x")):
            dict.__setitem__(tpl.features, key, value)
        tpl.tags.add("updates-group")              # the operator's own tag on the template
        self.tpl = tpl

    def spawn(self, **req):
        req.setdefault("name", "ai-hub-sa")
        req.setdefault("template", "ai-tpl-g")
        req.setdefault("klass", "StandaloneVM")
        return self.call("qmcp.SpawnAIManagedQube", req)

    def test_the_hub_spawns_a_standalone(self):
        r = self.spawn(label="blue")
        self.assertEqual(r, {"ok": True, "name": "ai-hub-sa"})
        vm = self.app.domains["ai-hub-sa"]
        self.assertEqual(vm.klass, "StandaloneVM")
        # The hub's standalones join p00, as its AppVMs do; nothing of the
        # template's but what Qubes keeps itself: not guarded, and without the
        # operator's tag.
        self.assertEqual(self.tags("ai-hub-sa"), {"ai-managed", "mcp-ai",
                                                  "qmcp-proj-p00"})
        self.assertEqual(vm.label.name, "blue")
        self.assertEqual(vm.volumes["root"].size, 20 * GiB)
        self.assertEqual(vm.volumes["private"].size, 2 * GiB)
        self.assertEqual(vm.root_files(), {"/usr/bin/tool": b"v1"})
        self.assertEqual(vm.__dict__["_devices"], [])
        self.assertEqual(vm.memory, 800)            # what an AppVM follows from its template
        features = dict(dict.items(vm.features))
        self.assertEqual(features["qrexec"], "1")
        self.assertEqual(features["qmcp-id"], vm.uuid)
        self.assertNotIn("preload-dispvm", features)
        self.assertEqual(vm.netvm.name, "ai-net-router")
        self.assertIsNone(vm.default_dispvm)
        self.assertEqual(state(vm), "managed")

    def test_it_takes_only_what_an_appvm_follows_from_its_template(self):
        # memory is one an AppVM follows; autostart is the template's own.
        self.tpl._props["autostart"] = True
        self.assertTrue(self.spawn()["ok"])
        vm = self.app.domains["ai-hub-sa"]
        self.assertEqual(vm.memory, 800)
        self.assertFalse(vm.autostart)

    def test_the_platform_copies_the_template_s_tags_first(self):
        # Teeth: qubesadmin's own standalone (`qvm-create --standalone`) puts
        # the template's ai-managed and its guard on the new qube before anything
        # else, and the operator's tags with them (no tag-created-vm-with here,
        # which qubesd would put on first).
        self.app.created_with = ()
        self.app.clone_vm(self.tpl, "ai-raw", new_cls="StandaloneVM",
                          ignore_volumes=("private",))
        first = next(tags for name, tags in self.app.tag_log if name == "ai-raw")
        # qubesd lists tags sorted: the first of the two scope tags.
        self.assertEqual(first, {min("ai-managed", "qmcp-guarded")})
        self.assertIn("updates-group", self.app.domains["ai-raw"].tags)
        self.assertEqual(self.app.domains["ai-raw"].__dict__["_devices"], ["pci:00_1f.3"])

    def test_nothing_of_ours_is_on_it_before_its_stamp(self):
        # Every tag it ever wore is one it ends with, or the birth block (the
        # marker and the block, which only keep everything out and come off
        # last): the template's guard and the operator's tag never touch it.
        self.app.tag_log.clear()
        self.assertTrue(self.spawn(netvm=None)["ok"], self.app.tag_log)
        final = self.tags("ai-hub-sa")
        self.assertFalse(final & {core.HELD_MARKER, birth.BLOCKED})
        block = {core.HELD_MARKER, birth.BLOCKED, core.BIRTH_TAG}
        mine = [tags for name, tags in self.app.tag_log if name == "ai-hub-sa"]
        self.assertTrue(mine)
        self.assertTrue(all(t - block <= final for t in mine), mine)
        # The block is on before anything else of ours.
        first = next(t for t in mine if t - {core.BIRTH_TAG, "mcp-ai"})
        self.assertEqual(first - {core.BIRTH_TAG, "mcp-ai"}, {core.HELD_MARKER})

    def test_a_running_template_s_copy_gets_the_root_it_started_with(self):
        # Qubes commits a template's root when it stops: what it wrote since
        # its start is not in the copy.
        self.tpl.start()
        self.tpl.__dict__["_root"]["/usr/bin/tool"] = b"v2"
        self.assertTrue(self.spawn()["ok"])
        self.assertEqual(self.app.domains["ai-hub-sa"].root_files(), {"/usr/bin/tool": b"v1"})

    def test_the_root_counts_against_the_cap(self):
        used = budget.persistent_sum(self.app)
        pathlib.Path(budget.CAP_PATH).write_text(str(used + 21 * GiB) + "\n")
        self.assertEqual(self.spawn()["error"], "pool cap exceeded")
        self.assertNotIn("ai-hub-sa", self.app.domains)
        self.assertTrue(self.spawn(klass="AppVM", template="ai-tpl-g")["ok"])

    def test_a_standalone_comes_from_a_template_only(self):
        r = self.spawn(template="ai-dvm")
        self.assertEqual(r["error"], "template 'ai-dvm' must be a TemplateVM for klass=StandaloneVM")

    def test_a_failed_copy_is_rolled_back(self):
        for step, key in (("copy", "volume.clone"), ("copy", "feature.set"),
                          ("birth stamp", "tag.add")):
            self.app.fail = {key}
            r = self.spawn(name=f"ai-hub-{key.replace('.', '-')}")
            self.assertIn("(rolled back)", r["error"], key)
            self.assertNotIn(f"ai-hub-{key.replace('.', '-')}", self.app.domains, key)
            self.assertNotIn(SECRET, json.dumps(r))
            self.app.fail = set()
            self.app.fail_plan.clear()
            self.tpl.shutdown()

    def clone(self, source, name):
        return self.call("qmcp.CloneAIManagedQube", {"source": source, "name": name})

    def test_a_clone_of_a_standalone_copies_its_root_and_private(self):
        self.assertTrue(self.spawn()["ok"])
        sa = self.app.domains["ai-hub-sa"]
        sa.volumes["private"].size = 5 * GiB
        firewall.restore_rules(self.app, "ai-hub-sa", ["action=accept dsthost=example.org",
                                                       "action=drop"])
        r = self.clone("ai-hub-sa", "ai-hub-sa2")
        self.assertEqual(r, {"ok": True, "name": "ai-hub-sa2"})
        vm = self.app.domains["ai-hub-sa2"]
        self.assertEqual(vm.klass, "StandaloneVM")
        self.assertEqual(vm.volumes["root"].size, 20 * GiB)
        self.assertEqual(vm.volumes["private"].size, 5 * GiB)
        self.assertEqual(vm.root_files(), {"/usr/bin/tool": b"v1"})
        self.assertEqual(firewall.read_rules(self.app, "ai-hub-sa2"),
                         firewall.read_rules(self.app, "ai-hub-sa"))
        self.assertEqual(dict.__getitem__(vm.features, "qmcp-id"), vm.uuid)
        self.assertEqual(self.tags("ai-hub-sa2"), self.tags("ai-hub-sa"))    # p00, as its source

    def test_a_copy_keeps_its_source_s_pools_notes_and_not_its_virt_mode(self):
        self.tpl.volumes["root"].pool = "big-pool"
        self.tpl._props["virt_mode"] = "hvm"
        self.tpl.__dict__["_defaults"].discard("virt_mode")
        r = self.spawn()
        self.assertEqual(r.get("not_copied"), ["virt_mode"], r)        # 2.0: said, not copied
        sa = self.app.domains["ai-hub-sa"]
        self.assertEqual(sa.volumes["root"].pool, "big-pool")
        self.assertEqual(sa.volumes["private"].pool, "vm-pool")        # new, the default
        self.assertEqual(sa.virt_mode, "pvh")
        work = self.app.domains["ai-work"]
        work.volumes["private"].pool = "big-pool"
        work.set_notes("the operator's note")
        self.assertTrue(self.clone("ai-work", "ai-hub-w")["ok"])
        w = self.app.domains["ai-hub-w"]
        self.assertEqual((w.volumes["private"].pool, w.get_notes()),
                         ("big-pool", "the operator's note"))

    def test_a_disposable_s_clone_copies_no_volume(self):
        # A disposable keeps nothing across a restart, so its clone takes no
        # volume, as qubesadmin's clone_vm did.
        name = self.app.qubesd_call("ai-dvm", "admin.vm.CreateDisposable").decode()
        self.app.domains.clear_cache()
        self.assertEqual(birth.copied_volumes(self.app.domains[name], False), ())
        self.assertEqual(birth.copied_volumes(self.app.domains["ai-work"], False), ("private",))
        self.assertEqual(birth.copied_volumes(self.tpl, False), ("root", "private"))

    def test_a_clone_takes_no_device(self):
        self.app.domains["ai-work"].__dict__["_devices"] = ["usb:2-1"]
        self.assertTrue(self.clone("ai-work", "ai-hub-w")["ok"])
        self.assertEqual(self.app.domains["ai-hub-w"].__dict__["_devices"], [])


# ======================================================================= fleet

class Fleet(Base):
    def test_check_reports_a_fresh_v0916_fleet(self):
        self.app.domains["ai-work"].tags.add("ai-full")
        self.app.domains["ai-sink"].tags.add("ai-managed")
        findings = {f.check: f for f in fleet.check(self.app, lib_dir=str(self.tmp / "lib"),
                                                    rpc_dir=str(self.tmp / "rpc"),
                                                    policy_run=policyview.offline)}
        self.assertEqual(findings["hub"].status, "pass")
        self.assertEqual(findings["gateways guarded"].status, "fail")
        self.assertIn("ai-gw-unbadged", findings["gateways guarded"].detail)
        self.assertEqual(findings["drop boxes"].status, "fail")
        self.assertEqual(findings["default_dispvm"].status, "warn")
        self.assertEqual(findings["services"].status, "fail")
        self.assertEqual(fleet.overall(list(findings.values())), "FAILED")

    def test_the_check_has_no_name_items(self):
        # qmcp-mgmt cannot see a qube outside its scope, so a name item would
        # judge only what it sees; a collision in a caller's space is accepted.
        self.app.vm("ai-hub-x", netvm=self.app.domains["sys-firewall"])     # no tag of ours
        checks = {x.check for x in fleet.check(self.app, policy_run=policyview.offline)}
        self.assertFalse({"name namespace", "project name spaces"} & checks, checks)

    def test_overall_has_three_answers(self):
        F = fleet.Finding
        self.assertEqual(fleet.overall([]), "INCOMPLETE")
        self.assertEqual(fleet.overall([F("pass", "a"), F("warn", "b")]), "GREEN")
        self.assertEqual(fleet.overall([F("pass", "a"), F("error", "b")]), "INCOMPLETE")
        self.assertEqual(fleet.overall([F("fail", "a"), F("error", "b")]), "FAILED")

    def test_hub_in_ai_space_fails_the_check(self):
        self.app.domains["mcp-control"].tags.add("ai-managed")
        f = {x.check: x for x in fleet.check(self.app, policy_run=policyview.offline)}
        self.assertEqual(f["hub"].status, "fail")

    def test_role_actions(self):
        with self.assertRaises(fleet.RoleError):
            fleet.manage(self.app, "ai-net-router")      # gateways are always guarded
        with self.assertRaises(fleet.RoleError):
            fleet.manage(self.app, "mcp-control")        # the hub is never in AI space
        with self.assertRaises(fleet.RoleError):
            fleet.guard(self.app, "ai-sink")             # a drop box is never in AI space
        self.app.domains["personal"].netvm = self.app.domains["ai-net-router"]   # enrolled
        fleet.guard(self.app, "personal")
        self.assertEqual(state(self.app.domains["personal"]), "guarded")
        fleet.manage(self.app, "personal")
        self.assertEqual(state(self.app.domains["personal"]), "managed")
        self.assertIsNone(self.app.domains["personal"].default_dispvm)
        msg = fleet.revoke(self.app, "ai-work")
        vm = self.app.domains["ai-work"]
        # qmcp-guarded stays: it only keeps AI space out (2.0's revoke order).
        self.assertEqual(core.tags_of(vm), {"operator-note", core.GUARDED})
        self.assertIsNone(vm.default_dispvm)
        self.assertEqual(vm.get_power_state(), "Halted")
        self.assertIn("killed", msg)


# ======================================================================= audit findings

class AuditFindings(Base):
    """Regression tests from the pre-release review of M1 (2026-10-01). Each would fail on the
    code as it stood before the fix."""

    def spawn(self, **req):
        req.setdefault("name", "ai-hub-new")
        req.setdefault("template", "ai-debian-13")
        return self.call("qmcp.SpawnAIManagedQube", req)

    def trace(self, service, req):
        self.app.calls.clear()
        self.app.domains.lookups = 0
        r = self.call(service, req)
        return r, [c[1] for c in self.app.calls], self.app.domains.lookups

    def test_missing_and_outside_names_cost_the_same(self):
        # one qubesd call either way, and no domain-list shortcut.
        cases = [
            ("qmcp.GetPropertyAIManaged", lambda n: {"name": n, "property": "memory"}),
            ("qmcp.SetPropertyAIManaged", lambda n: {"name": n, "property": "memory", "value": 5}),
            ("qmcp.SetFeatureAIManaged", lambda n: {"name": n, "feature": "service.x", "value": 1}),
            ("qmcp.LifecycleAIManaged", lambda n: {"name": n, "action": "start"}),
            ("qmcp.CloneAIManagedQube", lambda n: {"source": n, "name": "ai-hub-oracle"}),
            ("qmcp.SpawnDisposableAIManaged", lambda n: {"template": n}),
            ("qmcp.SpawnAIManagedQube", lambda n: {"name": "ai-hub-oracle", "template": n}),
        ]
        for svc, make in cases:
            missing = self.trace(svc, make("no-such-qube"))
            outside = self.trace(svc, make("personal"))
            self.assertEqual(missing, outside, svc)
            # The hub is known by its name alone, with no read (a blocked or
            # held hub is the rulebook's to refuse). Then the name is looked
            # up, one call (`core.tag_read_by_name`). All the same for every
            # name, as asserted above.
            reads = missing[1]
            self.assertLessEqual(set(reads), {"admin.vm.tag.List", "admin.vm.tag.Get"}, svc)
            self.assertEqual(len(reads), 1, svc)
            self.assertEqual(missing[2], 0, svc)

    def test_a_read_by_name_is_one_call(self):
        """Under 2.0 a name outside scope and a missing name are both refused
        by the policy before qubesd runs, so no read is balanced by a second."""
        self.app.calls.clear()
        out = core.tag_read_by_name(self.app, "ai-work", "admin.vm.tag.Get", "ai-managed")
        self.assertEqual(out, b"1")
        self.assertEqual(self.app.calls, [("ai-work", "admin.vm.tag.Get", "ai-managed")])
        self.app.calls.clear()
        with self.assertRaises(KeyError):
            core.tag_read_by_name(self.app, "no-such-qube", "admin.vm.tag.List")
        self.assertEqual([c[0] for c in self.app.calls], ["no-such-qube"])

    def test_the_hub_is_known_by_name_with_no_read(self):
        # qmcp-mgmt may not read the hub, which is outside its scope: the
        # rulebook refuses a stopped or held hub before any service runs.
        self.app.calls.clear()
        self.assertTrue(core.principal(self.app, HUB, HUB).is_hub())
        self.assertEqual(self.app.calls, [])

    def test_explicit_netvm_is_checked_by_name(self):
        self.egress("ai-net-router")
        a = self.trace("qmcp.SpawnAIManagedQube", {"name": "ai-hub-x1", "template": "ai-debian-13",
                                                   "netvm": "no-such-qube"})
        b = self.trace("qmcp.SpawnAIManagedQube", {"name": "ai-hub-x1", "template": "ai-debian-13",
                                                   "netvm": "sys-firewall"})
        self.assertEqual(a[0], b[0])
        self.assertEqual(a[1].count("admin.vm.tag.Get"), b[1].count("admin.vm.tag.Get"))

    def test_a_name_taken_during_the_lock_wait_is_refused(self):
        # the name is re-checked under the create lock. A qube the hub cannot
        # see answers what qubesd's refusal of a taken name gives; one it can
        # see, "already exists".
        self.egress("ai-net-router")
        real = budget.acquire_create_lock
        for name, tags, error in (
                ("ai-hub-new", {"operator-made"}, "create failed"),
                ("ai-hub-new2", {"operator-made", "ai-managed"}, "qube 'ai-hub-new2' already exists")):
            def slow_lock(*a, name=name, tags=tags, **kw):
                self.app.vm(name, tags=set(tags))                # someone else, meanwhile
                return real(*a, **kw)
            budget.acquire_create_lock = slow_lock
            try:
                r = self.spawn(name=name)
            finally:
                budget.acquire_create_lock = real
            self.assertEqual(r["error"], error)
            self.assertIn("operator-made", self.tags(name))

    def test_a_failed_create_never_removes_someone_elses_qube(self):
        # a create call that raised is never "rolled back" by name. The answer
        # names the qube only when the caller may see it; one it may not see
        # answers as qubesd's refusal of a taken name (`_claim_name`).
        self.egress("ai-net-router")
        real_add = self.app.add_new_vm
        for name, tags, error in (
                ("ai-hub-new", {"operator-made"}, "create failed"),
                ("ai-hub-new2", {"operator-made", "ai-managed"},
                 "create failed; a qube named 'ai-hub-new2' exists and was left alone")):
            def racing_add(klass, name, label, template=None, tags=tags):
                self.app.vm(name, tags=set(tags))
                raise fakequbes.Injected(f"exists {SECRET}")
            self.app.add_new_vm = racing_add
            try:
                r = self.spawn(name=name)
            finally:
                self.app.add_new_vm = real_add
            self.assertEqual(r["error"], error)
            self.assertIn("operator-made", self.tags(name))

    def test_a_template_netvm_never_decides(self):
        # a TemplateVM base does not answer for a child's network.
        self.egress("ai-net-router")
        self.app.domains["ai-debian-13"]._props["netvm"] = self.app.domains["ai-gw-unbadged"]
        self.assertTrue(self.spawn()["ok"])
        self.assertEqual(self.app.domains["ai-hub-new"].netvm.name, "ai-net-router")

    def test_nothing_is_spawned_from_a_gateway(self):
        # the child would provide network with its guard stripped.
        router = self.app.domains["ai-net-router"]
        self.app.vm("ai-gw-dvm", template_for_dispvms=True, provides_network=True,
                    netvm=router, tags={"ai-managed", "qmcp-guarded"})
        r = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-gw-dvm"})
        self.assertEqual(r["error"], "a disposable template that provides network cannot be spawned from")
        self.assertEqual(self.app.domains._hidden, {})

    def test_a_child_that_provides_network_is_rolled_back(self):
        # Second line of defence: if the pre-check is ever bypassed.
        router = self.app.domains["ai-net-router"]
        self.app.vm("ai-gw-dvm", template_for_dispvms=True, provides_network=True,
                    netvm=router, tags={"ai-managed", "qmcp-guarded"})
        saved = services._not_a_gateway
        services._not_a_gateway = lambda vm, what: None
        try:
            r = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-gw-dvm"})
        finally:
            services._not_a_gateway = saved
        self.assertEqual(r["error"], "network check failed (rolled back)")
        self.assertEqual(self.app.domains._hidden, {})

    def test_a_label_is_not_a_qube(self):
        # an operator qube named like a colour.
        self.app.vm("black")
        self.app.domains["ai-work"]._props["label"] = fakequbes.FakeLabel("black")
        r = self.call("qmcp.GetPropertyAIManaged", {"name": "ai-work", "property": "label"})
        self.assertEqual(r["value"], "black")

    def test_an_unreadable_volume_refuses_creates_and_stats(self):
        # never budget against a guess.
        self.egress("ai-net-router")

        class Broken:
            def __getitem__(self, key):
                raise fakequbes.Injected("volume read failed")
        self.app.domains["ai-work2"].__dict__["volumes"] = Broken()
        self.assertEqual(self.spawn()["error"], budget.ERR_STATS_UNAVAILABLE)
        self.assertEqual(self.audit_lines()[-1].get("error_class"), "Injected")
        self.assertEqual(self.call("qmcp.GetPoolStats")["error"], budget.ERR_STATS_UNAVAILABLE)

    def test_an_unreadable_clone_source_is_refused_and_logged(self):
        class Broken:
            def __getitem__(self, key):
                raise fakequbes.Injected(f"volume read failed: {SECRET}")
        self.app.domains["ai-work2"].__dict__["volumes"] = Broken()
        r = self.call("qmcp.CloneAIManagedQube", {"source": "ai-work2", "name": "ai-hub-copy"})
        self.assertEqual(r["error"], budget.ERR_STATS_UNAVAILABLE)
        self.assertEqual(self.audit_lines()[-1].get("error_class"), "Injected")

    def test_a_name_that_cannot_be_checked_is_refused_and_logged(self):
        self.egress("ai-net-router")

        def broken():
            raise fakequbes.Injected(f"lookup failed: {SECRET}")
        self.app.domains.clear_cache = broken
        r = self.spawn()
        self.assertEqual(r, {"ok": False, "error": "could not check the name"})
        self.assertEqual(self.audit_lines()[-1].get("error_class"), "Injected")

    def test_pins_hold_even_when_the_value_equals_the_default(self):
        # the global default already IS the birth network; still pin it.
        self.egress("ai-net-router")
        self.app.default_netvm = self.app.domains["ai-net-router"]
        self.assertTrue(self.spawn()["ok"])
        self.assertFalse(self.app.domains["ai-hub-new"].property_is_default("netvm"))

    def test_netvm_addresses_follow_the_netvm(self):
        r = self.call("qmcp.GetPropertyAIManaged", {"name": "ai-net-router", "property": "visible_gateway"})
        self.assertEqual(r["value"], "<out-of-scope>")
        r = self.call("qmcp.GetPropertyAIManaged", {"name": "ai-work", "property": "visible_gateway"})
        self.assertEqual(r["value"], "10.137.0.5")
        # Whose addresses they are must be read: a network that cannot be read
        # is refused, never taken for none and the addresses shown.
        self.app.fail.add("get.netvm:ai-net-router")
        r = self.call("qmcp.GetPropertyAIManaged", {"name": "ai-net-router", "property": "visible_gateway"})
        self.assertFalse(r["ok"], r)
        self.assertNotIn("10.137", json.dumps(r))

    def test_a_network_that_does_not_read_back_rolls_the_create_back(self):
        self.egress("ai-net-router")
        real = self.app.add_new_vm

        def add(*a, **kw):
            vm = real(*a, **kw)
            self.app.fail.add(f"get.netvm:{vm.name}")        # its read-back fails
            return vm
        self.app.add_new_vm = add
        r = self.call("qmcp.SpawnAIManagedQube", {"name": "ai-hub-nr", "template": "ai-debian-13",
                                                  "netvm": None})
        self.assertFalse(r["ok"], r)
        self.app.fail.clear()
        self.assertNotIn("ai-hub-nr", {v.name for v in self.app.domains})

    def test_a_rotation_starts_a_log_naming_the_one_it_continues(self):
        for i in range(3):
            audit.audit("svc", HUB, {"i": i}, True)
        aside = audit.rotate()
        audit.audit("svc", HUB, {"i": 3}, True)
        live, old = _records(), _records(aside)
        self.assertEqual([r["args"].get("i") for r in old], [0, 1, 2])
        self.assertEqual(live[0]["service"], audit.ROTATE_SERVICE)
        self.assertEqual(live[0]["args"], {"continues": os.path.basename(aside)})
        self.assertEqual(live[1]["args"], {"i": 3})
        for rec in live + old:                          # no link between lines
            self.assertFalse({"seq", "prev", "hash"} & set(rec), rec)

    def test_lines_of_an_earlier_release_still_read(self):
        # Lines written before 2.0 carry seq, prev and hash; nothing checks
        # them, and a new line after them carries none.
        old = {"v": 2, "ts": "2026-10-01T00:00:00Z", "service": "svc", "caller": HUB,
               "args": {"i": 0}, "ok": True, "error": None, "seq": 7, "prev": "0" * 64,
               "hash": "f" * 64}
        pathlib.Path(audit.LOG_PATH).write_text(json.dumps(old) + "\n")
        self.assertTrue(audit.audit("svc", HUB, {"i": 1}, True))
        recs = audit.tail(5)
        self.assertEqual([r["args"] for r in recs], [{"i": 0}, {"i": 1}])
        self.assertEqual(recs[0]["hash"], "f" * 64)
        self.assertNotIn("hash", recs[1])

class RequestDeadline(Base):
    def test_a_request_stream_left_open_frees_the_callers_slots(self):
        saved = core.REQUEST_TIMEOUT_S
        self.addCleanup(setattr, core, "REQUEST_TIMEOUT_S", saved)
        core.REQUEST_TIMEOUT_S = 0.3
        r, w = os.pipe()
        self.addCleanup(os.close, w)
        os.write(w, b'{"name": ')                              # and never more, never closed
        stdin = os.fdopen(r, "rb")
        self.addCleanup(stdin.close)
        out = io.StringIO()
        started = time.monotonic()
        services.main("qmcp.GetPoolStats", stdin=stdin, environ={"QREXEC_REMOTE_DOMAIN": HUB},
                      app_factory=lambda: self.app, out=out)
        self.assertLess(time.monotonic() - started, 3)
        self.assertEqual(json.loads(out.getvalue())["error"], "request timed out")
        self.assertTrue(self.call("qmcp.GetPoolStats")["ok"])  # its slot is free again


class StaleDomainList(Base):
    """A create's budget is judged on the domain list as it is under the
    create lock, not as the process first read it (qubesadmin keeps it)."""

    def test_parallel_disposables_never_pass_the_pool_cap(self):
        from fakequbes import ProcApp
        self.egress("ai-net-router")
        used = budget.persistent_sum(self.app)
        (self.tmp / "pool-cap").write_text(str(used + 2 * GiB) + "\n")   # room for one
        real = budget.acquire_create_lock
        other = {}

        def another_lands_while_this_waits(*a, **kw):
            if not other:
                budget.acquire_create_lock = real
                other["r"] = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm"},
                                       app=ProcApp(self.app))
                budget.acquire_create_lock = another_lands_while_this_waits
            return real(*a, **kw)
        budget.acquire_create_lock = another_lands_while_this_waits
        try:
            mine = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm"},
                             app=ProcApp(self.app))
        finally:
            budget.acquire_create_lock = real
        self.assertTrue(other["r"]["ok"], other)
        self.assertFalse(mine["ok"], mine)
        self.assertIn("pool cap", mine["error"])
        self.app.domains.clear_cache()
        self.assertLessEqual(budget.persistent_sum(self.app), used + 2 * GiB)


class OldWindowBadges(Base):
    """1.x's window badges (`qmcp-open`, `qmcp-open-fw`) on a migrated qube:
    2.0 has no windows, so they grant nothing, `qmcp check` names them, and
    every path that takes badges off takes them too."""

    TPL = "ai-tpl-g"

    def findings(self):
        return {f.check: f for f in fleet.check(self.app,
                                                policy_run=policyview.offline)}

    def test_a_revoke_of_a_qube_wearing_a_window_badge_whose_kill_fails_stays_sealed(self):
        # The badge is stripped as any badge, and a kill that fails stops the
        # revoke blocked and guarded; run again, it finishes.
        vm = self.app.domains[self.TPL]
        vm.tags.add(core.OPEN)
        vm.start()
        self.app.fail.add("kill")
        with self.assertRaisesRegex(fleet.RoleError, "could NOT be killed"):
            fleet.revoke(self.app, self.TPL)
        self.app.fail.clear()
        self.assertIn("qmcp-blocked", vm.tags.raw())
        self.assertNotIn(core.OPEN, vm.tags.raw())
        self.assertIn("killed", fleet.revoke(self.app, self.TPL))
        self.assertNotIn(core.UMBRELLA, vm.tags.raw())
        self.assertEqual(vm.get_power_state(), "Halted")

    def test_check_names_a_1x_window_badge_which_grants_nothing(self):
        self.app.domains[self.TPL].tags.add(core.OPEN_FW)
        found = self.findings()
        f = found["1.x badges"]
        self.assertEqual(f.status, "warn")
        self.assertIn("grant nothing", f.detail)
        self.assertIn(f"on {self.TPL}: qmcp manage NAME", f.detail)
        self.assertNotIn("open windows", found)                     # no window item

    def test_manage_takes_a_window_badge_off(self):
        vm = self.app.domains[self.TPL]
        vm.tags.add(core.OPEN)
        vm.tags.add(core.OPEN_FW)
        fleet.manage(self.app, self.TPL)
        self.assertFalse({core.OPEN, core.OPEN_FW} & vm.tags.raw())

    def test_the_badges_are_controlled_and_unreadable_to_a_principal(self):
        from qmcp import scope
        for badge in (core.OPEN, core.OPEN_FW):
            self.assertTrue(birth.controlled(badge))        # stripped on every create path
            self.assertNotIn(badge, scope.TAG_VOCABULARY)   # no principal reads it


if __name__ == "__main__":
    unittest.main()


# ======================================================================= remove = operate

class RemoveIsOperate(Base):
    """The services remove any qube the caller may operate, whoever created
    it; the operator's `qmcp revoke --remove` takes a qube out and removes it."""

    def life(self, name, action):
        return self.call("qmcp.LifecycleAIManaged", {"name": name, "action": action})

    def tags(self, name):
        return set(self.app.domains[name].tags.raw())

    def test_the_hub_removes_a_qube_qmcp_did_not_create(self):
        self.assertEqual(self.life("ai-work2", "remove"), {"ok": True})
        self.assertNotIn("ai-work2", self.app.domains)

    def test_the_other_actions_still_work_on_it(self):
        self.assertEqual(self.life("ai-work2", "start"), {"ok": True})
        self.assertEqual(self.life("ai-work2", "kill"), {"ok": True})

    def test_the_decision_read_failing_refuses_the_remove(self):
        # The lead check rests on a strict read; when it fails, nothing is
        # removed (core.tags_of raises, never answers "no badges").
        real = core.tags_of

        def failing(vm):
            if sys._getframe(1).f_code.co_name == "svc_lifecycle":
                raise core.Unreadable("injected")
            return real(vm)
        with mock.patch.object(core, "tags_of", failing):
            r = self.life("ai-work2", "remove")
        self.assertFalse(r.get("ok"), r)
        self.assertIn("ai-work2", self.app.domains)
        # The same read, answering, removes it: the failure above was the cause.
        self.assertEqual(self.life("ai-work2", "remove"), {"ok": True})

    # ------------------------------------------------ the operator's command
    def test_revoke_remove_removes_it(self):
        msg = fleet.revoke(self.app, "ai-work2", remove=True)
        self.assertTrue(msg.endswith(", removed"), msg)
        self.assertNotIn("ai-work2", self.app.domains)

    def test_revoke_remove_removes_its_lock_files(self):
        for name in ("ai-work2", "ai-work"):
            os.close(core.acquire_qube_lock(name, 1))
        files = lambda n: [p for p in (core.qube_lock_path(n),
                                       core.queue_path(core.qube_lock_path(n)))
                           if os.path.exists(p)]
        self.assertTrue(files("ai-work2"))
        fleet.revoke(self.app, "ai-work2", remove=True)
        self.assertEqual(files("ai-work2"), [])
        self.assertEqual(len(files("ai-work")), 2)       # another qube's stay

    def test_a_revoke_that_does_not_remove_keeps_the_lock_files(self):
        os.close(core.acquire_qube_lock("ai-work2", 1))
        fleet.revoke(self.app, "ai-work2")
        self.assertTrue(os.path.exists(core.qube_lock_path("ai-work2")))

    def test_revoke_remove_kills_a_running_qube_first(self):
        self.assertEqual(self.app.domains["ai-work"].get_power_state(), "Running")
        self.app.vm("ai-leaf", template=self.app.domains["ai-debian-13"], netvm=None,
                    tags={"ai-managed"}, power="Running")
        msg = fleet.revoke(self.app, "ai-leaf", remove=True)
        self.assertIn("killed", msg)
        self.assertNotIn("ai-leaf", self.app.domains)

    def refused(self, name, words, **kw):
        before = self.tags(name)
        with self.assertRaises(fleet.RoleError) as cm:
            fleet.revoke(self.app, name, remove=True, **kw)
        self.assertIn(words, str(cm.exception))
        self.assertIn("nothing was changed", str(cm.exception))
        self.assertIn(name, self.app.domains)
        self.assertEqual(self.tags(name), before)
        return str(cm.exception)

    def test_revoke_remove_refuses_a_guarded_qube(self):
        self.refused("ai-tpl-g", "guarded")

    def test_revoke_remove_refuses_a_gateway(self):
        self.refused("ai-net-router", "guarded")

    def test_revoke_remove_refuses_a_qube_others_are_built_on(self):
        msg = self.refused("ai-debian-13", "in use by")
        self.assertIn("ai-work", msg)

    def test_revoke_remove_refuses_a_qube_another_starts_disposables_from(self):
        dvm = self.app.vm("ai-ddvm", template=self.app.domains["ai-debian-13"], netvm=None,
                          template_for_dispvms=True, tags={"ai-managed"})
        self.app.domains["ai-work2"]._props["default_dispvm"] = dvm
        self.refused("ai-ddvm", "in use by")

    def test_revoke_remove_refuses_a_qube_another_uses_as_a_service_qube(self):
        # qubesd refuses to remove a qube any qube's management disposable,
        # GUI or audio qube is: refused before the revoke, not after it.
        for prop in core.SERVICE_QUBE_PROPS:
            with self.subTest(prop=prop):
                self.app.domains["ai-work"]._props[prop] = self.app.domains["ai-work2"]
                msg = self.refused("ai-work2", "in use by")
                self.assertIn("ai-work", msg)
                self.app.domains["ai-work"]._props[prop] = None

    def test_revoke_remove_refuses_when_a_service_qube_cannot_be_read(self):
        for prop in core.SERVICE_QUBE_PROPS:
            with self.subTest(prop=prop):
                self.app.fail_reads(f"get.{prop}:ai-work", "fail")
                self.refused("ai-work2", "could not be read")

    def test_revoke_remove_refuses_a_qube_outside_ai_space(self):
        # The operator's own command too: one mistyped name is no remove.
        self.refused("personal", "outside qmcp's scope")

    def test_a_qube_a_global_setting_names_is_revoked_not_removed(self):
        """2.0: qmcp-mgmt reads no global setting (section M grants no
        admin.property.*), so it does not refuse first; qubesd refuses the
        remove, and the qube is revoked and the command says it was not."""
        for prop in ("default_dispvm", "updatevm", "management_dispvm"):
            with self.subTest(prop=prop):
                name = f"ai-g-{prop[:4]}"
                vm = self.app.vm(name, template=self.app.domains["ai-debian-13"], netvm=None,
                                 tags={"ai-managed"})
                setattr(self.app, prop, vm)
                with self.assertRaises(fleet.RoleError) as cm:
                    fleet.revoke(self.app, name, remove=True)
                self.assertIn("NOT removed", str(cm.exception))
                self.assertIn(name, self.app.domains)
                self.assertEqual(self.tags(name) & {"ai-managed", core.GUARDED}, {core.GUARDED})
                setattr(self.app, prop, None)

    def test_dom0s_default_disposable_template_is_revoked_not_removed(self):
        dvm = self.app.vm("ai-ddvm0", template=self.app.domains["ai-debian-13"], netvm=None,
                          template_for_dispvms=True, tags={"ai-managed"})
        self.app.domains["dom0"]._props["default_dispvm"] = dvm
        with self.assertRaises(fleet.RoleError) as cm:
            fleet.revoke(self.app, "ai-ddvm0", remove=True)
        self.assertIn("NOT removed", str(cm.exception))
        self.assertIn("ai-ddvm0", self.app.domains)

    def test_revoke_remove_never_leaves_it_running(self):
        with self.assertRaises(fleet.RoleError) as cm:
            fleet.revoke(self.app, "ai-work2", shutdown=False, remove=True)
        self.assertIn("cannot be left running", str(cm.exception))
        self.assertIn("ai-managed", self.tags("ai-work2"))

    def test_revoke_remove_refuses_when_what_uses_it_cannot_be_read(self):
        self.app.fail_reads("get.template:ai-work", "fail")
        self.refused("ai-work2", "could not be read")
        self.assertGreater(sum(self.app.failed.values()), 0)

    def test_a_remove_that_fails_after_the_revoke_says_so(self):
        self.app.fail.add("remove")
        with self.assertRaises(fleet.RoleError) as cm:
            fleet.revoke(self.app, "ai-work2", remove=True)
        self.assertIn("NOT removed", str(cm.exception))
        self.assertIn("qvm-remove ai-work2", str(cm.exception))
        self.assertIn("ai-work2", self.app.domains)
        self.assertNotIn("ai-managed", self.tags("ai-work2"))     # out of AI space all the same


# ======================================================================= taking authority away

class TakingAuthorityAway(Base):
    """A revoke kills and reads the qube back; a qube's lock serialises the
    services that operate it with the commands that change its role."""

    def test_revoke_kills_a_guest_that_ignores_the_shutdown_request(self):
        vm = self.app.domains["ai-work"]
        vm.__dict__["ignores_shutdown"] = True
        vm.shutdown()
        self.assertEqual(vm.get_power_state(), "Running")       # the fake's guest ignores it
        msg = fleet.revoke(self.app, "ai-work")
        self.assertEqual(vm.get_power_state(), "Halted")
        self.assertIn("killed", msg)
        self.assertNotIn(core.UMBRELLA, self.tags("ai-work"))

    def test_revoke_kills_a_paused_qube(self):
        vm = self.app.domains["ai-work"]
        vm.pause()
        with self.assertRaises(Exception):
            vm.shutdown()                                       # a request a paused qube refuses
        fleet.revoke(self.app, "ai-work")
        self.assertEqual(vm.get_power_state(), "Halted")

    def test_a_revoke_whose_kill_fails_fails(self):
        self.app.fail.add("kill")
        with self.assertRaises(fleet.RoleError) as cm:
            fleet.revoke(self.app, "ai-work")
        self.assertIn("could NOT be killed", str(cm.exception))
        # 2.0: it stays in AI space, guarded, where nothing reaches it, so
        # qmcp-mgmt can still kill it when the command runs again.
        self.assertEqual(self.tags("ai-work") & {core.UMBRELLA, core.GUARDED},
                         {core.UMBRELLA, core.GUARDED})
        self.assertEqual(self.app.domains["ai-work"].get_power_state(), "Running")

    def test_a_qube_that_reads_running_after_the_kill_is_not_down(self):
        vm = self.app.domains["ai-work"]
        vm.__dict__["kill"] = lambda: None                      # returned, but nothing stopped
        with self.assertRaises(fleet.RoleError) as cm:
            fleet.revoke(self.app, "ai-work")
        self.assertIn("still Running after the kill", str(cm.exception))

    def test_a_state_that_cannot_be_read_after_the_kill_is_not_down(self):
        # The kill returned, the qube still runs, and its state then reads NA:
        # never "killed".
        vm = self.app.domains["ai-work"]
        vm.__dict__["kill"] = lambda: None
        self.app.fail_reads("power:ai-work", "ok fail fail fail")
        with self.assertRaises(fleet.RoleError) as cm:
            fleet.revoke(self.app, "ai-work")
        self.assertIn("NA after the kill", str(cm.exception))
        self.assertEqual(vm._power, "Running")

    def test_revoke_no_shutdown_leaves_it_running(self):
        fleet.revoke(self.app, "ai-work", shutdown=False)
        self.assertEqual(self.app.domains["ai-work"].get_power_state(), "Running")

    def hold_lock(self, name):
        fd = core.acquire_qube_lock(name, 1)
        self.assertIsNotNone(fd)
        self.addCleanup(os.close, fd)
        return fd

    def test_a_service_refuses_while_the_qubes_lock_is_held(self):
        self.hold_lock("ai-work2")
        r = self.call("qmcp.LifecycleAIManaged", {"name": "ai-work2", "action": "start"})
        self.assertEqual(r, core.BUSY_REFUSAL)
        self.assertEqual(self.app.domains["ai-work2"].get_power_state(), "Halted")
        for svc, req in (("qmcp.SetPropertyAIManaged", {"name": "ai-work2", "property": "vcpus",
                                                        "value": 1}),
                         ("qmcp.SetFeatureAIManaged", {"name": "ai-work2", "feature": "service.x",
                                                       "value": "1"}),
                         ("qmcp.CloneAIManagedQube", {"source": "ai-work2", "name": "ai-hub-c"})):
            self.assertEqual(self.call(svc, req), core.BUSY_REFUSAL, svc)

    def test_a_name_out_of_reach_never_waits_on_a_lock(self):
        # The lock is taken only once the qube resolves: a hidden or missing
        # name answers at once, so contention tells the hub nothing.
        self.app.domains["personal"]                            # outside AI space
        self.hold_lock("personal")
        core.QUBE_WAIT_S = 5.0
        t0 = time.monotonic()
        r = self.call("qmcp.LifecycleAIManaged", {"name": "personal", "action": "start"})
        self.assertEqual(r, core.NOT_FOUND)
        self.assertLess(time.monotonic() - t0, 1.0)

    def test_a_service_checks_again_under_the_lock(self):
        # A guard that lands while the call waits for the lock is honoured.
        real = core.acquire_qube_lock

        def guard_meanwhile(name, timeout=None, **kw):
            self.app.domains[name].tags.add(core.GUARDED)
            return real(name, timeout, **kw)
        core.acquire_qube_lock = guard_meanwhile
        self.addCleanup(setattr, core, "acquire_qube_lock", real)
        r = self.call("qmcp.LifecycleAIManaged", {"name": "ai-work2", "action": "remove"})
        self.assertEqual(r, core.GUARDED_REFUSAL)
        self.assertIn("ai-work2", self.app.domains)

    def test_a_service_checks_its_caller_again_under_the_lock(self):
        real = core.acquire_qube_lock

        def hub_file_gone(name, timeout=None, **kw):
            (self.tmp / "hub").write_text("someone-else\n")
            return real(name, timeout, **kw)
        core.acquire_qube_lock = hub_file_gone
        self.addCleanup(setattr, core, "acquire_qube_lock", real)
        r = self.call("qmcp.LifecycleAIManaged", {"name": "ai-work2", "action": "start"})
        self.assertEqual(r, core.NOT_AUTHORIZED)
        self.assertEqual(self.app.domains["ai-work2"].get_power_state(), "Halted")

    def test_a_command_that_takes_authority_away_goes_on_after_the_wait(self):
        self.hold_lock("ai-work")
        msg = fleet.revoke(self.app, "ai-work")
        self.assertIn("went on without it", msg)
        self.assertEqual(self.app.domains["ai-work"].get_power_state(), "Halted")
        self.assertNotIn(core.UMBRELLA, self.tags("ai-work"))

    def in_flight(self, landing):
        """The qube's lock is held by a call when the command first asks for
        it; the call's effect (`landing`) lands, and the call ends, before the
        command asks again."""
        real, asked = core.acquire_qube_lock, []

        def acquire(name, timeout=None, **kw):
            asked.append(name)
            if len(asked) == 1:
                return None                         # held past the wait
            if len(asked) == 2:
                landing()
            return real(name, timeout, **kw)
        core.acquire_qube_lock = acquire
        self.addCleanup(setattr, core, "acquire_qube_lock", real)
        return asked

    def test_a_revoke_that_went_on_unlocked_kills_a_start_that_landed_after(self):
        vm = self.app.domains["ai-work2"]
        asked = self.in_flight(vm.start)
        msg = fleet.revoke(self.app, "ai-work2")
        self.assertEqual(len(asked), 2)
        self.assertEqual(vm.get_power_state(), "Halted")
        self.assertIn("killed again", msg)
        self.assertNotIn("went on without it", msg)

    def test_a_guard_that_went_on_unlocked_says_a_remove_in_flight_won(self):
        self.in_flight(lambda: self.app.domains._drop("ai-work2"))
        with self.assertRaises(fleet.RoleError) as cm:
            fleet.guard(self.app, "ai-work2")
        self.assertIn("removed it since", str(cm.exception))

    def test_a_command_that_grants_authority_refuses_after_the_wait(self):
        fleet.guard(self.app, "ai-work2")
        self.hold_lock("ai-work2")
        with self.assertRaises(fleet.RoleError) as cm:
            fleet.manage(self.app, "ai-work2")
        self.assertIn("is being changed", str(cm.exception))
        self.assertIn(core.GUARDED, self.tags("ai-work2"))

    def busy_caller(self, take, stop):
        """A caller that takes the lock, holds it briefly and takes it again at
        once, until `stop` is set."""
        def run():
            while not stop.is_set():
                fd = take()
                if fd is None:
                    continue
                time.sleep(0.03)
                os.close(fd)
        t = threading.Thread(target=run, daemon=True)
        t.start()
        self.addCleanup(t.join, 5)
        self.addCleanup(stop.set)
        time.sleep(0.1)
        return t

    def test_an_operator_gets_a_qube_lock_a_busy_caller_keeps_taking(self):
        stop = threading.Event()
        self.busy_caller(lambda: core.acquire_qube_lock("ai-work2", 5), stop)
        t0 = time.monotonic()
        fd = core.acquire_qube_lock("ai-work2", 3, queue=True)
        waited = time.monotonic() - t0
        stop.set()
        self.assertIsNotNone(fd, "the operator never got the lock")
        os.close(fd)
        self.assertLess(waited, 1.0)

    def test_an_operator_command_waits_in_the_turnstile(self):
        # `core.qube_lock`, which every operator command takes, holds the
        # turnstile while it waits.
        held = core.acquire_qube_lock("ai-work2", 1)
        lock = core.qube_lock("ai-work2", must=False, timeout=1)
        waiter = threading.Thread(target=lock.__enter__, daemon=True)
        waiter.start()
        self.addCleanup(waiter.join, 5)
        time.sleep(0.2)
        q = os.open(core.queue_path(core.qube_lock_path("ai-work2")), os.O_RDWR)
        self.addCleanup(os.close, q)
        with self.assertRaises(BlockingIOError):
            fcntl.flock(q, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.close(held)
        waiter.join(5)
        self.assertIsNotNone(lock.fd)
        lock.__exit__(None, None, None)

    def test_an_operator_gets_the_create_lock_a_busy_caller_keeps_taking(self):
        def take():
            try:
                return budget.acquire_create_lock(timeout=5)
            except core.Refusal:
                return None
        stop = threading.Event()
        self.busy_caller(take, stop)
        fd = budget.acquire_create_lock(timeout=3, queue=True)
        stop.set()
        os.close(fd)

    def test_a_service_never_holds_the_turnstile_while_it_waits(self):
        # Services pass straight through: one waiting for the lock never makes
        # another, or an operator's command, wait behind it in the turnstile.
        held = core.acquire_qube_lock("ai-work2", 1)
        self.addCleanup(os.close, held)
        waiter = threading.Thread(target=lambda: core.acquire_qube_lock("ai-work2", 1),
                                  daemon=True)
        waiter.start()
        self.addCleanup(waiter.join, 5)
        time.sleep(0.2)
        q = os.open(core.queue_path(core.qube_lock_path("ai-work2")), os.O_RDWR)
        self.addCleanup(os.close, q)
        fcntl.flock(q, fcntl.LOCK_EX | fcntl.LOCK_NB)        # free: raises if it were held

    def test_a_call_arriving_behind_a_waiting_operator_waits_behind_it(self):
        held = core.acquire_qube_lock("ai-work2", 1)
        order = []

        def operator():
            fd = core.acquire_qube_lock("ai-work2", 5, queue=True)
            order.append("operator")
            time.sleep(0.1)
            os.close(fd)

        def service():
            fd = core.acquire_qube_lock("ai-work2", 5)
            order.append("service")
            os.close(fd)
        a = threading.Thread(target=operator, daemon=True)
        a.start()
        time.sleep(0.2)
        b = threading.Thread(target=service, daemon=True)
        b.start()
        time.sleep(0.2)
        os.close(held)
        a.join(5)
        b.join(5)
        self.assertEqual(order, ["operator", "service"])

    def test_no_qube_name_makes_a_lock_file_another_qubes_turnstile(self):
        # Every lock file ends in .lock and every turnstile in .queue.
        for name in ("x", "x.queue", "x.lock", "a.b"):
            lock = core.qube_lock_path(name)
            self.assertTrue(lock.endswith(".lock"))
            self.assertTrue(core.queue_path(lock).endswith(".queue"))
            self.assertNotEqual(core.queue_path(lock), core.qube_lock_path("x"))

class StampOrder(unittest.TestCase):
    def test_routed_badges_come_off_before_the_guard(self):
        # A disposable of a migrated guarded disposable template that still
        # wears 1.x's window badges arrives wearing them: such a badge must
        # never be the last one standing beside a removed guard.
        tags = {"ai-managed", "mcp-ai", "qmcp-guarded", "qmcp-open", "qmcp-open-fw",
                "qmcp-proj-p02"}
        removed = []
        io = birth.TagIO(lambda: set(tags), tags.add,
                         lambda t: (removed.append(t), tags.discard(t)))
        birth.stamp(io, set(tags), "qmcp-proj-p02")
        # The birth block (marker, then block) comes off after, once the
        # stamp is whole: the guard is the last of the arrived badges.
        arrived = [t for t in removed if t not in (core.HELD_MARKER, birth.BLOCKED)]
        self.assertEqual(removed[-2:], [birth.BLOCKED, core.HELD_MARKER])
        self.assertEqual(arrived[-1], "qmcp-guarded")
        self.assertEqual(set(arrived), {"qmcp-guarded", "qmcp-open", "qmcp-open-fw"})
        # Teeth: in sorted order the guard would come off first.
        self.assertEqual(sorted(arrived)[0], "qmcp-guarded")


class CreatesUnderTheLock(Base):
    """A create judges its template again once it holds the create lock, sets
    its network before it joins AI space, and counts what qubesd will give it."""

    def during_the_wait(self, fn):
        real = budget.acquire_create_lock

        def wait(*a, **kw):
            fd = real(*a, **kw)
            fn()
            return fd
        budget.acquire_create_lock = wait
        self.addCleanup(setattr, budget, "acquire_create_lock", real)

    def test_a_source_taken_off_its_network_while_a_create_waited_is_refused(self):
        self.egress("ai-net-router")
        real = budget.acquire_create_lock
        for service, req, src in (
                ("qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm-g"}, "ai-dvm-g"),
                ("qmcp.CloneAIManagedQube", {"source": "ai-work", "name": "ai-hub-cl"},
                 "ai-work")):
            with self.subTest(service):
                vm = self.app.domains[src]
                vm.netvm = self.app.domains["ai-net-router"]
                before = set(self.app.domains._vms)
                self.during_the_wait(lambda: setattr(vm, "netvm", None))
                r = self.call(service, req)
                self.assertFalse(r["ok"], r)
                self.assertIn("network changed while this call waited", r["error"])
                self.assertEqual(set(self.app.domains._vms), before)
                budget.acquire_create_lock = real

    def test_a_template_stopped_while_a_spawn_waited_is_not_built_on(self):
        self.during_the_wait(lambda: self.app.domains["ai-debian-13"].tags.add("qmcp-blocked"))
        r = self.call("qmcp.SpawnAIManagedQube", {"name": "ai-hub-n", "template": "ai-debian-13",
                                                  "netvm": None})
        self.assertEqual(r, core.BLOCKED_REFUSAL)
        self.assertNotIn("ai-hub-n", self.app.domains)

    def test_a_template_revoked_while_a_spawn_waited_is_not_built_on(self):
        self.during_the_wait(lambda: self.app.domains["ai-debian-13"].tags.discard("ai-managed"))
        r = self.call("qmcp.SpawnAIManagedQube", {"name": "ai-hub-n", "template": "ai-debian-13",
                                                  "netvm": None})
        self.assertFalse(r["ok"])
        self.assertNotIn("ai-hub-n", self.app.domains)

    def test_a_new_qube_has_its_network_before_it_joins_ai_space(self):
        seen = {}
        real = fakequbes.FakeTags.add

        def add(tags, tag):
            if tag == core.UMBRELLA:
                vm = tags._vm
                seen[vm.name] = (vm._props.get("netvm"), vm.property_is_default("netvm"),
                                 vm.property_is_default("default_dispvm"))
            return real(tags, tag)
        fakequbes.FakeTags.add = add
        self.addCleanup(setattr, fakequbes.FakeTags, "add", real)
        self.egress("ai-net-router")
        self.assertTrue(self.call("qmcp.SpawnAIManagedQube", {
            "name": "ai-hub-n", "template": "ai-debian-13"})["ok"])
        self.assertTrue(self.call("qmcp.CloneAIManagedQube", {
            "source": "ai-work", "name": "ai-hub-c"})["ok"])
        router = self.app.domains["ai-net-router"]
        for name in ("ai-hub-n", "ai-hub-c"):
            net, net_default, dvm_default = seen[name]
            self.assertIs(net, router, name)
            self.assertFalse(net_default, f"{name} joined AI space following the default netvm")
            self.assertFalse(dvm_default, f"{name} joined AI space following the default "
                                          f"disposable template")

    def test_a_kept_disposable_is_counted_at_its_templates_private_size(self):
        dvmt = self.app.domains["ai-dvm-g"]
        dvmt.volumes["private"].size = 30 * GiB
        used = budget.persistent_sum(self.app)
        (self.tmp / "pool-cap").write_text(str(used + 3 * GiB) + "\n")
        before = set(self.app.domains._vms) | set(self.app.domains._hidden)
        r = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm-g", "keep": True})
        self.assertEqual(r["error"], budget.ERR_CAP_EXCEEDED)
        self.assertEqual(set(self.app.domains._vms) | set(self.app.domains._hidden), before)
        (self.tmp / "pool-cap").write_text(str(used + 31 * GiB) + "\n")
        r = self.call("qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm-g", "keep": True})
        self.assertTrue(r["ok"], r)
        self.app.domains.clear_cache()
        self.assertLessEqual(budget.persistent_sum(self.app), used + 31 * GiB)
