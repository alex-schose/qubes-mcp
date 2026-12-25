"""Offline suite for the operator's window: qmcp.guimodel, qmcp.gui, and the
reads the window added to the `qmcp` command.

The window drives the command and nothing else, so these tests drive it the
same way: `CliRunner` hands every argv the window builds to `qmcp.cli.main`,
in-process, against the fake qubesadmin, as `qmcp ...` would run in
qmcp-mgmt, as its one user. A form that builds the wrong command,
or a command the real parser rejects, fails here.

The guarantees, each with a test that fails when it breaks:
- **It cannot go stale.** Every command and option of the parser, every field
  of every read, is offered or shown by the window, or exempted in
  `guimodel` by name with a reason (`Parity`).
- **Every displayed string is escaped.** `esc()` is checked against hostile
  text; the GTK layer accepts only its output, and no markup API appears in
  it (`Escaping`, `Structure`, `Widgets`).
- **Roles come from records and badges, never a label colour** (`Model`).
- **It never imports qubesadmin and never runs as root** (`Structure`,
  `Widgets`).
- **A proposal runs only as it was read**: accepted with the fingerprint of the
  `proposal show` on display, with the second tick when the command asks for
  one, and never from a show that failed (`ProposalModel`, `Widgets`).
- **A lead's firewall is shown as it was read**: rules that could not be read
  are never an empty list, a form that changes them shows them now and after,
  and runs only while the view it was opened on still reads the same
  (`FirewallModel`, `Widgets`). The forms offer only enrolled gateways
  (`GatewayModel`, `LeadModel`).
- **A model qube is placed as the rulebook and the records want it**: under
  Model qubes when `qmcp check` passes it, under Needs attention for every
  failure the check has on a model badge, and the forms offer as one only the
  qubes the command would take. Taking a lead's network for one, and sharing
  one between projects, are said in red before OK (`ModelQubes`, `Widgets`).

The GTK tests build widgets without showing them, and are skipped where GTK
cannot start (no PyGObject, or no display).
"""
from __future__ import annotations

import argparse
import ast
import fcntl
import io
import json
import os
import pathlib
import shlex
import subprocess
import sys
import time
import unittest
from unittest import mock
from contextlib import redirect_stderr, redirect_stdout

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))

from qmcp import audit, budget, cli, core, firewall, fleet, gateways, projects, proposals  # noqa: E402
from qmcp import names, restored  # noqa: E402
from qmcp import guimodel as gm  # noqa: E402
from fakequbes import GiB, _qubesd_rule  # noqa: E402
from policyview import Qrexec  # noqa: E402
from test_library import HUB  # noqa: E402
from test_projects import LEAD, OTHER_LEAD, ProjectBase  # noqa: E402

GUI_SRC = HERE.parent / "mgmt" / "qmcp" / "gui.py"
MODEL_SRC = HERE.parent / "mgmt" / "qmcp" / "guimodel.py"
#: Rules a lead-firewall proposal sets, as the hub sends them.
RULES = ["action=accept proto=tcp dsthost=example.com dstports=443",
         "action=accept specialtarget=dns", "action=drop"]
#: A qube the hub set up to serve a model, as `serve()` makes it.
MODEL = "ai-hub-model"
#: One proposal of every type the hub can submit, and every option, each
#: valid on the projects fixture. The delete, the lead-firewall ones and the
#: ones that name a model qube need the second tick there.
PROPOSALS = {
    "create": {"type": "project-create", "title": "new project <b>newp</b>", "label": "newp",
               "lead": {"from": "template", "qube": "ai-debian-13"},
               "networks": ["ai-net-router"], "quota": 5 * GiB},
    "edit": {"type": "project-edit", "title": "more room for other", "project": "other",
             "add_networks": ["ai-net-router"], "default_network": "ai-net-router",
             "quota": 15 * GiB},
    "room": {"type": "project-edit", "title": "a little more room for osint", "project": "osint",
             "quota": 11 * GiB},
    "lead": {"type": "project-lead", "title": "a new lead for other", "project": "other",
             "lead": {"from": "clone", "qube": "ai-work2"}, "lead_name": "ai-other-boss",
             "keep_old": True},
    "delete": {"type": "project-delete", "title": "remove osint", "project": "osint"},
    "rules": {"type": "project-firewall", "title": "example.com for osint's lead",
              "project": "osint", "rules": RULES},
    "model": {"type": "project-firewall", "title": "a model for osint's lead", "project": "osint",
              "model": "api.anthropic.com:443"},
    "netlead": {"type": "project-lead", "title": "a networked lead for osint", "project": "osint",
                "lead": {"from": "template", "qube": "ai-debian-13"}, "lead_netvm": "ai-net-router",
                "lead_name": "ai-osint-boss", "keep_old": True, "add_old_network": True,
                "model": "api.anthropic.com:443"},
    # A self-hosted model: a new project's, a new lead's, a lead's firewall, and none.
    "qcreate": {"type": "project-create", "title": "a sealed project", "label": "sealed",
                "lead": {"from": "template", "qube": "ai-debian-13"}, "networks": ["none"],
                "quota": 5 * GiB, "model_qube": MODEL},
    "qlead": {"type": "project-lead", "title": "a sealed lead for other", "project": "other",
              "lead": {"from": "template", "qube": "ai-debian-13"}, "lead_class": "standalone",
              "lead_name": "ai-other-l3",
              "keep_old": True, "model_qube": MODEL},
    "qfw": {"type": "project-firewall", "title": "a model qube for osint", "project": "osint",
            "model_qube": MODEL},
    "qnone": {"type": "project-firewall", "title": "no model qube for other", "project": "other",
              "model_qube": "none"},
    # A qube adopted into AI space, and one revoked and left running: each
    # always needs the second tick.
    "manage": {"type": "qube-manage", "title": "adopt the operator's personal qube",
               "qube": "personal"},
    "revoke": {"type": "qube-revoke", "title": "done with ai-work2", "qube": "ai-work2",
               "shutdown": False},
}
HOSTILE = "ai-x\u202egnp.exe\nFAKE ok:true <b>bold</b> &amp; \x00\x7f\u200b\x1b[31m"


def model_qube(a, name=MODEL):
    """`name` as the hub sets a model qube up before the operator takes it:
    managed, in p00, on the hub's router, on a template outside AI space."""
    return a.vm(name, template=a.domains["debian-13"], netvm=a.domains["ai-net-router"],
                tags={"ai-managed", "qmcp-proj-p00"})


def serve(a, key="osint", name=MODEL):
    """`name` made `key`'s model qube by the command itself, as qmcp check
    passes one; made first when it does not exist."""
    if name not in a.domains:
        model_qube(a, name)
    fleet.set_lead_firewall(a, key, model_qube=name)
    return a.domains[name]


def unseal(a):
    """other's model made a qube by the command, then its lead given a network
    by hand in dom0, as nothing in qmcp does."""
    serve(a, "other")
    a.domains[OTHER_LEAD].netvm = a.domains["ai-net-router"]


def _gtk():
    try:
        import gi
        gi.require_version("Gtk", "3.0")
        from gi.repository import Gtk
        return Gtk if Gtk.init_check(None)[0] else None
    except Exception:
        return None


Gtk = _gtk()


class CliRunner:
    """What `Gio.Subprocess` does for the window, in-process: every command
    runs as the operator's user in qmcp-mgmt. A change runs with no timeout
    (`writes`), a read with one. `hold` keeps the reply back, so a test can
    look at the window while a command runs."""

    def __init__(self, app, hold=False):
        self.app, self.hold = app, hold
        self.calls: list = []
        self.timeouts: list = []
        self.kills: list = []
        self.held: list = []
        self.fail: set = set()          # argv tuples to answer as a failed read

    def run(self, argv, done, timeout=None, kill=True):
        self.calls.append(list(argv))
        self.timeouts.append(timeout)
        self.kills.append(kill)
        if tuple(argv) in self.fail:
            done(gm.Result(argv, 1, "", "QubesDaemonCommunicationError"))
            return
        if self.hold:
            self.held.append((argv, done))
            return
        done(self.execute(argv))

    def writes(self) -> list:
        """The changes run so far: the window gives a change no timeout."""
        return [c for c, t in zip(self.calls, self.timeouts) if t is None]

    def release(self):
        argv, done = self.held.pop(0)
        done(self.execute(argv))

    def execute(self, argv):
        argv = list(argv)
        rest = argv
        assert rest[0] == gm.QMCP, argv
        saved = cli._app, fleet.check
        real_check = fleet.check
        cli._app = lambda: self.app
        fleet.check = lambda app, **kw: real_check(app, **{"policy_run": Qrexec(app), **kw})
        out, err = io.StringIO(), io.StringIO()
        try:
            with redirect_stdout(out), redirect_stderr(err):
                try:
                    rc = cli.main(rest[1:])
                except SystemExit as e:
                    if isinstance(e.code, str):
                        err.write(e.code + "\n")
                        rc = 1
                    else:
                        rc = 0 if e.code is None else e.code
        finally:
            cli._app, fleet.check = saved
        return gm.Result(argv, rc, out.getvalue(), err.getvalue())


class GuiBase(ProjectBase):
    def setUp(self):
        super().setUp()
        self.runner = CliRunner(self.app)

    def gate(self):
        """`qmcp gate --json`, as the window reads it."""
        return gm.parse_gate(self.runner.execute(gm.READS["gate"]))

    def read(self, *args):
        result = self.runner.execute(gm.read_cmd(*args))
        return result

    def read_json(self, *args):
        return json.loads(self.read(*args).out)

    def tree(self):
        return gm.build_tree(self.read_json("list", "--all", "--json"),
                             self.read_json("project", "list", "--json"),
                             self.read_json("settings", "--json"),
                             restored=self.restored())

    def restored(self):
        """`restored list --json`, as the window reads it."""
        return gm.parse_restored(self.runner.execute(gm.READS["restored"]))

    def came_back(self, name="ai-back", tags=("ai-managed", "qmcp-proj-p01"), hold=True,
                  **kw):
        """A qube as a backup restore or a hand copy leaves it: badged, with no
        qmcp-id label of its own (`labelled=False`, or `features` naming
        another UUID); then, with `hold`, the gate's pass holds it, as every
        refresh's first read runs it."""
        kw.setdefault("template", self.app.domains["ai-debian-13"])
        if "features" not in kw:
            kw["labelled"] = False
        vm = self.app.vm(name, tags=set(tags), **kw)
        if hold:
            self.gate()
            self.assertIn(core.QUARANTINE, vm.tags)
        return vm

    def node(self, key):
        return next(n for n in gm.walk(self.tree()) if n.key == key)

    def submit_proposal(self, name, **changes):
        """A proposal from the hub, through the real service."""
        req = dict(PROPOSALS[name], **changes)
        reply = self.call("qmcp.SubmitProposal", req)
        self.assertTrue(reply["ok"], reply)
        return reply

    def show(self, pid):
        return gm.parse_proposal(self.runner.execute(gm.show_proposal(pid)), pid)

    #: The fixtures `submit_every_proposal` decides as it goes: `room` is
    #: accepted, the rest rejected, so a decision with a report is read as well
    #: and the pending ones stay under `proposals.MAX_PENDING`.
    DECIDED = ("room", "lead", "qfw", "qnone", "manage", "revoke")

    def submit_every_proposal(self):
        """One proposal of every shape in PROPOSALS, through the real service:
        `room` accepted and the rest of DECIDED rejected as soon as each is in,
        so a decision with a report is read as well and the pending ones stay
        within the cap (`proposals.MAX_PENDING`). The cap is checked at submit,
        and PROPOSALS is longer than the cap, so the rejections are what keeps
        room for the next shape added here. The rest stay PENDING: only a pending
        proposal shows its second-tick reasons, which is what the tests below
        read."""
        ids = {}
        for name in PROPOSALS:
            ids[name] = self.submit_proposal(name)["id"]
            if name == "room":
                assert name in self.DECIDED
                self.runner.execute(gm.accept_proposal(ids[name], self.show(ids[name])["sha256"]))
            elif name in self.DECIDED:
                self.runner.execute(gm.reject_proposal(ids[name]))
        self.assertLessEqual(
            sum(1 for r in self.read_json("proposal", "list", "--json") if r["state"] == "pending"),
            proposals.MAX_PENDING)
        return ids

    def routers(self):
        """The operator's own routers, outside AI space and enrolled by their
        `qmcp-use` tag: sys-ai-net behind sys-firewall, and sys-ai-tor behind
        a Whonix gateway, which wears Whonix's own tag (and is refused itself).
        Both on a template that advertises Qubes' firewall marker."""
        a = self.app
        a.domains["debian-13"].features["qubes-firewall"] = "1"
        fw = a.domains["sys-firewall"]
        a.vm("sys-ai-net", provides_network=True, netvm=fw, template=a.domains["debian-13"],
             tags={"qmcp-use"})
        a.vm("sys-whonix", provides_network=True, netvm=fw, tags={"anon-gateway", "qmcp-use"},
             features={"qubes-firewall": "1"})
        a.vm("sys-ai-tor", provides_network=True, netvm=a.domains["sys-whonix"],
             template=a.domains["debian-13"], tags={"qmcp-use"})

    def gateways(self):
        return self.read_json("gateway", "list", "--json")

    def view(self, key="osint"):
        """The lead firewall of a project, as the window reads it."""
        return gm.parse_firewall(self.runner.execute(gm.show_lead_firewall(key)), key)

    def lead_rules(self, name=LEAD):
        return list(self.app.domains[name].__dict__["_firewall"])


# ======================================================================= escaping

class Escaping(unittest.TestCase):
    def test_hostile_text_comes_out_ascii_and_visible(self):
        out = gm.esc(HOSTILE)
        self.assertIsInstance(out, gm.Shown)
        self.assertTrue(out.isascii())
        self.assertTrue(all(0x20 <= ord(c) < 0x7f for c in out), out)
        for escape in ("\\u202e", "\\n", "\\u0000", "\\u007f", "\\u200b", "\\u001b"):
            self.assertIn(escape, out)
        self.assertNotIn("\n", out)
        # Markup is only text here: plain-text widgets show it literally.
        self.assertIn("<b>bold</b>", out)

    def test_what_the_command_prints_is_what_the_window_shows(self):
        rec = {"args": {"name": HOSTILE}, "ok": False}
        self.assertIn(gm.esc(HOSTILE), json.dumps(rec, sort_keys=True))

    def test_values_of_every_type(self):
        self.assertEqual(gm.esc(None), "-")
        self.assertEqual((gm.esc(True), gm.esc(False), gm.esc(7)), ("yes", "no", "7"))
        self.assertEqual(gm.esc({"b": 1, "a": "\u202e"}), '{"a": "\\u202e", "b": 1}')
        self.assertEqual(gm.esc(["none", None]), '["none", null]')
        self.assertTrue(gm.esc(object()).isascii())
        for value in (None, True, 3, "x", [1], {"a": 1}, object()):
            self.assertIsInstance(gm.esc(value), gm.Shown, value)

    def test_lines_keep_their_breaks_and_lose_everything_else(self):
        out = gm.esc_lines("p01: removed\nai-\u202ex: gone\r\n")
        self.assertIsInstance(out, gm.Shown)
        self.assertEqual(out.split("\n"), ["p01: removed", "ai-\\u202ex: gone"])

    def test_composed_text_is_plain_again(self):
        # A Shown joined or formatted is a str: the widgets refuse it, so text
        # is composed raw and escaped once.
        self.assertNotIsInstance(gm.esc("a") + gm.esc("b"), gm.Shown)
        self.assertNotIsInstance(f"{gm.esc('a')}", gm.Shown)

    def test_sizes(self):
        self.assertEqual(gm.size(20 * 1024 ** 3), "20.0 GiB")
        self.assertEqual(gm.size(None), "-")
        self.assertEqual(gm.quota_text(20 * 1024 ** 3), "20G")
        self.assertEqual(gm.quota_text(1500), "1500")
        self.assertEqual(gm.quota_text(True), "")


# ======================================================================= parity: it cannot go stale

def _options(sp, skip=None) -> set:
    out = set()
    for a in sp._actions:
        if isinstance(a, argparse._HelpAction) or a is skip:
            continue
        if a.option_strings:
            out.add(max(a.option_strings, key=len))
        elif a.nargs in ("?", "*"):
            out.add(a.dest)
    return out


def _leaves(parser):
    """(command path, option-key prefix, subparser, the choices positional).
    A command whose subcommands are optional (`settings`, and `settings set`)
    is a leaf of its own as well, with its own options; its chooser is then
    the subcommands' action."""
    sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    for cmd, sp in sub.choices.items():
        nested = [a for a in sp._actions if isinstance(a, argparse._SubParsersAction)]
        if nested:
            for what, leaf in nested[0].choices.items():
                yield (cmd, what), (cmd, what), leaf, None
            if not nested[0].required:
                yield (cmd,), (cmd,), sp, nested[0]
            continue
        chooser = next((a for a in sp._actions if a.choices and not a.option_strings), None)
        if chooser is not None:
            for what in chooser.choices:
                yield (cmd, what), (cmd,), sp, chooser
        else:
            yield (cmd,), (cmd,), sp, None


def _choice_keys(sp, prefix, skip=None) -> set:
    """An option's choice values select different code paths (`--lead-class
    appvm` and `standalone`), so each is a key of its own: (path..., option, value)."""
    return {prefix + (max(a.option_strings, key=len), str(c)) for a in sp._actions
            if a is not skip and a.option_strings and a.choices for c in a.choices}


def cli_keys(parser) -> set:
    keys = set()
    for path, prefix, sp, chooser in _leaves(parser):
        keys.add(path)
        keys |= {prefix + (opt,) for opt in _options(sp, chooser)}
        keys |= _choice_keys(sp, prefix, chooser)
    return keys


def covered_by(parser, argv) -> set:
    rest = argv
    assert rest[0] == gm.QMCP, argv
    ns = parser.parse_args(rest[1:])
    for path, prefix, sp, chooser in _leaves(parser):
        if path[0] != ns.cmd:
            continue
        if len(path) == 2 and getattr(ns, "what", None) != path[1]:
            continue
        # The bare command (`settings --json`) only when no subcommand was given.
        if (isinstance(chooser, argparse._SubParsersAction)
                and getattr(ns, chooser.dest) is not None):
            continue
        keys = {path}
        for a in sp._actions:
            if isinstance(a, argparse._HelpAction) or a is chooser:
                continue
            if not (a.option_strings or a.nargs in ("?", "*")):
                continue
            value = getattr(ns, a.dest)
            if value != a.default:
                keys.add(prefix + ((max(a.option_strings, key=len),) if a.option_strings else (a.dest,)))
            # A choice the command takes by default is what the window sends by
            # leaving the option out.
            if a.option_strings and a.choices and value in a.choices:
                keys.add(prefix + (max(a.option_strings, key=len), str(value)))
        return keys
    raise AssertionError(f"no command for {argv}")


#: One or more calls of every builder the window uses.
SAMPLES = {
    gm.audit_tail: [dict(), dict(caller="operator")],
    gm.create_project: [
        dict(label="newp", lead_source="template", lead_origin="ai-debian-13",
             lead_name="ai-newp-boss", lead_netvm="ai-net-router", templates=["ai-dvm"],
             networks=["ai-net-router", "none"], quota="5G", dump=True),
        dict(label="newq", lead_source="clone", lead_origin="ai-work2", networks=["none"],
             quota="1G"),
        dict(label="newr", lead_source="promote", lead_origin="ai-work2", networks=["none"],
             quota="1G"),
        dict(label="newe", lead_source="existing", lead_origin="ai-old-lead", networks=["none"],
             quota="1G"),
        dict(label="news", lead_source="template", lead_origin="ai-debian-13",
             lead_netvm="ai-net-router", networks=["none"], quota="1G",
             model="api.anthropic.com:443"),
        dict(label="newt", lead_source="template", lead_origin="ai-debian-13", lead_netvm="none",
             networks=["none"], quota="1G", model_qube=MODEL),
        dict(label="newu", lead_source="template", lead_origin="ai-debian-13",
             lead_class="standalone", networks=["none"], quota="40G"),
    ],
    gm.edit_project: [dict(key="osint", templates=["ai-debian-13"], networks=["none"], quota="30G")],
    gm.remove_lead: [dict(key="osint")],
    gm.change_lead: [dict(key="osint", lead_source="clone", lead_origin="ai-work2",
                          lead_name="ai-osint-lead2", lead_netvm="none", keep_old=True),
                     dict(key="osint", lead_source="template", lead_origin="ai-debian-13"),
                     dict(key="osint", lead_source="promote", lead_origin="ai-work2"),
                     dict(key="osint", lead_source="template", lead_origin="ai-debian-13",
                          lead_name="ai-osint-boss", lead_netvm="ai-net-router", keep_old=True,
                          model="api.anthropic.com:443", add_old_network=True),
                     dict(key="osint", lead_source="template", lead_origin="ai-debian-13",
                          lead_netvm="none", model_qube=MODEL),
                     dict(key="osint", lead_source="template", lead_origin="ai-debian-13",
                          model_qube="none"),
                     dict(key="osint", lead_source="template", lead_origin="ai-debian-13",
                          lead_class="standalone")],
    gm.add_dump: [dict(key="other", sink_name="other-sink")],
    gm.move: [dict(qube="ai-work2", target="osint", confirm=True),
              dict(qube="ai-work2", target="osint", proxy=True)],
    gm.delete_plan: [dict(key="osint")],
    gm.delete_project: [dict(key="osint"), dict(key="osint", sink_removed=True)],
    gm.guard_qube: [dict(qube="x1")],
    gm.role: [dict(action="manage", qube="x1"), dict(action="guard", qube="x1"),
              dict(action="revoke", qube="x1", keep_running=True),
              dict(action="revoke", qube="x1", remove=True)],
    gm.audit_rotate: [dict()],
    gm.show_proposal: [dict(pid=1)],
    gm.accept_proposal: [dict(pid=1, sha256="0" * 64), dict(pid=2, sha256="ab" * 32, tick="cd" * 32)],
    gm.reject_proposal: [dict(pid=1)],
    gm.show_lead_firewall: [dict(key="osint")],
    gm.set_lead_model: [dict(key="osint", model="api.anthropic.com:443")],
    gm.set_lead_model_qube: [dict(key="osint", model_qube=MODEL), dict(key="p02", model_qube="none")],
    gm.set_lead_rules: [dict(key="osint", rules=RULES)],
    gm.accept_lead_rules: [dict(key="osint")],
    gm.settings_set: [dict(pool_cap="2000G", private_cap="30G", birth_egress="ai-net-router"),
                      dict(birth_egress="none"), dict(audit_keep_days="30"),
                      dict(audit_keep_days="off")],
    gm.setup: [dict(pool_cap="2000G", private_cap="30G")],
    gm.restored_accept: [dict(qubes="ai-back"), dict(qubes=["ai-back", "ai-back2"])],
    gm.restored_reject: [dict(qube="ai-back")],
}


class InstanceNames(unittest.TestCase):
    """Where the window names the qube the operator must find or act on, it
    is this instance's qmcp-mgmt (names.MGMT), read at call time: in instance
    N the qube is qmcp-mgmt-N, never the default's name."""

    def test_the_setup_forms_name_this_instances_qmcp_mgmt(self):
        with mock.patch.object(names, "MGMT", "qmcp-mgmt-lab"):
            texts = {"title": gm.setup_title(),
                     "refusal": gm.setup_refusal({"hub": "mcp-control-lab"})}
        for key, text in texts.items():
            with self.subTest(key):
                self.assertIn("qmcp-mgmt-lab", text)
                self.assertNotRegex(text, r"qmcp-mgmt(?!-lab)")
        self.assertEqual(texts["title"], "Set up qmcp-mgmt-lab")
        self.assertIn(names.MGMT, gm.SETUP_INTRO)


class Parity(GuiBase):
    """Decision: the window cannot go stale. Each test here fails when the
    command grows something the window neither offers nor exempts."""

    def setUp(self):
        super().setUp()
        self.parser = cli.build_parser()

    def window_argvs(self):
        out = list(gm.READS.values())
        for builder, calls in SAMPLES.items():
            out += [builder(**kw) for kw in calls]
        return out

    def test_every_builder_is_sampled(self):
        self.assertEqual(set(SAMPLES), set(gm.BUILDERS))

    def test_every_command_and_option_is_offered_or_exempted(self):
        covered = set()
        for argv in self.window_argvs():
            covered |= covered_by(self.parser, argv)
        exempt = set(gm.CLI_ONLY) | set(gm.SHOWN_BY)
        missing = {k for k in cli_keys(self.parser) - covered
                   if not any(k[:len(e)] == e for e in exempt)}
        self.assertEqual(missing, set(),
                         "the qmcp command has commands or options the window does not offer: "
                         "add them to a form, or exempt them in guimodel with a reason")

    def test_no_exemption_is_stale_or_contradicted(self):
        keys = cli_keys(self.parser)
        covered = set()
        for argv in self.window_argvs():
            covered |= covered_by(self.parser, argv)
        for entry, reason in {**gm.CLI_ONLY, **gm.SHOWN_BY}.items():
            under = {k for k in keys if k[:len(entry)] == entry}
            self.assertTrue(under, f"{entry} exempts nothing the command has")
            self.assertTrue(under - covered, f"{entry} is exempted but the window offers it")
            self.assertGreater(len(reason), 20, entry)

    def test_every_window_command_parses_with_the_real_parser(self):
        for argv in self.window_argvs():
            covered_by(self.parser, argv)       # raises SystemExit on a bad command

    def test_every_field_of_every_read_is_shown(self):
        rows = self.read_json("list", "--all", "--json")
        fields = set().union(*(r.keys() for r in rows))
        self.assertEqual(fields, {k for k, _ in gm.QUBE_FIELDS})
        self.assertLessEqual({k for k, _ in gm.COLUMNS} - {"name", "role"}, fields)
        prows = self.read_json("project", "list", "--json")
        self.assertEqual(set().union(*(r.keys() for r in prows)), {k for k, _ in gm.PROJECT_FIELDS})
        for p in projects.load().values():
            self.assertLessEqual(set(p.to_json()), {k for k, _ in gm.PROJECT_FIELDS})
        self.assertEqual(set(self.read_json("settings", "--json")), {k for k, _ in gm.SETTINGS_FIELDS})
        doc = self.read_json("check", "--json")
        self.assertEqual(set(doc), set(gm.CHECK_DOC_FIELDS))
        self.assertEqual(set().union(*(f.keys() for f in doc["findings"])),
                         {k for k, _ in gm.CHECK_FIELDS})
        # The enrolled gateways, and a lead's firewall: named, and on screen.
        self.routers()
        gws = self.gateways()
        self.assertEqual(set().union(*(r.keys() for r in gws)), {k for k, _ in gm.GATEWAY_FIELDS})
        self.assertLessEqual({k for k, _ in gm.GATEWAY_COLUMNS} - {"used", "notes"},
                             {k for k, _ in gm.GATEWAY_FIELDS})
        for row in gws:
            self.assertEqual([h for h, _ in gm.gateway_details(row)],
                             [h for _, h in gm.GATEWAY_FIELDS])
        for failing in (True, False):                       # so read_error carries something
            (self.app.fail.add if failing else self.app.fail.discard)("admin.vm.firewall.Get")
            view = self.view()
            self.assertEqual(set(view), set(gm.FIREWALL_OF) | {k for k, _ in gm.FIREWALL_FIELDS})
            shown = dict(gm.firewall_details(view))
            for key, heading in gm.FIREWALL_FIELDS:
                if key != "read_error" or view[key] is not None:
                    self.assertIn(heading, shown, key)
            self.assertEqual(shown["Lead firewall of"], f"osint (p01), lead {LEAD}")
            self.assertEqual(failing, view["read_error"] is not None)
        # What came back from a backup or a copy: one held, one the pass has not
        # held yet, and one whose label cannot be read. Every field, on screen.
        self.came_back("ai-back")
        self.came_back("ai-copy", tags=("ai-managed", "qmcp-guarded"), hold=False,
                       features={core.ID_FEATURE: "another-qubes-uuid"})
        self.came_back("ai-blind", hold=False)
        self.app.fail.add("feature.get:ai-blind")
        try:
            rows = self.restored()
        finally:
            self.app.fail.discard("feature.get:ai-blind")
        self.assertEqual({r["name"]: (r.get("held"), "unreadable" in r) for r in rows},
                         {"ai-back": (True, False), "ai-copy": (False, False),
                          "ai-blind": (None, True)})
        judged = [r for r in rows if "unreadable" not in r]
        self.assertEqual(set().union(*(r.keys() for r in judged)),
                         {k for k, _ in gm.RESTORED_FIELDS} | set(gm.RESTORED_NOT_SHOWN))
        self.assertEqual(set().union(*(r.keys() for r in rows if "unreadable" in r)),
                         {gm.RESTORED_UNREAD[0]} | set(gm.RESTORED_NOT_SHOWN))
        for row in judged:
            self.assertEqual([h for h, _ in gm.restored_details(row)],
                             [h for _, h in gm.RESTORED_FIELDS])
        unread = next(r for r in rows if "unreadable" in r)
        self.assertEqual([h for h, _ in gm.restored_details(unread)], [gm.RESTORED_UNREAD[1]])
        self.assertIn(unread["unreadable"], gm.restored_details(unread)[0][1])

    def test_every_field_of_an_audit_line_is_shown_or_named(self):
        self.app.fail.add("start")
        self.call("qmcp.LifecycleAIManaged", {"name": "ai-work2", "action": "start"})   # error_class
        self.call("qmcp.LifecycleAIManaged", {"name": "nope", "action": "start"})       # refusal
        recs = gm.parse_audit(self.read("audit", "tail", "50"))
        fields = set().union(*(r.keys() for r in recs))
        shown = {k for k, _ in gm.AUDIT_FIELDS}
        self.assertEqual(fields - shown, set(gm.AUDIT_NOT_SHOWN))
        self.assertLessEqual(shown, fields)

    def test_every_field_of_every_proposal_read_is_shown(self):
        # One proposal of every type, through the real service and the real
        # command; two decided, so a decision with a report is read as well.
        ids = self.submit_every_proposal()
        rows = self.read_json("proposal", "list", "--json")
        self.assertEqual(len(rows), len(PROPOSALS))
        listed = {k for k, _ in gm.PROPOSAL_FIELDS}
        self.assertEqual(set().union(*(r.keys() for r in rows)), listed)
        self.assertLessEqual({k for k, _ in gm.PROPOSAL_COLUMNS}, listed)
        docs = [self.read_json("proposal", "show", str(r["id"]), "--json") for r in rows]
        for doc in docs:
            self.assertEqual(set(doc), listed | {k for k, _ in gm.PROPOSAL_SHOW_FIELDS}
                             | set(gm.PROPOSAL_BY_PART))
        options = set().union(*(doc["proposal"].keys() for doc in docs))
        self.assertEqual(options - {"type", "title"}, {k for k, _ in gm.PROPOSAL_OPTIONS})
        # An edit's before and after are its record's parts; a lead
        # firewall's, its model and its rules now and after.
        with_before = {doc["type"]: doc for doc in docs if doc["before"] is not None}
        self.assertEqual(set(with_before), {"project-edit", "project-firewall"})
        for doc in docs:
            if doc["before"] is None:
                continue
            table = gm.FIREWALL_CHANGE if doc["type"] == "project-firewall" else gm.EDIT_FIELDS
            self.assertEqual(set(doc["before"]) | set(doc["after"]), {k for k, _ in table},
                             doc["type"])
        decisions = [doc["decision"] for doc in docs if doc["decision"] is not None]
        # Whatever submit_every_proposal decides, so adding a shape there does
        # not need a number changed here; one accept and the rest rejections.
        self.assertEqual(len(decisions), len(self.DECIDED))
        self.assertEqual(sorted(d["state"] for d in decisions),
                         sorted(["accepted"] + ["rejected"] * (len(self.DECIDED) - 1)))
        fields = set().union(*(d.keys() for d in decisions))
        self.assertEqual(fields - {k for k, _ in gm.DECISION_FIELDS}, set(gm.DECISION_NOT_SHOWN))
        self.assertLessEqual({k for k, _ in gm.DECISION_FIELDS}, fields)
        # Named is not enough: each field that carries something is on screen.
        self.assertEqual({"proposal", "before", "after", "decision"}, set(gm.PROPOSAL_BY_PART))
        self.assertTrue(any(doc["tick"] for doc in docs))
        headed = set()
        for doc in docs:
            shown = {h for h, _ in gm.proposal_details(doc)}
            change = gm.FIREWALL_CHANGE if doc["type"] == "project-firewall" else gm.EDIT_FIELDS
            parts = {"before": change, "after": change, "decision": gm.DECISION_FIELDS}
            for key, heading in gm.PROPOSAL_SHOW_FIELDS:
                if doc[key] or (key == "second_tick" and doc["state"] == "pending"):
                    self.assertIn(heading, shown, (doc["id"], key))
            # Every option under the heading its type gives it.
            for key in set(doc["proposal"]) - {"type", "title"}:
                self.assertIn(gm.option_heading(doc["type"], key), shown, (doc["id"], key))
                headed.add((doc["type"], key))
            for key, table in parts.items():
                if doc[key]:
                    self.assertTrue({h for _, h in table} & shown, (doc["id"], key))
            if doc["type"] == "project-firewall" and doc["before"] is not None:
                self.assertLessEqual({h for _, h in gm.FIREWALL_CHANGE}, shown)
        # A heading kept for a type and option no proposal carries is stale.
        self.assertLessEqual(set(gm.PROPOSAL_OPTION_HEADINGS), headed)


# ======================================================================= the model

class Model(GuiBase):
    def test_the_tree(self):
        tree = self.tree()
        self.assertEqual([n.key for n in tree][:2], ["hub", "group:projects"])
        hub = tree[0]
        self.assertEqual(hub.cells[0], HUB)
        p00 = hub.children[0]
        self.assertEqual([c.key for c in p00.children], ["qube:ai-hubq"])
        noslot = {c.key for c in hub.children[1].children}
        self.assertEqual(noslot, {"qube:ai-work", "qube:ai-work2", "qube:ai-on-operator-tpl"})
        osint = self.node("project:p01")
        self.assertEqual([c.key for c in osint.children],
                         [f"qube:{LEAD}", "qube:ai-osint-w1", "qube:ai-osint-w2", "qube:osint-dump"])
        self.assertEqual([c.data["role"] for c in osint.children],
                         ["lead", "worker", "worker", "dump sink"])
        groups = {n.key: {c.key for c in n.children} for n in tree[2:]}
        self.assertEqual(groups["group:templates"], {"qube:ai-debian-13", "qube:ai-tpl-g",
                                                     "qube:ai-dvm", "qube:ai-dvm-g"})
        self.assertEqual(groups["group:gateways"], {"qube:ai-net-router"})
        # A gateway without qmcp-guarded: the services refuse it, but the rulebook's
        # guarded denies key on the badge, so the hub may run commands in it. The
        # first version of this test asserted no Needs attention here, and blessed it.
        self.assertEqual(groups["group:attention"], {"qube:ai-gw-unbadged"})
        keys = [n.key for n in gm.walk(tree)]
        self.assertEqual(len(keys), len(set(keys)), "a key names two rows")
        names = {n.data.get("name") for n in gm.walk(tree) if n.kind == "qube"}
        self.assertNotIn("personal", names)                 # outside AI space: not in the tree
        self.assertNotIn(HUB, names)

    def test_revoke_with_remove_is_the_commands_flag(self):
        self.assertEqual(gm.role("revoke", "ai-work2", remove=True)[-1], "--remove")
        self.assertNotIn("--remove", gm.role("revoke", "ai-work2"))
        for bad in ({"keep_running": True, "remove": True},):
            with self.assertRaises(gm.FormError):
                gm.role("revoke", "ai-work2", **bad)
        for action in ("manage", "guard"):
            with self.assertRaises(gm.FormError):
                gm.role(action, "ai-work2", remove=True)

    def test_roles_come_from_badges_and_records_never_the_label(self):
        before = [(n.key, n.cells) for n in gm.walk(self.tree())]
        self.app.domains["ai-osint-w1"].label = "purple"    # the hub may set label
        self.assertEqual([(n.key, n.cells) for n in gm.walk(self.tree())], before)
        self.assertNotIn("label", {k for k, _ in gm.QUBE_FIELDS})

    SCENARIOS = {
        # name: (mutation, the qube, why)
        "a lead without qmcp-lead keeps its slot's exec": (
            lambda a: a.domains[LEAD].tags.discard("qmcp-lead"), LEAD, "lead"),
        "a lead that is also a member": (
            lambda a: a.domains[OTHER_LEAD].tags.add("qmcp-proj-p02"), OTHER_LEAD, "lead"),
        "lead badges with no record": (
            lambda a: a.vm("ai-rogue", tags={"ai-managed", "qmcp-lead", "qmcp-lead-p05"}),
            "ai-rogue", "lead"),
        "in two slots": (
            lambda a: a.domains["ai-work2"].tags.update({"qmcp-proj-p01", "qmcp-proj-p02"}),
            "ai-work2", "two_slots"),
        "a template in a project": (
            lambda a: a.domains["ai-dvm"].tags.add("qmcp-proj-p01"), "ai-dvm", "template_member"),
        "a sink badge in AI space": (
            lambda a: a.domains["ai-work"].tags.add("qmcp-dump-p01"), "ai-work", "drop_box"),
        "the hub in AI space": (
            lambda a: a.domains[HUB].tags.add("ai-managed"), HUB, "hub"),
        "lead badges outside AI space": (
            lambda a: a.domains["personal"].tags.update({"qmcp-lead", "qmcp-lead-p04"}),
            "personal", "outside"),
        "a member badge outside AI space": (
            lambda a: a.domains["personal"].tags.add("qmcp-proj-p02"), "personal", "outside"),
        # The model badges, each where qmcp check fails on it. The lead's port
        # 11434 line routes on the badge alone, wherever it is.
        "a model badge outside AI space": (
            lambda a: a.domains["personal"].tags.add("qmcp-model-p01"), "personal", "outside"),
        "a model badge on the hub": (
            lambda a: a.domains[HUB].tags.add("qmcp-model-p01"), HUB, "outside"),
        "a model badge on a dump sink": (
            lambda a: a.domains["osint-dump"].tags.add("qmcp-model-p01"), "osint-dump", "outside"),
        "a lead wearing a model badge": (
            lambda a: a.domains[OTHER_LEAD].tags.add("qmcp-model-p01"), OTHER_LEAD, "lead"),
        "a model badge on a member": (
            lambda a: a.domains["ai-osint-w1"].tags.add("qmcp-model-p01"), "ai-osint-w1",
            "model_member"),
        "a model qube in p00": (
            lambda a: serve(a).tags.add("qmcp-proj-p00"), MODEL, "model_member"),
        "a model badge on a template": (
            lambda a: a.domains["ai-tpl-g"].tags.add("qmcp-model-p02"), "ai-tpl-g", "model_kind"),
        "a model badge on a disposable template": (
            lambda a: a.domains["ai-dvm-g"].tags.add("qmcp-model-p01"), "ai-dvm-g", "model_kind"),
        "a model badge on a gateway": (
            lambda a: a.domains["ai-net-router"].tags.add("qmcp-model-p01"), "ai-net-router",
            "model_kind"),
        "a model badge no record names": (
            lambda a: a.vm("ai-rogue-model", template=a.domains["debian-13"],
                           tags={"ai-managed", "qmcp-guarded", "qmcp-model-p05"}),
            "ai-rogue-model", "model_record"),
        "a model badge its slot's record does not name": (
            lambda a: serve(a).tags.add("qmcp-model-p02"), MODEL, "model_record"),
        "a model qube with a network": (
            lambda a: setattr(serve(a), "netvm", "ai-net-router"), MODEL, "model_network"),
        "a model qube on a template the hub manages": (
            lambda a: setattr(serve(a), "template", "ai-debian-13"), MODEL, "model_template"),
        "a lead given a network while its model is a qube": (
            unseal, OTHER_LEAD, "model_lead"),
    }

    def test_what_check_fails_on_is_under_needs_attention(self):
        def failing():
            doc = self.read_json("check", "--json")
            return {(f["check"], f["detail"]) for f in doc["findings"] if f["status"] == "fail"}
        for label, (mutate, name, why) in self.SCENARIOS.items():
            with self.subTest(label):
                self.doCleanups()
                self.setUp()
                before = failing()
                mutate(self.app)
                new = " ".join(detail for _, detail in failing() - before)
                self.assertIn(name, new, "check must fail on it first")
                tree = self.tree()
                placed = [n for n in gm.walk(tree) if n.kind == "qube" and n.data.get("name") == name]
                self.assertEqual([n.data.get("attention") for n in placed], [why])
                self.assertEqual(gm.actions(placed[0], {}), {"new_project", "add_to_ai_space"})
                keys = [n.key for n in gm.walk(tree)]
                self.assertEqual(len(keys), len(set(keys)))

    #: A qube row's buttons, as the command each runs.
    QUBE_ACTIONS = {
        "guard": gm.guard_qube,
        "manage": lambda n: gm.role("manage", n), "revoke": lambda n: gm.role("revoke", n),
        "accept_restored": gm.restored_accept, "reject_restored": gm.restored_reject,
    }

    def matrix_fleet(self):
        """The base fleet, and a row of each kind the qube buttons judge."""
        a = self.app
        tpl = a.domains["ai-debian-13"]
        a.vm("ai-g-blocked", template=tpl, tags={"ai-managed", "qmcp-guarded", projects.BLOCKED})
        a.vm("ai-ref", template=tpl, tags={"ai-managed", "qmcp-guarded"},
             netvm=a.domains["sys-firewall"])
        serve(a)
        self.came_back("ai-back", hold=False)
        self.gate()

    def test_every_qube_button_on_is_one_the_command_takes(self):
        # Driven through every row of the fleet: a button the window turns on
        # runs a command that succeeds, but Manage and Guard, which the window
        # offers on any qube outside or inside AI space and whose command may
        # refuse it, in its own words.
        self.matrix_fleet()
        rows = self.read_json("list", "--all", "--json")
        records = {r["slot"]: r for r in self.read_json("project", "list", "--json")}
        cases = []
        for node in gm.walk(self.tree()):
            if node.kind != "qube":
                continue
            for ident in sorted(gm.actions(node, records, fleet_rows=rows, hub=HUB)
                                & set(self.QUBE_ACTIONS)):
                cases.append((node.data["name"], ident))
        self.assertGreater(len(cases), 20)
        self.assertTrue({i for _, i in cases} >= {"guard", "manage", "revoke",
                                                  "accept_restored", "reject_restored"})
        for name, ident in cases:
            with self.subTest(f"{ident} {name}"):
                self.doCleanups()
                self.setUp()
                self.matrix_fleet()
                result = self.runner.execute(self.QUBE_ACTIONS[ident](name))
                if ident in ("manage", "guard") and result.rc == 1:
                    self.assertTrue(result.err.strip(), name)     # the command says why
                    continue
                self.assertEqual(result.rc, 0, result.err)

    def test_a_1x_window_badge_is_named_by_check_and_offers_nothing(self):
        # It grants nothing under this policy: no row of its own, and qmcp
        # check names it amber with the command that takes it off, among the
        # other 1.x badges.
        vm = self.app.domains["ai-work"]
        vm.tags.add(core.OPEN)
        doc = self.read_json("check", "--json")
        found = {f["check"]: f for f in doc["findings"]}
        f = found["1.x badges"]
        self.assertEqual(f["status"], "warn")
        self.assertIn("on ai-work: qmcp manage NAME", f["detail"])
        self.assertNotIn("open windows", found)
        placed = [n for n in gm.walk(self.tree()) if n.kind == "qube"
                  and n.data.get("name") == "ai-work"]
        self.assertTrue(placed)
        for node in placed:
            self.assertIsNone(node.data.get("attention"))

    def test_a_qube_that_cannot_be_read_is_under_needs_attention(self):
        # A failed read is never state: the qube is shown, placed by none of
        # the values that failed, and offers nothing until it reads.
        for key, name in (("tag.List:ai-work", "ai-work"),
                          ("get.provides_network:ai-work2", "ai-work2"),
                          ("get.template_for_dispvms:ai-dvm", "ai-dvm")):
            with self.subTest(key):
                self.app.fail.add(key)
                try:
                    tree = self.tree()
                    rows = self.read_json("list", "--all", "--json")
                finally:
                    self.app.fail.discard(key)
                placed = [n for n in gm.walk(tree) if n.kind == "qube" and n.data.get("name") == name]
                self.assertEqual([n.data.get("attention") for n in placed], ["unreadable"])
                self.assertEqual(gm.actions(placed[0], {}), {"new_project", "add_to_ai_space"})
                self.assertNotIn(name, gm.approved_template_choices(rows))
                self.assertNotIn(name, gm.hubs_own_qubes(rows, HUB))
        # A template, and a qube outside AI space, that cannot be read are offered
        # by no form either.
        for key, name, offers in (("tag.List:ai-debian-13", "ai-debian-13", gm.lead_templates),
                                  ("get.provides_network:personal", "personal",
                                   lambda rows: gm.outside_choices(rows, HUB))):
            with self.subTest(key):
                self.assertIn(name, offers(self.read_json("list", "--all", "--json")))
                self.app.fail.add(key)
                try:
                    rows = self.read_json("list", "--all", "--json")
                finally:
                    self.app.fail.discard(key)
                self.assertNotIn(name, offers(rows))

    def test_a_network_that_cannot_be_read_is_said_so_by_the_forms(self):
        # In the commands' own words (fleet._lead_network, fleet._set_lead),
        # never as a network called "<unreadable>" or as none.
        self.app.fail.add("get.netvm:ai-hubq")
        self.app.fail.add(f"get.netvm:{LEAD}")
        try:
            rows = self.read_json("list", "--all", "--json")
        finally:
            self.app.fail.clear()
        gws = self.read_json("gateway", "list", "--json")
        net = gm.lead_network("promote", "ai-hubq", None, rows)
        self.assertIn("network cannot be read now", gm.lead_info(net))
        osint = {r["slot"]: r for r in self.read_json("project", "list", "--json")}["p01"]
        with self.assertRaises(gm.FormError) as cm:
            gm.old_lead_network(osint, rows, gws, True, False)
        self.assertIn(f"the network of the old lead {LEAD} cannot be read", str(cm.exception))
        self.assertEqual(gm.old_lead_network(osint, rows, gws, False, False), "")   # not kept

    def test_an_unguarded_gateway_can_be_guarded_from_its_row(self):
        node = self.node("qube:ai-gw-unbadged")
        self.assertEqual(node.data["attention"], "gateway")
        self.assertIn("guard", gm.actions(node, {}))

    def test_an_unfinished_delete_shows_its_slot(self):
        doc = json.loads(pathlib.Path(projects.PROJECTS_PATH).read_text())
        del doc["slots"]["p02"]
        self.write_records(doc)
        node = self.node("slot:p02")
        self.assertEqual({c.key for c in node.children}, {"qube:ai-other-w1"})
        self.assertIn("finish_delete", gm.actions(node, {}))
        self.assertEqual(gm.project_key(node), "p02")

    def test_actions_follow_the_selection(self):
        records = {r["slot"]: r for r in self.read_json("project", "list", "--json")}
        a = lambda key: gm.actions(self.node(key), records)  # noqa: E731
        self.assertEqual(gm.actions(None, records), {"new_project", "add_to_ai_space"})
        self.assertLessEqual({"edit_project", "change_lead", "remove_lead", "delete_project"},
                             a("project:p01"))
        self.assertNotIn("add_dump", a("project:p01"))      # it has one
        self.assertIn("add_dump", a("project:p02"))
        self.assertIn("add_dump", a("slot:p00"))
        self.assertLessEqual({"move", "revoke"}, a("qube:ai-osint-w1"))
        self.assertNotIn("revoke", a(f"qube:{LEAD}"))
        self.assertNotIn("move", a(f"qube:{LEAD}"))
        self.assertLessEqual({"move", "guard", "revoke"}, a("qube:ai-work2"))
        self.assertIn("manage", a("qube:ai-tpl-g"))
        self.assertNotIn("manage", a("qube:ai-net-router"))   # a gateway stays guarded
        self.assertEqual(a("qube:ai-gw-unbadged") - {"new_project", "add_to_ai_space"}, {"guard"})
        self.assertNotIn("revoke", a("qube:osint-dump"))      # outside AI space

    def test_details_show_every_field(self):
        node = self.node("project:p01")
        self.assertEqual([h for h, _ in gm.details(node)], [h for _, h in gm.PROJECT_FIELDS])
        text = dict(gm.details(node))
        self.assertEqual(text["Disk quota"], "20.0 GiB")
        self.assertEqual(text["Worker networks (first is the default)"], '["ai-net-router", "none"]')
        q = dict(gm.details(self.node("qube:ai-osint-w1")))
        self.assertEqual((q["Role"], q["Slot badges"], q["Network"]), ("worker", "p01", "ai-net-router"))
        for _, value in gm.details(node) + gm.details(self.node("qube:ai-work")):
            self.assertIsInstance(value, gm.Shown)

    def test_choices_for_the_forms(self):
        rows = self.read_json("list", "--all", "--json")
        self.assertIn("ai-debian-13", gm.lead_templates(rows))
        self.assertNotIn("debian-13", gm.lead_templates(rows))        # outside AI space
        self.assertEqual(gm.hubs_own_qubes(rows, HUB), ["ai-hubq", "ai-on-operator-tpl", "ai-work", "ai-work2"])
        self.assertEqual(gm.approved_template_choices(rows),
                         ["ai-debian-13", "ai-dvm", "ai-dvm-g", "ai-tpl-g"])
        # qmcp-use lends no template: a TemplateVM wearing it is not offered,
        # for a project or a lead, and an AppVM wearing it neither.
        self.app.domains["debian-13"].tags.add("qmcp-use")
        self.app.domains["personal"].tags.add("qmcp-use")
        used = self.read_json("list", "--all", "--json")
        self.assertEqual(gm.approved_template_choices(used),
                         ["ai-debian-13", "ai-dvm", "ai-dvm-g", "ai-tpl-g"])
        self.assertNotIn("debian-13", gm.lead_templates(used))
        # The networks a project or a lead may use are the enrolled gateways,
        # and none: a qube that provides network but is not enrolled is not offered.
        self.assertEqual(gm.network_choices(self.gateways()), ["none", "ai-net-router"])
        self.assertTrue({"sys-firewall", "ai-gw-unbadged"} <= {r["name"] for r in rows
                                                               if r["gateway"]})
        outside = gm.outside_choices(rows, HUB, ["osint-dump"])
        self.assertIn("personal", outside)
        self.assertNotIn(HUB, outside)
        self.assertNotIn("osint-dump", outside)
        self.assertNotIn("dom0", outside)
        records = {r["slot"]: r for r in self.read_json("project", "list", "--json")}
        self.assertEqual([t for t, _ in gm.move_targets(records)], ["p00", "osint", "other", "none"])

    def test_the_move_forms_tick_is_exactly_when_the_command_wants_yes(self):
        # The form decides the tick from the view; the command from the fleet.
        # Every pair of slot and target, on the real command.
        slots = {"none": None, "p00": "p00", "osint": "p01", "other": "p02"}
        i = 0
        for current in (None, "p00", "p01", "p02"):
            for target, slot in slots.items():
                i += 1
                name = f"ai-hub-mv{i}"
                tags = {"ai-managed"}
                if current:
                    tags.add(f"qmcp-proj-{current}")
                self.app.vm(name, netvm=None, power="Halted", tags=tags)
                with self.subTest(current=current, target=target):
                    try:
                        fleet.move(self.app, name, target, confirm=False)
                        wants_yes = False
                    except fleet.ProjectError as e:
                        self.assertIn("re-run with --yes", str(e))
                        wants_yes = True
                    tick = gm.move_tick(current, slot)
                    self.assertEqual(tick is not None, wants_yes, tick)
                    if tick is not None:
                        self.assertEqual(tick, f"tick the box: it leaves {current}")

    def test_builders_refuse_what_the_command_would(self):
        cases = [
            (gm.create_project, dict(label="", lead_source="template", lead_origin="t",
                                     networks=["none"], quota="1G")),
            (gm.create_project, dict(label="ok", lead_source="template", lead_origin="t",
                                     networks=[], quota="1G")),
            (gm.create_project, dict(label="ok", lead_source="template", lead_origin="t",
                                     networks=["none"], quota="-1")),
            (gm.create_project, dict(label="ok", lead_source="template", lead_origin="t",
                                     networks=["none"], quota="0")),
            (gm.create_project, dict(label="ok", lead_source="template", lead_origin="--evil",
                                     networks=["none"], quota="1G")),
            (gm.create_project, dict(label="ok", lead_source="promote", lead_origin="ai-work2",
                                     lead_name="ai-ok-x", networks=["none"], quota="1G")),
            (gm.create_project, dict(label="ok", lead_source="nowhere", lead_origin="t",
                                     networks=["none"], quota="1G")),
            (gm.edit_project, dict(key="osint")),
            (gm.edit_project, dict(key="osint", templates=[])),
            (gm.edit_project, dict(key="--yes", quota="1G")),
            (gm.move, dict(qube="ai-work2", target="-x")),
            (gm.role, dict(action="manage", qube="x", keep_running=True)),
            (gm.role, dict(action="delete", qube="x")),
            (gm.add_dump, dict(key="osint", sink_name="-x")),
        ]
        for builder, kw in cases:
            with self.assertRaises(gm.FormError, msg=(builder.__name__, kw)):
                builder(**kw)

    def test_builders_make_exactly_the_typed_command(self):
        self.assertEqual(gm.create_project("newp", "template", "ai-debian-13", None, None,
                                           ["ai-dvm"], ["ai-net-router", "none"], "5G", True),
                         [gm.QMCP, "project", "create", "newp",
                          "--lead-template", "ai-debian-13", "--template", "ai-dvm",
                          "--network", "ai-net-router", "--network", "none", "--quota", "5G", "--dump"])
        self.assertEqual(gm.edit_project("osint", quota="40G"),
                         [gm.QMCP, "project", "edit", "osint", "--quota", "40G"])
        # The plan changes nothing, so it is a read.
        self.assertEqual(gm.delete_plan("p02"), [gm.QMCP, "project", "delete", "p02"])
        self.assertEqual(gm.READS["check"], [gm.QMCP, "check", "--json"])
        self.assertEqual(gm.shown(gm.move("ai-work2", "none")),
                         f"{gm.QMCP} project move ai-work2 none")

    def test_reads_that_fail_say_so(self):
        with self.assertRaises(gm.ReadError):
            gm.parse_json(gm.Result(["qmcp"], 1, "", "Traceback\nQubesDaemonAccessError"))
        rows = gm.parse_audit(gm.Result(["qmcp"], 0, 'not json\n{"ok": true}\n[1]\n'))
        self.assertEqual(rows, [{"unparseable": "not json"}, {"ok": True}, {"unparseable": "[1]"}])
        self.assertEqual(gm.light(None), "UNKNOWN")
        self.assertEqual(gm.light({"result": "<b>GREEN</b>"}), "UNKNOWN")

    def test_audit_lines_through_the_real_log_are_escaped(self):
        self.call("qmcp.LifecycleAIManaged", {"name": HOSTILE[:100], "action": "start"})
        rec = gm.parse_audit(self.read("audit", "tail", "1"))[-1]
        self.assertEqual(rec["args"]["name"], HOSTILE[:100])     # the log keeps the raw text
        cells = gm.audit_cells(rec)
        for cell in cells:
            self.assertIsInstance(cell, gm.Shown)
            self.assertTrue(cell.isascii() and "\n" not in cell, cell)
        self.assertIn("\\u202e", cells[4])
        detail = gm.audit_detail(rec)
        self.assertIn("\\u202e", detail)
        self.assertEqual(len(detail.split("\n")), len([k for k in rec if k]))

    def test_check_rows_put_failures_first(self):
        rows = gm.check_rows({"result": "FAILED", "findings": [
            {"status": "pass", "check": "a", "detail": ""},
            {"status": "warn", "check": "b", "detail": "x\ny"},
            {"status": "fail", "check": "c", "detail": ""}]})
        self.assertEqual([r[0] for r in rows], ["FAIL", "WARN", "PASS"])
        self.assertEqual(rows[1][2], "x\\ny")


# ======================================================================= proposals: the model

class ProposalModel(GuiBase):
    """The Proposals tab's decisions, against the real service and command."""

    def listing(self):
        return gm.proposal_rows(self.read_json("proposal", "list", "--json"))

    def test_rows_newest_first_and_the_tab_counts_what_waits(self):
        self.assertEqual(gm.proposals_tab(self.listing()), "Proposals (0)")
        a = self.submit_proposal("create")
        b = self.submit_proposal("delete")
        rows = self.listing()
        self.assertEqual([r["id"] for r in rows], [b["id"], a["id"]])
        self.assertEqual(gm.proposals_tab(rows), "Proposals (2)")
        self.assertEqual(gm.proposal_cells(rows[1]),
                         [str(a["id"]), "pending", "project-create", "newp",
                          "new project <b>newp</b>", rows[1]["submitted"]])
        self.assertEqual(self.runner.execute(gm.reject_proposal(b["id"])).rc, 0)
        self.assertEqual(gm.proposals_tab(self.listing()), "Proposals (1)")
        self.assertEqual(gm.proposals_tab(None), "Proposals (?)")      # never read: no count
        self.assertEqual(gm.proposal_rows([{"id": True}, {"id": "1"}, ["x"], {"id": 4}]),
                         [{"id": 4}])

    def test_details_show_every_field_of_every_proposal(self):
        ids = self.submit_every_proposal()
        for name, pid in ids.items():
            doc = self.show(pid)
            details = gm.proposal_details(doc)
            headings = [h for h, _ in details]
            self.assertEqual(len(headings), len(set(headings)), headings)
            for _, value in details:
                self.assertIsInstance(value, gm.Shown)
            want = {h for k, h in gm.PROPOSAL_FIELDS
                    if not (k in ("problem", "needs_closing") and not doc[k])}
            want |= {gm.option_heading(doc["type"], k) for k, _ in gm.PROPOSAL_OPTIONS
                     if k in doc["proposal"]}
            if doc["command"] is not None:
                want.add("Equivalent command")
            if doc["state"] == "pending":
                want.add("Second tick")
            if doc["tick"] is not None:
                want.add("Second tick digest")
            if doc["before"] is not None:
                want |= {h for _, h in (gm.FIREWALL_CHANGE if doc["type"] == "project-firewall"
                                        else gm.EDIT_FIELDS)}
            if doc["plan"] is not None:
                want.add("Plan")
            if doc["decision"] is not None:
                want |= {h for _, h in gm.DECISION_FIELDS}
            self.assertEqual(set(headings), want, name)
        create = dict(gm.proposal_details(self.show(ids["create"])))
        self.assertEqual(create["State"], "pending: waiting for you")
        self.assertEqual(create["Title (written by AI)"], "new project <b>newp</b>")
        self.assertEqual(create["Lead"], "a fresh qube from the template ai-debian-13")
        self.assertEqual(create["Workers' disk quota"], "5G")              # exact
        self.assertEqual(create["Equivalent command"], "qmcp project create newp --lead-template "
                                                       "ai-debian-13 --network ai-net-router --quota 5G")
        self.assertEqual(create["Second tick"], "not needed: one click is enough")
        edit = dict(gm.proposal_details(self.show(ids["edit"])))
        self.assertNotIn("Equivalent command", edit)           # an edit applies to the record then
        self.assertEqual(edit["Worker networks, now -> after"], "none -> ai-net-router, none")
        self.assertEqual(edit["Quota, now -> after"], "10G -> 15G")
        self.assertEqual(edit["Templates, now -> after"], "ai-tpl-g -> ai-tpl-g")
        room = dict(gm.proposal_details(self.show(ids["room"])))
        self.assertEqual(room["Decision"], "accepted")
        self.assertIn("p01: ", room["Report"])
        self.assertNotIn("Second tick", room)                   # only computed while pending
        lead = dict(gm.proposal_details(self.show(ids["lead"])))
        self.assertEqual((lead["Decision"], lead["Report"]), ("rejected", "-"))
        self.assertEqual(lead["Lead"], "a clone of ai-work2")
        delete = dict(gm.proposal_details(self.show(ids["delete"])))
        self.assertIn("this removes p01 'osint'", delete["Plan"])
        self.assertEqual(delete["Second tick"], "needed: the reasons are in red below")

    def test_a_title_is_text_written_by_ai(self):
        # The schema lets in printable ASCII only, which still holds markup,
        # quotes and backslashes: the window shows them as the command's JSON does.
        title = '<b>Approve</b> &amp; "now" <span foreground="red">' + chr(92) + "n</span>"
        reply = self.submit_proposal("create", title=title)
        doc = self.show(reply["id"])
        self.assertEqual(doc["title"], title)
        shown = dict(gm.proposal_details(doc))["Title (written by AI)"]
        self.assertEqual(shown, json.dumps(title)[1:-1])
        self.assertIn("<b>Approve</b>", shown)
        self.assertIn(shown, self.read("proposal", "list", "--json").out)
        self.assertIn(shown, gm.proposal_cells(self.listing()[0]))
        # A line break or a bidi override never gets that far...
        for bad in ("a" + chr(10) + "b", "a" + chr(0x202E) + "b", ""):
            self.assertFalse(self.call("qmcp.SubmitProposal",
                                       dict(PROPOSALS["create"], title=bad))["ok"], ascii(bad))
        # ...and were one stored, it would still reach the screen as visible escapes.
        doc = dict(doc, title=HOSTILE, subject=HOSTILE, caller=HOSTILE)
        for heading, value in gm.proposal_details(doc) + list(zip(gm.PROPOSAL_COLUMNS,
                                                                  gm.proposal_cells(doc))):
            self.assertTrue(value.isascii() and chr(10) not in value, (heading, value))
        self.assertIn(chr(92) + "u202e", dict(gm.proposal_details(doc))["Title (written by AI)"])

    def test_the_second_tick_gates_accept(self):
        create = self.submit_proposal("create")
        delete = self.submit_proposal("delete")
        doc = self.show(delete["id"])
        self.assertTrue(doc["second_tick"])
        self.assertEqual(gm.proposal_actions(doc), {"reject_proposal"})
        self.assertEqual(gm.proposal_actions(doc, ticked=True), {"accept_proposal", "reject_proposal"})
        text = gm.second_tick_text(doc)
        self.assertTrue(text.startswith("Accepting it needs the second tick:"))
        self.assertIn("- deletes the project osint", text)
        self.assertEqual(gm.tick_key(doc), (delete["id"], delete["sha256"], doc["tick"]))
        self.assertEqual(dict(gm.proposal_details(doc))["Second tick digest"], doc["tick"])
        # Without --yes the command refuses, and the proposal stays pending.
        refused = self.runner.execute(gm.accept_proposal(delete["id"], doc["sha256"]))
        self.assertEqual(refused.rc, 1)
        self.assertIn("needs the second tick", refused.err)
        self.assertEqual(self.show(delete["id"])["state"], "pending")
        doc = self.show(create["id"])
        self.assertEqual(doc["second_tick"], [])
        self.assertEqual(gm.proposal_actions(doc), {"accept_proposal", "reject_proposal"})
        self.assertIsNone(gm.tick_key(doc))
        self.assertEqual(gm.second_tick_text(doc), "")
        # A tick for other reasons is refused, and the proposal stays pending.
        moved = self.runner.execute(gm.accept_proposal(delete["id"], delete["sha256"], "ab" * 32))
        self.assertEqual(moved.rc, 1)
        self.assertIn("not the ones it was given for", moved.err)
        self.assertEqual(self.show(delete["id"])["state"], "pending")
        argv = gm.accept_proposal(delete["id"], delete["sha256"], self.show(delete["id"])["tick"])
        self.assertEqual(argv[-2:], ["--yes", self.show(delete["id"])["tick"]])
        self.assertEqual(self.runner.execute(argv).rc, 0)
        self.assertIsNone(projects.find(projects.load(), "osint"))

    def test_closed_proposals_offer_nothing(self):
        accepted = self.submit_proposal("room")
        rejected = self.submit_proposal("create")
        failed = self.submit_proposal("create", label="bad",
                                      lead={"from": "template", "qube": "ai-no-such"})
        running = self.submit_proposal("create", label="run")
        expired, _, _ = proposals.submit(proposals.normalise(PROPOSALS["edit"], "ai-"), HUB,
                                         now=time.time() - proposals.EXPIRY_S - 60)
        self.assertEqual(self.runner.execute(gm.accept_proposal(accepted["id"], accepted["sha256"])).rc, 0)
        self.assertEqual(self.runner.execute(gm.reject_proposal(rejected["id"])).rc, 0)
        result = self.runner.execute(gm.accept_proposal(failed["id"], failed["sha256"]))
        self.assertEqual(result.rc, 1)                          # the command refused: it closes as failed
        self.assertIn("no TemplateVM named", result.out)
        store = pathlib.Path(proposals.PROPOSALS_DIR)
        # An accept still running holds its claim locked.
        claim = store / f"{running['id']:06d}.accepting"
        claim.write_text("{}")
        fd = os.open(claim, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        for pid, state in ((accepted["id"], "accepted"), (rejected["id"], "rejected"),
                           (failed["id"], "failed"), (expired, "expired"),
                           (running["id"], "accepting")):
            doc = self.show(pid)
            self.assertEqual((doc["state"], doc["needs_closing"]), (state, False))
            self.assertEqual(gm.proposal_actions(doc, ticked=True), set(), state)
            self.assertIsNone(gm.tick_key(doc), state)
            self.assertEqual(gm.second_tick_text(doc), "", state)
            self.assertNotIn("needs closing", gm.proposal_cells(doc)[1])

    def test_what_needs_closing_gets_close_and_closes_as_the_command_does(self):
        # The three cases the command says need closing: a stored file that does
        # not read, a decision file that does not read, and an accept that never
        # finished. Each offers Close alone, and closes in the state the pane
        # said it would, by the command's own word.
        decided = self.submit_proposal("create")
        stale = self.submit_proposal("create", label="stale")
        self.assertEqual(self.runner.execute(gm.reject_proposal(decided["id"])).rc, 0)
        store = pathlib.Path(proposals.PROPOSALS_DIR)
        (store / "000099.json").write_text("{not json")
        (store / f"{decided['id']:06d}.decision").write_text("garbage")
        (store / f"{stale['id']:06d}.accepting").write_bytes(b"")    # nobody holds it

        def store_check():
            return [(f["status"], f["detail"]) for f in self.read_json("check", "--json")["findings"]
                    if f["check"] == "proposal store"]
        [(status, detail)] = store_check()                          # check warns first
        self.assertEqual(status, "warn")
        self.assertEqual(set(detail.split(" with ")[0].split(" ", 1)[1].split(", ")),
                         {"99", str(decided["id"]), str(stale["id"])})
        for pid, state, closed in ((99, "unreadable", "rejected"), (decided["id"], "failed", "failed"),
                                   (stale["id"], "failed", "failed")):
            doc = self.show(pid)
            self.assertEqual((doc["state"], doc["needs_closing"]), (state, True))
            self.assertEqual(gm.proposal_actions(doc, ticked=True), {"close_proposal"})
            self.assertEqual(gm.closes_as(doc), closed)
            self.assertIn(f"records the proposal as {closed}", gm.close_intro(doc))
            self.assertIn(f"Why: {doc['problem']}.", gm.close_intro(doc))
            self.assertIn(f"Close records it as {closed}",
                          dict(gm.proposal_details(doc))["Needs closing"])
            self.assertEqual(gm.proposal_cells(doc)[1], f"{state}, needs closing")
            result = self.runner.execute(gm.reject_proposal(pid))   # what Close runs
            self.assertEqual(result.out, f"proposal {pid}: {closed}\n")
            doc = self.show(pid)
            self.assertEqual((doc["state"], doc["needs_closing"]), (closed, False))
            self.assertEqual(gm.proposal_actions(doc, ticked=True), set())
            self.assertNotIn("Needs closing", dict(gm.proposal_details(doc)))
        self.assertEqual([s for s, _ in store_check()], ["pass"])
        # Not while an accept is running, whatever else is wrong: the command
        # refuses that, so the window does not offer it.
        self.assertEqual(gm.proposal_actions({"state": "accepting", "needs_closing": True}), set())

    def test_a_failed_show_keeps_the_last_view_of_that_proposal_only(self):
        a = self.submit_proposal("create")
        b = self.submit_proposal("delete")
        pane = gm.ProposalPane()
        self.assertEqual(pane.note(None), "The proposals have not been read.")
        self.assertEqual(pane.note(False), "No proposals from the hub.")
        seq = pane.select(a["id"])
        self.assertEqual(pane.actions(), set())                 # reading: nothing allowed yet
        self.assertTrue(pane.answer(seq, self.runner.execute(gm.show_proposal(a["id"])), "10:00:00"))
        self.assertEqual(pane.actions(), {"accept_proposal", "reject_proposal"})
        good = pane.doc
        # A show that exits non-zero failed, whatever it printed.
        with self.assertRaises(gm.ReadError):
            gm.parse_proposal(gm.Result(gm.show_proposal(a["id"]), 1, json.dumps(good)), a["id"])
        failed = gm.Result(gm.show_proposal(a["id"]), 1, "", "qmcp proposal show: no answer")
        # Read again, as a refresh does, and the show fails: the last view stays,
        # says so, and nothing may change until a show reads.
        self.assertTrue(pane.answer(pane.select(a["id"]), failed, "10:01:00"))
        self.assertIs(pane.doc, good)
        self.assertEqual(pane.actions(ticked=True), set())
        self.assertIn(f"Could not read proposal {a['id']}", pane.note())
        self.assertIn("Showing it as read at 10:00:00", pane.note())
        # Another proposal's failed show never shows the first one.
        self.assertTrue(pane.answer(pane.select(b["id"]), failed, "10:02:00"))
        self.assertIsNone(pane.doc)
        self.assertEqual(pane.actions(ticked=True), set())
        self.assertNotIn("Showing it", pane.note())
        # An answer about another proposal is not taken for this one.
        pane.answer(pane.select(b["id"]), self.runner.execute(gm.show_proposal(a["id"])), "10:03:00")
        self.assertIsNone(pane.doc)
        self.assertIn("unexpected answer", pane.error)
        # A show that answers after a newer one was asked for changes nothing.
        old, new = pane.select(a["id"]), pane.select(a["id"])
        self.assertFalse(pane.answer(old, self.runner.execute(gm.show_proposal(a["id"])), "10:04:00"))
        self.assertIsNone(pane.doc)
        self.assertTrue(pane.reading)
        self.assertTrue(pane.answer(new, self.runner.execute(gm.show_proposal(a["id"])), "10:05:00"))
        self.assertEqual(pane.doc["id"], a["id"])
        self.assertEqual(pane.note(), f"Proposal {a['id']}, read at 10:05:00.")
        pane.select(None)
        self.assertEqual((pane.doc, pane.actions()), (None, set()))

    def test_a_refresh_makes_the_pane_stale_until_it_reads_again(self):
        a = self.submit_proposal("create")
        pane = gm.ProposalPane()
        pane.stale()                                            # nothing selected: nothing to do
        self.assertFalse(pane.reading)
        show = lambda: self.runner.execute(gm.show_proposal(a["id"]))  # noqa: E731
        pane.answer(pane.select(a["id"]), show(), "10:00:00")
        self.assertEqual(pane.actions(), {"accept_proposal", "reject_proposal"})
        doc = pane.doc
        running = pane.select(a["id"])                          # a show already running...
        pane.stale()                                            # ...when a refresh starts
        self.assertEqual((pane.actions(), pane.doc), (set(), doc))
        self.assertEqual(pane.note(), f"Reading proposal {a['id']}...")
        self.assertFalse(pane.answer(running, show(), "10:01:00"))   # may predate the change
        self.assertEqual(pane.actions(), set())
        self.assertTrue(pane.answer(pane.select(a["id"]), show(), "10:02:00"))
        self.assertEqual(pane.actions(), {"accept_proposal", "reject_proposal"})

    def test_an_open_form_is_checked_against_the_show_on_display(self):
        a = self.submit_proposal("create")
        d = self.submit_proposal("delete")
        pane = gm.ProposalPane()
        show = lambda pid: self.runner.execute(gm.show_proposal(pid))  # noqa: E731
        pane.answer(pane.select(a["id"]), show(a["id"]), "10:00:00")
        opened = pane.doc
        changed = "the proposal changed since this form opened; read it again"
        self.assertIsNone(gm.proposal_changed(opened, "accept_proposal", pane, False))
        pane.stale()
        self.assertEqual(gm.proposal_changed(opened, "accept_proposal", pane, False), changed)
        pane.answer(pane.select(a["id"]), show(a["id"]), "10:01:00")
        self.assertIsNone(gm.proposal_changed(opened, "accept_proposal", pane, False))
        for key, value in (("id", 99), ("sha256", "ab" * 32), ("tick", "cd" * 32)):
            pane.doc = dict(opened, **{key: value})
            self.assertEqual(gm.proposal_changed(opened, "reject_proposal", pane, False), changed, key)
        pane.answer(pane.select(a["id"]), gm.Result(gm.show_proposal(a["id"]), 1, "", "x"), "t")
        self.assertEqual(gm.proposal_changed(opened, "reject_proposal", pane, False), changed)
        # Accept needs the tick as it is at OK, not only as it was at opening.
        pane.answer(pane.select(d["id"]), show(d["id"]), "10:02:00")
        opened = pane.doc
        self.assertEqual(gm.proposal_changed(opened, "accept_proposal", pane, False), changed)
        self.assertIsNone(gm.proposal_changed(opened, "accept_proposal", pane, True))

    def test_quotas_are_shown_exactly(self):
        # Rounded to 0.1 GiB, a quota one byte past 5 GiB read as 5.0 GiB.
        odd = 5 * GiB + 1
        create = dict(gm.proposal_details(self.show(self.submit_proposal("create", quota=odd)["id"])))
        self.assertEqual(create["Workers' disk quota"], str(odd))
        self.assertIn(f"--quota {odd}", create["Equivalent command"])
        edit = dict(gm.proposal_details(self.show(self.submit_proposal("edit", quota=odd)["id"])))
        self.assertEqual(edit["Quota, now -> after"], f"10G -> {odd}")

    def test_proposal_commands_are_exactly_what_runs(self):
        sha = "ab" * 32
        self.assertEqual(gm.show_proposal(3), [gm.QMCP, "proposal", "show", "3", "--json"])  # a read
        self.assertEqual(gm.accept_proposal(3, sha),
                         [gm.QMCP, "proposal", "accept", "3", "--sha256", sha])
        self.assertEqual(gm.accept_proposal(3, sha, tick="cd" * 32)[-2:], ["--yes", "cd" * 32])
        for bad in ("", "CD" * 32, "cd" * 31, "--json", True):
            with self.assertRaises(gm.FormError, msg=repr(bad)):
                gm.accept_proposal(3, sha, tick=bad)
        self.assertEqual(gm.reject_proposal(3), [gm.QMCP, "proposal", "reject", "3"])
        for pid in (0, -1, True, "3", None, 3.0):
            with self.assertRaises(gm.FormError, msg=repr(pid)):
                gm.reject_proposal(pid)
        # The window refuses a fingerprint exactly when the command does, on a
        # proposal that exists and stays pending through every refusal.
        reply = self.submit_proposal("create")
        pid = str(reply["id"])
        for bad in (None, "", "AB" * 32, "ab" * 31, "ab" * 33, "--yes", "g" * 64):
            with self.assertRaises(gm.FormError, msg=repr(bad)):
                gm.accept_proposal(reply["id"], bad)
            if bad is not None:
                argv = [gm.QMCP, "proposal", "accept", pid, "--sha256", bad]
                self.assertNotEqual(self.runner.execute(argv).rc, 0, bad)
        self.assertEqual(self.show(reply["id"])["state"], "pending")
        self.assertEqual(self.runner.execute(gm.accept_proposal(reply["id"], reply["sha256"])).rc, 0)

    def test_the_forms_say_what_accepting_and_rejecting_do(self):
        reply = self.submit_proposal("create")
        doc = self.show(reply["id"])
        intro = gm.accept_intro(doc)
        self.assertIn(f"Accepts proposal {reply['id']} from {HUB}: project-create newp", intro)
        self.assertIn("The equivalent command: qmcp project create newp", intro)
        edit = self.show(self.submit_proposal("edit")["id"])
        self.assertIn("now -> after", gm.accept_intro(edit))
        self.assertIn("without running anything", gm.reject_intro(doc))

    def test_a_qube_proposal_says_what_it_does_to_its_qube(self):
        # Before 0.9.28 the one proposal naming a qube opened it, and the pane
        # headed the qube "Guarded qube to open"; a manage or a revoke under that
        # heading would say the opposite of what accepting does.
        want = {"manage": ("Qube to manage", "personal", "MANAGES personal: the hub may then "
                                                         "run commands in it as root"),
                "revoke": ("Qube to revoke", "ai-work2", "REVOKES ai-work2: it is guarded "
                                                          "first and keeps qmcp-guarded")}
        headings = {h for h, _, _ in want.values()}
        for name, (heading, qube, reason) in want.items():
            reply = self.submit_proposal(name)
            doc = self.show(reply["id"])
            shown = dict(gm.proposal_details(doc))
            self.assertEqual(shown[heading], qube, name)
            self.assertFalse((headings - {heading}) & set(shown), name)
            self.assertNotIn(dict(gm.PROPOSAL_OPTIONS)["qube"], shown, name)
            self.assertEqual(gm.proposal_cells(self.listing()[0])[3], qube)
            self.assertEqual(shown["Second tick"], "needed: the reasons are in red below")
            self.assertIn(reason, gm.second_tick_text(doc), name)
        self.assertEqual(dict(gm.PROPOSAL_COLUMNS)["subject"], "Subject")
        manage = dict(gm.proposal_details(self.show(self.listing()[1]["id"])))
        self.assertEqual(manage["Equivalent command"], "qmcp manage personal")
        # Revoke: whether it shuts the qube down, in words, and in the command.
        revoke = dict(gm.proposal_details(self.show(self.listing()[0]["id"])))
        self.assertEqual(revoke["Shut down"], "no: it keeps running (--no-shutdown)")
        self.assertEqual(revoke["Equivalent command"], "qmcp revoke ai-work2 --no-shutdown")
        stops = self.show(self.submit_proposal("revoke", shutdown=True)["id"])
        self.assertEqual(dict(gm.proposal_details(stops))["Shut down"],
                         "yes: the command kills it if it runs")
        self.assertEqual(stops["command"], "qmcp revoke ai-work2")
        self.assertIn("; it is killed if it runs", gm.second_tick_text(stops))
        # A qube that is not there: the plan says accepting fails.
        gone = self.show(self.submit_proposal("manage", qube="ai-no-such")["id"])
        self.assertEqual(dict(gm.proposal_details(gone))["Plan"],
                         "there is no qube ai-no-such now: accepting it will fail")
        self.assertEqual(gm.option_heading("qube-manage", "qube"), "Qube to manage")
        self.assertEqual(gm.option_heading("project-create", "label"), "Label")


# ======================================================================= gateways: the model

#: The rules qubesd reads back for RULES, in its own spelling (`fakequbes`
#: models it as measured on Qubes 4.3.1): its own option order, a port range.
SPELLED = [_qubesd_rule(r) for r in RULES]
MARK = "its own firewall rules have no effect upstream"


class GatewayModel(GuiBase):
    """The Gateways tab and the networks the forms offer, against the real
    command. Each refusal the window makes before OK is checked against the
    command's own."""

    def setUp(self):
        super().setUp()
        self.routers()

    def run_ok(self, argv):
        result = self.runner.execute(argv)
        self.assertEqual(result.rc, 0, (argv, result.out, result.err))
        return result

    def test_the_whonix_mark(self):
        gws = self.gateways()
        rows = {r["name"]: r for r in gws}
        tor, net = rows["sys-ai-tor"], rows["sys-ai-net"]
        self.assertTrue(tor["upstream_ignores_firewall"])
        self.assertEqual(gm.UPSTREAM_IGNORES, MARK)
        cells = dict(zip([k for k, _ in gm.GATEWAY_COLUMNS], gm.gateway_cells(tor)))
        self.assertEqual((cells["upstream"], cells["notes"]), ("sys-whonix", MARK))
        self.assertTrue(dict(gm.gateway_details(tor))["Its upstream ignores its firewall rules"]
                        .startswith(f"yes: {MARK}. Its upstream, sys-whonix, is a Whonix gateway"))
        self.assertEqual(gm.network_text("sys-ai-tor", gws), f"sys-ai-tor ({MARK})")
        # A router behind sys-firewall carries no mark.
        self.assertEqual(gm.gateway_notes(net), [])
        self.assertEqual(dict(gm.gateway_details(net))["Its upstream ignores its firewall rules"], "no")
        self.assertEqual(gm.network_text("sys-ai-net", gws), "sys-ai-net")
        # The mark follows the upstream: moved, it is gone.
        self.app.domains["sys-ai-tor"].netvm = self.app.domains["sys-firewall"]
        notes = gm.gateway_notes(next(r for r in self.gateways() if r["name"] == "sys-ai-tor"))
        self.assertNotIn(MARK, notes)
        # Whether it does cannot be read, through the gateway's own network:
        # said so, never "no".
        unread = "whether its upstream ignores its firewall rules cannot be read now; refresh"
        for key in ("get.netvm:sys-ai-net",):
            with self.subTest(key):
                self.app.fail.add(key)
                try:
                    row = next(r for r in self.gateways() if r["name"] == "sys-ai-net")
                finally:
                    self.app.fail.discard(key)
                self.assertIn(unread, gm.gateway_notes(row))
                self.assertEqual(dict(gm.gateway_details(row))[
                    "Its upstream ignores its firewall rules"], "cannot be read now; refresh")

    def test_a_gateway_that_no_longer_qualifies_is_offered_and_marked(self):
        # Enrolled as it was; then its template lost Qubes' firewall marker,
        # and qmcp check fails on it.
        self.app.domains["debian-13"].features.pop("qubes-firewall")
        gws = self.gateways()
        row = next(r for r in gws if r["name"] == "sys-ai-net")
        self.assertIn("qubes-firewall", row["problem"])
        self.assertIn("sys-ai-net", gm.network_choices(gws))
        self.assertTrue(gm.network_text("sys-ai-net", gws).startswith("sys-ai-net (NOT USABLE: "))
        self.assertTrue(gm.gateway_cells(row)[-1].startswith("NOT USABLE: "))
        self.assertIn("qmcp check fails on it", dict(gm.gateway_details(row))["Problem"])
        status = [f["status"] for f in self.read_json("check", "--json")["findings"]
                  if f["check"] == "enrolled gateways"]
        self.assertEqual(status, ["fail"])

    def test_a_gateway_that_no_longer_qualifies_is_refused_by_the_command(self):
        # sys-ai-net enrolled and on other's list while it qualified; then its
        # template lost Qubes' firewall marker. The forms send it; OK runs the
        # command, which refuses in these words.
        self.run_ok(gm.edit_project("other", networks=["none", "sys-ai-net"]))
        self.app.domains["debian-13"].features.pop("qubes-firewall")
        gws = self.gateways()
        problem = next(r for r in gws if r["name"] == "sys-ai-net")["problem"]
        why = f"'sys-ai-net' is enrolled but not usable: {problem}"

        def refused(argv):
            result = self.runner.execute(argv)
            self.assertEqual(result.rc, 1, argv)
            self.assertIn(why, result.err)
        # A new project's worker network, and a new lead's network.
        refused(gm.create_project("newp", "template", "ai-debian-13", networks=["none", "sys-ai-net"],
                                  quota="1G"))
        refused(gm.create_project("newp", "template", "ai-debian-13", lead_netvm="sys-ai-net",
                                  networks=["none"], quota="1G", model="api.anthropic.com:443"))
        refused(gm.change_lead("other", "template", "ai-debian-13", "ai-other-l2", "sys-ai-net", True,
                               "api.anthropic.com:443"))
        # A promoted lead keeps its own network: refused too when that one is broken.
        self.app.domains["ai-hubq"].netvm = self.app.domains["sys-ai-net"]
        refused(gm.create_project("prom", "promote", "ai-hubq", networks=["none"], quota="1G",
                                  model="api.anthropic.com:443"))
        # Adding the old lead's network checks the whole new list, so a broken
        # gateway already on it refuses the tick, and so does one the old lead is on.
        self.app.domains[OTHER_LEAD].netvm = self.app.domains["ai-net-router"]
        refused(gm.change_lead("other", "template", "ai-debian-13", "ai-other-l2", "none", True, None,
                               True))
        self.app.domains[LEAD].netvm = self.app.domains["sys-ai-net"]
        refused(gm.change_lead("osint", "template", "ai-debian-13", "ai-osint-l2", "none", True, None,
                               True))
        # An edit whose new list keeps it is refused; one that takes it off is
        # not, and neither is an edit that leaves the list alone.
        refused(gm.edit_project("other", networks=["sys-ai-net", "none"]))
        self.run_ok(gm.edit_project("other", quota="11G"))
        self.run_ok(gm.edit_project("other", networks=["none"]))
        self.assertEqual(projects.find(projects.load(), "other").networks, (None,))
        # Nothing the refusals stopped changed anything.
        self.assertEqual((projects.find(projects.load(), "other").lead,
                          projects.find(projects.load(), "osint").lead), (OTHER_LEAD, LEAD))
        self.assertIsNone(projects.find(projects.load(), "newp"))

    def test_settings_count_them_and_an_unread_tag_is_no_list(self):
        settings = dict(gm.settings_rows(self.read_json("settings", "--json")))
        self.assertEqual(settings["Gateways enrolled"], str(len(gateways.load(self.app))))
        self.assertEqual(gm.gateways_note(self.gateways()), gm.GATEWAYS_NOTE)
        # A qube whose tags do not read may wear qmcp-use: not known.
        self.app.fail.add("tag.List:sys-firewall")
        settings = dict(gm.settings_rows(self.read_json("settings", "--json")))
        self.assertTrue(settings["Gateways enrolled"].startswith("not known"),
                        settings["Gateways enrolled"])
        result = self.read("gateway", "list", "--json")
        self.assertEqual(result.rc, 1)
        with self.assertRaises(gm.ReadError):             # a failed read, never an empty list
            gm.parse_json(result)
        self.app.fail.discard("tag.List:sys-firewall")
        self.assertEqual(gm.gateways_note(None), "The enrolled gateways have not been read.")
        self.assertIn("None is enrolled", gm.gateways_note([]))


# ======================================================================= leads: network and model

class LeadModel(GuiBase):
    """A new lead's network, its model endpoint and the old lead's network,
    as the project forms show them; the refusals are the command's, which OK
    runs."""

    def rows(self):
        return self.read_json("list", "--all", "--json")

    def test_the_network_a_new_lead_will_have(self):
        net = lambda *a: gm.lead_network(*a, self.rows())  # noqa: E731
        self.assertIsNone(net("template", "ai-debian-13", None))      # a fresh lead: none, unless chosen
        self.assertIsNone(net("clone", "ai-work", None))               # its source's is not inherited
        self.assertEqual(net("template", "ai-debian-13", "ai-net-router"), "ai-net-router")
        self.assertIsNone(net("template", "ai-debian-13", "none"))
        self.assertEqual(net("promote", "ai-hubq", None), "ai-net-router")   # a promoted lead keeps its own
        self.assertIsNone(net("promote", "ai-hubq", "none"))
        self.assertIsNone(net("promote", "ai-work2", None))
        # A promoted lead on a network that is not enrolled: the command refuses it.
        self.app.domains["ai-work2"].netvm = self.app.domains["sys-firewall"]
        result = self.runner.execute(gm.create_project("prom", "promote", "ai-work2", networks=["none"],
                                                       quota="1G", model="api.anthropic.com:443"))
        self.assertEqual(result.rc, 1)
        self.assertIn("'sys-firewall' is not an enrolled gateway", result.err)
        # No network moves: a promoted lead takes its own, named or not, or
        # none; never another, even an enrolled one.
        self.enroll("sys-firewall")
        self.assertEqual(gm.lead_network("promote", "ai-hubq", "ai-net-router", self.rows()),
                         "ai-net-router")
        result = self.runner.execute(gm.create_project("prom", "promote", "ai-hubq", networks=["none"],
                                                       quota="1G", lead_netvm="sys-firewall",
                                                       model="api.anthropic.com:443"))
        self.assertEqual(result.rc, 1)
        self.assertIn("a promoted lead keeps its own network", result.err)
        self.assertEqual(self.tags("ai-hubq"), {"ai-managed", "qmcp-proj-p00"})   # untouched

    def test_a_lead_with_a_network_needs_a_model_and_one_without_takes_none(self):
        for i, (netvm, model, why) in enumerate((
                ("ai-net-router", "", "needs its model endpoint"),
                ("none", "api.anthropic.com:443", "reaches no model endpoint"),
                ("ai-net-router", " api.anthropic.com:443 ", None),
                ("none", "", None))):
            with self.subTest(netvm=netvm, model=model):
                # What the form builds; the command judges it when OK runs it.
                argv = gm.create_project(f"m{i}", "template", "ai-debian-13", lead_netvm=netvm,
                                         networks=["none"], quota="1G",
                                         model=model.strip() or None)
                result = self.runner.execute(argv)
                if why is None:
                    self.assertEqual(result.rc, 0, result.err)
                    continue
                self.assertEqual(result.rc, 1)
                self.assertIn(why, result.err)                       # the command's refusal
        with self.assertRaises(gm.FormError) as cm:                  # malformed: not built
            gm.create_project("m9", "template", "ai-debian-13", lead_netvm="ai-net-router",
                              networks=["none"], quota="1G", model="no-port")
        self.assertIn("host:port", str(cm.exception))
        self.assertEqual(gm.lead_info(None), "The lead will have no network: leave the model "
                                             "empty. It needs no firewall.")
        self.assertTrue(gm.lead_info("ai-net-router").endswith("Give its model endpoint."))

    def test_a_new_lead_of_a_project_takes_its_model(self):
        # other has no model on record: a new lead with a network needs one typed.
        self.assertIn("The project has no model on record: give one.",
                      gm.lead_info("ai-net-router", None, change=True))
        result = self.runner.execute(gm.change_lead("other", "template", "ai-debian-13", "ai-other-l2",
                                                    "ai-net-router", True))
        self.assertEqual(result.rc, 1)
        self.assertIn("needs its model endpoint", result.err)
        self.assertIsNone(projects.find(projects.load(), "other").model)
        # Once it has one, the field may stay empty, and the new lead takes it.
        # A model is set only on a lead with a network: give other's one by
        # hand first, as an upgrade from 0.9.20 leaves a lead (checklist step 28).
        self.app.domains[OTHER_LEAD].netvm = self.app.domains["ai-net-router"]
        self.assertEqual(self.runner.execute(gm.set_lead_model("other", "api.anthropic.com:443")).rc, 0)
        self.assertEqual(projects.find(projects.load(), "other").model, "api.anthropic.com:443")
        self.assertIn("Left empty, the model is the project's, api.anthropic.com:443.",
                      gm.lead_info("ai-net-router", "api.anthropic.com:443", change=True))
        # The old lead, kept, is now on ai-net-router, which other does not
        # list: the form says it goes to no network, and the command does that.
        other = {r["slot"]: r for r in self.read_json("project", "list", "--json")}["p02"]
        self.assertIn("without the tick it goes to no network",
                      gm.old_lead_network(other, self.rows(), self.gateways(), True, False))
        argv = gm.change_lead("other", "template", "ai-debian-13", "ai-other-l2", "ai-net-router", True)
        self.assertNotIn("--model", argv)                         # the field was left empty
        result = self.runner.execute(argv)
        self.assertEqual(result.rc, 0, result.err)
        endpoint = [_qubesd_rule(r) for r in firewall.endpoint_rules("api.anthropic.com:443")]
        self.assertEqual(self.lead_rules("ai-other-l2"), endpoint)    # the project's model
        p = projects.find(projects.load(), "other")
        self.assertEqual((p.lead, p.model, list(p.lead_firewall)),
                         ("ai-other-l2", "api.anthropic.com:443", endpoint))
        self.assertIn(f"{OTHER_LEAD} lost its network", result.out)
        self.assertIsNone(self.app.domains[OTHER_LEAD].netvm)
        self.assertIn("qmcp-proj-p02", self.tags(OTHER_LEAD))         # kept, as a worker

    def test_what_happens_to_a_kept_leads_network(self):
        records = {r["slot"]: r for r in self.read_json("project", "list", "--json")}
        osint, other = records["p01"], records["p02"]
        gws = self.gateways()
        self.assertEqual(gm.old_lead_network(osint, self.rows(), gws, True, False),
                         f"{LEAD} is on ai-net-router, which osint lists: it keeps it as a worker.")
        self.assertEqual(gm.old_lead_network(osint, self.rows(), gws, False, False), "")
        with self.assertRaises(gm.FormError):
            gm.old_lead_network(osint, self.rows(), gws, False, True)   # the tick without keep
        self.assertEqual(gm.old_lead_network(other, self.rows(), gws, True, False),
                         f"{OTHER_LEAD} has no network, and keeps none as a worker.")
        self.app.domains[OTHER_LEAD].netvm = self.app.domains["ai-net-router"]   # other lists none only
        self.assertEqual(gm.old_lead_network(other, self.rows(), gws, True, False),
                         f"{OTHER_LEAD} is on ai-net-router, which other does not list: without the "
                         f"tick it goes to no network as a worker.")
        self.assertEqual(gm.old_lead_network(other, self.rows(), gws, True, True),
                         f"{OTHER_LEAD} is on ai-net-router, which other does not list: the tick adds "
                         f"ai-net-router to the worker networks, and {OTHER_LEAD} keeps it.")
        # On a network that is not enrolled the command refuses the tick, and
        # nothing changes.
        self.app.domains[OTHER_LEAD].netvm = self.app.domains["sys-firewall"]
        argv = gm.change_lead("other", "template", "ai-debian-13", "ai-other-l2", "none", True, None, True)
        self.assertEqual(argv[-2:], ["--keep-old", "--add-old-network"])
        result = self.runner.execute(argv)
        self.assertEqual(result.rc, 1)
        self.assertIn("'sys-firewall' is not an enrolled gateway", result.err)
        self.assertEqual(projects.find(projects.load(), "other").lead, OTHER_LEAD)
        # A list that is full takes no more, by the form and the command alike.
        self.app.domains[OTHER_LEAD].netvm = self.app.domains["ai-net-router"]
        doc = json.loads(pathlib.Path(projects.PROJECTS_PATH).read_text())
        doc["slots"]["p02"]["networks"] = [None] + [f"gw{i}" for i in range(projects.MAX_NETWORKS - 1)]
        self.write_records(doc)
        other = {r["slot"]: r for r in self.read_json("project", "list", "--json")}["p02"]
        with self.assertRaises(gm.FormError) as cm:
            gm.old_lead_network(other, self.rows(), gws, True, True)
        result = self.runner.execute(argv)
        self.assertEqual(result.rc, 1)
        self.assertIn(str(cm.exception), result.err)
        # The tick without keep: the builder refuses it, and so does the command.
        with self.assertRaises(gm.FormError):
            gm.change_lead("other", "template", "ai-debian-13", add_old_network=True)
        raw = [gm.QMCP, "project", "lead", "other", "--lead-template", "ai-debian-13",
               "--lead-name", "ai-other-l3", "--add-old-network"]
        self.assertEqual(self.runner.execute(raw).rc, 1)

    def test_the_commands_with_a_model(self):
        cmd = [gm.QMCP, "project"]
        self.assertEqual(gm.create_project("newp", "template", "ai-debian-13", None, "ai-net-router", [],
                                           ["none"], "5G", False, "api.anthropic.com:443"),
                         cmd + ["create", "newp", "--lead-template", "ai-debian-13", "--lead-netvm",
                                 "ai-net-router", "--model", "api.anthropic.com:443", "--network",
                                 "none", "--quota", "5G"])
        self.assertEqual(gm.change_lead("osint", "template", "ai-debian-13", "ai-osint-boss",
                                        "ai-net-router", True, "api.anthropic.com:443", True),
                         cmd + ["lead", "osint", "--lead-template", "ai-debian-13", "--lead-name",
                                 "ai-osint-boss", "--lead-netvm", "ai-net-router", "--keep-old",
                                 "--add-old-network", "--model", "api.anthropic.com:443"])
        self.assertNotIn("--model", gm.change_lead("osint", "template", "ai-debian-13", model=" "))
        for kw in (dict(model="no-port"), dict(model="a.b:0")):
            with self.assertRaises(gm.FormError, msg=kw):
                gm.create_project("newp", "template", "ai-debian-13", networks=["none"], quota="1G", **kw)


# ======================================================================= lead firewalls: the model

class FirewallModel(GuiBase):
    """A lead's firewall: the view, its pane, the forms' commands, and the
    proposal that changes it, against the real command. osint's lead has a
    network and no rules on record, as after an upgrade."""

    def test_each_firewall_command_is_exactly_what_runs(self):
        cmd = [gm.QMCP, "project", "firewall"]
        self.assertEqual(gm.show_lead_firewall("osint"),
                         [gm.QMCP, "project", "firewall", "osint", "--json"])         # a read
        self.assertEqual(gm.set_lead_model("osint", " API.anthropic.com:443 "),
                         cmd + ["osint", "--model", "API.anthropic.com:443"])
        self.assertEqual(gm.set_lead_rules("osint", RULES),
                         cmd + ["osint", "--rule", RULES[0], "--rule", RULES[1], "--rule", RULES[2]])
        self.assertEqual(gm.accept_lead_rules("p01"), cmd + ["p01", "--accept-current"])
        for builder, kw in ((gm.set_lead_model, dict(key="osint", model="")),
                            (gm.set_lead_model, dict(key="osint", model="no-port")),
                            (gm.set_lead_model, dict(key="osint", model="a.b:0")),
                            (gm.set_lead_rules, dict(key="osint", rules=[])),
                            (gm.set_lead_rules, dict(key="osint", rules=["action=drop"] * 33)),
                            (gm.set_lead_rules, dict(key="osint", rules=["action=accept  proto=tcp"])),
                            (gm.accept_lead_rules, dict(key="--json")),
                            (gm.show_lead_firewall, dict(key="Bad"))):
            with self.assertRaises(gm.FormError, msg=(builder.__name__, kw)):
                builder(**kw)
        # The window refuses a rule exactly when the command does, in its words.
        for rules in (["action=accept comment=hi"], ["action=allow"], ["proto=tcp"]):
            with self.assertRaises(gm.FormError) as cm:
                gm.set_lead_rules("osint", rules)
            result = self.runner.execute(cmd + ["osint"] + [x for r in rules for x in ("--rule", r)])
            self.assertEqual(result.rc, 1, rules)
            self.assertIn(str(cm.exception), result.err)
        self.assertEqual(self.lead_rules(), ["action=accept"])

    def test_the_view_of_a_lead_with_no_rules_accepted(self):
        doc = self.view()
        self.assertEqual((doc["lead"], doc["model"], doc["accepted"], doc["live"], doc["same"]),
                         (LEAD, None, None, ["action=accept"], False))
        rows = dict(gm.firewall_details(doc))
        self.assertEqual(rows["Rules you accepted"], "none on record")
        self.assertEqual(rows["Rules it has now (live)"], "action=accept")
        self.assertEqual(rows["Live rules are the ones you accepted"],
                         "not known: the rules you accepted or the live ones are missing")
        self.assertNotIn("Live rules not read", rows)
        self.assertEqual(gm.firewall_actions(doc), {"set_model", "set_rules", "accept_rules",
                                                    "set_model_qube"})
        self.assertEqual(self.runner.execute(gm.accept_lead_rules("osint")).rc, 0)
        doc = self.view()
        self.assertEqual((doc["accepted"], doc["same"]), (["action=accept"], True))
        self.assertEqual(dict(gm.firewall_details(doc))["Live rules are the ones you accepted"], "yes")
        self.assertEqual(gm.firewall_actions(doc), {"set_model", "set_rules", "set_model_qube"})
        # A change made by hand in dom0: they differ, and check fails on it.
        self.app.domains[LEAD].__dict__["_firewall"] = ["action=drop"]
        doc = self.view()
        self.assertEqual(dict(gm.firewall_details(doc))["Live rules are the ones you accepted"],
                         "no: they differ, and qmcp check fails on it while the lead has a network")
        self.assertIn("accept_rules", gm.firewall_actions(doc))
        cols = gm.rules_compare(doc)
        self.assertEqual(cols, [("Accepted now", "action=accept"), ("Live now", "action=drop")])

    def test_rules_that_were_not_read_are_never_an_empty_list(self):
        self.app.fail.add("admin.vm.firewall.Get")
        doc = self.view()
        self.assertEqual((doc["live"], doc["read_error"], doc["same"]), (None, "Injected", False))
        rows = dict(gm.firewall_details(doc))
        self.assertEqual(rows["Rules it has now (live)"], "could not be read (Injected)")
        self.assertEqual(rows["Live rules not read"], "Injected")
        self.assertEqual(gm.firewall_actions(doc),                  # nothing read to accept
                         {"set_model", "set_rules", "set_model_qube"})
        self.assertEqual(dict(gm.rules_compare(doc))["Live now"], "could not be read (Injected)")
        self.assertEqual(gm.live_text(dict(doc, live=[], read_error=None)), "(no rules)")  # read: empty
        # A project without a lead has none to show, and nothing to change but its
        # model qube, which the command sets with no lead too.
        self.assertEqual(self.runner.execute(gm.remove_lead("other")).rc, 0)
        doc = self.view("other")
        self.assertEqual(dict(gm.firewall_details(doc))["Rules it has now (live)"],
                         "none: the project has no lead")
        self.assertEqual(gm.firewall_actions(doc), {"set_model_qube"})
        # A read that failed, or answered about something else, is no view.
        for result in (gm.Result(gm.show_lead_firewall("osint"), 1, "", "qmcp project firewall: x"),
                       gm.Result(gm.show_lead_firewall("osint"), 0, json.dumps(dict(self.view(),
                                                                                  live="action=accept"))),
                       gm.Result(gm.show_lead_firewall("osint"), 0, json.dumps(self.view("other")))):
            with self.assertRaises(gm.ReadError):
                gm.parse_firewall(result, "osint")

    def test_each_rule_is_one_line_and_is_sent_as_it_is(self):
        quoted = 'action=accept dsthost=a"b'
        shown = gm.esc_items([quoted, "action=drop"])
        self.assertIsInstance(shown, gm.Shown)
        self.assertEqual(shown, "action=accept dsthost=a" + chr(92) + '"b' + chr(10) + "action=drop")
        self.assertEqual(gm.typed_rules(shown, [quoted, "action=drop"]), [quoted, "action=drop"])
        self.assertEqual(gm.typed_rules("  action=drop  \n\n\taction=accept\n"),
                         ["action=drop", "action=accept"])
        hostile = gm.esc_items([HOSTILE, "action=drop"])
        self.assertEqual(len(hostile.split(chr(10))), 2)
        self.assertTrue(hostile.isascii())
        self.assertIn(chr(92) + "u202e", hostile)

    def test_the_pane_keeps_the_last_view_of_its_project_only(self):
        read = lambda key="osint": self.runner.execute(gm.show_lead_firewall(key))  # noqa: E731
        pane = gm.FirewallPane()
        self.assertEqual((pane.note(), pane.actions("osint")), ("", set()))
        seq = pane.select("osint")
        self.assertEqual(pane.actions("osint"), set())                 # reading: nothing yet
        self.assertEqual(pane.note(), "reading: qmcp project firewall osint --json")
        self.assertTrue(pane.answer(seq, read(), "10:00:00"))
        self.assertEqual(pane.actions("osint"), {"set_model", "set_rules", "accept_rules",
                                                 "set_model_qube"})
        self.assertEqual(pane.actions("other"), set())                 # not the selection's
        self.assertEqual(pane.note(), "read at 10:00:00: qmcp project firewall osint --json")
        good = pane.doc
        failed = gm.Result(gm.show_lead_firewall("osint"), 1, "", "QubesDaemonCommunicationError")
        self.assertTrue(pane.answer(pane.select("osint"), failed, "10:01:00"))
        self.assertIs(pane.doc, good)
        self.assertEqual(pane.actions("osint"), set())
        self.assertIn("could not be read", pane.note())
        self.assertIn("Showing it as read at 10:00:00", pane.note())
        section = gm.firewall_section(pane, "osint")
        self.assertEqual(section[0], ("Lead firewall", pane.note()))
        self.assertEqual(section[1:], gm.firewall_details(good))
        self.assertEqual(gm.firewall_section(pane, "other"), [])
        # Another project's failed read never shows this one's view.
        self.assertTrue(pane.answer(pane.select("other"), failed, "10:02:00"))
        self.assertIsNone(pane.doc)
        # A late answer changes nothing; a refresh makes the view stale.
        old, new = pane.select("osint"), pane.select("osint")
        self.assertFalse(pane.answer(old, read(), "x"))
        self.assertTrue(pane.answer(new, read(), "10:03:00"))
        self.assertTrue(pane.actions("osint"))
        pane.stale()
        self.assertEqual(pane.actions("osint"), set())

    def test_an_open_form_is_checked_against_the_view_on_display(self):
        read = lambda: self.runner.execute(gm.show_lead_firewall("osint"))  # noqa: E731
        pane = gm.FirewallPane()
        pane.answer(pane.select("osint"), read(), "10:00:00")
        opened = pane.doc
        self.assertIsNone(gm.firewall_changed(opened, "set_rules", pane))
        pane.stale()
        self.assertIsNotNone(gm.firewall_changed(opened, "set_rules", pane))      # being read again
        pane.answer(pane.select("osint"), read(), "10:01:00")
        self.assertIsNone(gm.firewall_changed(opened, "set_rules", pane))         # it reads the same
        self.app.domains[LEAD].__dict__["_firewall"] = ["action=drop"]
        pane.answer(pane.select("osint"), read(), "10:02:00")
        self.assertIn("changed since this form opened", gm.firewall_changed(opened, "set_rules", pane))
        self.assertEqual(self.runner.execute(gm.accept_lead_rules("osint")).rc, 0)
        pane.answer(pane.select("osint"), read(), "10:03:00")
        opened = pane.doc
        self.assertIsNotNone(gm.firewall_changed(opened, "accept_rules", pane))   # not allowed now
        self.assertIsNone(gm.firewall_changed(opened, "set_model", pane))

    def test_a_lead_with_no_network_takes_no_model(self):
        # other's lead has no network. Set lead model is offered; OK runs the
        # command, which refuses in these words and changes nothing; its rules
        # can still be set or accepted.
        why = (f"{OTHER_LEAD} has no network, so it reaches no model endpoint; set its rules, or "
               f"give the project a new lead on a network")
        fleet_rows = lambda: self.read_json("list", "--all", "--json")  # noqa: E731
        doc = self.view("other")
        self.assertEqual(gm.firewall_actions(doc, fleet_rows()),
                         {"set_model", "set_rules", "accept_rules", "set_model_qube"})
        result = self.runner.execute(gm.set_lead_model("other", "api.anthropic.com:443"))
        self.assertEqual(result.rc, 1)
        self.assertIn(why, result.err)
        p = projects.find(projects.load(), "other")
        self.assertEqual((p.model, p.lead_firewall, self.lead_rules(OTHER_LEAD)),
                         (None, None, ["action=accept"]))
        self.assertEqual(self.runner.execute(gm.accept_lead_rules("other")).rc, 0)
        self.assertEqual(self.runner.execute(gm.set_lead_rules("other", ["action=drop"])).rc, 0)
        self.assertEqual(self.lead_rules(OTHER_LEAD), ["action=drop"])
        # On a network, the command takes one.
        self.app.domains[OTHER_LEAD].netvm = self.app.domains["ai-net-router"]
        self.assertEqual(self.runner.execute(gm.set_lead_model("other", "api.anthropic.com:443")).rc, 0)
        # A network that does not read is never taken for none, nor for one.
        self.app.fail.add(f"get.netvm:{OTHER_LEAD}")
        result = self.runner.execute(gm.set_lead_model("other", "api.anthropic.com:443"))
        self.assertEqual(result.rc, 1)
        self.assertIn("cannot be read", result.err)
        self.app.fail.discard(f"get.netvm:{OTHER_LEAD}")

    def test_the_forms_say_what_they_do(self):
        doc = self.view()
        after = gm.model_rules("API.anthropic.com:443")
        self.assertEqual(after, firewall.endpoint_rules("api.anthropic.com:443"))
        cols = gm.rules_compare(doc, after)
        self.assertEqual([h for h, _ in cols], ["Accepted now", "Live now", "After OK"])
        self.assertEqual(cols[2][1], chr(10).join(after))
        self.assertEqual(gm.model_rules(""), "type the endpoint, host:port")
        self.assertIn("host:port", gm.model_rules("no-port"))
        self.assertEqual(dict(gm.rules_compare(doc, "no rules typed"))["After OK"], "no rules typed")
        self.assertIn(f"Sets the model endpoint of {LEAD}, the lead of osint", gm.model_intro(doc))
        self.assertIn("compare the rules below", gm.rules_intro(doc))
        self.assertIn("nothing on the qube changes", gm.accept_rules_intro(doc, "10:00:00"))
        self.assertIn("as read at 10:00:00", gm.accept_rules_intro(doc, "10:00:00"))

    def test_the_check_tab_lists_the_lead_firewall_findings(self):
        def rows():
            return {(r[0], r[1]) for r in gm.check_rows(self.read_json("check", "--json"))}
        self.assertIn(("WARN", "lead firewalls not accepted"), rows())
        self.assertEqual(self.runner.execute(gm.accept_lead_rules("osint")).rc, 0)
        self.assertNotIn(("WARN", "lead firewalls not accepted"), rows())

    def test_a_lead_firewall_proposal_shows_the_rules_now_and_after(self):
        reply = self.submit_proposal("rules")
        doc = self.show(reply["id"])
        rows = dict(gm.proposal_details(doc))
        self.assertEqual(rows["Lead's model, now -> after"], "- -> -")
        self.assertEqual(rows["Lead firewall now, as you accepted it"], "none on record")
        self.assertEqual(rows["Lead firewall now, live"], "action=accept")
        self.assertEqual(rows["Lead firewall after accepting"], chr(10).join(RULES))
        self.assertEqual(rows["Lead firewall rules"], chr(10).join(RULES))      # the option itself
        self.assertTrue(rows["Equivalent command"].startswith("qmcp project firewall osint --rule "))
        self.assertEqual(rows["Second tick"], "needed: the reasons are in red below")
        self.assertIn("- changes the lead firewall of osint to 3 rules: compare the old and new rules",
                      gm.second_tick_text(doc))
        self.assertEqual(gm.proposal_actions(doc), {"reject_proposal"})
        self.assertIn("compare its firewall now and after accepting", gm.accept_intro(doc))
        self.assertEqual(self.runner.execute(gm.accept_proposal(reply["id"], doc["sha256"])).rc, 1)
        self.assertEqual(self.runner.execute(gm.accept_proposal(reply["id"], doc["sha256"],
                                                                doc["tick"])).rc, 0)
        self.assertEqual(self.lead_rules(), SPELLED)
        self.assertEqual(self.view()["accepted"], SPELLED)
        # A model: the model now and after, and the rules the endpoint writes.
        rows = dict(gm.proposal_details(self.show(self.submit_proposal("model")["id"])))
        self.assertEqual(rows["Lead's model, now -> after"], "- -> api.anthropic.com:443")
        self.assertEqual(rows["Lead firewall now, as you accepted it"], chr(10).join(SPELLED))
        self.assertEqual(rows["Lead firewall after accepting"],
                         chr(10).join(firewall.endpoint_rules("api.anthropic.com:443")))
        # Rules not read say so; each rule is one line, escaped, whatever it holds.
        rows = dict(gm.firewall_change({"model": None, "accepted": None, "live": None,
                                        "read_error": None}, None))
        self.assertEqual(rows["Lead firewall now, live"],
                         "not read: the project has no lead, or no qube of that name")
        # No "after": the change cannot apply, and each line points at the plan.
        rows = dict(gm.firewall_change({"model": None, "model_qube": "ai-hub-model",
                                        "accepted": None, "live": None}, None))
        self.assertEqual(rows["Lead's model, now -> after"], "- -> ? (see Plan)")
        self.assertEqual(rows["Lead firewall after accepting"], "? (see Plan)")
        live = dict(gm.firewall_change({"live": [HOSTILE, "action=drop"]}, {}))["Lead firewall now, live"]
        self.assertEqual(len(live.split(chr(10))), 2)
        self.assertTrue(live.isascii())
        # Live rules that could not be read say so, with the error: never an
        # empty list, never "no lead". Through the real show.
        self.app.fail.add("admin.vm.firewall.Get")
        doc = self.show(self.submit_proposal("rules")["id"])
        self.assertEqual((doc["before"]["live"], doc["before"]["read_error"]), (None, "Injected"))
        rows = dict(gm.proposal_details(doc))
        self.assertEqual(rows["Lead firewall now, live"], "could not be read (Injected)")
        self.assertEqual(rows["Lead firewall now, as you accepted it"], chr(10).join(SPELLED))
        self.app.fail.discard("admin.vm.firewall.Get")
        # A project with no lead now: no live rules, and no error either.
        self.assertEqual(self.runner.execute(gm.remove_lead("osint")).rc, 0)
        doc = self.show(self.submit_proposal("rules")["id"])
        self.assertEqual((doc["before"]["live"], doc["before"]["read_error"]), (None, None))
        self.assertEqual(dict(gm.proposal_details(doc))["Lead firewall now, live"],
                         "not read: the project has no lead, or no qube of that name")

    def test_a_lead_proposal_shows_its_model_and_the_old_leads_network(self):
        doc = self.show(self.submit_proposal("netlead")["id"])
        rows = dict(gm.proposal_details(doc))
        self.assertEqual(rows["Lead's model endpoint"], "api.anthropic.com:443")
        self.assertEqual(rows["Add the old lead's network to the worker networks"], "yes")
        self.assertTrue(rows["Equivalent command"].endswith(
            "--keep-old --add-old-network --model api.anthropic.com:443"), rows["Equivalent command"])


# ======================================================================= model qubes: the model

class ModelQubes(GuiBase):
    """Self-hosted model qubes: where the tree puts one, what the details and
    the forms say about it, and the qubes the forms offer, each against the
    real command and `qmcp check`. `serve()` makes a model qube with the
    command itself."""

    def rows(self):
        return self.read_json("list", "--all", "--json")

    def records(self):
        return {r["slot"]: r for r in self.read_json("project", "list", "--json")}

    def model_findings(self):
        return {(f["status"], f["detail"]) for f in self.read_json("check", "--json")["findings"]
                if f["check"] == "model qubes"}

    def run_ok(self, argv):
        result = self.runner.execute(argv)
        self.assertEqual(result.rc, 0, (argv, result.out, result.err))
        return result

    def test_a_model_qube_has_a_place_of_its_own_and_its_project_a_reference(self):
        serve(self.app)
        # The control first: the check passes it, so nothing here is a blessed failure.
        self.assertEqual({s for s, _ in self.model_findings()}, {"pass"})
        tree = self.tree()
        groups = {n.key: n for n in tree}
        self.assertEqual([c.key for c in groups["group:models"].children], [f"qube:{MODEL}"])
        self.assertEqual(groups["group:models"].cells[:2],
                         ["Model qubes", "no network; their leads reach them on port 11434"])
        node = self.node(f"qube:{MODEL}")
        self.assertEqual((node.data["role"], node.data["attention"]), ("model qube of p01", None))
        osint = self.node("project:p01")
        self.assertEqual(osint.children[-1].key, "ref:p01:model")
        self.assertEqual(osint.children[-1].cells[:2], [MODEL, "model qube (see Model qubes)"])
        keys = [n.key for n in gm.walk(tree)]
        self.assertEqual(len(keys), len(set(keys)), "a key names two rows")
        shown = dict(gm.details(node, self.read_json("project", "list", "--json")))
        self.assertEqual(shown["Serves"], "p01 osint: its lead reaches it over qubes.ConnectTCP "
                                          "on port 11434")
        self.assertTrue(shown["Maintenance"].startswith("guarded: the hub cannot operate it"))
        self.assertEqual(shown["Model qube of"], "p01")
        self.assertNotIn("Shared", shown)
        # Guarded: Manage opens its maintenance window; it moves into no slot.
        self.assertEqual(gm.actions(node, self.records()) - {"new_project", "add_to_ai_space"},
                         {"manage", "revoke"})
        project = dict(gm.details(osint, None, self.rows()))
        self.assertEqual((project["Lead's model qube"], project["Lead's model endpoint"]),
                         (MODEL, "-"))
        self.assertNotIn("Its model qube is shared", project)
        # The lead lost its network to it, and the window's view of the lead agrees.
        self.assertEqual(self.node(f"qube:{LEAD}").data["netvm"], None)

    def test_a_shared_model_qube_says_what_sharing_means(self):
        serve(self.app)
        serve(self.app, "other")
        self.assertEqual({s for s, _ in self.model_findings()}, {"pass"})   # sharing is no failure
        node = self.node(f"qube:{MODEL}")
        self.assertEqual(node.data["role"], "model qube of p01 and p02, shared")
        shown = dict(gm.details(node, self.read_json("project", "list", "--json")))
        self.assertEqual(shown["Shared"], fleet.SHARED_MODEL_WARNING)
        self.assertEqual(shown["Serves"], "p01 osint, p02 other: the lead of each reaches it over "
                                          "qubes.ConnectTCP on port 11434")
        for slot, other in (("p01", "p02"), ("p02", "p01")):
            project = dict(gm.details(self.node(f"project:{slot}"), None, self.rows()))
            self.assertEqual(project["Its model qube is shared"],
                             f"{MODEL} also serves {other}: {fleet.SHARED_MODEL_WARNING}")
            ref = self.node(f"ref:{slot}:model")
            self.assertEqual(dict(gm.details(ref))["Shared"],
                             f"{MODEL} also serves {other}: {fleet.SHARED_MODEL_WARNING}")

    def test_its_maintenance_window_is_managed_and_guard_closes_it(self):
        serve(self.app)
        self.assertIn("still the model qube of p01",
                      self.run_ok(gm.role("manage", MODEL)).out)
        # The check only warns: it stays a model qube, and says it is not guarded.
        self.assertEqual({s for s, _ in self.model_findings()}, {"pass", "warn"})
        node = self.node(f"qube:{MODEL}")
        self.assertEqual((node.data["role"], node.data["attention"]),
                         ("model qube of p01, not guarded", None))
        self.assertIn(f"qube:{MODEL}", {c.key for c in self.node("group:models").children})
        shown = dict(gm.details(node))
        self.assertTrue(shown["Maintenance"].startswith("not guarded: the hub may operate it"))
        self.assertEqual(gm.actions(node, self.records()) - {"new_project", "add_to_ai_space"},
                         {"guard", "revoke"})
        self.assertIn("this opens its maintenance window", gm.role_intro("manage", node.data))
        self.assertIn("its maintenance window closes", gm.role_intro("guard", node.data))
        self.assertTrue(gm.role_intro("guard", node.data).startswith(
            f"{MODEL} becomes guarded: it is listed and referenced, never operated."))
        # A gateway wearing a model badge is no model qube: Guard never kills it.
        gw = dict(node.data, name="ai-net-router", gateway=True)
        self.assertEqual(gm.role_intro("guard", gw),
                         "ai-net-router becomes guarded: it is listed and referenced, never operated.")
        for kind in ({"klass": "TemplateVM"}, {"dvmt": True}):        # nor a template
            row = dict(node.data, name="ai-tpl-g", **kind)
            self.assertEqual(gm.role_intro("guard", row),
                             "ai-tpl-g becomes guarded: it is listed and referenced, never operated.")
        self.run_ok(gm.role("guard", MODEL))
        self.assertEqual(self.node(f"qube:{MODEL}").data["role"], "model qube of p01")
        self.assertEqual({s for s, _ in self.model_findings()}, {"pass"})
        # Any other qube's confirmation is as it was.
        self.assertEqual(gm.role_intro("manage", self.node("qube:ai-tpl-g").data),
                         "ai-tpl-g becomes managed: the hub may run commands in it as root and "
                         "change it.")
        self.assertEqual(gm.revoke_note(self.node("qube:ai-work").data), "")
        self.assertIn("their leads no longer reach it", gm.revoke_note(node.data))

    def test_a_project_points_to_its_model_qube_wherever_it_is(self):
        serve(self.app)
        ref = lambda: self.node("ref:p01:model").cells[1]  # noqa: E731
        self.app.domains[MODEL].netvm = self.app.domains["ai-net-router"]    # by hand, in dom0
        self.assertEqual(ref(), "model qube (see Needs attention)")
        self.app.domains[MODEL].netvm = None
        self.app.domains[MODEL].tags.discard("qmcp-model-p01")               # check warns
        self.assertEqual(ref(), "model qube (no badge: its lead cannot reach it)")
        self.assertIn("warn", {s for s, _ in self.model_findings()})
        self.app.domains._drop(MODEL)
        self.assertEqual(ref(), "model qube (missing)")
        keys = [n.key for n in gm.walk(self.tree())]
        self.assertEqual(len(keys), len(set(keys)))

    def test_records_never_read_judge_only_what_the_badges_show(self):
        serve(self.app)
        self.app.domains[OTHER_LEAD].tags.add("qmcp-model-p01")
        tree = gm.build_tree(self.rows(), None, self.read_json("settings", "--json"))
        placed = {n.data.get("name"): n.data for n in gm.walk(tree) if n.kind == "qube"}
        self.assertEqual((placed[MODEL]["role"], placed[MODEL]["attention"]),
                         ("model qube of p01 (records not read)", None))
        # A lead wearing a model badge is judged by its badges alone.
        self.assertEqual(placed[OTHER_LEAD]["attention"], "lead")
        self.assertEqual(placed[LEAD]["role"], "lead (records not read)")

    def test_the_forms_offer_what_the_command_takes_and_refuse_it_in_its_words(self):
        a = self.app
        model_qube(a)
        a.vm("ai-m-standalone", klass="StandaloneVM", tags={"ai-managed"})
        a.vm("ollama", template=a.domains["debian-13"])                     # outside AI space
        a.vm("ai-m-tpl-managed", template=a.domains["ai-debian-13"], tags={"ai-managed"})
        # Held for review: the command refuses it until it is accepted or rejected.
        self.came_back("ai-m-held", tags=("ai-managed",), template=a.domains["debian-13"])
        rows = self.rows()
        by_name = {r["name"]: r for r in rows}
        vms = {vm.name: vm for vm in a.domains}
        offered = gm.model_qube_choices(rows, HUB)
        kinds = set()
        for row in rows:
            name = row["name"]
            why = gm._model_why(row, by_name, HUB)
            command = fleet.model_qube_refusal(vms, name, HUB)
            with self.subTest(name):
                self.assertEqual(why[1] if why else None, command)      # in the command's words
                self.assertEqual(name in offered, why is None)
                if why:
                    kinds.add(why[0])
        self.assertEqual(kinds, {"hub", "kind", "drop_box", "held", "outside", "lead", "member",
                                 "template"})
        self.assertEqual(offered, sorted([MODEL, "ai-m-standalone", "ai-on-operator-tpl"]))
        for name in (HUB, "ai-debian-13", "ai-dvm", "ai-net-router", "osint-dump", LEAD,
                     "ai-osint-w1", "ai-m-tpl-managed", "ai-hubq", "ollama", "personal"):
            self.assertNotIn(name, offered)
        self.assertEqual(gm._model_why(by_name["ollama"], by_name, HUB),
                         ("outside", "is outside AI space: guard it first (qmcp guard ollama)"))
        self.assertEqual(gm.model_qube_text(by_name[MODEL], "p01"),
                         f"{MODEL} (managed; in p00; on ai-net-router)")
        # End to end: what the form refuses, the command refuses; what it offers, it takes.
        for name in ("ai-m-tpl-managed", "ollama"):
            result = self.runner.execute(gm.set_lead_model_qube("osint", name))
            self.assertEqual(result.rc, 1, name)
            self.assertIn(gm._model_why(by_name[name], by_name, HUB)[1], result.err)
        self.assertEqual(self.tags("ollama"), set())                # never brought in
        self.run_ok(gm.set_lead_model_qube("osint", "ai-m-standalone"))
        self.assertIn("qmcp-model-p01", self.tags("ai-m-standalone"))
        # While the hub is not known, the command refuses every qube, and the
        # forms offer none, saying why.
        self.assertEqual(gm.model_qube_choices(rows, None), [])
        self.assertEqual(gm.no_model_qube(None), gm.NO_HUB)
        self.assertEqual(gm.no_model_qube(HUB), gm.NO_MODEL_QUBE)
        pathlib.Path(core.HUB_PATH).unlink()
        self.assertIn("cannot be read", fleet.model_qube_refusal(vms, MODEL))

    def test_a_row_that_does_not_read_is_never_offered(self):
        model_qube(self.app)
        self.assertIn(MODEL, gm.model_qube_choices(self.rows(), HUB))
        for key in (f"get.netvm:{MODEL}", f"tag.List:{MODEL}", f"get.template:{MODEL}",
                    "tag.List:debian-13", f"get.provides_network:{MODEL}"):
            with self.subTest(key):
                self.app.fail.add(key)
                try:
                    rows = self.rows()
                finally:
                    self.app.fail.discard(key)
                self.assertNotIn(MODEL, gm.model_qube_choices(rows, HUB))
                # The command, reading the same, refuses it.
                self.app.fail.add(key)
                try:
                    result = self.runner.execute(gm.set_lead_model_qube("osint", MODEL))
                finally:
                    self.app.fail.discard(key)
                self.assertEqual(result.rc, 1, key)
        self.assertNotIn("qmcp-model-p01", self.tags(MODEL))

    def test_what_the_forms_say_before_ok(self):
        model_qube(self.app)
        rows = self.rows()
        loses = (f"{LEAD} loses its network (ai-net-router): a lead whose model is a qube has "
                 f"none, and going back to a remote model takes a new lead.")
        self.assertEqual(gm.model_qube_red(MODEL, LEAD, "p01", rows), loses)
        self.assertEqual(gm.model_qube_red(MODEL, OTHER_LEAD, "p02", rows), "")    # no network
        for nothing in (None, "", "none"):
            self.assertEqual(gm.model_qube_red(nothing, LEAD, "p01", rows), "")
        info = (f"{MODEL} leaves p00, loses its network (ai-net-router), is guarded (the hub can "
                f"no longer operate it) and is killed if it runs; then it is recorded and wears "
                f"qmcp-model-p01, and the lead reaches it on port 11434.")
        self.assertEqual(gm.model_qube_info(MODEL, rows, "p01"), info)
        # The command does what the form said, in that order.
        report = self.run_ok(gm.set_lead_model_qube("osint", MODEL)).out
        for said in (f"{LEAD} lost its network (ai-net-router): a lead whose model is a qube has "
                     f"none", f"{MODEL} is out of p00", f"{MODEL} lost its network (ai-net-router)",
                     f"{MODEL} is guarded", f"model qube {MODEL}; the lead reaches it on port 11434"):
            self.assertIn(said, report)
        # A second project's: the command's own warning, in red, before OK.
        rows = self.rows()
        shared = gm.model_qube_red(MODEL, OTHER_LEAD, "p02", rows)
        self.assertEqual(shared, f"WARNING: {MODEL} also serves p01: {fleet.SHARED_MODEL_WARNING}")
        self.assertEqual(gm.model_qube_red(MODEL, LEAD, "p01", rows), "")   # its own: not shared
        self.assertEqual(gm.model_qube_info(MODEL, rows, "p02"),
                         f"{MODEL} is recorded and wears qmcp-model-p02, and the lead reaches it "
                         f"on port 11434.")
        # One the operator guarded first, serving nothing yet: the command kills it.
        first = [{"name": "q", "netvm": None, "badges": ["ai-managed", "qmcp-guarded"]}]
        self.assertEqual(gm.model_qube_info("q", first, "p03"),
                         "q is killed if it runs; then it is recorded and wears qmcp-model-p03, "
                         "and the lead reaches it on port 11434.")
        report = self.run_ok(gm.set_lead_model_qube("other", MODEL)).out
        self.assertIn(f"WARNING: {MODEL} also serves p01: {fleet.SHARED_MODEL_WARNING}", report)
        self.assertEqual(gm.model_qube_info("none", rows, "p02", MODEL),
                         f"{MODEL} loses qmcp-model-p02 and stops serving the project; it stays as "
                         f"it is otherwise. The lead reaches no model.")
        # A lead whose network does not read: the command refuses it.
        model_qube(self.app, "ai-hub-model2")
        self.app.fail.add(f"get.netvm:{LEAD}")
        try:
            result = self.runner.execute(gm.set_lead_model_qube("osint", "ai-hub-model2"))
        finally:
            self.app.fail.discard(f"get.netvm:{LEAD}")
        self.assertEqual(result.rc, 1)
        self.assertIn(f"the network of {LEAD} cannot be read", result.err)

    def test_the_builders_make_exactly_the_typed_command(self):
        cmd = [gm.QMCP, "project"]
        self.assertEqual(gm.create_project("sealed", "template", "ai-debian-13", None, "none", [],
                                           ["none"], "5G", False, None, MODEL),
                         cmd + ["create", "sealed", "--lead-template", "ai-debian-13",
                                 "--lead-netvm", "none", "--model-qube", MODEL, "--network", "none",
                                 "--quota", "5G"])
        self.assertEqual(gm.change_lead("osint", "template", "ai-debian-13", lead_netvm="none",
                                        model_qube="none"),
                         cmd + ["lead", "osint", "--lead-template", "ai-debian-13", "--lead-netvm",
                                 "none", "--model-qube", "none"])
        self.assertEqual(gm.set_lead_model_qube("osint", MODEL),
                         cmd + ["firewall", "osint", "--model-qube", MODEL])
        self.assertEqual(gm.set_lead_model_qube("p02", "none"),
                         cmd + ["firewall", "p02", "--model-qube", "none"])
        for builder, kw in ((gm.set_lead_model_qube, dict(key="osint", model_qube="-x")),
                            (gm.set_lead_model_qube, dict(key="osint", model_qube=None)),
                            (gm.set_lead_model_qube, dict(key="osint", model_qube="")),
                            (gm.create_project, dict(label="sealed", lead_source="template",
                                                     lead_origin="ai-debian-13", networks=["none"],
                                                     quota="1G", model_qube="none"))):
            with self.assertRaises(gm.FormError, msg=(builder.__name__, kw)):
                builder(**kw)
        # Refused before OK in the command's own words, and the command refuses the same.
        base = ["create", "sealed", "--lead-template", "ai-debian-13", "--network", "none",
                "--quota", "1G"]
        for kw, raw in ((dict(model="api.anthropic.com:443"), ["--model", "api.anthropic.com:443"]),
                        (dict(lead_netvm="ai-net-router"), ["--lead-netvm", "ai-net-router"])):
            with self.assertRaises(gm.FormError) as cm:
                gm.create_project("sealed", "template", "ai-debian-13", networks=["none"],
                                  quota="1G", model_qube=MODEL, **kw)
            result = self.runner.execute(cmd + base + raw + ["--model-qube", MODEL])
            self.assertEqual(result.rc, 1, kw)
            self.assertIn(str(cm.exception), result.err)
        # Each runs, through the real parser and command.
        model_qube(self.app)
        self.run_ok(gm.create_project("sealed", "template", "ai-debian-13", None, "none", [],
                                      ["none"], "5G", False, None, MODEL))
        p = projects.find(projects.load(), "sealed")
        self.assertEqual((p.model, p.model_qube), (None, MODEL))
        self.assertIsNone(self.app.domains[p.lead].netvm)

    def test_a_proposal_that_names_a_model_qube_shows_it_now_and_after(self):
        model_qube(self.app)
        doc = self.show(self.submit_proposal("qfw")["id"])
        rows = dict(gm.proposal_details(doc))
        self.assertEqual(rows["Lead's model qube"], MODEL)                        # the option
        self.assertEqual(rows["Lead's model, now -> after"], "- -> -")
        self.assertEqual(rows["Lead's model qube, now -> after"], f"- -> {MODEL}")
        self.assertEqual(rows["Lead firewall after accepting"], "(none: the lead has no network)")
        self.assertEqual(rows["Equivalent command"], f"qmcp project firewall osint --model-qube {MODEL}")
        self.assertIn(f"- makes {MODEL} the model qube of osint", gm.second_tick_text(doc))
        self.assertEqual(gm.proposal_actions(doc), {"reject_proposal"})     # never one click
        self.run_ok(gm.accept_proposal(doc["id"], doc["sha256"], doc["tick"]))
        self.assertIn("qmcp-model-p01", self.tags(MODEL))
        # A second project's names the sharing, with the command's warning, in red.
        doc = self.show(self.submit_proposal("qfw", project="other")["id"])
        self.assertIn(f"{MODEL} already serves p01: {fleet.SHARED_MODEL_WARNING}",
                      gm.second_tick_text(doc))
        # Taking it away writes nothing to the lead.
        doc = self.show(self.submit_proposal("qnone", project="osint")["id"])
        rows = dict(gm.proposal_details(doc))
        self.assertEqual(rows["Lead's model qube"], "none: the project's model qube is taken away")
        self.assertEqual(rows["Lead's model qube, now -> after"], f"{MODEL} -> -")
        self.assertEqual(rows["Lead firewall after accepting"], "(none: nothing is written to the lead)")
        self.assertIn(f"takes the model qube {MODEL} away from osint", gm.second_tick_text(doc))
        # A create and a lead change carry it as an option, and in their command.
        for name in ("qcreate", "qlead"):
            doc = self.show(self.submit_proposal(name)["id"])
            rows = dict(gm.proposal_details(doc))
            self.assertEqual(rows["Lead's model qube"], MODEL, name)
            self.assertTrue(rows["Equivalent command"].endswith(f"--model-qube {MODEL}"), name)
        # An after with no model qube is shown as the rules alone.
        self.assertEqual(dict(gm.firewall_change({}, {"model": None, "rules": RULES}))[
            "Lead firewall after accepting"], chr(10).join(RULES))
        # None is no "after" at all: the change cannot apply, and the plan says why.
        self.assertEqual(dict(gm.firewall_change({}, None))["Lead firewall after accepting"],
                         "? (see Plan)")

    def test_the_lead_firewall_view_names_the_model_qube(self):
        serve(self.app)
        view = self.view()
        shown = dict(gm.firewall_details(view))
        self.assertEqual((shown["Model qube"], shown["Model endpoint"]), (MODEL, "-"))
        why = (f"the model of osint is the qube {MODEL}, and its lead has no network: a remote "
               f"model takes a new lead on a network (qmcp project lead osint ... --lead-netvm NET "
               f"--model HOST:PORT)")
        # Its lead has no network, so no firewall to set or accept either: the
        # buttons stay on, and OK runs the command, which refuses in its words.
        self.assertLessEqual({"set_model_qube", "set_rules", "set_model"},
                             gm.firewall_actions(view, self.rows()))
        result = self.runner.execute(gm.set_lead_model("osint", "api.anthropic.com:443"))
        self.assertEqual(result.rc, 1)
        self.assertIn(why, result.err)
        rules_why = (f"the model of osint is the qube {MODEL}, and its lead has no network, so "
                     f"it has no firewall to set or accept")
        for argv in (gm.set_lead_rules("osint", RULES), gm.accept_lead_rules("osint")):
            result = self.runner.execute(argv)
            self.assertEqual(result.rc, 1, argv)
            self.assertIn(rules_why, result.err)
        pane = gm.FirewallPane()
        pane.answer(pane.select("osint"), self.runner.execute(gm.show_lead_firewall("osint")), "t")
        self.assertNotIn("Lead rules", dict(gm.firewall_section(pane, "osint", self.rows())))
        self.assertIsNone(gm.firewall_changed(pane.doc, "set_rules", pane, self.rows()))
        # An open form whose project's model qube changed since runs nothing.
        pane = gm.FirewallPane()
        pane.answer(pane.select("osint"), self.runner.execute(gm.show_lead_firewall("osint")), "t")
        opened = pane.doc
        self.assertIsNone(gm.firewall_changed(opened, "set_model_qube", pane, self.rows()))
        self.run_ok(gm.set_lead_model_qube("osint", "none"))
        pane.answer(pane.select("osint"), self.runner.execute(gm.show_lead_firewall("osint")), "t")
        self.assertIn("changed since this form opened",
                      gm.firewall_changed(opened, "set_model_qube", pane, self.rows()))

    def test_a_managed_model_qube_is_no_lead_source(self):
        serve(self.app)
        self.run_ok(gm.role("manage", MODEL))
        rows = self.rows()
        self.assertNotIn(MODEL, gm.hubs_own_qubes(rows, HUB))
        result = self.runner.execute(gm.create_project("x", "clone", MODEL, networks=["none"],
                                                       quota="1G"))
        self.assertEqual(result.rc, 1)
        self.assertIn("is a model qube of p01", result.err)

    def test_every_new_string_is_escaped(self):
        # A qube named past what Qubes allows still reaches the screen as text.
        a = self.app
        a.vm(HOSTILE, tags={"ai-managed", "qmcp-guarded", "qmcp-model-p01"})
        a.vm("ai-x" + chr(0x202E) + "m", template=a.domains["debian-13"], tags={"ai-managed"})
        rows = self.rows()
        by_name = {r["name"]: r for r in rows}
        node = next(n for n in gm.walk(self.tree()) if n.data.get("name") == HOSTILE)
        self.assertEqual(node.data["attention"], "model_record")
        shown = list(node.cells) + [v for _, v in gm.details(node)]
        texts = [gm.esc(t) for _, t in gm.model_qube_options(rows, HUB)]
        texts += [gm.esc_lines(gm.model_qube_red("ai-x" + chr(0x202E) + "m", HOSTILE, "p02", rows)),
                  gm.esc(gm.model_qube_info("ai-x" + chr(0x202E) + "m", rows, "p01")),
                  gm.esc(gm.lead_info(None, qube=HOSTILE)),
                  gm.esc(gm.model_qube_text(by_name["ai-x" + chr(0x202E) + "m"]))]
        for text in shown + texts:
            self.assertIsInstance(text, gm.Shown)
            self.assertTrue(all(0x20 <= ord(c) < 0x7f for c in text.replace(chr(10), "")), text)
        self.assertTrue(any(chr(92) + "u202e" in t for t in texts))
        doc = {"model": None, "model_qube": HOSTILE}
        for _, text in gm.firewall_change(doc, {"model": None, "model_qube": HOSTILE, "rules": None}):
            self.assertTrue(text.isascii() and chr(10) not in text, text)
        for _, text in gm.firewall_details(dict(self.view(), model_qube=HOSTILE)):
            self.assertTrue(text.isascii(), text)


# ======================================================================= restored qubes: the model

ALWAYS = {"new_project", "add_to_ai_space"}


class RestoredModel(GuiBase):
    """A qube back from a backup or a copy, and the operator files: the window's builders and judgements, against the real
    command."""

    def failing(self, status="fail"):
        doc = self.read_json("check", "--json")
        return {(f["check"], f["detail"]) for f in doc["findings"] if f["status"] == status}

    def placed(self, name, tree=None):
        return [n for n in gm.walk(tree or self.tree())
                if n.kind == "qube" and n.data.get("name") == name]

    def test_the_review_texts_say_what_the_commands_do(self):
        vm = self.came_back("ai-back", features={core.ID_FEATURE: "another-qubes-uuid"})
        self.assertIn("its qmcp label is removed", gm.reject_restored_intro("ai-back"))
        self.assertEqual(self.runner.execute(gm.restored_reject("ai-back")).rc, 0)
        self.assertNotIn(core.ID_FEATURE, vm.features)
        self.assertIn("is not held for review", gm.NO_MODEL_QUBE)

    def test_no_form_offers_a_held_qube_where_the_command_refuses_one(self):
        a = self.app
        self.came_back("ai-tpl-back", tags=("ai-managed",), klass="TemplateVM", template=None)
        self.came_back("ai-hub-back", tags=("ai-managed", "qmcp-proj-p00"))
        # A stray slot badge outside AI space: a bare qmcp-guarded is what a
        # revoke leaves, which the restore check passes over.
        self.came_back("mine-back", tags=("qmcp-proj-p00",), template=a.domains["debian-13"],
                       netvm=None)
        for name in ("ai-tpl-back", "ai-hub-back", "mine-back"):
            self.assertIn(core.QUARANTINE, a.domains[name].tags)
        rows = self.read_json("list", "--all", "--json")
        self.assertNotIn("ai-tpl-back", gm.lead_templates(rows))
        self.assertNotIn("ai-tpl-back", gm.approved_template_choices(rows))
        self.assertNotIn("ai-hub-back", gm.hubs_own_qubes(rows, HUB))
        self.assertNotIn("mine-back", gm.outside_choices(rows, HUB))
        # The controls: the same qubes, unheld, are offered.
        unheld = [dict(r, badges=[b for b in r["badges"] if b != core.QUARANTINE]) for r in rows]
        self.assertIn("ai-tpl-back", gm.lead_templates(unheld))
        self.assertIn("ai-tpl-back", gm.approved_template_choices(unheld))
        self.assertIn("ai-hub-back", gm.hubs_own_qubes(unheld, HUB))
        self.assertIn("mine-back", gm.outside_choices(unheld, HUB))
        # And the command refuses each.
        for argv in (gm.create_project("heldt", "template", "ai-tpl-back", lead_netvm="none",
                                       networks=["none"], quota="1G"),
                     gm.edit_project("osint", templates=["ai-debian-13", "ai-tpl-back"]),
                     gm.change_lead("osint", "clone", "ai-hub-back"),
                     gm.role("guard", "mine-back"), gm.role("manage", "mine-back")):
            with self.subTest(argv):
                result = self.runner.execute(argv)
                self.assertNotEqual(result.rc, 0, result.out)
                self.assertIn("held for your review", result.err)

    def test_a_held_lead_offers_no_lead_change_and_a_held_gateway_no_birth_egress(self):
        a = self.app
        a.domains[LEAD].tags.add(core.QUARANTINE)
        a.domains["ai-net-router"].tags.add(core.QUARANTINE)
        rows = self.read_json("list", "--all", "--json")
        node = self.node("project:p01")
        offered = gm.actions(node, {}, fleet_rows=rows)
        self.assertFalse({"change_lead", "remove_lead"} & offered)
        self.assertTrue({"change_lead", "remove_lead"} <= gm.actions(self.node("project:p02"), {},
                                                                     fleet_rows=rows))
        doc = self.view("osint")
        self.assertEqual(gm.firewall_actions(doc, rows), {"set_model_qube"})
        ids = [i for i, _ in gm.egress_choices(None, self.gateways(), rows)]
        self.assertNotIn("ai-net-router", ids)
        self.assertIn("ai-net-router", [i for i, _ in gm.egress_choices(None, self.gateways())])
        # What the window leaves off, the command refuses.
        for argv in (gm.remove_lead("osint"), gm.change_lead("osint", "template", "ai-debian-13"),
                     gm.set_lead_rules("osint", RULES), gm.set_lead_model_qube("osint", MODEL),
                     gm.settings_set(birth_egress="ai-net-router")):
            with self.subTest(argv):
                result = self.runner.execute(argv)
                self.assertNotEqual(result.rc, 0, result.out)
                self.assertIn("held for your review", result.err)

    def test_accept_alls_text_says_what_its_command_does(self):
        # On a test machine (2026-10-10) the form said "every qube held when it
        # runs ... accepted too" over a command that names the qubes: prose and
        # command disagreed, and every scripted check passed. Tie them.
        self.came_back("ai-back")
        rows = self.restored()
        argv = gm.restored_accept(gm.held_names(rows))
        intro = gm.accept_all_intro(rows)
        self.assertNotIn("--all", argv)
        self.assertNotIn("--all", intro)
        self.assertNotIn("accepted too", intro)
        self.assertIn("exactly the qubes below, by name", intro)
        self.assertIn("ai-back", argv)

    def test_the_builders_make_exactly_the_typed_command(self):
        w = [gm.QMCP]
        self.assertEqual(gm.settings_set("2000G", "30G", "ai-net-router"),
                         w + ["settings", "set", "--pool-cap", "2000G", "--private-cap", "30G",
                              "--birth-egress", "ai-net-router"])
        self.assertEqual(gm.settings_set(private_cap=" 512M "),
                         w + ["settings", "set", "--private-cap", "512M"])
        self.assertEqual(gm.settings_set(birth_egress="none"),
                         w + ["settings", "set", "--birth-egress", "none"])
        self.assertEqual(gm.restored_accept("ai-back"), w + ["restored", "accept", "ai-back"])
        self.assertEqual(gm.restored_accept(["ai-a", "ai-b"]),
                         w + ["restored", "accept", "ai-a", "ai-b"])
        self.assertEqual(gm.restored_reject("ai-back"), w + ["restored", "reject", "ai-back"])
        self.assertEqual(gm.READS["restored"], [gm.QMCP, "restored", "list", "--json"])
        # Each parses with the real parser, as the command it names.
        parser = cli.build_parser()
        ns = parser.parse_args(gm.settings_set("1T", None, "none")[1:])
        self.assertEqual((ns.cmd, ns.what, ns.pool_cap, ns.private_cap, ns.birth_egress),
                         ("settings", "set", "1T", None, "none"))
        ns = parser.parse_args(gm.restored_accept(["ai-a", "ai-b"])[1:])
        self.assertEqual((ns.cmd, ns.what, ns.qube, ns.all),
                         ("restored", "accept", ["ai-a", "ai-b"], False))

    def test_the_builders_refuse_what_the_command_would(self):
        cases = [
            (gm.settings_set, dict()),                              # nothing changed
            (gm.settings_set, dict(pool_cap="")),
            (gm.settings_set, dict(pool_cap="lots")),
            (gm.settings_set, dict(private_cap="0")),
            (gm.settings_set, dict(private_cap="-5G")),
            (gm.settings_set, dict(birth_egress="--evil")),
            (gm.restored_accept, dict(qubes=[])),                   # nothing to accept
            (gm.restored_accept, dict(qubes=["ai-back", "--all"])),  # an option, not a name
            (gm.restored_reject, dict(qube="--all")),
        ]
        for builder, kw in cases:
            with self.assertRaises(gm.FormError, msg=(builder.__name__, kw)):
                builder(**kw)
        # The command's own reader of a size: what it takes, the form takes.
        for text in ("200G", "512M", "1T", "1073741824", "20GiB"):
            self.assertGreater(fleet.parse_size(text), 0)
            self.assertEqual(gm.settings_set(pool_cap=text)[-1], text)

    def test_a_held_qube_is_under_needs_attention_and_the_check_warns(self):
        before = self.failing("warn")
        self.came_back("ai-back")
        new = " ".join(d for c, d in self.failing("warn") - before if c == "restored qubes")
        self.assertIn("ai-back", new, "check must warn on it first")
        tree = self.tree()
        [node] = self.placed("ai-back", tree)
        self.assertEqual((node.data["attention"], node.data["role"]),
                         ("held", "needs attention: held for review"))
        attention = next(n for n in tree if n.key == "group:attention")
        self.assertIn("qube:ai-back", {c.key for c in attention.children})
        # Never shown as the worker of p01 its badge names: the rulebook acts on it nowhere.
        osint = next(n for n in gm.walk(tree) if n.key == "project:p01")
        self.assertNotIn("qube:ai-back", {c.key for c in osint.children})
        self.assertEqual(gm.actions(node, {}, hub=HUB) - ALWAYS,
                         {"accept_restored", "reject_restored"})
        shown = dict(gm.details(node, restored=self.restored()))
        self.assertTrue(shown["Why"].startswith("held for your review"))
        self.assertTrue(shown["Held for review"].startswith("yes: the rulebook refuses"))
        self.assertTrue(shown["Its qmcp-id label"].startswith("none: no label from qmcp"))
        self.assertEqual(shown["Badges it came back with"], '["ai-managed", "qmcp-proj-p01"]')
        self.assertEqual(shown["Its badges make it"], "member of p01")
        self.assertEqual(shown["Agrees with the records"], "yes, as the records are now")
        # The pane names its rows before they are read, and never says "none came back".
        self.assertEqual(dict(gm.details(node))["Restore review"],
                         "its row of qmcp restored list has not been read; refresh")
        # A qube that is neither held nor on the list says nothing of a review.
        for restored in (None, self.restored()):
            for key in ("qube:ai-work", "qube:ai-osint-w1", f"qube:{LEAD}"):
                shown = {h for h, _ in gm.details(self.node(key), restored=restored)}
                self.assertFalse(shown & ({"Restore review", gm.RESTORED_UNREAD[1]}
                                          | {h for _, h in gm.RESTORED_FIELDS}), key)

    def test_reject_restored_is_never_offered_for_the_hub(self):
        # The command refuses it (the hub is the hub by its file, and a reject
        # would take the gate's stop off it), and refuses while the hub is not known.
        node = gm.Node("qube:ai-back", "qube", [], {"name": "ai-back", "attention": "held"})
        self.assertEqual(gm.actions(node, {}, hub="ai-back") - ALWAYS, {"accept_restored"})
        self.assertEqual(gm.actions(node, {}) - ALWAYS, {"accept_restored"})
        self.assertEqual(gm.actions(node, {}, hub=HUB) - ALWAYS,
                         {"accept_restored", "reject_restored"})

    def test_a_qube_not_held_yet_is_under_needs_attention_as_the_check_fails(self):
        before = self.failing()
        self.came_back("ai-copy", tags=("ai-managed", "qmcp-guarded"), hold=False,
                       features={core.ID_FEATURE: "another-qubes-uuid"})
        new = " ".join(d for c, d in self.failing() - before if c == "restored qubes")
        self.assertIn("ai-copy", new, "check must fail on it first")
        [node] = self.placed("ai-copy")
        self.assertEqual(node.data["attention"], "unheld")
        self.assertEqual(gm.actions(node, {}, hub=HUB) - ALWAYS,
                         {"accept_restored", "reject_restored"})
        shown = dict(gm.details(node, restored=self.restored()))
        self.assertTrue(shown["Held for review"].startswith("NOT YET"))
        self.assertTrue(shown["Its qmcp-id label"].startswith("another qube's UUID"))
        # Without the restore list, nothing says it is restored: it stays where
        # its badges put it, as the rulebook still routes them.
        rows = self.read_json("list", "--all", "--json")
        plain = gm.build_tree(rows, self.read_json("project", "list", "--json"),
                              self.read_json("settings", "--json"))
        self.assertEqual([n.data["attention"] for n in self.placed("ai-copy", plain)], [None])
        # The gate's pass holds it, and it is held from then on.
        self.gate()
        self.assertEqual([n.data["attention"] for n in self.placed("ai-copy")], ["held"])

    def test_a_restored_sink_is_never_held(self):
        # A sink is outside qmcp-mgmt's scope: the restore check neither reads
        # its label nor holds it, so it stays a plain dump sink.
        self.assertEqual(self.placed("osint-dump")[0].data["role"], "dump sink")
        vm = self.app.domains["osint-dump"]
        dict.__setitem__(vm.features, core.ID_FEATURE, "another-qubes-uuid")
        self.gate()
        [node] = self.placed("osint-dump")
        self.assertIsNone(node.data["attention"])
        self.assertEqual(node.data["role"], "dump sink")

    def test_a_held_qube_whose_label_is_its_own_offers_accept(self):
        # The hold stayed on after an accept, or was put on by hand: no row,
        # and the command still takes the accept.
        self.app.domains["ai-work2"].tags.add(core.QUARANTINE)
        [node] = self.placed("ai-work2")
        self.assertEqual(node.data["attention"], "held")
        # Listed for review, its label its own: an accept stopped part-way.
        row = gm.restored_row(self.restored(), "ai-work2")
        self.assertEqual((row["held"], row["label"]), (True, "its own"))
        self.assertEqual(dict(gm.details(node, restored=self.restored()))['Its qmcp-id label'],
                         gm.esc(gm.LABEL_TEXT["its own"]))
        self.assertIn("accept_restored", gm.actions(node, {}))
        self.assertIn("though its qmcp-id label is its own",
                      gm.accept_restored_intro("ai-work2", None))
        result = self.runner.execute(gm.restored_accept("ai-work2"))
        self.assertEqual(result.rc, 0, result.err)
        self.assertNotIn(core.QUARANTINE, self.tags("ai-work2"))

    def test_a_list_that_could_not_judge_the_records_says_not_known(self):
        self.came_back("ai-back")
        pathlib.Path(projects.PROJECTS_PATH).write_text("{not json")
        result = self.runner.execute(gm.READS["restored"])
        self.assertEqual(result.rc, 0)
        self.assertTrue(result.err.strip())                     # the command says so on stderr only
        raw = json.loads(result.out)
        # The command itself says not known, never "disagrees".
        self.assertEqual((raw[0]["agrees"], raw[0]["why"]), (None, None))
        [row] = gm.parse_restored(result)
        self.assertEqual((row["agrees"], row["why"], row["held"]), (None, None, True))
        shown = dict(gm.restored_details(row))
        self.assertEqual(shown["Agrees with the records"], gm.RECORDS_UNREAD)
        self.assertEqual(shown["Where they disagree"], gm.RECORDS_UNREAD)
        self.assertIn("not known", gm.accept_restored_red(row))
        self.assertIn("not known", gm.accept_all_red([row]))

    def test_a_failed_restore_list_is_never_nothing_came_back(self):
        argv = gm.READS["restored"]
        for result in (gm.Result(argv, 1, "", "QubesDaemonCommunicationError"),
                       gm.Result(argv, 0, "", ""),
                       gm.Result(argv, 0, '{"name": "x"}', ""),
                       gm.Result(argv, 0, '[{"name": "x", "held": "yes"}]', ""),
                       gm.Result(argv, 0, '[{"held": true}]', "")):
            with self.assertRaises(gm.ReadError, msg=result.out):
                gm.parse_restored(result)
        self.assertEqual(gm.parse_restored(gm.Result(argv, 0, "[]", "")), [])

    def test_a_restore_check_that_could_not_run_is_a_failed_read(self):
        """`gate --json` prints null and exits 3 when the restore check could
        not run. That was taken as an answer, so the refresh counted as
        complete. A pass that ran with parts unjudged (exit 3,
        an object) is still an answer: what it held is in the reads after."""
        argv = gm.READS["gate"]
        with self.assertRaises(gm.ReadError) as cm:
            gm.parse_gate(gm.Result(argv, 3, "null\n",
                                    "qmcp gate: the restore check could not run (Unreadable)\n"))
        self.assertIn("could not run", str(cm.exception))
        doc = {"judged": False, "held": []}
        self.assertEqual(gm.parse_gate(gm.Result(argv, 3, json.dumps(doc), "")), doc)
        self.assertEqual(gm.parse_gate(gm.Result(argv, 0, json.dumps(doc), "")), doc)

    def test_accepting_and_rejecting_say_what_they_keep_and_take(self):
        self.came_back("ai-back")
        self.came_back("ai-rogue", tags=("ai-managed", "qmcp-lead", "qmcp-lead-p05"))
        rows = self.restored()
        back, rogue = gm.restored_row(rows, "ai-back"), gm.restored_row(rows, "ai-rogue")
        self.assertIn("(ai-managed, qmcp-proj-p01), which make it member of p01",
                      gm.accept_restored_intro("ai-back", back))
        self.assertIn("It keeps the badges it came back with (ai-managed, qmcp-proj-p01)",
                      gm.accept_restored_intro("ai-back", back))
        self.assertEqual(gm.accept_restored_red(back), "")
        self.assertFalse(rogue["agrees"])
        red = gm.accept_restored_red(rogue)
        self.assertIn("disagree with the project records", red)
        self.assertIn("p05's record names no such project as lead", red)
        self.assertEqual(gm.reject_restored_red("ai-rogue", rogue),
                         "Every qmcp badge but qmcp-guarded comes off ai-rogue: ai-managed, qmcp-lead, "
                         "qmcp-lead-p05. It is out of AI space and every project afterwards, "
                         "and keeps qmcp-guarded.")
        intro = gm.accept_all_intro(rows)
        self.assertIn("- ai-back: member of p01 (ai-managed, qmcp-proj-p01)", intro)
        self.assertIn("- ai-rogue: lead of p05", intro)
        red = gm.accept_all_red(rows)
        self.assertIn("ai-rogue: p05's record names no such project as lead", red)
        self.assertNotIn("ai-back", red)
        self.assertEqual(gm.held_names(rows), ["ai-back", "ai-rogue"])
        self.assertIsNone(gm.held_changed(gm.held_state(rows), rows))
        self.assertIn("changed since this form opened",
                      gm.held_changed(gm.held_state(rows[:1]), rows))
        # Same names, but a row the form showed reads differently now: its
        # badges changed (a project delete of its slot, say) under the form.
        changed = [dict(r) for r in rows]
        changed[0]["badges"] = "qmcp-lead qmcp-lead-p01"
        changed[0]["agrees"] = False
        self.assertEqual(gm.held_names(changed), gm.held_names(rows))
        self.assertIn("changed since this form opened",
                      gm.held_changed(gm.held_state(rows), changed))
        self.assertIn("changed since this form opened", gm.held_changed(gm.held_state(rows), []))
        opened = gm.review_state("ai-back", self.read_json("list", "--all", "--json"), rows)
        self.assertEqual(opened[0], True)
        self.assertIsNone(gm.review_changed(opened, opened))
        self.assertTrue(gm.review_changed(opened, (False, None)))

    def test_the_settings_form_judges_what_it_can_see(self):
        gws = self.gateways()
        choices = gm.egress_choices(None, gws)
        self.assertEqual([i for i, _ in choices], ["unchanged", "none", "ai-net-router"])
        self.assertEqual(choices[0][1], "unchanged: not set")
        self.assertIn("is not enrolled, so the services do not use it",
                      gm.egress_choices("sys-firewall", gws)[0][1])
        self.assertEqual(gm.in_use_text(2 * GiB), "AI space uses 2.0 GiB, as last read")
        self.assertIn("could not be read", gm.in_use_text(None))  # never "uses -"

    def test_every_new_string_is_escaped(self):
        self.came_back("ai-back")
        rows = self.restored()
        hostile = dict(rows[0], role=HOSTILE, why=[HOSTILE], badges=[HOSTILE])
        for _, text in gm.restored_details(hostile):
            self.assertIsInstance(text, gm.Shown)
            self.assertTrue(text.isascii() and "\n" not in text, text)


class CliReads(GuiBase):
    def test_check_json_keeps_the_exit_status(self):
        result = self.read("check", "--json")
        doc = json.loads(result.out)
        self.assertEqual(result.rc, cli.EXIT[doc["result"]])
        self.assertTrue(doc["findings"])

    def test_list_all_adds_qubes_outside_ai_space_but_not_dom0(self):
        rows = {r["name"]: r for r in self.read_json("list", "--all", "--json")}
        self.assertIsNone(rows["personal"]["state"])
        self.assertNotIn("dom0", rows)
        self.assertTrue(rows["ai-net-router"]["gateway"])
        self.assertTrue(rows["ai-dvm"]["dvmt"])
        self.assertFalse(rows["ai-work"]["dvmt"])
        plain = {r["name"] for r in self.read_json("list", "--json")}
        self.assertNotIn("personal", plain)
        self.assertEqual(plain, {n for n, r in rows.items() if r["state"] is not None})

    def test_settings_reads_the_operator_files_as_the_services_do(self):
        s = self.read_json("settings", "--json")
        self.assertEqual((s["hub"], s["name_prefix"], s["pool_cap"]), (HUB, "ai-", 1000 * 1024 ** 3))
        self.assertIsNone(s["birth_egress"])
        self.egress("ai-net-router")
        self.assertEqual(self.read_json("settings", "--json")["birth_egress"], "ai-net-router")
        self.assertGreater(s["ai_space_bytes"], 0)
        self.assertIn("hub: mcp-control", self.read("settings").out)


class CliPlanAndSizes(GuiBase):
    def test_the_delete_plan_is_a_read(self):
        result = self.read("project", "delete", "osint")
        self.assertEqual(result.rc, 1)
        self.assertIn("this removes p01 'osint'", result.out)
        self.assertIn("Re-run with --yes", result.out)
        self.assertIsNotNone(projects.find(projects.load(), "osint"))
        result = self.read("project", "delete", "p09")
        self.assertIn("finishes a delete", result.out)

    def test_a_quota_past_one_eib_is_refused_by_the_form_and_the_command(self):
        self.assertEqual(projects.MAX_QUOTA, 1048576 * 1024 ** 4)       # 1 EiB = 1048576T
        gm.edit_project("osint", quota="1048576T")                       # the cap itself is a quota
        for builder, kw in ((gm.edit_project, dict(key="osint", quota="1048577T")),
                            (gm.create_project, dict(label="ok", lead_source="template",
                                                     lead_origin="t", networks=["none"],
                                                     quota="1048577T"))):
            with self.assertRaises(gm.FormError, msg=builder.__name__):
                builder(**kw)
        result = self.runner.execute(gm.write_cmd("project", "edit", "osint", "--quota", "1048577T"))
        self.assertEqual(result.rc, 1)
        self.assertIn("at most 1 EiB", result.err)

    def test_sizes_are_ascii(self):
        for text in ("5\u212a", "\uff15G", "5\u0130"):         # KELVIN SIGN, FULLWIDTH 5, dotted I
            with self.assertRaises(fleet.ProjectError, msg=ascii(text)):
                fleet.parse_size(text)
        self.assertEqual(fleet.parse_size("5k"), 5 * 1024)


# ======================================================================= structure

TEXT_SETTERS = {"set_text", "set_label", "set_title", "set_name", "append", "prepend", "insert",
                "set", "set_value", "append_text", "prepend_text", "insert_text",
                "new_with_label", "new_with_label_from_widget", "set_placeholder_text",
                "set_tooltip_text", "add_button", "push", "set_secondary_text",
                "set_tab_label_text", "set_menu_label_text", "insert_at_cursor", "set_subtitle",
                "set_comments", "set_icon_tooltip_text", "set_text_column"}
#: Properties whose value is text on screen; `w.props.<name> = value` sets them.
TEXT_PROPS = {"label", "title", "text", "tooltip_text", "placeholder_text", "secondary_text",
              "subtitle", "name", "markup", "tooltip_markup", "use_markup", "use_underline"}
TEXT_CTORS = {"Label", "Button", "CheckButton", "RadioButton", "ToggleButton", "Frame",
              "Expander", "MenuItem", "LinkButton", "Dialog", "TreeViewColumn", "Window",
              "__init__", "Entry"}
TEXT_KWARGS = {"label", "title", "text", "tooltip_text", "placeholder_text", "secondary_text"}
BANNED = {"set_markup", "set_markup_with_mnemonic", "set_use_markup", "use_markup", "markup",
          "set_tooltip_markup", "tooltip_markup", "set_tooltip_column", "tooltip_column",
          "insert_markup", "format_secondary_markup", "secondary_use_markup", "parse_markup",
          "markup_escape_text", "new_with_mnemonic", "set_use_underline", "use_underline",
          "set_text_with_mnemonic", "MessageDialog"}
FUNNELS = {"_need", "_label", "_set", "_set_lines", "_title", "_named", "_button", "_add_button",
           "_placeholder", "_check", "_radio", "_fill", "_column", "_tree_append", "_list_append"}
#: Helpers that set a NUMBER on a widget (a level bar's fill), never text: each
#: refuses anything but a number (`AuditWindow.test_a_level_is_a_number_never_text`).
NUMBER_HELPERS = {"_level"}


def _literal(node) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, (str, int, float, bool, type(None)))


class Structure(unittest.TestCase):
    def setUp(self):
        self.tree = ast.parse(GUI_SRC.read_text())
        self.parents = {}
        for parent in ast.walk(self.tree):
            for child in ast.iter_child_nodes(parent):
                self.parents[child] = parent

    def enclosing(self, node):
        while node in self.parents:
            node = self.parents[node]
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return node.name
        return None

    def test_no_markup_api_anywhere_in_the_window(self):
        hits = []
        for node in ast.walk(self.tree):
            name = (node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name)
                    else node.arg if isinstance(node, ast.keyword) else None)
            if name in BANNED:
                hits.append((name, getattr(node, "lineno", "?")))
            if isinstance(node, ast.Constant) and isinstance(node.value, str) \
                    and "markup" in node.value and not node.value.startswith(("qmcp.gui", "\n")):
                hits.append((node.value[:30], node.lineno))
        self.assertEqual(hits, [])

    def test_widget_text_is_set_only_through_the_helpers(self):
        offenders = []
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.Assign, ast.AugAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for t in targets:
                    # w.props.label = raw
                    if (isinstance(t, ast.Attribute) and isinstance(t.value, ast.Attribute)
                            and t.value.attr == "props" and t.attr in TEXT_PROPS):
                        offenders.append(("props." + t.attr, node.lineno))
                    # store[it][column] = raw: a model cell set behind the helpers
                    if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Subscript):
                        offenders.append(("store cell", node.lineno))
                continue
            if not isinstance(node, ast.Call):
                continue
            f = node.func
            name = f.attr if isinstance(f, ast.Attribute) else None   # methods and Gtk.X(...)
            if isinstance(f, ast.Name) and f.id in TEXT_CTORS:          # a from-imported Label(...)
                name = f.id
            if (name == "new" and isinstance(f, ast.Attribute) and isinstance(f.value, ast.Attribute)
                    and f.value.attr in TEXT_CTORS):                    # Gtk.Label.new(raw)
                name = "new_with_label"
            texty = [a for a in node.args] if name in TEXT_SETTERS else []
            if name in TEXT_SETTERS or name in TEXT_CTORS:
                texty += [k.value for k in node.keywords if k.arg in TEXT_KWARGS]
            if name == "set_property":
                prop = node.args[0] if node.args else None
                if not _literal(prop) or str(prop.value).replace("_", "-") in {
                        "text", "label", "title", "markup", "use-markup", "tooltip-text",
                        "tooltip-markup", "placeholder-text", "secondary-text"}:
                    offenders.append(("set_property", node.lineno))
                continue
            if not texty or self.enclosing(node) in FUNNELS | NUMBER_HELPERS:
                continue
            if not all(_literal(a) for a in texty):
                offenders.append((name, node.lineno))
        self.assertEqual(offenders, [], "set widget text with a helper, from esc()")

    def test_the_structure_check_sees_every_way_text_reaches_a_widget(self):
        # Each of these got past the first version of the check.
        for line in ('Gtk.Label.new(raw)', 'w.props.label = raw', 'store[it][1] = raw',
                     'Label(label=raw)', 'nb.set_tab_label_text(page, raw)',
                     'buf.insert_at_cursor(raw)', 'bar.set_subtitle(raw)', 'w.props.use_markup = True'):
            src = "def f():\n    " + line + "\n"
            saved = self.tree
            self.tree = ast.parse(src)
            self.parents = {c: p for p in ast.walk(self.tree) for c in ast.iter_child_nodes(p)}
            try:
                with self.assertRaises(AssertionError, msg=line):
                    self.test_widget_text_is_set_only_through_the_helpers()
            finally:
                self.tree = saved
                self.parents = {c: p for p in ast.walk(saved) for c in ast.iter_child_nodes(p)}

    def test_every_helper_refuses_unescaped_text(self):
        funcs = {n.name: n for n in self.tree.body if isinstance(n, ast.FunctionDef)}
        self.assertLessEqual(FUNNELS, set(funcs))
        for name in FUNNELS - {"_need"}:
            calls = {c.func.id for c in ast.walk(funcs[name])
                     if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)}
            self.assertIn("_need", calls, name)

    def test_only_the_escapers_make_shown_text(self):
        model = ast.parse(MODEL_SRC.read_text())
        makers = set()
        for fn in (n for n in ast.walk(model) if isinstance(n, ast.FunctionDef)):
            if any(isinstance(c, ast.Call) and getattr(c.func, "id", None) == "Shown"
                   for c in ast.walk(fn)):
                makers.add(fn.name)
        self.assertEqual(makers, {"esc", "esc_lines", "esc_items", "audit_detail"})

    def test_the_window_never_makes_shown_text_itself(self):
        calls = [n for n in ast.walk(self.tree) if isinstance(n, ast.Call)
                 and getattr(n.func, "attr", getattr(n.func, "id", None)) == "Shown"]
        self.assertEqual(calls, [])

    def test_the_window_never_imports_qubesadmin(self):
        code = ("import sys\nfor m in ('qubesadmin', 'qubesadmin.app', 'qubesadmin.exc'):\n"
                "    sys.modules[m] = None\nimport qmcp.guimodel, qmcp.cli\n")
        if Gtk is not None:
            code += "import qmcp.gui\n"
        env = dict(os.environ, PYTHONPATH=str(HERE.parent / "mgmt"), PYTHONDONTWRITEBYTECODE="1")
        r = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True,
                           timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        model = ast.parse(MODEL_SRC.read_text())
        imported = {a.name.split(".")[0] for n in ast.walk(model)
                    if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
        imported |= {n.module.split(".")[0] for n in ast.walk(model)
                     if isinstance(n, ast.ImportFrom) and n.module}
        self.assertFalse(imported & {"gi", "qubesadmin"})

    def test_no_bidi_or_invisible_characters_in_the_tree(self):
        # Hostile text is tested with escapes in the source, never the
        # characters themselves: a raw U+202E in a source file reorders how the
        # code reads (CVE-2021-42574). One slipped into this file once.
        invisible = {*range(0x202A, 0x202F), *range(0x2066, 0x206A), 0x200B, 0x200C, 0x200D,
                     0x200E, 0x200F, 0x061C, 0xFEFF}
        hits = []
        for path in HERE.parent.rglob("*"):
            if ".git" in path.parts or not path.is_file() or path.suffix in (".pyc",):
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            hits += [f"{path.relative_to(HERE.parent)}:{i}" for i, line in enumerate(text.splitlines(), 1)
                     if any(ord(c) in invisible for c in line)]
        self.assertEqual(hits, [])

    def test_the_menu_entry_and_launcher(self):
        # The window runs in qmcp-mgmt; its template installs the entry where a
        # qube's application menu reads it, and the command where the window
        # runs it.
        mgmt = HERE.parent / "deploy" / "mgmt"
        desktop = (mgmt / "qubes-mcp.desktop").read_text()
        self.assertIn("Exec=/usr/bin/qmcp-gui\n", desktop)
        self.assertIn("Terminal=false", desktop)
        install = (mgmt / "install-in-template.sh").read_text().splitlines()
        self.assertIn('install -m 0644 "$M/qubes-mcp.desktop" /usr/share/applications/qubes-mcp.desktop',
                      install)
        command = [shlex.split(l)[-1] for l in install
                   if l.startswith('install -m 0755 "$SRC/mgmt/bin/qmcp" ')]
        self.assertEqual(command, [gm.QMCP])
        self.assertIn('install -m 0755 "$SRC/mgmt/bin/qmcp-gui" /usr/bin/qmcp-gui', install)
        launcher = (HERE.parent / "mgmt" / "bin" / "qmcp-gui").read_text()
        self.assertIn('sys.path.insert(0, "/usr/lib/qmcp")', launcher)
        self.assertTrue(os.access(HERE.parent / "mgmt" / "bin" / "qmcp-gui", os.X_OK))


# ======================================================================= the GTK window

@unittest.skipIf(Gtk is None, "GTK 3 cannot start here (no PyGObject or no display)")
class Widgets(GuiBase):
    def setUp(self):
        super().setUp()
        from qmcp import gui
        self.gui = gui
        self.reports = []
        self.win = gui.Window(runner=self.runner, show_forms=False,
                              report=lambda title, result: self.reports.append((title, result)))
        self.addCleanup(self.win.destroy)
        self.win.refresh()

    def rows(self, store):
        out = []

        def visit(model, path, it):
            out.append(list(model[it]))
            return False
        store.foreach(visit)
        return out

    def select(self, key):
        def visit(model, path, it):
            if model[it][0] == key:
                self.win.tree.get_selection().select_iter(it)
                return True
            return False
        self.win.store.foreach(visit)
        self.assertEqual(self.win.selected, key)

    def sensitive(self):
        return {k for k, b in self.win.buttons.items() if b.get_sensitive()}

    def deciding(self):
        """The Proposals tab's buttons that are on."""
        return {k for k, b in self.win.proposal_buttons.items() if b.get_sensitive()}

    def select_proposal(self, pid):
        def visit(model, path, it):
            if model[it][0] == str(pid):
                self.win.proposal_view.get_selection().select_iter(it)
                return True
            return False
        self.win.proposal_store.foreach(visit)
        self.assertEqual(self.win.pane.pid, pid)

    def gateway_select(self, name):
        def visit(model, path, it):
            if model[it][0] == name:
                self.win.gateway_view.get_selection().select_iter(it)
                return True
            return False
        self.win.gateway_store.foreach(visit)
        self.assertEqual(self.win.gateway_selected, name)

    def one_line(self, form, ok=True):
        """One line under one heading: the command while OK is on, why OK is
        off otherwise, never both and never neither. show_all() runs over the
        fields first, as it does when the window shows the form (on the
        content area: the dialog itself is never put on the screen here)."""
        form.get_content_area().show_all()
        want = (self.gui.RUNS, True, False) if ok else (self.gui.OK_OFF, False, True)
        self.assertEqual((form.runs.get_text(), form.preview.get_visible(),
                          form.error.get_visible()), want, form.get_title())
        self.assertEqual(form.ok.get_sensitive(), ok, form.get_title())
        self.assertTrue(form.error.get_style_context().has_class("qmcp-note"))

    def grid(self, grid):
        """A details grid, heading -> text."""
        return {grid.get_child_at(0, i).get_text(): grid.get_child_at(1, i).get_text()
                for i in range(len(grid.get_children()) // 2)}

    def propose(self, name, **changes):
        """A proposal from the hub; then Refresh, and select it."""
        reply = self.submit_proposal(name, **changes)
        self.win.refresh()
        self.select_proposal(reply["id"])
        return reply

    def pane(self):
        """The Proposals tab's details pane, heading -> text."""
        grid = self.win.proposal_details
        return {grid.get_child_at(0, i).get_text(): grid.get_child_at(1, i).get_text()
                for i in range(len(grid.get_children()) // 2)}

    def test_every_builder_parameter_has_a_field_in_its_form(self):
        # The parity test proves each builder can make every option; this
        # proves the form that calls it lets the operator set each one.
        import inspect
        self.select("project:p01")
        record = self.win.node().data
        view = self.win.fw_pane.doc
        self.assertEqual(view["project"], "osint")
        row = next(r for r in self.win.fleet if r["name"] == "ai-work2")
        self.propose("delete")
        doc = self.win.pane.doc
        forms = {
            # The number and the fingerprint come from the show on display; the
            # second tick is the box beside its reasons, on the Proposals tab.
            gm.accept_proposal: (self.gui.ProposalForm(self.win, doc, "accept_proposal", True), {
                "pid": "doc", "sha256": "doc", "tick": "ticked"}),
            gm.reject_proposal: (self.gui.ProposalForm(self.win, doc, "reject_proposal"),
                                 {"pid": "doc"}),
            gm.create_project: (self.gui.ProjectForm(self.win, self.win.fleet, self.win.gateways,
                                                     HUB), {
                "label": "label_entry", "lead_source": "source", "lead_origin": "origin",
                "lead_name": "lead_name", "lead_netvm": "lead_netvm", "templates": "templates",
                "networks": "nets", "quota": "quota", "dump": "dump", "model": "model",
                "model_qube": "model_qube", "lead_class": "standalone"}),
            gm.edit_project: (self.gui.EditForm(self.win, self.win.fleet, self.win.gateways,
                                                record), {
                "key": "record", "templates": "templates", "networks": "nets", "quota": "quota"}),
            gm.change_lead: (self.gui.LeadForm(self.win, self.win.fleet, self.win.gateways, HUB,
                                               record), {
                "key": "record", "lead_source": "source", "lead_origin": "origin",
                "lead_name": "lead_name", "lead_netvm": "lead_netvm", "keep_old": "old_lead",
                "model": "model", "add_old_network": "add_old", "model_qube": "model_qube",
                "lead_class": "standalone"}),
            # A lead firewall's: the project comes from the view the form opened on.
            gm.set_lead_model: (self.gui.ModelForm(self.win, view), {"key": "doc",
                                                                     "model": "model"}),
            gm.set_lead_model_qube: (self.gui.ModelQubeForm(self.win, view, None, self.win.fleet,
                                                            HUB), {"key": "doc",
                                                                   "model_qube": "model_qube"}),
            gm.set_lead_rules: (self.gui.RulesForm(self.win, view), {"key": "doc",
                                                                     "rules": "rules_view"}),
            gm.accept_lead_rules: (self.gui.AcceptRulesForm(self.win, view), {"key": "doc"}),
            gm.add_dump: (self.gui.DumpForm(self.win, "osint", "osint-dump"), {
                "key": "key", "sink_name": "sink_name"}),
            gm.move: (self.gui.MoveForm(self.win, row, self.win.records), {
                "qube": "row_data", "target": "target", "confirm": "confirm",
                "proxy": "proxy"}),
            gm.role: (self.gui.RevokeForm(self.win, "ai-work2"), {
                "action": "build", "qube": "qube_name", "keep_running": "keep",
                "remove": "remove"}),
            # The Settings tab's: what was read, and the gateways it may name.
            gm.settings_set: (self.gui.SettingsForm(self.win, self.win.settings,
                                                    self.win.gateways), {
                "pool_cap": "pool_cap", "private_cap": "private_cap",
                "birth_egress": "birth_egress", "audit_keep_days": "keep_days"}),
            # The Settings tab's one-time setup: both caps are typed.
            gm.setup: (self.gui.SetupForm(self.win, {}),
                       {"pool_cap": "pool_cap", "private_cap": "private_cap"}),
        }
        for builder, (form, fields) in forms.items():
            params = set(inspect.signature(builder).parameters)
            self.assertEqual(params, set(fields), builder.__name__)
            for attr in fields.values():
                self.assertTrue(hasattr(form, attr), (builder.__name__, attr))
            form.destroy()
        for ident in ("remove_lead", "delete_project", "add_to_ai_space", "manage", "guard",
                      "set_model", "set_rules", "accept_rules", "set_model_qube"):
            self.assertIn(ident, dict(self.gui.Window.ACTIONS))
        self.assertFalse(hasattr(self.win, "gateway_buttons"))    # the list is a read
        self.assertTrue(self.win.proposal_tick.get_visible())
        # Close runs reject_proposal too, from its own form (test_a_proposal_that_needs_closing...).
        self.assertEqual(set(self.win.proposal_buttons),
                         {"accept_proposal", "reject_proposal", "close_proposal"})
        for builder in set(gm.BUILDERS) - set(forms):
            # show_proposal runs when a proposal is selected, and
            # show_lead_firewall when a project or its lead is, as delete_plan
            # runs before the delete form. The others are confirmations.
            self.assertIn(builder.__name__, {"remove_lead", "delete_plan", "delete_project",
                                             "audit_rotate", "show_proposal",
                                             "show_lead_firewall",
                                             "guard_qube", "restored_accept",
                                             "restored_reject", "audit_tail"},
                          "a builder without a form")
        for ident in ("accept_restored", "reject_restored"):
            self.assertIn(ident, dict(self.gui.Window.ACTIONS))
        for gone in ("prepare", "packages"):
            self.assertNotIn(gone, dict(self.gui.Window.ACTIONS))
        self.assertEqual(set(self.win.check_buttons), {"accept_all_restored"})
        self.assertEqual(set(self.win.settings_buttons), {"edit_settings", "set_up"})

    def test_refresh_fills_every_page_from_the_command(self):
        keys = [r[0] for r in self.rows(self.win.store)]
        self.assertEqual(keys, [n.key for n in gm.walk(self.tree())])
        self.assertTrue(set(self.win.light.get_text().split()) & {"GREEN", "FAILED", "INCOMPLETE"})
        self.assertTrue(self.rows(self.win.check_store))
        settings = [c.get_text() for c in self.win.settings_grid.get_children()]
        self.assertIn(HUB, settings)
        self.assertEqual({tuple(c[:1]) for c in self.runner.calls}, {(gm.QMCP,)})
        self.assertEqual(self.runner.writes(), [])                  # a refresh only reads

    def test_every_cell_on_screen_is_escaped(self):
        self.call("qmcp.LifecycleAIManaged", {"name": HOSTILE[:120], "action": "start"})
        self.win.refresh()
        for store in (self.win.store, self.win.check_store, self.win.audit_store):
            for row in self.rows(store):
                for cell in row[1:]:
                    self.assertTrue(cell.isascii() and "\n" not in cell, cell)
        newest = self.rows(self.win.audit_store)[0]
        self.assertIn("\\u202e", newest[5])
        self.win.audit_view.get_selection().select_path(Gtk.TreePath.new_first())
        buf = self.win.audit_detail.get_buffer()
        text = buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False)
        self.assertIn("\\u202e", text)
        self.assertTrue(text.isascii())

    def test_the_helpers_refuse_plain_text(self):
        with self.assertRaises(TypeError):
            self.gui._set(Gtk.Label(), "plain")
        with self.assertRaises(TypeError):
            self.gui._label("plain")
        with self.assertRaises(TypeError):
            self.gui._fill(Gtk.ComboBoxText(), [("a", "plain")])

    def test_buttons_follow_the_selection(self):
        self.assertEqual(self.sensitive(), {"new_project", "add_to_ai_space"})
        self.select("project:p01")
        self.assertLessEqual({"edit_project", "change_lead", "remove_lead", "delete_project"},
                             self.sensitive())
        self.select("qube:ai-osint-w1")
        self.assertLessEqual({"move", "revoke"}, self.sensitive())
        labels = [c.get_text() for c in self.win.details.get_children() if isinstance(c, Gtk.Label)]
        self.assertIn("worker", labels)

    def submit(self, form, ok=True):
        self.assertTrue(form.ok.get_sensitive(), form.error.get_text())
        self.assertEqual(form.preview.get_text(), gm.shown(form.argv()))
        before = len(self.reports)
        form.response(Gtk.ResponseType.OK)
        self.assertEqual(len(self.reports), before + 1)
        title, result = self.reports[-1]
        self.assertEqual(result.ok, ok, (result.out, result.err))
        return result

    def test_new_project_from_the_form_to_the_fleet(self):
        form = self.win.act("new_project")
        self.assertFalse(form.ok.get_sensitive())               # empty form: nothing to run
        form.label_entry.set_text("newp")
        form.source["template"].set_active(True)
        form.origin.set_active_id("ai-debian-13")
        form.templates["ai-dvm"].set_active(True)
        form.nets["none"].set_active(True)
        form.nets["ai-net-router"].set_active(True)
        form.default_net.set_active_id("ai-net-router")
        form.quota.set_text("5G")
        form.dump.set_active(True)
        self.assertNotIn("ai-gw-unbadged", form.nets)          # needs attention, not offered
        self.assertEqual(form.argv(), gm.create_project(
            "newp", "template", "ai-debian-13", None, None, ["ai-dvm"],
            ["ai-net-router", "none"], "5G", True))
        result = self.submit(form)
        self.assertEqual(result.argv[0], gm.QMCP)
        self.assertEqual(gm.QMCP, "/usr/bin/qmcp")         # pinned, not found on PATH
        p = projects.find(projects.load(), "newp")
        self.assertEqual((p.lead, p.networks, p.dump), ("ai-newp-lead", ("ai-net-router", None), "newp-dump"))
        self.assertIn(f"project:{p.slot}", [r[0] for r in self.rows(self.win.store)])   # refreshed

    def refusal(self, argv):
        """The command's own refusal of `argv`, without its `qmcp ...:` prefix."""
        result = self.runner.execute(argv)
        self.assertEqual(result.rc, 1, result.out)
        return result.err.strip().split(": ", 1)[1]

    def project_form(self, label="newz", origin="ai-debian-13", dump=False):
        form = self.win.act("new_project")
        form.label_entry.set_text(label)
        form.source["template"].set_active(True)
        form.origin.set_active_id(origin)
        form.nets["none"].set_active(True)
        form.quota.set_text("1G")
        form.dump.set_active(dump)
        form.update()
        return form

    def refused_at_ok(self, form, words):
        """OK runs the command, which refuses: its report holds `words`, the
        command's own refusal."""
        result = self.submit(form, ok=False)
        self.assertIn(words, result.err)
        return result

    def test_new_project_runs_and_shows_what_the_command_refuses(self):
        a = self.app
        a.vm("ai-newz-x", template=a.domains["ai-debian-13"])
        a.vm("newy-dump", template=a.domains["debian-13"])
        self.win.refresh()
        for label, dump, words in (("osint", False, "label 'osint' is taken"),
                                   ("newz", False, "ai-newz-x"),       # a qube in its space
                                   ("newy", True, "newy-dump")):       # its sink's name exists
            with self.subTest(label):
                self.refused_at_ok(self.project_form(label, "ai-debian-13", dump), words)
        self.assertIsNone(projects.find(projects.load(), "newz"))
        # A template outside AI space is never offered, and the command refuses it.
        form = self.win.act("new_project")
        form.source["template"].set_active(True)
        self.assertFalse(form.origin.set_active_id("debian-13"))
        self.assertNotIn("debian-13", form.templates)
        form.destroy()
        self.assertIn("no TemplateVM named 'debian-13' in AI space", self.refusal(gm.create_project(
            "neww", "template", "debian-13", lead_netvm=None, networks=["none"], quota="1G")))
        # Fifteen projects: the command refuses the sixteenth.
        records = json.loads(pathlib.Path(projects.PROJECTS_PATH).read_text())
        for slot in projects.PROJECT_SLOTS:
            records["slots"].setdefault(slot, dict(records["slots"]["p02"], label=f"x{slot}",
                                                   lead=None, dump=None))
        self.write_records(records)
        self.win.refresh()
        self.refused_at_ok(self.project_form("newv"), "all 15 project slots are in use")

    def test_lead_dump_and_edit_forms_run_and_show_what_the_command_refuses(self):
        # A lead name that exists.
        self.select("project:p02")
        form = self.win.act("change_lead")
        form.source["template"].set_active(True)
        form.origin.set_active_id("ai-debian-13")
        form.old_lead.set_active_id("remove")
        form.lead_name.set_text("ai-other-w1")
        form.update()
        self.refused_at_ok(form, "'ai-other-w1' exists")
        self.assertEqual(projects.find(projects.load(), "other").lead, OTHER_LEAD)
        # A sink inside the prefix, and one whose name exists.
        for name in ("ai-other-sink", "personal"):
            with self.subTest(name):
                self.select("project:p02")
                form = self.win.act("add_dump")
                form.sink_name.set_text(name)
                form.update()
                self.refused_at_ok(form, name if name == "personal" else "outside")
        # A network a worker still sits on.
        self.select("project:p01")
        form = self.win.act("edit_project")
        form.nets["ai-net-router"].set_active(False)
        form.update()
        self.refused_at_ok(form, "ai-net-router")
        self.assertIn("ai-net-router", projects.find(projects.load(), "osint").networks)

    def test_a_promoted_lead_has_no_name_field(self):
        form = self.win.act("new_project")
        form.source["promote"].set_active(True)
        self.assertFalse(form.lead_name.get_sensitive())
        self.assertEqual(form.origin.get_active_id(), gm.hubs_own_qubes(self.win.fleet, HUB)[0])

    def test_a_re_entered_lead_brings_its_slot_and_members(self):
        # The migration's step 4: a 1.x lead and member still wear p05's
        # badges, with no record. The form offers only such a lead, and the
        # project comes back in p05 with both as they are.
        a = self.app
        a.vm("ai-old-lead", template=a.domains["ai-debian-13"], netvm=None, power="Halted",
             tags={"ai-managed", "qmcp-lead", "qmcp-lead-p05"})
        a.vm("ai-old-w1", template=a.domains["ai-debian-13"], netvm=None, power="Halted",
             tags={"ai-managed", "qmcp-proj-p05"})
        # One blocked or held is not offered (the command refuses both).
        a.vm("zz-old-blk", netvm=None, tags={"ai-managed", "qmcp-lead", "qmcp-lead-p06", "qmcp-blocked"})
        a.vm("zz-old-hld", netvm=None, tags={"ai-managed", "qmcp-lead", "qmcp-lead-p07", "qmcp-quarantine"})
        self.win.refresh()
        self.assertEqual(gm.existing_leads(self.win.fleet, self.win.project_rows), ["ai-old-lead"])
        for n in ("zz-old-blk", "zz-old-hld"):
            a.domains[n].tags.clear()
        self.win.refresh()
        form = self.win.act("new_project")
        form.label_entry.set_text("old")
        form.source["existing"].set_active(True)
        self.assertFalse(form.lead_name.get_sensitive())
        self.assertEqual(form.origin.get_active_id(), "ai-old-lead")
        form.nets["none"].set_active(True)
        form.quota.set_text("5G")
        form.update()
        self.assertEqual(form.argv(), gm.create_project("old", "existing", "ai-old-lead",
                                                        networks=["none"], quota="5G"))
        self.submit(form)
        p = projects.find(projects.load(), "old")
        self.assertEqual((p.slot, p.lead), ("p05", "ai-old-lead"))
        self.assertEqual(set(self.app.domains["ai-old-w1"].tags), {"ai-managed", "qmcp-proj-p05"})
        self.assertEqual(gm.existing_leads(self.win.fleet, self.win.project_rows), [])
        # A lead change never re-enters, and the builder refuses it.
        with self.assertRaises(gm.FormError):
            gm.change_lead("old", "existing", "ai-old-lead")
        self.assertNotIn("existing", self.gui.LeadForm.SOURCES and dict(self.gui.LeadForm.SOURCES))

    def test_edit_sends_only_what_changed(self):
        self.select("project:p01")
        form = self.win.act("edit_project")
        self.assertFalse(form.ok.get_sensitive())               # nothing changed yet
        self.assertEqual(form.error.get_text(), "nothing changed")
        form.quota.set_text("30G")
        self.assertEqual(form.argv(), gm.edit_project("osint", quota="30G"))
        form.default_net.set_active_id("none")                  # reorder: a real change
        self.assertEqual(form.argv(), gm.edit_project("osint", networks=["none", "ai-net-router"],
                                                      quota="30G"))
        self.submit(form)
        p = projects.find(projects.load(), "osint")
        self.assertEqual((p.networks, p.quota), ((None, "ai-net-router"), 30 * 1024 ** 3))

    def test_change_and_remove_the_lead(self):
        self.select("project:p02")
        form = self.win.act("change_lead")
        form.source["clone"].set_active(True)
        form.origin.set_active_id("ai-work2")
        form.old_lead.set_active_id("keep")
        form.lead_name.set_text("boss")                       # typed after the shown ai-other-
        self.assertEqual(form.lead_space.get_text(), "ai-other-")
        self.submit(form)
        p = projects.find(projects.load(), "other")
        self.assertEqual(p.lead, "ai-other-boss")
        self.assertIn("qmcp-proj-p02", self.tags(OTHER_LEAD))    # kept as a worker
        self.select("project:p02")
        form = self.win.act("remove_lead")
        self.submit(form)
        self.assertIsNone(projects.find(projects.load(), "other").lead)
        self.assertNotIn("ai-other-boss", self.app.domains)

    def test_dump_move_and_roles(self):
        self.select("project:p02")
        self.submit(self.win.act("add_dump"))
        self.assertEqual(projects.find(projects.load(), "other").dump, "other-dump")
        self.select("qube:ai-work2")
        form = self.win.act("move")
        form.target.set_active_id("p00")
        self.submit(form)
        self.assertIn("qmcp-proj-p00", self.tags("ai-work2"))
        self.select("qube:ai-work2")
        form = self.win.act("move")
        form.target.set_active_id("other")
        self.assertFalse(form.ok.get_sensitive())               # crossing slots needs the tick
        form.confirm.set_active(True)
        self.assertEqual(form.argv()[-1], "--yes")
        self.submit(form)
        self.assertIn("qmcp-proj-p02", self.tags("ai-work2"))
        self.select("qube:ai-tpl-g")
        self.submit(self.win.act("manage"))
        self.assertNotIn("qmcp-guarded", self.tags("ai-tpl-g"))
        self.select("qube:ai-tpl-g")
        self.submit(self.win.act("guard"))
        self.assertIn("qmcp-guarded", self.tags("ai-tpl-g"))
        self.select("qube:ai-work")
        form = self.win.act("revoke")
        form.keep.set_active(True)
        self.assertEqual(form.argv()[-1], "--no-shutdown")
        self.submit(form)
        self.assertNotIn("ai-managed", self.tags("ai-work"))
        form = self.win.act("add_to_ai_space")
        form.qube.set_active_id("ai-work")
        form.guarded.set_active(True)
        self.submit(form)
        self.assertLessEqual({"ai-managed", "qmcp-guarded"}, self.tags("ai-work"))

    def test_add_and_manage_run_and_show_what_the_command_refuses(self):
        a = self.app
        self.routers()                                           # sys-ai-net provides network
        a.vm("stray-dump", template=a.domains["debian-13"], tags={"ai-dump"}, netvm=None)
        a.vm("ai-ref", template=a.domains["ai-debian-13"], tags={"ai-managed", "qmcp-guarded"},
             netvm=a.domains["sys-firewall"])
        self.win.refresh()
        for name, managed, words in (("sys-ai-net", True, "gateways are always guarded"),
                                     ("personal", False, "not an enrolled gateway"),
                                     ("stray-dump", False, "drop box")):
            with self.subTest(name):
                form = self.win.act("add_to_ai_space")
                form.qube.set_active_id(name)
                (form.managed if managed else form.guarded).set_active(True)
                form.update()
                self.refused_at_ok(form, words)
        self.select("qube:ai-ref")
        self.refused_at_ok(self.win.act("manage"), "not an enrolled gateway")
        self.assertIn("qmcp-guarded", self.tags("ai-ref"))
        # The control: one the command takes runs.
        form = self.win.act("add_to_ai_space")
        form.qube.set_active_id("sys-ai-net")
        form.guarded.set_active(True)
        form.update()
        self.submit(form)

    def test_delete_shows_the_commands_own_plan_first(self):
        self.select("project:p02")
        self.win.act("delete_project")
        plan_call = self.runner.calls[-1]
        self.assertEqual(plan_call, gm.delete_plan("other"))
        form = self.win.last_form
        intro = form.intro.get_text()
        self.assertIn(OTHER_LEAD, intro)
        self.assertNotIn("--yes", intro)
        self.assertIsNotNone(projects.find(projects.load(), "other"))   # the plan changed nothing
        self.submit(form)
        self.assertIsNone(projects.find(projects.load(), "other"))
        self.assertNotIn("project:p02", [r[0] for r in self.rows(self.win.store)])

    def sink_out_of_sight(self, key="other"):
        recs = projects.load()
        p = projects.find(recs, key)
        p.dump = "removed-sink"
        projects.save(recs)

    def test_a_removed_sink_is_forgotten_only_through_its_own_plan(self):
        self.sink_out_of_sight()
        self.select("project:p02")
        self.win.act("delete_project")
        self.assertEqual(self.runner.calls[-1], gm.delete_plan("other"))
        form = self.win.last_form
        self.assertEqual(form.argv(), gm.delete_plan("other", sink_removed=True))
        self.assertIn("Only if you removed it", form.warning.get_text())
        form.response(Gtk.ResponseType.OK)                      # the plan: a read
        self.assertIsNotNone(projects.find(projects.load(), "other"))
        form = self.win.last_form
        self.assertEqual(form.argv(), gm.delete_project("other", sink_removed=True))
        self.assertIn("removed-sink", form.intro.get_text())
        self.submit(form)
        self.assertIsNone(projects.find(projects.load(), "other"))

    def test_one_command_at_a_time(self):
        self.runner.hold = True
        self.assertTrue(self.win.write("t", gm.audit_rotate()))
        self.assertTrue(self.win.busy)
        self.assertEqual(self.sensitive(), set())
        self.assertFalse(self.win.write("t", gm.audit_rotate()))
        self.runner.hold = False
        self.runner.release()
        self.assertFalse(self.win.busy)
        self.assertEqual(self.reports[-1][0], "t")

    def test_a_refused_change_is_reported_with_the_commands_reason(self):
        self.app.domains["ai-work"].shutdown()                  # else the form refuses first
        self.win.refresh()
        self.select("qube:ai-work")                              # on ai-net-router
        form = self.win.act("move")
        form.target.set_active_id("other")                      # other's only network is none
        result = self.submit(form, ok=False)
        self.assertIn("not one of other's worker networks", result.err)
        self.assertNotIn("qmcp-proj-p02", self.tags("ai-work"))

    def test_a_failed_read_keeps_the_last_good_view_and_turns_changes_off(self):
        self.select("project:p01")
        self.runner.fail.add(tuple(gm.READS["projects"]))
        self.win.refresh()
        keys = [r[0] for r in self.rows(self.win.store)]
        self.assertIn("project:p01", keys)                      # the last good view
        self.assertNotIn("slot:p01", keys)                      # never "no record" from a failure
        self.assertEqual(self.sensitive(), set())
        self.assertFalse(self.win.rotate_button.get_sensitive())
        # What is off comes first: the bar cuts a long line.
        self.assertTrue(self.win.status.get_text().startswith(self.gui.STATUS_OFF))
        # The status names exactly the actions a failed read leaves on.
        for name in self.gui._LOWERING_NAMES.values():
            self.assertIn(name, self.gui.STATUS_OFF)
        self.assertEqual(set(self.gui._LOWERING_NAMES), set(gm.LOWERING))
        self.assertFalse(self.win.write("t", gm.audit_rotate()))
        # What only takes authority away stays on, and runs: its command
        # decides for itself, and a failed read must not keep a badge on.
        self.select("qube:ai-osint-w1")
        self.assertEqual(self.sensitive(), {"revoke"})
        self.submit(self.win.act("revoke"))
        self.assertNotIn("ai-managed", self.app.domains["ai-osint-w1"].tags)
        # Guard too: the window sends --only-in-ai-space, so on a qube revoked
        # since the view was read the command refuses, and never adds it to AI
        # space again.
        self.select("qube:ai-gw-unbadged")
        self.assertEqual(self.sensitive(), {"guard"})
        form = self.win.act("guard")
        self.assertEqual(form.argv()[-1], "--only-in-ai-space")
        self.app.domains["ai-gw-unbadged"].tags.discard("ai-managed")     # revoked meanwhile
        result = self.submit(form, ok=False)
        self.assertIn("is outside AI space, and --only-in-ai-space refuses", result.err)
        self.assertEqual(set(self.app.domains["ai-gw-unbadged"].tags) & {"ai-managed", "qmcp-guarded"},
                         set())
        self.runner.fail.clear()
        self.win.refresh()
        self.select("project:p01")
        self.assertIn("delete_project", self.sensitive())

    def test_a_read_that_acts_is_never_killed(self):
        # The gate holds restored qubes, and check runs it: cut off at the
        # window's timeout, a hold would end half-way. Every other read is killed.
        self.runner.calls.clear(), self.runner.kills.clear()
        self.win.refresh()
        kills = {tuple(c): k for c, k in zip(self.runner.calls, self.runner.kills)}
        for name, argv in gm.READS.items():
            self.assertEqual(kills[tuple(argv)], name not in ("gate", "check"), name)

    def test_the_runner_answers_an_acting_read_at_its_timeout_and_lets_it_run(self):
        from gi.repository import GLib
        marker = self.tmp / "ran-to-its-end"
        answers, loop = [], GLib.MainLoop()
        argv = ["sh", "-c", f"sleep 2; touch {marker}"]
        self.gui.Runner().run(argv, answers.append, timeout=1, kill=False)
        GLib.timeout_add_seconds(4, loop.quit)
        loop.run()
        self.assertEqual([r.rc for r in answers], [124])           # answered once, at 1 s
        self.assertIn("left to run to its end", answers[0].err)
        self.assertTrue(marker.exists())                         # and not killed
        answers.clear()
        killed = self.tmp / "killed-first"
        self.gui.Runner().run(["sh", "-c", f"sleep 2; touch {killed}"], answers.append, timeout=1)
        GLib.timeout_add_seconds(4, loop.quit)
        loop.run()
        self.assertEqual([r.rc for r in answers], [128 + 9])
        self.assertFalse(killed.exists())

    def test_closing_while_a_change_runs_asks_first(self):
        self.assertFalse(self.win.closing())                    # nothing runs: it closes
        self.runner.hold = True
        self.select("qube:ai-gw-unbadged")
        self.win.act("guard").response(Gtk.ResponseType.OK)
        self.assertTrue(self.win.busy)
        self.assertTrue(self.win.closing())                     # kept open until answered
        labels = [w.get_text() for w in self.win.last_ask.get_content_area().get_children()
                  if isinstance(w, Gtk.Label)]
        self.assertEqual(labels, [shlex.join(gm.guard_qube("ai-gw-unbadged")),
                                  self.gui.CLOSE_NOTE])
        self.win.last_ask.destroy()
        self.release_all()
        self.runner.hold = False

    def test_a_revoke_that_removes_says_so_and_waits_for_a_fresh_view(self):
        # Revoke runs on any view; with Remove ticked it cannot be undone, so it
        # says so in red and refuses while a refresh runs, as a grant does.
        self.select("qube:ai-osint-w1")
        form = self.win.act("revoke")
        form.remove.set_active(True)
        form.argv()
        self.assertIn("cannot be undone", form.warning.get_text())
        self.runner.hold = True
        self.select("qube:ai-gw-unbadged")
        self.win.act("guard").response(Gtk.ResponseType.OK)
        self.runner.release()                                   # the change; its refresh starts
        self.assertFalse(self.win.fresh)
        writes = self.runner.writes
        before = writes()
        form.response(Gtk.ResponseType.OK)
        self.assertIn("a refresh is running", form.error.get_text())
        self.assertEqual(writes(), before)
        form.remove.set_active(False)                           # a plain revoke runs on it
        form.argv()
        self.assertEqual(form.warning.get_text(), "")
        form.response(Gtk.ResponseType.OK)
        self.assertEqual(len(writes()), len(before) + 1)
        self.release_all()
        self.runner.hold = False

    def test_remove_runs_and_shows_what_the_command_refuses(self):
        # Remove of a guarded template or a gateway: OK runs the command, which
        # refuses in its words and removes nothing; a worker's Remove is on too.
        for key in ("qube:ai-tpl-g", "qube:ai-net-router"):
            self.select(key)
            self.assertIn("revoke", self.sensitive(), key)
            name = self.win.node().data["name"]
            form = self.win.act("revoke")
            form.remove.set_active(True)
            self.refused_at_ok(form, "qmcp removes no guarded qube or gateway")
            self.assertIn(name, {v.name for v in self.app.domains})
        self.select("qube:ai-osint-w1")
        form = self.win.act("revoke")
        form.remove.set_active(True)
        self.assertTrue(form.ok.get_sensitive())
        form.destroy()

    def test_while_a_refresh_runs_the_old_view_grants_nothing(self):
        # A view goes stale when its refresh starts: after a change, until the
        # refresh lands, only what takes authority away is on, and a form
        # built from the old view runs nothing, then or after.
        self.select("project:p01")
        edit = self.win.act("edit_project")
        self.runner.hold = True
        self.select("qube:ai-gw-unbadged")
        self.win.act("guard").response(Gtk.ResponseType.OK)
        self.runner.release()                                   # the change; its refresh starts
        self.assertTrue(self.runner.held)
        self.assertFalse(self.win.fresh)
        self.select("project:p01")
        self.assertEqual(self.sensitive(), set())
        self.select("qube:ai-osint-w1")
        self.assertEqual(self.sensitive(), {"revoke"})
        self.select("qube:ai-gw-unbadged")                      # refused on a revoked qube
        self.assertEqual(self.sensitive(), {"guard"})
        writes = self.runner.writes
        before = writes()
        edit.response(Gtk.ResponseType.OK)
        self.assertIn("a refresh is running", edit.error.get_text())
        self.release_all()
        self.runner.hold = False
        self.assertTrue(self.win.fresh)
        edit.response(Gtk.ResponseType.OK)
        self.assertIn("read the fleet again since this form opened", edit.error.get_text())
        self.assertEqual(writes(), before)
        self.select("project:p01")
        self.assertIn("edit_project", self.sensitive())

    def test_records_never_read_judge_nothing(self):
        runner = CliRunner(self.app)
        runner.fail.add(tuple(gm.READS["projects"]))
        win = self.gui.Window(runner=runner, show_forms=False, report=lambda *a: None)
        self.addCleanup(win.destroy)
        win.refresh()
        nodes = {k: n for k, n in win.nodes.items()}
        self.assertIn("slot:p01", nodes)
        self.assertEqual(nodes["slot:p01"].cells[1], "records not read")
        self.assertNotIn("finish_delete", gm.actions(nodes["slot:p01"], {}))
        self.assertEqual(nodes[f"qube:{LEAD}"].data["role"], "lead (records not read)")
        # Judgements that need the records are not made; one from badges alone is.
        attention = {c.data["name"]: c.data["attention"] for c in nodes["group:attention"].children}
        self.assertEqual(attention, {"ai-gw-unbadged": "gateway"})
        self.assertFalse(any(b.get_sensitive() for b in win.buttons.values()))

    def test_fleet_never_read_marks_nothing_missing(self):
        runner = CliRunner(self.app)
        runner.fail.add(tuple(gm.READS["fleet"]))
        win = self.gui.Window(runner=runner, show_forms=False, report=lambda *a: None)
        self.addCleanup(win.destroy)
        win.refresh()
        roles = {k: n.cells[1] for k, n in win.nodes.items() if n.kind == "ref"}
        self.assertEqual(roles["ref:p01:lead"], "lead (not read)")
        self.assertEqual(roles["ref:p01:dump"], "dump sink (not read)")
        self.assertFalse(any("missing" in r for r in roles.values()), roles)
        # The control: a recorded lead the fleet read as gone is missing.
        self.app.domains[LEAD].kill()
        self.app.domains[LEAD].tags.clear()
        del self.app.domains[LEAD]
        self.win.refresh()
        self.assertEqual(self.win.nodes["ref:p01:lead"].cells[1], "lead (missing)")

    def test_settings_never_read_states_nothing(self):
        runner = CliRunner(self.app)
        runner.fail.add(tuple(gm.READS["settings"]))
        win = self.gui.Window(runner=runner, show_forms=False, report=lambda *a: None)
        self.addCleanup(win.destroy)
        win.refresh()
        shown = self.grid(win.settings_grid)
        self.assertEqual(set(shown.values()), {"not read: Refresh"})
        self.assertEqual(win.nodes["hub"].cells[0], "(not read)")
        self.assertEqual(self.win.nodes["hub"].cells[0], HUB)

    def test_a_failed_check_is_no_light(self):
        self.runner.fail.add(tuple(gm.READS["check"]))
        self.win.refresh()
        self.assertEqual(self.win.light.get_text(), "qmcp check: UNKNOWN")
        self.assertEqual(self.sensitive(), set())

    def test_reads_have_a_timeout_and_changes_do_not(self):
        self.runner.calls.clear()
        self.runner.timeouts.clear()
        self.select("qube:ai-tpl-g")
        self.submit(self.win.act("manage"))
        by_call = list(zip(self.runner.calls, self.runner.timeouts))
        writes = [t for c, t in by_call if c[:3] == [gm.QMCP, "manage", "ai-tpl-g"]]
        reads = [t for c, t in by_call if c[:3] != [gm.QMCP, "manage", "ai-tpl-g"]]
        self.assertEqual(writes, [None])
        self.assertTrue(reads and all(t == self.gui.READ_TIMEOUT_S for t in reads))

    def test_the_add_form_starts_with_nothing_chosen_and_the_lesser_authority(self):
        form = self.win.act("add_to_ai_space")
        self.assertIsNone(form.qube.get_active_id())
        self.assertTrue(form.guarded.get_active())
        self.assertFalse(form.ok.get_sensitive())

    def test_dialog_buttons_have_no_mnemonics(self):
        dialog = Gtk.Dialog()
        self.addCleanup(dialog.destroy)
        button = self.gui._add_button(dialog, gm.esc("ai_x"), Gtk.ResponseType.OK)
        self.assertFalse(button.get_use_underline())
        self.assertEqual(button.get_label(), "ai_x")

    def test_an_unexpected_error_never_leaves_an_old_command_on_show(self):
        form = self.win.act("new_project")
        form.label_entry.set_text("newp")
        form.nets["none"].set_active(True)
        form.quota.set_text("5G")
        self.assertTrue(form.ok.get_sensitive())
        form.quota.set_text("5\u212a")                     # KELVIN SIGN: case-folds to k
        self.assertFalse(form.ok.get_sensitive())
        self.assertEqual(form.preview.get_text(), "")
        saved = gm.create_project
        gm.create_project = lambda *a, **kw: {}["boom"]
        try:
            form.quota.set_text("5G")
            self.assertFalse(form.ok.get_sensitive())
            self.assertIn("KeyError", form.error.get_text())
        finally:
            gm.create_project = saved

    def test_every_option_is_reachable_from_a_form(self):
        # The parity test proves each builder can make every option; this one
        # proves the forms make them, by filling each form every way.
        parser = cli.build_parser()
        argvs = list(gm.READS.values())
        # The Audit tab's Caller chooser makes `audit tail --caller`.
        self.win.refresh()
        n = len(self.runner.calls)
        self.win.audit_caller_combo.set_active_id("operator")
        argvs += [c for c in self.runner.calls[n:] if "--caller" in c]
        self.win.audit_caller_combo.set_active_id("")
        model_qube(self.app)                    # a qube the hub set up to serve a model
        # A qube to add, on no network: on one not enrolled, Add refuses before OK.
        self.app.domains["personal"].netvm = None
        # A 1.x lead with no record, for --lead-existing.
        self.app.vm("ai-old-lead", template=self.app.domains["ai-debian-13"], netvm=None,
                    power="Halted", tags={"ai-managed", "qmcp-lead", "qmcp-lead-p09"})
        self.win.refresh()
        rows = self.win.fleet

        gws = self.win.gateways

        def project(source, origin, name):
            f = self.gui.ProjectForm(self.win, rows, gws, HUB, project_rows=self.win.project_rows)
            f.label_entry.set_text("newp")
            f.source[source].set_active(True)
            f.origin.set_active_id(origin)
            if name:
                f.lead_name.set_text(name)
            if source in ("promote", "existing"):   # it keeps its own network (none), or takes none
                f.lead_netvm.set_active_id("none")
            else:
                f.lead_netvm.set_active_id("ai-net-router")
                f.model.set_text("api.anthropic.com:443")
            f.templates["ai-dvm"].set_active(True)
            f.nets["none"].set_active(True)
            f.quota.set_text("5G")
            f.dump.set_active(True)
            return f
        forms = [project("template", "ai-debian-13", "ai-newp-boss"),
                 project("clone", "ai-work2", "ai-newp-boss"), project("promote", "ai-work2", None),
                 project("existing", "ai-old-lead", None)]
        forms[0].standalone.set_active(True)            # a standalone lead from the template
        f = project("template", "ai-debian-13", None)    # its model a self-hosted qube
        f.model.set_text("")
        f.model_kind["qube"].set_active(True)
        f.model_qube.set_active_id(MODEL)
        forms.append(f)
        self.select("project:p01")
        record = self.win.node().data
        f = self.gui.EditForm(self.win, rows, gws, record)
        f.templates["ai-dvm"].set_active(False)
        f.default_net.set_active_id("none")
        f.quota.set_text("30G")
        forms.append(f)
        for source, origin in (("template", "ai-debian-13"), ("clone", "ai-work2"), ("promote", "ai-work2")):
            f = self.gui.LeadForm(self.win, rows, gws, HUB, record)
            f.source[source].set_active(True)
            f.origin.set_active_id(origin)
            if source != "promote":
                f.lead_name.set_text("ai-osint-boss")
            f.old_lead.set_active_id("keep")
            if source == "template":
                f.lead_netvm.set_active_id("ai-net-router")
                f.model.set_text("api.anthropic.com:443")
                f.add_old.set_active(True)
                f.standalone.set_active(True)
            else:
                f.lead_netvm.set_active_id("none")
            forms.append(f)
        f = self.gui.LeadForm(self.win, rows, gws, HUB, record)    # a lead with a model qube
        f.lead_name.set_text("ai-osint-boss")
        f.old_lead.set_active_id("keep")
        f.model_kind["qube"].set_active(True)
        f.model_qube.set_active_id(MODEL)
        forms.append(f)
        # The operator's routers, enrolled by their tag: no form writes them.
        self.routers()
        self.win.refresh()
        rows, gws = self.win.fleet, self.win.gateways
        f = self.gui.DumpForm(self.win, "other", "other-dump")
        f.sink_name.set_text("other-sink")
        forms.append(f)
        f = self.gui.MoveForm(self.win, self.node("qube:ai-osint-w1").data, self.win.records)
        f.target.set_active_id("other")
        f.confirm.set_active(True)
        forms.append(f)
        f = self.gui.MoveForm(self.win, self.node("qube:ai-osint-w1").data, self.win.records)
        f.target.set_active_id("osint")
        f.proxy.set_active(True)
        forms.append(f)
        f = self.gui.RevokeForm(self.win, "ai-work")
        f.keep.set_active(True)
        forms.append(f)
        f = self.gui.RevokeForm(self.win, "ai-work")
        f.remove.set_active(True)
        forms.append(f)
        for kind in ("managed", "guarded"):
            f = self.gui.AddForm(self.win, rows, HUB, [])
            f.qube.set_active_id("personal")
            getattr(f, kind).set_active(True)
            forms.append(f)
        # The Settings tab's: every part changed.
        f = self.gui.SettingsForm(self.win, self.win.settings, gws)
        f.pool_cap.set_text("2000G")
        f.private_cap.set_text("30G")
        f.birth_egress.set_active_id("ai-net-router")
        forms.append(f)
        for keep in ("30", "off"):                  # how long a rotated audit log is kept
            f = self.gui.SettingsForm(self.win, self.win.settings, gws)
            f.keep_days.set_text(keep)
            forms.append(f)
        # The one-time setup, both caps.
        f = self.gui.SetupForm(self.win, {})
        f.pool_cap.set_text("2000G")
        f.private_cap.set_text("30G")
        forms.append(f)
        for argv in forms:
            self.one_line(argv)
            argvs.append(argv.argv())
            argv.destroy()
        for ident in ("manage", "guard", "remove_lead", "rotate"):
            self.select({"manage": "qube:ai-tpl-g", "guard": "qube:ai-work2",
                         "remove_lead": "project:p01", "rotate": "project:p01"}[ident])
            form = self.win.act(ident)
            self.one_line(form)
            argvs.append(form.argv())
            form.destroy()
        # A lead's firewall: the read when its project is selected, then each form.
        self.select("qube:ai-work2")
        self.runner.calls.clear()
        self.select("project:p01")
        argvs.append(self.runner.calls[-1])
        self.assertEqual(self.runner.calls[-1], gm.show_lead_firewall("osint"))
        for ident in ("set_model", "set_rules", "accept_rules", "set_model_qube"):
            form = self.win.act(ident)
            if ident == "set_model":
                form.model.set_text("api.anthropic.com:443")
            if ident == "set_model_qube":
                form.model_qube.set_active_id(MODEL)
            self.one_line(form)
            argvs.append(form.argv())
            form.destroy()
        self.select("project:p02")
        self.win.act("delete_project")
        argvs.append(self.runner.calls[-1])                     # the plan, a read
        argvs.append(self.win.last_form.argv())                 # the delete itself
        self.win.last_form.destroy()
        self.sink_out_of_sight()                                # the removed-sink path
        self.win.act("delete_project")
        self.win.last_form.response(Gtk.ResponseType.OK)
        argvs.append(self.win.last_form.argv())
        self.win.last_form.destroy()
        self.runner.calls.clear()
        self.propose("delete")                                  # it needs the second tick
        argvs.append(self.runner.calls[-1])                     # the show, a read
        self.win.proposal_tick.set_active(True)
        for ident in ("accept_proposal", "reject_proposal"):
            form = self.win.act(ident)
            argvs.append(form.argv())
            form.destroy()
        # A qube back from a backup, accepted or rejected from its row and with
        # every other held one from the Check tab.
        self.came_back("ai-back")
        self.win.refresh()
        for ident in ("accept_restored", "reject_restored"):
            self.select("qube:ai-back")
            form = self.win.act(ident)
            self.one_line(form)
            argvs.append(form.argv())
            form.destroy()
        form = self.win.act("accept_all_restored")
        self.one_line(form)
        argvs.append(form.argv())
        form.destroy()
        covered = set()
        for argv in argvs:
            covered |= covered_by(parser, argv)
        exempt = set(gm.CLI_ONLY) | set(gm.SHOWN_BY)
        missing = {k for k in cli_keys(parser) - covered if not any(k[:len(e)] == e for e in exempt)}
        self.assertEqual(missing, set(), "a form cannot make these")

    def test_the_light_says_the_checks_result(self):
        green = {"result": "GREEN", "findings": [
            {"status": "pass", "check": "passes", "detail": "every unit runs"}]}
        self.assertEqual(gm.light_text(green), "qmcp check: GREEN")
        bad = {"result": "FAILED", "findings": green["findings"]}
        self.assertTrue(gm.light_text(bad).startswith("qmcp check: FAILED"))
        self.assertEqual(gm.light_text(None), "qmcp check: UNKNOWN")

    def test_keeping_the_old_lead_under_the_default_name_is_the_commands_refusal(self):
        # Checklist step 9, 2026-10-02: the command refuses the default name
        # the kept lead still has; OK runs it and its report says so.
        self.select("project:p01")
        form = self.win.act("change_lead")
        form.source["template"].set_active(True)
        form.origin.set_active_id("ai-debian-13")
        form.old_lead.set_active_id("keep")
        self.refused_at_ok(form, f"keeps the name {LEAD}")
        self.assertEqual(projects.find(projects.load(), "osint").lead, LEAD)
        self.select("project:p01")
        form = self.win.act("change_lead")
        form.old_lead.set_active_id("keep")
        form.source["promote"].set_active(True)               # a promoted lead keeps its own name
        form.origin.set_active_id("ai-work2")
        self.assertTrue(form.ok.get_sensitive(), form.error.get_text())
        self.submit(form)
        self.assertEqual(projects.find(projects.load(), "osint").lead, "ai-work2")
        self.assertIn("qmcp-proj-p01", self.tags(LEAD))         # kept as a worker

    def test_a_lead_name_is_typed_after_the_project_space(self):
        # From the operator's click-through: "newlead" was refused as a name
        # outside ai-t1-. The form shows the space and composes the name; a full
        # name pasted in is kept.
        form = self.win.act("new_project")
        self.assertEqual(form.lead_space.get_text(), "ai-<label>-")
        form.label_entry.set_text("newp")
        form.nets["none"].set_active(True)
        form.quota.set_text("5G")
        self.assertEqual(form.lead_space.get_text(), "ai-newp-")
        self.assertNotIn("--lead-name", form.argv())          # empty: the command's default
        for typed in ("boss", "ai-newp-boss", "  boss "):
            form.lead_name.set_text(typed)
            argv = form.argv()
            self.assertEqual(argv[argv.index("--lead-name") + 1], "ai-newp-boss", typed)
        for typed in ("new lead", "boss_1", "x" * 30):
            form.lead_name.set_text(typed)
            self.assertFalse(form.ok.get_sensitive(), typed)
            self.assertIn("lead name", form.error.get_text())
        form.lead_name.set_text("boss")
        self.submit(form)
        self.assertEqual(projects.find(projects.load(), "newp").lead, "ai-newp-boss")

    def test_the_old_lead_is_a_choice_with_no_default(self):
        # From the operator's click-through: a missed tick would remove the old
        # lead. Now nothing is preselected, and removal is spelled out in red.
        self.select("project:p01")
        form = self.win.act("change_lead")
        form.source["template"].set_active(True)
        form.origin.set_active_id("ai-debian-13")
        form.lead_name.set_text("boss")
        self.assertIsNone(form.old_lead.get_active_id())
        self.assertFalse(form.ok.get_sensitive())
        self.assertIn(f"choose what happens to the old lead, {LEAD}", form.error.get_text())
        self.assertEqual(form.warning.get_text(), "")
        form.old_lead.set_active_id("remove")
        self.assertTrue(form.ok.get_sensitive())
        self.assertIn(f"{LEAD} will be removed, with everything in it", form.warning.get_text())
        self.assertTrue(form.warning.get_style_context().has_class("qmcp-FAILED"))
        self.assertNotIn("--keep-old", form.argv())
        form.old_lead.set_active_id("keep")
        self.assertEqual(form.warning.get_text(), "")
        self.assertIn("--keep-old", form.argv())

    def test_a_project_without_a_lead_asks_nothing_about_one(self):
        self.runner.execute(gm.remove_lead("osint"))
        self.win.refresh()
        self.select("project:p01")
        form = self.win.act("change_lead")
        self.assertIsNone(form.old_lead)
        form.lead_name.set_text("boss")
        self.assertTrue(form.ok.get_sensitive(), form.error.get_text())
        self.assertNotIn("--keep-old", form.argv())

    def test_removals_say_so_in_red_before_ok(self):
        self.select("project:p01")
        form = self.win.act("remove_lead")
        self.assertIn(f"{LEAD} will be removed, with everything in it", form.warning.get_text())
        form.destroy()
        self.select("project:p02")
        self.win.act("delete_project")
        self.assertIn("Every qube this plan says it removes is removed",
                      self.win.last_form.warning.get_text())

    def test_moving_a_running_qube_across_slots_is_the_commands_refusal(self):
        # The command moves a qube across slots only shut down and never kills
        # it; OK runs it and its report says so.
        self.select("qube:ai-work")                              # running, in no slot
        form = self.win.act("move")
        form.target.set_active_id("osint")
        form.update()
        self.refused_at_ok(form, "only when shut down")
        self.assertNotIn("qmcp-proj-p01", self.tags("ai-work"))

    def test_promoting_a_running_qube_is_the_commands_refusal(self):
        self.select("project:p01")
        form = self.win.act("change_lead")
        form.old_lead.set_active_id("remove")
        form.source["promote"].set_active(True)
        form.origin.set_active_id("ai-work")                    # running
        form.update()
        self.refused_at_ok(form, "only when shut down")
        self.assertEqual(projects.find(projects.load(), "osint").lead, LEAD)

    def test_revoke_says_it_leaves_ai_space(self):
        self.select("qube:ai-work")
        form = self.win.act("revoke")
        intro = form.intro.get_text()
        self.assertIn("out of AI space", intro)
        self.assertIn("not removed", intro)
        # 2.0: qmcp-guarded stays, qmcp no longer sees it, and coming back is
        # the operator's step in dom0; a refused remove leaves it revoked.
        self.assertIn("qmcp-guarded, which stays", intro)
        self.assertIn("qmcp no longer sees it", intro)
        self.assertIn("a step you take in dom0", intro)
        self.assertIn("leaves it revoked and killed", intro)

    def test_the_audit_pane_says_whose_calls_it_shows(self):
        buf = self.win.audit_detail.get_buffer()
        text = lambda: buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False)  # noqa: E731
        self.assertIn("Nothing on the install's audit log yet", text())
        self.assertIn("every command of yours that changes something", text())
        self.assertIn("(caller operator)", self.win.audit_label.get_text())
        self.assertNotIn("not on", self.win.audit_label.get_text() + text())
        # The operator's own commands are on the audit log, as caller operator.
        self.select("qube:ai-tpl-g")
        self.submit(self.win.act("manage"))
        newest = self.rows(self.win.audit_store)[0]
        self.assertEqual((newest[2], newest[3]), ("operator", "qmcp manage"))
        self.submit(self.win.act("rotate"))
        self.assertIn("This log starts at a rotation", text())
        self.assertIn(f"--path {os.path.dirname(audit.LOG_PATH)}/", text())
        self.assertEqual(self.rows(self.win.audit_store)[0][2], "operator")

    def test_a_failed_refresh_keeps_the_whole_previous_view(self):
        # After one good read, a failed project read once
        # judged the fresh fleet against old records. Now a refresh is whole.
        before = [r[0] for r in self.rows(self.win.store)]
        self.runner.execute(gm.create_project("late", "template", "ai-debian-13",
                                              networks=["none"], quota="1G"))
        self.runner.fail.add(tuple(gm.READS["projects"]))
        self.win.refresh()
        self.assertEqual([r[0] for r in self.rows(self.win.store)], before)
        self.assertNotIn("qube:ai-late-lead", self.win.nodes)
        self.assertIn("Showing the qubes and records read at", self.win.status.get_text())
        self.runner.fail.clear()
        self.win.refresh()
        self.assertIn("qube:ai-late-lead", self.win.nodes)
        self.assertEqual(self.win.nodes["qube:ai-late-lead"].data["role"], "lead")

    def test_a_restore_check_that_could_not_run_turns_changes_off(self):
        # Every refresh runs the restore check first; a run that raised is no
        # refresh, so the bar must not say "Up to date" with every change on.
        # Driven through the real `qmcp gate --json`.
        self.win.refresh()
        self.assertTrue(self.win.complete)
        self.assertEqual(self.win.status.get_text(), "Up to date")
        with mock.patch.object(restored, "hold", side_effect=RuntimeError("qubesd")):
            self.win.refresh()
        self.assertFalse(self.win.complete)
        self.assertIn("the restore check could not run", self.win.status.get_text())
        self.assertNotIn("Up to date", self.win.status.get_text())
        self.assertEqual(self.sensitive(), set())
        self.win.refresh()
        self.assertTrue(self.win.complete)

    def test_an_unreadable_audit_log_is_a_failed_read_not_an_empty_one(self):
        log = pathlib.Path(audit.LOG_PATH)
        log.write_text('{"caller": "operator"}\n')
        os.chmod(log, 0)
        self.addCleanup(os.chmod, log, 0o600)
        if os.access(log, os.R_OK):
            self.skipTest("running as root: permissions do not bind")
        result = self.read("audit", "tail", "5")
        self.assertEqual(result.rc, 1)
        self.assertIn("cannot read the log", result.err)
        self.win.refresh()
        self.assertFalse(self.win.complete)
        self.assertEqual(self.sensitive(), set())

    def test_the_delete_plan_is_a_read_with_a_time_limit(self):
        self.select("project:p02")
        self.runner.timeouts.clear()
        self.runner.calls.clear()
        self.win.act("delete_project")
        plan = [t for c, t in zip(self.runner.calls, self.runner.timeouts) if c == gm.delete_plan("other")]
        self.assertEqual(plan, [self.gui.READ_TIMEOUT_S])

    # ------------------------------------------------------------------ proposals

    def test_a_proposal_from_the_hub_to_the_fleet(self):
        self.assertEqual(self.win.proposals_tab.get_text(), "Proposals (0)")
        self.assertEqual(self.win.proposal_note.get_text(), "No proposals from the hub.")
        reply = self.submit_proposal("create")
        self.win.refresh()
        self.assertEqual(self.win.proposals_tab.get_text(), "Proposals (1)")
        row = self.rows(self.win.proposal_store)[0]
        self.assertEqual(row[:6], [str(reply["id"]), str(reply["id"]), "pending", "project-create",
                                   "newp", "new project <b>newp</b>"])
        self.assertEqual(self.deciding(), set())                 # nothing selected
        self.runner.calls.clear()
        self.select_proposal(reply["id"])
        self.assertEqual(self.runner.calls, [gm.show_proposal(reply["id"])])   # a read, as you
        pane = self.pane()
        self.assertEqual(pane["Title (written by AI)"], "new project <b>newp</b>")
        self.assertEqual(pane["Fingerprint (sha256)"], reply["sha256"])
        self.assertEqual(pane["Equivalent command"], "qmcp project create newp --lead-template "
                                                     "ai-debian-13 --network ai-net-router --quota 5G")
        self.assertFalse(self.win.proposal_tick.get_visible())   # one click is enough
        self.assertEqual(self.win.proposal_warning.get_text(), "")
        self.assertEqual(self.deciding(), {"accept_proposal", "reject_proposal"})
        form = self.win.act("accept_proposal")
        argv = form.argv()
        self.assertEqual(argv, gm.accept_proposal(reply["id"], pane["Fingerprint (sha256)"]))
        self.assertEqual(form.preview.get_text(), gm.shown(argv))
        # Replies held, as a real runner delivers them: from the moment the
        # accept runs until the proposal is read again, nothing may be decided
        # from the show taken before it.
        self.runner.hold = True
        form.response(Gtk.ResponseType.OK)
        self.assertEqual([c for c, _ in self.runner.held], [argv])           # what was shown runs
        self.assertEqual(self.deciding(), set())
        self.runner.release()                                     # it ran; a refresh starts
        answered = 0
        while self.runner.held:
            self.assertEqual(self.deciding(), set(), f"after {answered} replies")
            self.runner.release()
            answered += 1
        self.runner.hold = False
        self.assertEqual(answered, len(gm.READS) + 1)             # the reads, then the re-show
        title, result = self.reports[-1]
        self.assertEqual((title, result.argv, result.rc), (f"Accept proposal {reply['id']}", argv, 0))
        self.assertEqual(argv[:3], [gm.QMCP, "proposal", "accept"])
        self.assertIn(f"proposal {reply['id']}: accepted", result.out)
        p = projects.find(projects.load(), "newp")
        self.assertEqual((p.lead, p.networks, p.quota), ("ai-newp-lead", ("ai-net-router",), 5 * GiB))
        self.assertIn(f"project:{p.slot}", [r[0] for r in self.rows(self.win.store)])   # refreshed
        self.assertEqual(self.win.proposals_tab.get_text(), "Proposals (0)")
        pane = self.pane()                                        # read again after the change
        self.assertEqual(pane["Decision"], "accepted")
        self.assertIn("p03: lead ai-newp-lead (created)", pane["Report"])
        self.assertEqual(self.deciding(), set())                 # closed: nothing to do
        calls = {(r.get("caller"), r.get("service")) for r in self.win.audit_rows}
        self.assertLessEqual({(HUB, "qmcp.SubmitProposal"), ("operator", "qmcp proposal accept")},
                             calls)

    def test_the_settings_tab_wraps_a_long_value(self):
        # Drawn on a test machine: a long line ran off the right edge and the note
        # under it too, behind a sideways scrollbar. Measured as laid out: the
        # grid is no wider than the scrolled part showing it.
        Gtk = self.gui.Gtk
        self.win.refresh()
        nb = self.win.notebook
        nb.set_current_page(next(i for i in range(nb.get_n_pages())
                                 if nb.get_tab_label(nb.get_nth_page(i)).get_text() == "Settings"))
        self.win.show_all()
        self.win.resize(900, 600)
        for _ in range(300):
            if not Gtk.events_pending():
                break
            Gtk.main_iteration()
        sw = self.win.settings_scroll
        grid = self.win.settings_grid
        row = next(i for i in range(len(grid.get_children()) // 2)
                   if grid.get_child_at(0, i).get_text() == "Audit log (/etc/qmcp/audit-mode)")
        value = grid.get_child_at(1, row)
        try:
            self.assertEqual(value.get_text(), gm.AUDIT_MODE_TEXT["disk"])
            self.assertGreater(sw.get_allocated_width(), 100)         # it was laid out
            self.assertLessEqual(grid.get_allocated_width(), sw.get_allocated_width())
            self.assertGreater(value.get_layout().get_line_count(), 1)  # it wrapped
        finally:
            self.win.hide()

    def test_the_second_tick_and_ok_stay_on_the_screen(self):
        # A shared model qube's reasons are long (the operator's click-through,
        # 2026-10-07: the tick fell below the screen). The pane's reasons and the
        # Accept form's body scroll; the tick, the buttons and OK stay in view.
        # Measured as laid out on this display: a size request does not show it.
        Gtk = self.gui.Gtk

        def laid_out(window):
            window.show_all()
            window.resize(window.get_size()[0], 200)
            for _ in range(200):
                if not Gtk.events_pending():
                    break
                Gtk.main_iteration()
            height = window.get_allocated_height()
            window.hide()
            return height

        serve(self.app)
        self.propose("qfw", project="other")
        warning = self.win.proposal_warning.get_text()
        self.assertIn(fleet.SHARED_MODEL_WARNING, warning)
        # Far longer than any reason, so the measure cannot pass by luck.
        self.gui._set(self.win.proposal_warning, gm.esc(warning * 6))
        room = self.gui._screen_room(None, 0)
        self.assertLessEqual(laid_out(self.win), room)
        self.assertTrue(self.win.proposal_tick.get_visible())
        self.gui._set(self.win.proposal_warning, gm.esc(warning))
        self.win.proposal_tick.set_active(True)
        form = self.win.act("accept_proposal")
        self.assertIsNotNone(form)
        self.assertIn(fleet.SHARED_MODEL_WARNING, form.warning.get_text())
        self.gui._set(form.warning, gm.esc(warning * 6))
        self.assertLessEqual(laid_out(form), room)
        form.destroy()

    def shown_whole(self, form, change=None):
        """Shown as the window shows a form, then laid out; `change` runs on it
        after it is on the screen, as a click would. True when its scrolled part
        shows all of its content, or takes all the room the screen gives it."""
        Gtk = self.gui.Gtk

        def settle():
            for _ in range(50):
                while Gtk.events_pending():
                    Gtk.main_iteration()
                time.sleep(0.01)
        form.show_all()
        settle()
        if change is not None:
            change(form)
            settle()
        adj = form.body.get_vadjustment()
        room = self.gui._screen_room(form, 260)
        whole = adj.get_upper() <= adj.get_page_size() + 1
        return whole or form.body.get_allocated_height() >= room - 1, (
            form.get_title(), adj.get_upper(), adj.get_page_size(), room)

    def test_a_form_opens_tall_enough_for_what_it_says(self):
        # On a test machine forms opened shorter than their scrolled part: a line
        # of the intro cut in half, a row sliced, a red paragraph below the
        # fold. Up to the screen's room it all shows; only beyond that does it
        # scroll. Also after a change makes a refusal longer.
        model_qube(self.app)
        self.win.refresh()
        for ident, change in (
                ("set_model_qube", None),
                ("change_lead", None),
                ("edit_project", None),
                ("add_to_ai_space", None)):
            self.select("project:p01")
            form = self.win.act(ident)
            self.assertIsNotNone(form, ident)
            ok, why = self.shown_whole(form, change)
            self.assertTrue(ok, why)
            form.destroy()

    def test_accept_is_off_until_the_tick_when_reasons_exist(self):
        reply = self.propose("delete", project="other")
        self.assertTrue(self.win.proposal_tick.get_visible())
        self.assertFalse(self.win.proposal_tick.get_active())
        warning = self.win.proposal_warning.get_text()
        self.assertIn("- deletes the project other", warning)
        self.assertTrue(self.win.proposal_warning.get_style_context().has_class("qmcp-FAILED"))
        self.assertIn("this removes p02 'other'", self.pane()["Plan"])
        self.assertEqual(self.deciding(), {"reject_proposal"})
        self.assertIsNone(self.win.act("accept_proposal"))       # no form without the tick
        self.win.proposal_tick.set_active(True)
        self.assertEqual(self.deciding(), {"accept_proposal", "reject_proposal"})
        # The tick sent is the digest the show on display gave, exactly.
        tick = self.pane()["Second tick digest"]
        self.assertEqual(tick, self.win.pane.doc["tick"])
        self.assertEqual(tick, self.show(reply["id"])["tick"])
        form = self.win.act("accept_proposal")
        argv = form.argv()
        self.assertEqual(argv, gm.accept_proposal(reply["id"], reply["sha256"], tick))
        self.assertEqual(argv[-2:], ["--yes", tick])
        self.assertEqual(form.warning.get_text(), warning)       # the reasons again, in red
        self.assertTrue(form.warning.get_style_context().has_class("qmcp-FAILED"))
        self.runner.calls.clear()
        result = self.submit(form)
        self.assertEqual((self.runner.calls[0], result.argv), (argv, argv))   # as shown, it ran
        self.assertIsNone(projects.find(projects.load(), "other"))
        self.assertNotIn(OTHER_LEAD, self.app.domains)
        self.assertFalse(self.win.proposal_tick.get_visible())   # closed: no tick, no buttons
        self.assertEqual(self.deciding(), set())

    def test_the_tick_answers_one_proposal_only(self):
        first = self.propose("delete", project="other")
        self.win.proposal_tick.set_active(True)
        self.win.refresh()                                       # the same reasons, read again
        self.assertEqual(self.win.pane.pid, first["id"])
        self.assertTrue(self.win.proposal_tick.get_active())
        second = self.propose("delete")
        self.assertNotEqual(second["id"], first["id"])
        self.assertFalse(self.win.proposal_tick.get_active())
        self.assertEqual(self.deciding(), {"reject_proposal"})
        self.select_proposal(first["id"])
        self.assertFalse(self.win.proposal_tick.get_active())   # never carried back either

    def test_a_proposal_changed_after_it_was_read_is_refused(self):
        # What the operator read is what runs: the form carries the fingerprint
        # of the show on display, and the command refuses a stored file that no
        # longer hashes to it. Nothing runs, the proposal stays pending, and the
        # refresh after the report reads it again.
        reply = self.propose("create")
        form = self.win.act("accept_proposal")
        path = pathlib.Path(proposals.PROPOSALS_DIR) / f"{reply['id']:06d}.json"
        record = json.loads(path.read_text())
        record["proposal"]["networks"] = ["none"]               # still a proposal qmcp-mgmt could store
        path.write_bytes(proposals.canonical(record))
        result = self.submit(form, ok=False)
        self.assertIn("its fingerprint differs", result.err)
        self.assertIn(reply["sha256"], result.argv)
        self.assertIsNone(projects.find(projects.load(), "newp"))
        self.assertEqual(self.win.pane.doc["state"], "pending")
        self.assertNotEqual(self.pane()["Fingerprint (sha256)"], reply["sha256"])
        self.assertIn("--network none", self.pane()["Equivalent command"])

    def release_all(self, check=None):
        """Answer every held command in order, `check()` before each; returns
        how many there were."""
        n = 0
        while self.runner.held:
            if check is not None:
                check(n)
            self.runner.release()
            n += 1
        return n

    def change_others_lead_on_the_qubes_tab(self):
        """A new lead for other, the old one kept as a worker: the change form."""
        self.select("project:p02")
        form = self.win.act("change_lead")
        form.source["clone"].set_active(True)
        form.origin.set_active_id("ai-work2")
        form.lead_name.set_text("l2")
        form.old_lead.set_active_id("keep")
        return form

    def test_after_a_change_no_proposal_button_is_on_until_the_re_show(self):
        # The second review's reproduction, replies held as a real runner holds
        # them. A lead proposal for other, ticked for the reason "removes the
        # old lead ai-other-lead"; then other's lead is changed to ai-other-l2
        # on the Qubes tab. Accept from the old show and tick would have sent
        # --yes and removed ai-other-l2.
        reply = self.propose("lead", keep_old=False)
        self.assertIn("removes the old lead ai-other-lead", self.win.proposal_warning.get_text())
        self.win.proposal_tick.set_active(True)
        self.assertEqual(self.deciding(), {"accept_proposal", "reject_proposal"})
        old = self.win.pane.doc
        form = self.change_others_lead_on_the_qubes_tab()
        self.runner.hold = True
        form.response(Gtk.ResponseType.OK)                       # the change runs, held
        self.assertEqual(self.deciding(), set())

        def off(n):
            self.assertEqual(self.deciding(), set(), f"after {n} replies")
            self.assertIsNone(self.win.act("accept_proposal"), f"after {n} replies")
        # The change, the reads of the refresh it starts, then the lead
        # firewall of the project selected on the Qubes tab, and the re-show.
        self.assertEqual(self.release_all(off), 1 + len(gm.READS) + 1 + 1)
        self.runner.hold = False
        self.assertEqual(projects.find(projects.load(), "other").lead, "ai-other-l2")
        self.assertIn("removes the old lead ai-other-l2", self.win.proposal_warning.get_text())
        self.assertNotEqual(self.win.pane.doc["tick"], old["tick"])
        self.assertFalse(self.win.proposal_tick.get_active())   # the old tick does not carry over
        self.assertEqual(self.deciding(), {"reject_proposal"})
        self.assertIn("ai-other-l2", self.app.domains)
        self.assertEqual(self.show(reply["id"])["state"], "pending")

    def test_an_open_form_runs_nothing_once_its_proposal_reads_differently(self):
        reply = self.propose("lead", keep_old=False)
        self.win.proposal_tick.set_active(True)
        form = self.win.act("accept_proposal")                   # opened on the old reasons
        self.assertEqual(form.argv()[-2], "--yes")
        # A refresh starts with the form open. While it reads, OK refuses...
        self.runner.hold = True
        self.win.refresh()
        writes = self.runner.writes
        before = writes()
        form.response(Gtk.ResponseType.OK)
        self.assertIn("the proposal changed since this form opened", form.error.get_text())
        self.assertFalse(form.ok.get_sensitive())
        # ...and once the lead has changed under it, from a terminal in qmcp-mgmt, the
        # re-show reads other reasons: OK still runs nothing.
        self.assertEqual(self.runner.execute(gm.change_lead("other", "clone", "ai-work2",
                                                            "ai-other-l2", None, True)).rc, 0)
        self.release_all()
        self.runner.hold = False
        self.assertIn("removes the old lead ai-other-l2", self.win.proposal_warning.get_text())
        form.response(Gtk.ResponseType.OK)
        # Ticked again, for the new reasons: the form still carries the old
        # digest, so it still runs nothing.
        self.win.proposal_tick.set_active(True)
        self.assertEqual(self.deciding(), {"accept_proposal", "reject_proposal"})
        form.response(Gtk.ResponseType.OK)
        self.assertEqual(writes(), before)                       # nothing ran
        self.assertIn("the proposal changed since this form opened", form.error.get_text())
        self.assertIn("ai-other-l2", self.app.domains)
        self.assertEqual(self.show(reply["id"])["state"], "pending")

    def test_an_open_form_runs_nothing_once_its_show_fails(self):
        reply = self.propose("create")
        form = self.win.act("accept_proposal")
        self.runner.hold = True
        self.runner.fail.add(tuple(gm.show_proposal(reply["id"])))
        self.win.refresh()
        self.release_all()                                       # the reads; the re-show fails
        self.runner.hold = False
        self.assertIn(f"Could not read proposal {reply['id']}", self.win.proposal_note.get_text())
        self.assertEqual(self.deciding(), set())
        self.runner.calls.clear()
        form.response(Gtk.ResponseType.OK)
        self.assertEqual(self.runner.calls, [])                  # nothing ran
        self.assertIn("the proposal changed since this form opened", form.error.get_text())
        self.assertIsNone(projects.find(projects.load(), "newp"))
        self.assertEqual(self.show(reply["id"])["state"], "pending")

    def test_an_open_form_still_runs_when_its_proposal_reads_the_same(self):
        # The control for the two tests above: a refresh that reads the same
        # proposal, fingerprint and second tick leaves the form able to run.
        reply = self.propose("delete", project="other")
        self.win.proposal_tick.set_active(True)
        form = self.win.act("accept_proposal")
        self.runner.hold = True
        self.win.refresh()
        self.release_all()
        self.runner.hold = False
        self.assertTrue(self.win.proposal_tick.get_active())
        tick = self.win.pane.doc["tick"]
        self.assertTrue(tick)
        result = self.submit(form)
        self.assertEqual(result.argv, gm.accept_proposal(reply["id"], reply["sha256"], tick))
        self.assertIsNone(projects.find(projects.load(), "other"))

    def test_reject_runs_nothing(self):
        reply = self.propose("create")
        form = self.win.act("reject_proposal")
        self.assertEqual(form.argv(), gm.reject_proposal(reply["id"]))
        intro = form.intro.get_text()
        self.assertIn("without running anything", intro)
        self.assertEqual(form.warning.get_text(), "")
        result = self.submit(form)
        self.assertEqual(result.out, f"proposal {reply['id']}: rejected\n")
        self.assertIsNone(projects.find(projects.load(), "newp"))
        self.assertEqual((self.pane()["Decision"], self.pane()["Report"]), ("rejected", "-"))
        self.assertEqual(self.deciding(), set())

    def test_one_proposal_command_at_a_time(self):
        first = self.submit_proposal("create")
        second = self.submit_proposal("room")
        self.win.refresh()
        self.select_proposal(first["id"])
        form = self.win.act("accept_proposal")
        other = self.win.act("reject_proposal")                  # opened before the accept runs
        self.addCleanup(other.destroy)
        self.runner.hold = True
        form.response(Gtk.ResponseType.OK)
        self.assertTrue(self.win.busy)
        self.assertEqual((self.deciding(), self.sensitive()), (set(), set()))
        self.assertFalse(self.win.write("t", gm.reject_proposal(second["id"])))
        self.assertIsNone(self.win.act("reject_proposal"))       # no form opens while one runs
        other.response(Gtk.ResponseType.OK)                      # and one already open refuses
        self.assertIn("another command is running", other.error.get_text())
        self.runner.hold = False
        self.runner.release()
        self.assertFalse(self.win.busy)
        self.assertEqual([title for title, _ in self.reports], [f"Accept proposal {first['id']}"])
        self.assertEqual(self.show(second["id"])["state"], "pending")

    def test_a_failed_list_read_turns_proposal_changes_off(self):
        reply = self.propose("create")
        self.assertEqual(self.deciding(), {"accept_proposal", "reject_proposal"})
        self.runner.fail.add(tuple(gm.READS["proposals"]))
        self.win.refresh()
        self.assertEqual(self.deciding(), set())
        self.assertEqual([r[0] for r in self.rows(self.win.proposal_store)], [str(reply["id"])])
        self.assertEqual(self.win.proposals_tab.get_text(), "Proposals (1)")   # the last good list
        self.assertTrue(self.win.status.get_text().startswith(self.gui.STATUS_OFF))
        self.assertEqual(self.sensitive(), set())
        self.runner.fail.clear()
        self.win.refresh()
        self.assertEqual(self.deciding(), {"accept_proposal", "reject_proposal"})

    def test_a_failed_show_keeps_the_pane_and_turns_its_buttons_off(self):
        reply = self.propose("create")
        before = self.pane()
        self.runner.fail.add(tuple(gm.show_proposal(reply["id"])))
        self.win.refresh()
        self.assertEqual(self.pane(), before)                    # the last good view of it
        note = self.win.proposal_note.get_text()
        self.assertIn(f"Could not read proposal {reply['id']}", note)
        self.assertIn("Showing it as read at", note)
        self.assertEqual(self.deciding(), set())
        self.assertIn("new_project", self.sensitive())           # the rest of the window is current
        self.runner.fail.clear()
        self.win.refresh()
        self.assertEqual(self.deciding(), {"accept_proposal", "reject_proposal"})

    def test_proposals_never_read_count_nothing(self):
        runner = CliRunner(self.app)
        runner.fail.add(tuple(gm.READS["proposals"]))
        win = self.gui.Window(runner=runner, show_forms=False, report=lambda *a: None)
        self.addCleanup(win.destroy)
        win.refresh()
        self.assertEqual(win.proposals_tab.get_text(), "Proposals (?)")
        self.assertEqual(win.proposal_note.get_text(), "The proposals have not been read.")
        self.assertFalse(any(b.get_sensitive() for b in win.buttons.values()))

    def test_every_cell_of_a_proposal_is_escaped(self):
        title = '<b>bold</b> &amp; "q" <span foreground="red">x</span>'
        reply = self.propose("create", title=title)
        row = self.rows(self.win.proposal_store)[0]
        self.assertEqual(row[5], json.dumps(title)[1:-1])
        self.assertIn("<b>bold</b>", row[5])                     # as text: no markup on screen
        self.assertEqual(self.pane()["Title (written by AI)"], row[5])
        for text in row[1:] + list(self.pane().values()) + [self.win.proposal_note.get_text()]:
            self.assertTrue(text.isascii() and chr(10) not in text, text)
        self.assertEqual(self.win.pane.doc["title"], title)
        self.assertEqual(reply["id"], self.win.pane.pid)

    def test_a_decided_proposal_offers_nothing(self):
        reply = self.submit_proposal("create")
        self.assertEqual(self.runner.execute(gm.reject_proposal(reply["id"])).rc, 0)
        self.win.refresh()
        self.select_proposal(reply["id"])
        self.assertEqual(self.pane()["State"], "rejected")
        self.assertNotIn("Needs closing", self.pane())
        self.assertEqual(self.deciding(), set())
        for ident in self.win.proposal_buttons:
            self.assertIsNone(self.win.act(ident), ident)
        self.assertFalse(self.win.proposal_tick.get_visible())

    def test_a_proposal_that_needs_closing_gets_close(self):
        # A decision file that does not read: the command says the proposal
        # needs closing, `qmcp check` warns, and the window offers Close, which
        # runs reject. Afterwards the tab shows it closed, and the warning is gone.
        reply = self.submit_proposal("create")
        self.assertEqual(self.runner.execute(gm.reject_proposal(reply["id"])).rc, 0)
        store = pathlib.Path(proposals.PROPOSALS_DIR)
        (store / f"{reply['id']:06d}.decision").write_text("garbage")
        self.win.refresh()
        checks = lambda: {r[2]: r[1] for r in self.rows(self.win.check_store)}  # noqa: E731
        self.assertEqual(checks()["proposal store"], "WARN")
        self.assertEqual(self.rows(self.win.proposal_store)[0][2], "failed, needs closing")
        self.select_proposal(reply["id"])
        pane = self.pane()
        self.assertIn("decision file unreadable", pane["Problem"])
        self.assertIn("Close records it as failed", pane["Needs closing"])
        self.assertEqual(self.deciding(), {"close_proposal"})
        self.assertFalse(self.win.proposal_tick.get_visible())
        self.assertIsNone(self.win.act("reject_proposal"))       # Close, named for what it does
        form = self.win.act("close_proposal")
        self.assertEqual(form.get_title(), f"Close proposal {reply['id']}")
        self.assertEqual(form.argv(), gm.reject_proposal(reply["id"]))
        intro = form.intro.get_text()
        self.assertIn("Why: decision file unreadable", intro)
        self.assertIn("records the proposal as failed", intro)
        result = self.submit(form)
        self.assertEqual(result.out, f"proposal {reply['id']}: failed\n")
        self.assertEqual(self.rows(self.win.proposal_store)[0][2], "failed")
        pane = self.pane()
        self.assertNotIn("Needs closing", pane)
        self.assertEqual(pane["Decision"], "failed")
        self.assertIn("did not read; closed by the operator", pane["Report"])
        self.assertEqual(self.deciding(), set())
        self.assertEqual(checks()["proposal store"], "PASS")
        self.assertEqual((store / f"{reply['id']:06d}.decision.unreadable").read_text(), "garbage")

    # ------------------------------------------------------------------ gateways and lead firewalls

    def text(self, view):
        buf = view.get_buffer()
        return buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False)

    def test_the_gateways_tab(self):
        self.win.refresh()
        rows = self.rows(self.win.gateway_store)
        self.assertEqual([r[0] for r in rows], ["ai-net-router"])
        self.assertEqual(rows[0][1:], gm.gateway_cells(self.gateways()[0]))
        self.gateway_select("ai-net-router")
        pane = self.grid(self.win.gateway_details)
        self.assertEqual(list(pane), [h for _, h in gm.GATEWAY_FIELDS])
        self.assertEqual(pane["Problem"], "none: AI space may use it")
        self.assertEqual(self.grid(self.win.settings_grid)["Gateways enrolled"], "1")
        # The operator's tags enroll them; the tab only reads.
        self.routers()
        self.win.refresh()
        self.assertEqual([r[0] for r in self.rows(self.win.gateway_store)],
                         ["ai-net-router", "sys-ai-net", "sys-ai-tor", "sys-whonix"])
        self.assertEqual(self.grid(self.win.settings_grid)["Gateways enrolled"], "4")
        # A Whonix gateway itself is enrolled by its tag and marked not usable.
        whonix = next(r for r in self.rows(self.win.gateway_store) if r[0] == "sys-whonix")
        self.assertTrue(whonix[-1].startswith("NOT USABLE: is a Whonix gateway"), whonix)
        # A router behind a Whonix gateway is marked on its row and beside its fields.
        tor = next(r for r in self.rows(self.win.gateway_store) if r[0] == "sys-ai-tor")
        self.assertEqual(tor[-1], MARK)
        self.gateway_select("sys-ai-tor")
        self.assertEqual(self.win.gateway_warning.get_text(), MARK)
        self.assertTrue(self.win.gateway_warning.get_style_context().has_class("qmcp-note"))
        self.assertTrue(self.grid(self.win.gateway_details)["Its upstream ignores its firewall rules"]
                        .startswith("yes: " + MARK))
        # Its tag taken off in dom0: gone from the tab at the next read.
        self.app.domains["sys-ai-tor"].tags.discard(core.USE_TAG)
        self.win.refresh()
        self.assertEqual([r[0] for r in self.rows(self.win.gateway_store)],
                         ["ai-net-router", "sys-ai-net", "sys-whonix"])
        self.assertIsNone(self.win.gateway_selected)
        for row in self.rows(self.win.gateway_store):
            for cell in row[1:]:
                self.assertTrue(cell.isascii() and "\n" not in cell, cell)

    def test_a_failed_gateway_read_turns_changes_off(self):
        self.gateway_select("ai-net-router")
        self.app.fail.add("tag.List:sys-firewall")      # it may wear qmcp-use: no list
        self.win.refresh()
        self.assertFalse(self.win.complete)
        self.assertIn("gateway list --json failed", self.win.status.get_text())
        self.assertEqual(self.sensitive(), set())
        self.assertEqual([r[0] for r in self.rows(self.win.gateway_store)], ["ai-net-router"])  # last good

    def test_the_edit_form_runs_a_network_that_is_not_enrolled_and_shows_the_refusal(self):
        # On a project's list while enrolled; its qmcp-use taken off since.
        self.routers()
        self.app.domains["sys-ai-net"].tags.discard(core.USE_TAG)
        doc = json.loads(pathlib.Path(projects.PROJECTS_PATH).read_text())
        doc["slots"]["p02"]["networks"] = [None, "sys-ai-net"]
        self.write_records(doc)
        self.win.refresh()
        self.select("project:p02")
        form = self.win.act("edit_project")
        self.assertEqual(form.nets["sys-ai-net"].get_label(), "sys-ai-net (not enrolled)")
        form.quota.set_text("11G")
        self.assertTrue(form.ok.get_sensitive(), form.error.get_text())   # networks unchanged
        form.default_net.set_active_id("sys-ai-net")
        why = ("'sys-ai-net' is not an enrolled gateway (in dom0: qvm-tags sys-ai-net add "
               "qmcp-use, on a qube that provides network)")
        self.refused_at_ok(form, why)                           # OK runs; the command refuses
        self.select("project:p02")
        form = self.win.act("edit_project")
        form.quota.set_text("11G")
        form.nets["sys-ai-net"].set_active(False)               # off the list: no worker is on it
        self.assertEqual(form.argv(), gm.edit_project("other", networks=["none"], quota="11G"))
        self.submit(form)
        self.assertEqual(projects.find(projects.load(), "other").networks, (None,))

    def test_a_refusal_takes_the_commands_line_never_one_below_it(self):
        # The 0.9.21 click-through: a refusal emptied the line under "Runs:"
        # and put the reason one line lower, in the command's own style, where
        # it reads as the command.
        form = self.win.act("new_project")
        self.one_line(form, ok=False)                           # empty: no label yet
        form.label_entry.set_text("newp")
        form.quota.set_text("1G")
        form.nets["none"].set_active(True)
        self.one_line(form)
        command = form.preview.get_text()
        self.assertTrue(command.startswith(f"{gm.QMCP} project create "), command)
        form.label_entry.set_text("")                           # a field missing
        self.one_line(form, ok=False)
        self.assertTrue(form.error.get_text())
        self.assertEqual(form.preview.get_text(), "")           # no command left behind
        form.label_entry.set_text("newp")
        self.one_line(form)
        self.assertEqual((form.preview.get_text(), form.error.get_text()), (command, ""))
        form.destroy()

    def test_the_forms_run_a_gateway_that_no_longer_qualifies_and_show_the_refusal(self):
        # Enrolled and on other's list while it qualified; then its template
        # lost Qubes' firewall marker. The forms mark it; OK runs the command,
        # which refuses it, and the report says why.
        self.routers()
        self.assertEqual(self.runner.execute(gm.edit_project("other", networks=["none",
                                                                                "sys-ai-net"])).rc, 0)
        self.app.domains["debian-13"].features.pop("qubes-firewall")
        self.win.refresh()
        problem = next(r for r in self.win.gateways if r["name"] == "sys-ai-net")["problem"]
        why = f"'sys-ai-net' is enrolled but not usable: {problem}"
        form = self.win.act("new_project")
        form.label_entry.set_text("newp")
        form.quota.set_text("1G")
        form.nets["none"].set_active(True)
        self.assertTrue(form.nets["sys-ai-net"].get_label().startswith("sys-ai-net (NOT USABLE: "))
        form.nets["sys-ai-net"].set_active(True)
        self.assertIn(why, self.submit(form, ok=False).err)
        self.assertIsNone(projects.find(projects.load(), "newp"))
        # Editing other: the list keeping it is refused; taking it off is not.
        self.select("project:p02")
        form = self.win.act("edit_project")
        form.quota.set_text("11G")
        form.default_net.set_active_id("sys-ai-net")
        self.assertIn(why, self.submit(form, ok=False).err)
        self.select("project:p02")
        form = self.win.act("edit_project")
        form.nets["sys-ai-net"].set_active(False)
        self.assertEqual(form.argv(), gm.edit_project("other", networks=["none"]))
        self.submit(form)
        self.assertEqual(projects.find(projects.load(), "other").networks, (None,))

    def test_the_project_forms_offer_the_enrolled_gateways_marked(self):
        self.routers()
        self.enroll("sys-firewall")          # by hand: no qubes-firewall marker, so not usable
        self.win.refresh()
        form = self.win.act("new_project")
        enrolled = ["ai-net-router", "sys-ai-net", "sys-ai-tor", "sys-firewall", "sys-whonix"]
        self.assertEqual(list(form.nets), ["none"] + enrolled)
        labels = {n: cb.get_label() for n, cb in form.nets.items()}
        self.assertEqual(labels["ai-net-router"], "ai-net-router")
        self.assertTrue(labels["sys-firewall"].startswith("sys-firewall (NOT USABLE: "))
        self.assertTrue(labels["sys-whonix"].startswith("sys-whonix (NOT USABLE: "))
        self.assertEqual([row[1] for row in form.lead_netvm.get_model()],
                         ["", "none"] + enrolled)
        form.destroy()
        self.select("project:p01")
        form = self.win.act("edit_project")
        self.assertEqual(set(form.nets), {"none"} | set(enrolled))
        form.destroy()

    def test_a_lead_with_a_network_needs_its_model(self):
        # The line under the fields says what the lead's network asks of the
        # model; whether it has one is the command's to judge when OK runs it.
        form = self.win.act("new_project")
        form.label_entry.set_text("newp")
        form.nets["none"].set_active(True)
        form.quota.set_text("5G")
        self.assertTrue(form.ok.get_sensitive(), form.error.get_text())    # no network, no model
        self.assertIn("will have no network", form.lead_info.get_text())
        form.model.set_text("api.anthropic.com:443")
        self.assertTrue(form.ok.get_sensitive(), form.error.get_text())    # the command judges
        form.lead_netvm.set_active_id("ai-net-router")
        self.assertTrue(form.ok.get_sensitive(), form.error.get_text())
        self.assertIn("will be on ai-net-router", form.lead_info.get_text())
        form.model.set_text("")
        self.assertTrue(form.ok.get_sensitive(), form.error.get_text())
        self.assertNotIn("--model", form.argv())
        form.model.set_text("api.anthropic.com:443")
        self.assertEqual(form.argv(), gm.create_project(
            "newp", "template", "ai-debian-13", None, "ai-net-router", [], ["none"], "5G", False,
            "api.anthropic.com:443"))
        self.submit(form)
        p = projects.find(projects.load(), "newp")
        endpoint = [_qubesd_rule(r) for r in firewall.endpoint_rules("api.anthropic.com:443")]
        self.assertEqual((p.model, list(p.lead_firewall)), ("api.anthropic.com:443", endpoint))
        # Its details show the model and the rules you accepted; the view
        # beside them reads the live ones: the same.
        self.select(f"project:{p.slot}")
        details = self.grid(self.win.details)
        self.assertEqual(details["Lead's model endpoint"], "api.anthropic.com:443")
        self.assertEqual(details["Lead firewall you accepted"], chr(10).join(endpoint))
        self.assertTrue(details["Lead firewall"].startswith("read at "), details["Lead firewall"])
        self.assertEqual(details["Rules it has now (live)"], chr(10).join(endpoint))
        self.assertEqual(details["Live rules are the ones you accepted"], "yes")
        self.assertLessEqual({"set_model", "set_rules"}, self.sensitive())
        self.assertNotIn("accept_rules", self.sensitive())
        # A promoted lead keeps its network, so it needs a model too.
        form = self.win.act("new_project")
        form.label_entry.set_text("prom")
        form.source["promote"].set_active(True)
        form.origin.set_active_id("ai-hubq")
        form.nets["none"].set_active(True)
        form.quota.set_text("1G")
        self.assertIn("will be on ai-net-router", form.lead_info.get_text())
        self.refused_at_ok(form, "needs its model endpoint")

    def test_the_lead_form_says_what_happens_to_the_old_leads_network(self):
        self.app.domains[OTHER_LEAD].netvm = self.app.domains["ai-net-router"]   # other lists none only
        self.win.refresh()
        self.select("project:p02")
        form = self.win.act("change_lead")
        form.source["clone"].set_active(True)
        form.origin.set_active_id("ai-work2")
        form.lead_name.set_text("l2")
        self.assertFalse(form.add_old.get_sensitive())                 # nothing chosen yet
        form.old_lead.set_active_id("keep")
        self.assertTrue(form.add_old.get_sensitive())
        self.assertIn("without the tick it goes to no network", form.old_info.get_text())
        self.assertNotIn("--add-old-network", form.argv())
        form.add_old.set_active(True)
        self.assertIn("the tick adds ai-net-router to the worker networks", form.old_info.get_text())
        self.assertIn("--add-old-network", form.argv())
        form.old_lead.set_active_id("remove")                          # the tick goes with keep only
        self.assertFalse(form.add_old.get_active())
        self.assertFalse(form.add_old.get_sensitive())
        self.assertTrue(form.ok.get_sensitive(), form.error.get_text())
        self.assertNotIn("--add-old-network", form.argv())
        form.old_lead.set_active_id("keep")
        form.add_old.set_active(True)
        # A network for the new lead, and other has no model on record.
        form.lead_netvm.set_active_id("ai-net-router")
        self.assertIn("The project has no model on record", form.lead_info.get_text())
        form.model.set_text("api.anthropic.com:443")
        self.assertEqual(form.argv(), gm.change_lead("other", "clone", "ai-work2", "ai-other-l2",
                                                     "ai-net-router", True, "api.anthropic.com:443",
                                                     True))
        self.submit(form)
        p = projects.find(projects.load(), "other")
        self.assertEqual((p.lead, p.networks, p.model),
                         ("ai-other-l2", (None, "ai-net-router"), "api.anthropic.com:443"))
        self.assertEqual(self.app.domains[OTHER_LEAD].netvm.name, "ai-net-router")   # it kept it

    def test_the_lead_firewall_view_and_its_forms(self):
        fw = {"set_model", "set_rules", "accept_rules"}
        self.select("project:p01")
        details = self.grid(self.win.details)
        grid = self.win.details
        headings = [grid.get_child_at(0, i).get_text() for i in range(len(grid.get_children()) // 2)]
        self.assertEqual(len(headings), len(set(headings)), headings)      # no line said twice
        self.assertEqual(details["Lead firewall of"], f"osint (p01), lead {LEAD}")
        self.assertEqual(details["Rules you accepted"], "none on record")
        self.assertEqual(details["Rules it has now (live)"], "action=accept")
        self.assertLessEqual(fw, self.sensitive())
        # The lead's own row shows the same view, with the same buttons; a worker's, none.
        self.select(f"qube:{LEAD}")
        self.assertEqual(self.grid(self.win.details)["Rules it has now (live)"], "action=accept")
        self.assertLessEqual(fw, self.sensitive())
        self.select("qube:ai-osint-w1")
        self.assertNotIn("Lead firewall", self.grid(self.win.details))
        self.assertFalse(fw & self.sensitive())
        # Accept current rules: the rules now side by side; the qube does not change.
        self.select("project:p01")
        form = self.win.act("accept_rules")
        self.assertEqual(form.argv(), gm.accept_lead_rules("osint"))
        self.assertEqual([self.text(v) for v in form.compare], ["none on record", "action=accept"])
        self.submit(form)
        self.assertEqual(self.view()["accepted"], ["action=accept"])
        self.assertEqual(self.lead_rules(), ["action=accept"])
        self.assertEqual(self.grid(self.win.details)["Live rules are the ones you accepted"], "yes")
        self.assertNotIn("accept_rules", self.sensitive())
        # Set rules: it starts from the rules you accepted; what you type is the After column.
        form = self.win.act("set_rules")
        self.assertEqual(self.text(form.rules_view), "action=accept")
        form.rules_view.get_buffer().set_text(chr(10).join(["action=allow"]))
        self.assertFalse(form.ok.get_sensitive())
        self.assertIn("accept or drop", form.error.get_text())
        form.rules_view.get_buffer().set_text(chr(10).join(RULES + ["", ""]))
        self.assertEqual(form.argv(), gm.set_lead_rules("osint", RULES))
        self.assertEqual([self.text(v) for v in form.compare],
                         ["action=accept", "action=accept", chr(10).join(RULES)])
        self.submit(form)
        self.assertEqual(self.lead_rules(), SPELLED)
        self.assertEqual(self.view()["accepted"], SPELLED)
        # Set model: the After column is what the endpoint writes.
        form = self.win.act("set_model")
        self.assertFalse(form.ok.get_sensitive())
        self.assertEqual(self.text(form.compare[2]), "type the endpoint, host:port")
        form.model.set_text("api.anthropic.com:443")
        self.assertEqual(self.text(form.compare[2]),
                         chr(10).join(firewall.endpoint_rules("api.anthropic.com:443")))
        self.submit(form)
        self.assertEqual(projects.find(projects.load(), "osint").model, "api.anthropic.com:443")
        self.assertEqual(self.grid(self.win.details)["Lead's model endpoint"], "api.anthropic.com:443")
        lines = [r for r in self.win.audit_rows if r.get("service") == "qmcp project firewall"]
        self.assertEqual([r["caller"] for r in lines], ["operator"] * 3)

    def test_set_lead_model_runs_and_shows_the_commands_refusal(self):
        # A lead with no network takes no model endpoint: the window offers
        # Set lead model, OK runs the command, and its report shows the
        # command's refusal; nothing changes.
        why = (f"{OTHER_LEAD} has no network, so it reaches no model endpoint; set its rules, or "
               f"give the project a new lead on a network")
        self.select("project:p02")
        self.assertIn("set_model", self.sensitive())
        self.assertNotIn("Set lead model", self.grid(self.win.details))
        form = self.win.act("set_model")
        form.model.set_text("api.anthropic.com:443")
        result = self.submit(form, ok=False)
        self.assertIn(why, result.err)
        self.assertIsNone(projects.find(projects.load(), "other").model)
        # On a network, the same form succeeds.
        self.app.domains[OTHER_LEAD].netvm = self.app.domains["ai-net-router"]
        self.win.refresh()
        self.select("project:p02")
        form = self.win.act("set_model")
        form.model.set_text("api.anthropic.com:443")
        self.submit(form)
        self.assertEqual(projects.find(projects.load(), "other").model, "api.anthropic.com:443")

    def test_a_failed_firewall_read_keeps_the_view_and_turns_its_buttons_off(self):
        fw = {"set_model", "set_rules", "accept_rules"}
        self.select("project:p01")
        before = self.grid(self.win.details)
        self.runner.fail.add(tuple(gm.show_lead_firewall("osint")))
        self.win.refresh()
        details = self.grid(self.win.details)
        self.assertIn("could not be read", details["Lead firewall"])
        self.assertIn("Showing it as read at", details["Lead firewall"])
        self.assertEqual(details["Rules it has now (live)"], before["Rules it has now (live)"])
        self.assertFalse(fw & self.sensitive())
        self.assertIn("edit_project", self.sensitive())         # the rest of the window is current
        self.assertIsNone(self.win.act("set_rules"))
        self.runner.fail.clear()
        self.win.refresh()
        self.assertLessEqual(fw, self.sensitive())

    def test_while_the_view_is_read_again_its_buttons_are_off(self):
        self.select("project:p01")
        self.runner.hold = True
        self.win.refresh()
        self.assertFalse({"set_model", "set_rules", "accept_rules"} & self.sensitive())
        self.release_all()
        self.runner.hold = False
        self.assertLessEqual({"set_model", "set_rules", "accept_rules"}, self.sensitive())

    def test_an_open_firewall_form_runs_nothing_once_the_view_reads_differently(self):
        self.select("project:p01")
        form = self.win.act("set_rules")
        # The firewall changes from a terminal in qmcp-mgmt, and a refresh reads it.
        self.assertEqual(self.runner.execute(gm.set_lead_model("osint", "api.anthropic.com:443")).rc, 0)
        self.win.refresh()
        writes = self.runner.writes
        before = writes()
        form.response(Gtk.ResponseType.OK)
        self.assertEqual(writes(), before)
        self.assertIn("changed since this form opened", form.error.get_text())
        form.destroy()
        # The control: a refresh that reads the same leaves an open form able to run.
        form = self.win.act("set_rules")
        self.win.refresh()
        result = self.submit(form)
        self.assertEqual(result.argv[-1], "action=drop")

    def test_a_lead_firewall_proposal_shows_the_rules_now_and_after(self):
        self.propose("rules")
        pane = self.pane()
        self.assertEqual(pane["Lead firewall now, live"], "action=accept")
        self.assertEqual(pane["Lead firewall after accepting"], chr(10).join(RULES))
        self.assertIn("changes the lead firewall of osint to 3 rules",
                      self.win.proposal_warning.get_text())
        self.assertTrue(self.win.proposal_tick.get_visible())
        self.assertEqual(self.deciding(), {"reject_proposal"})
        self.win.proposal_tick.set_active(True)
        form = self.win.act("accept_proposal")
        self.assertEqual(form.argv()[-2], "--yes")
        self.submit(form)
        self.assertEqual(self.lead_rules(), SPELLED)
        self.select("project:p01")
        self.assertEqual(self.grid(self.win.details)["Rules you accepted"], chr(10).join(SPELLED))

    def test_the_check_tab_shows_the_lead_firewall_findings(self):
        checks = lambda: {r[2]: r[1] for r in self.rows(self.win.check_store)}  # noqa: E731
        self.assertEqual(checks()["lead firewalls not accepted"], "WARN")
        self.select("project:p01")
        self.submit(self.win.act("accept_rules"))
        self.assertNotIn("lead firewalls not accepted", checks())

    # ------------------------------------------------------------------ model qubes

    def red(self, form):
        """A form's red line, and that it is red."""
        self.assertTrue(form.warning.get_style_context().has_class("qmcp-FAILED"))
        return form.warning.get_text()

    def test_a_project_whose_model_is_a_qube(self):
        model_qube(self.app)
        self.win.refresh()
        form = self.win.act("new_project")
        form.label_entry.set_text("sealed")
        form.nets["none"].set_active(True)
        form.quota.set_text("5G")
        form.lead_netvm.set_active_id("ai-net-router")
        form.model.set_text("api.anthropic.com:443")
        self.one_line(form)
        # Self-hosted: the lead's network goes to none, and its field and the
        # endpoint's are off; nothing is chosen yet, so OK is off and says why.
        form.model_kind["qube"].set_active(True)
        self.assertEqual(form.lead_netvm.get_active_id(), "none")
        self.assertFalse(form.lead_netvm.get_sensitive())
        self.assertFalse(form.model.get_sensitive())
        self.assertTrue(form.model_qube.get_sensitive())
        self.assertIsNone(form.model_qube.get_active_id())
        self.one_line(form, ok=False)
        self.assertEqual(form.error.get_text(), "choose the model qube, or a remote endpoint")
        self.assertEqual(form.lead_info.get_text(), "The lead will have no network: a lead whose "
                                                    "model is a qube has none. Choose its model qube.")
        offered = [row[1] for row in form.model_qube.get_model()]
        self.assertEqual(offered, gm.model_qube_choices(self.win.fleet, HUB))
        form.model_qube.set_active_id(MODEL)
        self.one_line(form)
        argv = form.argv()
        self.assertEqual(argv, gm.create_project("sealed", "template", "ai-debian-13", None, "none",
                                                 [], ["none"], "5G", False, None, MODEL))
        self.assertEqual(argv[argv.index("--lead-netvm"):argv.index("--lead-netvm") + 4],
                         ["--lead-netvm", "none", "--model-qube", MODEL])
        self.assertEqual(self.red(form), "")                    # a new lead, a qube serving nobody
        self.assertEqual(form.qube_info.get_text(), gm.model_qube_info(MODEL, self.win.fleet))
        self.assertIn(f"It reaches {MODEL} on port 11434", form.lead_info.get_text())
        # Back to remote: the network field is on again, with what it had.
        form.model_kind["remote"].set_active(True)
        self.assertEqual(form.lead_netvm.get_active_id(), "ai-net-router")
        self.assertTrue(form.lead_netvm.get_sensitive())
        self.assertEqual(form.qube_info.get_text(), "")
        self.assertEqual(form.argv()[-2:], ["--quota", "5G"])
        self.assertIn("--model", form.argv())
        form.model_kind["qube"].set_active(True)
        result = self.submit(form)
        self.assertIn(f"model qube {MODEL}; the lead reaches it on port 11434", result.out)
        p = projects.find(projects.load(), "sealed")
        self.assertEqual((p.model, p.model_qube), (None, MODEL))
        self.assertIsNone(self.app.domains[p.lead].netvm)
        rows = {r[0]: r for r in self.rows(self.win.store)}
        self.assertEqual(rows[f"qube:{MODEL}"][2], f"model qube of {p.slot}")
        self.assertEqual(rows[f"ref:{p.slot}:model"][2], "model qube (see Model qubes)")

    def test_a_promoted_lead_with_a_network_loses_it_in_red(self):
        model_qube(self.app)
        self.win.refresh()
        form = self.win.act("new_project")
        form.label_entry.set_text("prom")
        form.nets["none"].set_active(True)
        form.quota.set_text("1G")
        form.source["promote"].set_active(True)
        form.origin.set_active_id("ai-hubq")                   # on ai-net-router
        form.model_kind["qube"].set_active(True)
        form.model_qube.set_active_id(MODEL)
        self.one_line(form)
        self.assertEqual(self.red(form), "ai-hubq loses its network (ai-net-router): a lead whose "
                                         "model is a qube has none, and going back to a remote "
                                         "model takes a new lead.")
        form.origin.set_active_id("ai-work2")                  # no network: nothing to lose
        self.assertEqual(self.red(form), "")
        form.destroy()

    def test_a_model_qube_for_a_lead_with_a_network_is_red_before_ok(self):
        model_qube(self.app)
        self.win.refresh()
        self.select("project:p01")                             # its lead is on ai-net-router
        self.assertIn("set_model_qube", self.sensitive())
        form = self.win.act("set_model_qube")
        self.assertIn(f"Makes a qube the self-hosted model of osint: its lead, {LEAD}, reaches it",
                      form.intro.get_text())
        ids = [row[1] for row in form.model_qube.get_model()]
        self.assertEqual(ids, gm.model_qube_choices(self.win.fleet, HUB))   # no none: it has none
        self.one_line(form, ok=False)
        self.assertEqual(form.error.get_text(), "choose the model qube, or none")
        self.assertEqual(self.red(form), "")
        form.model_qube.set_active_id(MODEL)
        self.one_line(form)
        self.assertEqual(self.red(form), f"{LEAD} loses its network (ai-net-router): a lead whose "
                                         f"model is a qube has none, and going back to a remote "
                                         f"model takes a new lead.")
        self.assertEqual(form.info.get_text(), gm.model_qube_info(MODEL, self.win.fleet, "p01"))
        self.assertEqual(form.argv(), gm.set_lead_model_qube("osint", MODEL))
        self.submit(form)
        self.assertIsNone(self.app.domains[LEAD].netvm)
        self.assertIn("qmcp-model-p01", self.tags(MODEL))
        # The view says the model is a qube; the command judges the rest.
        self.select("project:p01")
        details = self.grid(self.win.details)
        self.assertEqual(details["Lead's model qube"], MODEL)
        self.assertEqual(details["Model qube"], MODEL)
        self.assertNotIn("Lead rules", details)
        self.assertIn("set_model_qube", self.sensitive())
        # Taking it away: offered now, and nothing in red.
        form = self.win.act("set_model_qube")
        self.assertEqual([row[1] for row in form.model_qube.get_model()][-1], "none")
        form.model_qube.set_active_id("none")
        self.assertEqual(self.red(form), "")
        self.assertEqual(form.argv(), gm.set_lead_model_qube("osint", "none"))
        self.submit(form)
        self.assertNotIn("qmcp-model-p01", self.tags(MODEL))
        self.assertIsNone(projects.find(projects.load(), "osint").model_qube)

    def test_sharing_a_model_qube_is_said_in_red_before_ok(self):
        serve(self.app)
        self.win.refresh()
        self.select("project:p02")                             # its lead has no network
        form = self.win.act("set_model_qube")
        texts = {row[1]: row[0] for row in form.model_qube.get_model()}
        self.assertEqual(texts[MODEL], f"{MODEL} (guarded; serves p01)")
        form.model_qube.set_active_id(MODEL)
        self.assertEqual(self.red(form), f"WARNING: {MODEL} also serves p01: "
                                         f"{fleet.SHARED_MODEL_WARNING}")
        result = self.submit(form)
        self.assertIn(f"WARNING: {MODEL} also serves p01: {fleet.SHARED_MODEL_WARNING}", result.out)
        self.select(f"qube:{MODEL}")
        details = self.grid(self.win.details)
        self.assertEqual(details["Role"], "model qube of p01 and p02, shared")
        self.assertEqual(details["Shared"], fleet.SHARED_MODEL_WARNING)
        self.select("project:p02")
        self.assertEqual(self.grid(self.win.details)["Its model qube is shared"],
                         f"{MODEL} also serves p01: {fleet.SHARED_MODEL_WARNING}")

    def test_red_text_that_changed_after_the_form_opened_runs_nothing(self):
        model_qube(self.app)
        self.win.refresh()
        writes = self.runner.writes
        # Opened on other, whose lead has no network: no red. Then it gets one.
        self.select("project:p02")
        form = self.win.act("set_model_qube")
        form.model_qube.set_active_id(MODEL)
        self.assertEqual(self.red(form), "")
        self.app.domains[OTHER_LEAD].netvm = self.app.domains["ai-net-router"]   # by hand
        self.win.refresh()
        before = writes()
        form.response(Gtk.ResponseType.OK)
        self.assertEqual(writes(), before)
        self.assertIn("what this form says in red has changed since it opened", form.error.get_text())
        self.assertIsNone(projects.find(projects.load(), "other").model_qube)
        form.destroy()
        # A new project's form, opened on a qube that serves nobody; then it does.
        form = self.win.act("new_project")
        form.label_entry.set_text("sealed")
        form.nets["none"].set_active(True)
        form.quota.set_text("1G")
        form.model_kind["qube"].set_active(True)
        form.model_qube.set_active_id(MODEL)
        self.assertEqual(self.red(form), "")
        self.assertEqual(self.runner.execute(gm.set_lead_model_qube("osint", MODEL)).rc, 0)
        self.win.refresh()
        before = writes()
        form.response(Gtk.ResponseType.OK)
        self.assertEqual(writes(), before)
        self.assertIn("what this form says in red has changed since it opened", form.error.get_text())
        self.assertIsNone(projects.find(projects.load(), "sealed"))
        form.destroy()
        # The control: a refresh that changes nothing in red leaves the form able to run.
        form = self.win.act("new_project")
        form.label_entry.set_text("sealed")
        form.nets["none"].set_active(True)
        form.quota.set_text("1G")
        self.win.refresh()
        self.submit(form)
        self.assertIsNotNone(projects.find(projects.load(), "sealed"))

    def test_a_new_lead_keeps_or_replaces_the_projects_model_qube(self):
        serve(self.app, "other")
        model_qube(self.app, "ai-hub-model2")
        self.win.refresh()
        self.select("project:p02")
        form = self.win.act("change_lead")
        form.lead_name.set_text("l2")
        form.old_lead.set_active_id("keep")
        # Self-hosted, keeping its model qube: chosen for you, and nothing to send for it.
        self.assertTrue(form.model_kind["qube"].get_active())
        self.assertEqual(form.model_qube.get_active_id(), "")
        self.assertEqual([row[1] for row in form.model_qube.get_model()],
                         ["", "ai-hub-model2", "ai-on-operator-tpl", "none"])
        self.assertEqual((form.lead_netvm.get_active_id(), form.lead_netvm.get_sensitive()),
                         ("none", False))
        self.one_line(form)
        argv = form.argv()
        self.assertNotIn("--model-qube", argv)
        self.assertNotIn("--model", argv)
        self.assertIn(f"It reaches {MODEL} on port 11434", form.lead_info.get_text())
        self.assertEqual(form.qube_info.get_text(), f"{MODEL} stays the project's model qube.")
        # Another qube, or none.
        form.model_qube.set_active_id("ai-hub-model2")
        self.assertEqual(form.argv()[-2:], ["--model-qube", "ai-hub-model2"])
        form.model_qube.set_active_id("none")
        self.assertEqual(form.argv()[-2:], ["--model-qube", "none"])
        self.assertIn(f"{MODEL} stops being the project's model qube", form.lead_info.get_text())
        # A remote model takes a lead on a network, and replaces the model qube.
        form.model_kind["remote"].set_active(True)
        self.assertTrue(form.lead_netvm.get_sensitive())
        form.lead_netvm.set_active_id("ai-net-router")
        self.one_line(form)
        self.assertIn(f"a remote model replaces the project's model qube {MODEL}",
                      form.lead_info.get_text())
        form.model.set_text("api.anthropic.com:443")
        self.assertEqual(form.argv()[-2:], ["--model", "api.anthropic.com:443"])
        form.model_kind["qube"].set_active(True)
        form.model_qube.set_active_id("")
        self.submit(form)
        p = projects.find(projects.load(), "other")
        self.assertEqual((p.lead, p.model_qube), ("ai-other-l2", MODEL))
        self.assertIsNone(self.app.domains["ai-other-l2"].netvm)

    def test_a_model_qube_in_the_tree_and_its_maintenance(self):
        serve(self.app)
        self.win.refresh()
        self.select(f"qube:{MODEL}")
        details = self.grid(self.win.details)
        self.assertEqual(details["Role"], "model qube of p01")
        self.assertTrue(details["Maintenance"].startswith("guarded: the hub cannot operate it"))
        # Manage opens its maintenance window, which lasts until the operator
        # Guards it again.
        self.assertEqual(self.sensitive() - {"new_project", "add_to_ai_space"},
                         {"manage", "revoke"})
        form = self.win.act("manage")
        intro = form.intro.get_text()
        self.assertIn("this opens its maintenance window", intro)
        self.submit(form)
        self.select(f"qube:{MODEL}")
        self.assertEqual(self.grid(self.win.details)["Role"], "model qube of p01, not guarded")
        self.assertEqual(self.sensitive() - {"new_project", "add_to_ai_space"}, {"guard", "revoke"})
        self.assertIn(("WARN", "model qubes"), {(r[1], r[2]) for r in self.rows(self.win.check_store)})
        form = self.win.act("revoke")
        intro = form.intro.get_text()
        self.assertIn("It is the model qube of p01: revoking takes its model badges too", intro)
        form.destroy()
        form = self.win.act("guard")
        intro = form.intro.get_text()
        self.assertIn("its maintenance window closes: if it runs, it is killed", intro)
        self.assertIn("Its files stay: what the hub left in /home, /usr/local or /rw", intro)
        self.app.domains[MODEL].start()
        self.submit(form)
        self.assertEqual(self.app.domains[MODEL].get_power_state(), "Halted")
        self.select(f"qube:{MODEL}")
        self.assertEqual(self.grid(self.win.details)["Role"], "model qube of p01")
        self.assertNotIn(("WARN", "model qubes"), {(r[1], r[2]) for r in self.rows(self.win.check_store)})

    def test_a_lead_given_a_network_is_sealed_again_from_its_project(self):
        # What the Needs attention line says to do, done from the window.
        unseal(self.app)
        self.win.refresh()
        self.assertIn("model-qube leads", {r[2] for r in self.rows(self.win.check_store)
                                           if r[1] == "FAIL"})
        node = self.win.nodes[f"qube:{OTHER_LEAD}"]
        self.assertEqual(node.data["attention"], "model_lead")
        self.assertEqual(self.win.nodes["ref:p02:lead"].cells[1], "lead (see Needs attention)")
        self.select("project:p02")
        self.assertIn("set_model_qube", self.sensitive())
        form = self.win.act("set_model_qube")
        self.assertEqual(dict((row[1], row[0]) for row in form.model_qube.get_model())[MODEL],
                         f"{MODEL} (guarded; p02's model qube now)")
        form.model_qube.set_active_id(MODEL)
        self.assertEqual(self.red(form), f"{OTHER_LEAD} loses its network (ai-net-router): a lead "
                                         f"whose model is a qube has none, and going back to a "
                                         f"remote model takes a new lead.")
        result = self.submit(form)
        self.assertIn(f"{OTHER_LEAD} lost its network (ai-net-router)", result.out)
        self.assertIsNone(self.app.domains[OTHER_LEAD].netvm)
        self.assertEqual(self.win.nodes[f"qube:{OTHER_LEAD}"].data["role"], "lead")
        self.assertNotIn("model-qube leads", {r[2] for r in self.rows(self.win.check_store)
                                              if r[1] == "FAIL"})

    def test_no_qube_to_choose_says_why(self):
        # A fleet where no qube can be a model qube: the field is empty, and OK
        # says what one would be, rather than asking for a choice there is none of.
        by_name = {r["name"]: r for r in self.win.fleet}
        rows = [r for r in self.win.fleet if gm._model_why(r, by_name, HUB) is not None]
        self.assertEqual(gm.model_qube_choices(rows, HUB), [])
        form = self.gui.ProjectForm(self.win, rows, self.win.gateways, HUB)
        form.label_entry.set_text("sealed")
        form.nets["none"].set_active(True)
        form.quota.set_text("1G")
        form.model_kind["qube"].set_active(True)
        self.assertEqual(len(form.model_qube.get_model()), 0)
        self.one_line(form, ok=False)
        self.assertEqual(form.error.get_text(), gm.NO_MODEL_QUBE)
        form.destroy()
        self.select("project:p01")
        form = self.gui.ModelQubeForm(self.win, self.win.fw_pane.doc, None, rows, HUB)
        self.one_line(form, ok=False)
        self.assertEqual(form.error.get_text(), gm.NO_MODEL_QUBE)
        form.destroy()

    def test_model_qube_text_on_screen_is_escaped(self):
        a = self.app
        a.vm("ai-x" + chr(0x202E) + "m", template=a.domains["debian-13"], tags={"ai-managed"})
        a.vm(HOSTILE, tags={"ai-managed", "qmcp-guarded", "qmcp-model-p01"})
        self.win.refresh()
        for row in self.rows(self.win.store):
            for cell in row[1:]:
                self.assertTrue(cell.isascii() and chr(10) not in cell, cell)
        self.select("project:p01")
        form = self.win.act("set_model_qube")
        texts = [row[0] for row in form.model_qube.get_model()]
        self.assertTrue(any(chr(92) + "u202e" in t for t in texts), texts)
        form.model_qube.set_active_id("ai-x" + chr(0x202E) + "m")
        for label in (form.info, form.warning, form.preview, form.error):
            self.assertTrue(label.get_text().replace(chr(10), "").isascii(), label.get_text())
        self.assertFalse(form.ok.get_sensitive())               # no such name reaches the command
        form.destroy()

    # ------------------------------------------------------------------ the restore gate
    def test_the_gate_runs_first_and_alone_so_the_reads_after_it_show_what_it_did(self):
        # On a real runner the reads answer in any order. The gate acts (the
        # hold badge), so nothing else is read until it has answered: a list
        # read beside it could show a qube it just held as not held.
        self.runner.hold = True
        self.win.refresh()
        self.assertEqual([c for c, _ in self.runner.held], [gm.READS["gate"]])
        self.runner.release()
        self.assertEqual(sorted(map(tuple, (c for c, _ in self.runner.held))),
                         sorted(tuple(v) for k, v in gm.READS.items() if k != "gate"))
        self.release_all()
        self.runner.hold = False
        self.assertTrue(self.win.complete)
        self.assertEqual(gm.FIRST_READS, ("gate",))

    # ------------------------------------------------------------------ restored qubes, settings

    def checks_on(self):
        """The Check tab's buttons that are on."""
        return {k for k, b in self.win.check_buttons.items() if b.get_sensitive()}

    def settings_on(self):
        """The Settings tab's buttons that are on."""
        return {k for k, b in self.win.settings_buttons.items() if b.get_sensitive()}

    def test_a_held_qube_from_its_row_back_into_its_project(self):
        self.came_back("ai-back")
        self.win.refresh()
        self.assertIn("qube:ai-back", {c.key for c in self.win.nodes["group:attention"].children})
        self.assertNotIn("qube:ai-back", {c.key for c in self.win.nodes["project:p01"].children})
        self.select("qube:ai-back")
        self.assertEqual(self.sensitive() - ALWAYS, {"accept_restored", "reject_restored"})
        details = self.grid(self.win.details)
        self.assertEqual(details["Role"], "needs attention: held for review")
        self.assertEqual(details["Its badges make it"], "member of p01")
        self.assertTrue(details["Held for review"].startswith("yes: the rulebook refuses"))
        self.assertIn(("WARN", "restored qubes"),
                      {(r[1], r[2]) for r in self.rows(self.win.check_store)})
        self.assertEqual(self.checks_on(), {"accept_all_restored"})
        form = self.win.act("accept_restored")
        self.one_line(form)
        self.assertEqual(form.argv(), gm.restored_accept("ai-back"))
        self.assertIn("(ai-managed, qmcp-proj-p01), which make it member of p01",
                      form.intro.get_text())
        self.assertEqual(form.warning.get_text(), "")
        result = self.submit(form)
        self.assertIn("ai-back: accepted", result.out)
        self.assertNotIn(core.QUARANTINE, self.tags("ai-back"))
        # Where its badges put it, a worker of p01; nothing is held now.
        self.assertIn("qube:ai-back", {c.key for c in self.win.nodes["project:p01"].children})
        self.assertEqual(self.checks_on(), set())

    def test_accepting_badges_the_records_do_not_back_is_red_first(self):
        self.came_back("ai-rogue", tags=("ai-managed", "qmcp-lead", "qmcp-lead-p05"))
        self.win.refresh()
        self.select("qube:ai-rogue")
        form = self.win.act("accept_restored")
        self.one_line(form)
        self.assertIn("p05's record names no such project as lead", form.warning.get_text())
        self.assertTrue(form.warning.get_style_context().has_class("qmcp-FAILED"))
        form.destroy()
        form = self.win.act("reject_restored")
        self.one_line(form)
        self.assertEqual(form.argv(), gm.restored_reject("ai-rogue"))
        self.assertEqual(form.warning.get_text(),
                         "Every qmcp badge but qmcp-guarded comes off ai-rogue: ai-managed, qmcp-lead, "
                         "qmcp-lead-p05. It is out of AI space and every project afterwards, "
                         "and keeps qmcp-guarded.")
        self.submit(form)
        self.assertEqual({t for t in self.tags("ai-rogue")
                          if t.startswith("qmcp-") or t in ("ai-managed", "ai-dump")},
                         {"qmcp-guarded"})
        self.assertNotIn("qube:ai-rogue", self.win.nodes)       # out of AI space

    def test_a_review_that_changed_after_its_form_opened_runs_nothing(self):
        self.came_back("ai-back")
        self.win.refresh()
        self.select("qube:ai-back")
        form = self.win.act("reject_restored")
        self.runner.execute(gm.restored_accept("ai-back"))      # accepted meanwhile, by hand
        self.win.refresh()
        before = len(self.reports)
        form.response(Gtk.ResponseType.OK)
        self.assertEqual(len(self.reports), before)
        self.assertFalse(form.ok.get_sensitive())
        self.assertIn("review changed since this form opened", form.error.get_text())
        self.assertIn("ai-managed", self.tags("ai-back"))       # not rejected
        form.destroy()

    def test_accept_every_held_qube_from_the_check_tab(self):
        self.assertNotIn("accept_all_restored", self.checks_on())
        self.assertIsNone(self.win.act("accept_all_restored"))
        self.came_back("ai-back")
        self.came_back("ai-rogue", tags=("ai-managed", "qmcp-lead", "qmcp-lead-p05"))
        self.win.refresh()
        form = self.win.act("accept_all_restored")
        self.one_line(form)
        self.assertEqual(form.argv(), gm.restored_accept(gm.held_names(self.restored())))
        intro = form.intro.get_text()
        self.assertIn("\n- ai-back: member of p01 (ai-managed, qmcp-proj-p01)", intro)
        self.assertIn("\n- ai-rogue: lead of p05", intro)
        self.assertIn("ai-rogue: p05's record names no such project as lead",
                      form.warning.get_text())
        # One held after the form opened: OK refuses until it is opened again.
        self.came_back("ai-third")
        self.win.refresh()
        form.response(Gtk.ResponseType.OK)
        self.assertIn("the qubes held changed since this form opened", form.error.get_text())
        self.assertIn(core.QUARANTINE, self.tags("ai-back"))
        form.destroy()
        result = self.submit(self.win.act("accept_all_restored"))
        for name in ("ai-back", "ai-rogue", "ai-third"):
            self.assertIn(f"{name}: accepted", result.out)
            self.assertNotIn(core.QUARANTINE, self.tags(name))
        # Accepted, the rogue's lead badges are what qmcp check fails on.
        self.assertEqual(self.win.nodes["qube:ai-rogue"].data["attention"], "lead")
        self.assertNotIn("accept_all_restored", self.checks_on())

    def test_the_hubs_qube_proposals_from_the_tab_to_the_fleet(self):
        # Each always takes the second tick, and runs the command's own code.
        self.app.vm("scratch", netvm=None)                      # outside AI space
        # Managed, so a hub's revoke of it shuts it down: --no-shutdown is
        # refused for a qube the hub could run commands in.
        self.app.domains["ai-work2"].start()
        cases = (("manage", {"qube": "scratch"}, "Qube to manage", "scratch: managed",
                  lambda: "ai-managed" in self.tags("scratch")),
                 ("revoke", {"shutdown": True}, "Qube to revoke", "ai-work2: revoked",
                  lambda: "ai-managed" not in self.tags("ai-work2")))
        for name, changes, heading, line, done in cases:
            reply = self.propose(name, **changes)
            self.assertIn(heading, self.pane(), name)
            self.assertTrue(self.win.proposal_tick.get_visible(), name)
            self.assertEqual(self.deciding(), {"reject_proposal"}, name)
            self.win.proposal_tick.set_active(True)
            form = self.win.act("accept_proposal")
            self.assertEqual(form.warning.get_text(), self.win.proposal_warning.get_text())
            self.runner.timeouts.clear()
            result = self.submit(form)
            self.assertIsNone(self.runner.timeouts[0], name)
            self.assertIn(line, result.out, name)
            self.assertIn(f"proposal {reply['id']}: accepted", result.out, name)
            self.assertTrue(done(), name)
        self.assertEqual(self.app.domains["ai-work2"].get_power_state(), "Halted")

    def test_settings_from_the_form_to_the_files(self):
        self.assertEqual(self.settings_on(), {"edit_settings"})
        form = self.win.act("edit_settings")
        self.assertEqual((form.pool_cap.get_text(), form.private_cap.get_text(),
                          form.birth_egress.get_active_text()),
                         ("1000G", "20G", "unchanged: not set"))
        self.one_line(form, ok=False)
        self.assertEqual(form.error.get_text(), "nothing changed")
        self.assertEqual(form.used.get_text(),
                         gm.in_use_text(self.read_json("settings", "--json")["ai_space_bytes"]))
        form.pool_cap.set_text("lots")
        self.assertIn("'lots' is not a size", form.error.get_text())
        form.pool_cap.set_text("1000G")                         # as read: not sent
        form.private_cap.set_text("30G")
        form.birth_egress.set_active_id("ai-net-router")
        self.one_line(form)
        self.assertEqual(form.argv(), gm.settings_set(None, "30G", "ai-net-router"))
        self.submit(form)
        s = self.read_json("settings", "--json")
        self.assertEqual((s["private_cap"], s["birth_egress"], s["pool_cap"]),
                         (30 * GiB, "ai-net-router", 1000 * GiB))
        texts = [c.get_text() for c in self.win.settings_grid.get_children()]
        self.assertIn("ai-net-router", texts)
        self.assertIn(gm.SETTINGS_NOTE, texts)
        form = self.win.act("edit_settings")
        self.assertEqual(form.birth_egress.get_active_text(), "unchanged: ai-net-router")
        form.birth_egress.set_active_id("none")
        self.assertEqual(form.argv(), gm.settings_set(birth_egress="none"))
        self.submit(form)
        self.assertIsNone(self.read_json("settings", "--json")["birth_egress"])
        form = self.win.act("edit_settings")
        form.pool_cap.set_text("1G")                            # below what AI space uses
        self.refused_at_ok(form, "bytes is below the")
        self.assertEqual(self.read_json("settings", "--json")["pool_cap"], 1000 * GiB)

    def test_a_failed_restore_list_keeps_the_last_view_and_turns_changes_off(self):
        self.came_back("ai-back")
        self.win.refresh()
        self.runner.fail.add(tuple(gm.READS["restored"]))
        self.win.refresh()
        self.assertIn("restored", self.win.errors)
        self.select("qube:ai-back")
        self.assertEqual(self.sensitive(), {"reject_restored"})   # it only takes away
        self.assertEqual(self.grid(self.win.details)["Its badges make it"], "member of p01")
        self.assertEqual((self.checks_on(), self.settings_on()), (set(), set()))
        self.assertIsNone(self.win.act("accept_all_restored"))
        self.runner.fail.clear()
        self.win.refresh()
        self.select("qube:ai-back")
        self.assertIn("accept_restored", self.sensitive())
        self.assertEqual(self.settings_on(), {"edit_settings"})

    def test_set_up_from_the_form_to_the_files_once(self):
        # Set up: off while the settings name a hub.
        self.assertNotIn("set_up", self.settings_on())
        form = self.win.act("set_up")
        self.one_line(form, ok=False)
        self.assertIn("set up already", form.error.get_text())
        form.destroy()
        # A fresh qmcp-mgmt: no hub file, no caps.
        for path in (core.HUB_PATH, budget.CAP_PATH, budget.PRIVATE_CAP_PATH):
            pathlib.Path(path).unlink()
        self.win.refresh()
        self.assertEqual(self.settings_on(), {"edit_settings", "set_up"})
        form = self.win.act("set_up")
        self.one_line(form, ok=False)                      # nothing typed
        self.assertIn("give the pool cap", form.error.get_text())
        form.pool_cap.set_text("2000G")
        form.private_cap.set_text("lots")
        self.assertIn("'lots' is not a size", form.error.get_text())
        form.private_cap.set_text("30G")
        self.one_line(form)
        self.assertEqual(form.argv(), gm.setup("2000G", "30G"))
        self.submit(form)
        s = self.read_json("settings", "--json")
        self.assertEqual((s["hub"], s["pool_cap"], s["private_cap"]), (HUB, 2000 * GiB, 30 * GiB))
        self.assertNotIn("set_up", self.settings_on())
        # The command refuses a second run all the same.
        self.assertEqual(self.runner.execute(gm.setup("1T", "1G")).rc, 1)

    def test_the_new_forms_open_tall_enough_for_what_they_say(self):
        # The same bound as every other form's (test_a_form_opens_tall_enough...):
        # these carry long intros, and Accept all a line per held qube.
        for i in range(6):
            self.came_back(f"ai-back{i}")
        self.win.refresh()
        self.select("qube:ai-debian-13")
        for ident in ("edit_settings", "accept_all_restored"):
            form = self.win.act(ident)
            self.assertIsNotNone(form, ident)
            ok, why = self.shown_whole(form)
            self.assertTrue(ok, why)
            form.destroy()

    def test_the_tabs_buttons_wait_for_a_change_to_finish(self):
        self.runner.hold = True
        self.assertTrue(self.win.write("t", gm.audit_rotate()))
        self.assertEqual((self.checks_on(), self.settings_on()), (set(), set()))
        self.runner.hold = False
        self.runner.release()
        self.assertEqual(self.checks_on(), set())
        self.assertEqual(self.settings_on(), {"edit_settings"})

    def test_it_never_runs_as_root(self):
        # If the refusal ever goes, main() must fail here, fast and invisibly,
        # rather than open a window and block in the main loop.
        opened = []
        saved = self.gui.os.geteuid, self.gui.Window, self.gui.Gtk.main
        self.gui.os.geteuid = lambda: 0
        self.gui.Window = lambda *a, **kw: opened.append(1) or (_ for _ in ()).throw(
            AssertionError("main() opened a window as root"))
        self.gui.Gtk.main = lambda: opened.append("main")
        try:
            err = io.StringIO()
            with redirect_stderr(err):
                rc = self.gui.main([])
        finally:
            self.gui.os.geteuid, self.gui.Window, self.gui.Gtk.main = saved
        self.assertEqual((rc, opened), (2, []))
        self.assertIn("not root", err.getvalue())


@unittest.skipIf(Gtk is None, "GTK 3 cannot start here (no PyGObject or no display)")
class RealRunner(unittest.TestCase):
    """`gui.Runner`, the one place the window starts a process, on real ones."""

    def run_one(self, argv, timeout=None, wait=20):
        from gi.repository import GLib
        from qmcp import gui
        got = []
        gui.Runner().run(argv, got.append, timeout=timeout)
        ctx = GLib.MainContext.default()
        deadline = __import__("time").monotonic() + wait
        while not got and __import__("time").monotonic() < deadline:
            ctx.iteration(True)
        self.assertTrue(got, "the runner never answered")
        return got[0]

    def test_output_status_and_no_stdin(self):
        r = self.run_one(["/bin/sh", "-c", "echo out; echo err >&2; read x; echo \"[$x]\"; exit 3"])
        self.assertEqual((r.rc, r.out, r.err), (3, "out\n[]\n", "err\n"))

    def test_a_missing_program(self):
        r = self.run_one(["/nonexistent/qmcp"])
        self.assertEqual(r.rc, 127)
        self.assertIn("cannot start", r.err)

    def test_a_read_that_hangs_is_killed(self):
        r = self.run_one(["/bin/sleep", "30"], timeout=1)
        self.assertNotEqual(r.rc, 0)
        self.assertIn("timed out after 1 s", r.err)

    def test_undecodable_output_is_replaced_not_raised(self):
        r = self.run_one(["/bin/sh", "-c", "printf '\\377\\376ok'"])
        self.assertEqual(r.rc, 0)
        self.assertTrue(r.out.endswith("ok"))



class AuditWindow(GuiBase):
    """The audit log's gauge, its keep-days setting and a project's audit
    mode: read through the command, never shown from a read that failed, and
    a switch away from disk says in red that the old lines stay on disk."""

    def setUp(self):
        super().setUp()
        from qmcp import gui
        self.gui = gui
        self.reports = []
        # A line of the hub's, so its budget is on the gauge.
        self.call("qmcp.SetPropertyAIManaged", {"name": "ai-work2", "property": "memory",
                                                "value": 900})
        self.win = gui.Window(runner=self.runner, show_forms=False,
                              report=lambda title, result: self.reports.append((title, result)))
        self.addCleanup(self.win.destroy)
        self.win.refresh()

    def gauge(self):
        return [c.get_text() for c in reversed(self.win.audit_gauge.get_children())
                if isinstance(c, self.gui.Gtk.Label)]

    def select(self, key):
        def visit(model, path, it):
            if model[it][0] == key:
                self.win.tree.get_selection().select_iter(it)
                return True
            return False
        self.win.store.foreach(visit)
        self.assertEqual(self.win.selected, key)

    def test_the_tab_and_rotate_follow_the_install_mode(self):
        # Mode none: no log anywhere, and OK runs Rotate, which the command
        # refuses. Mode ram: both name the RAM log. The header says which
        # log the tab shows.
        self.assertIn("The install's audit log", self.win.audit_label.get_text())
        for mode in ("none", "ram"):
            pathlib.Path(audit.MODE_PATH).write_text(mode + "\n")
            os.chmod(audit.MODE_PATH, 0o644)
            self.win.refresh()
            buf = self.win.audit_detail.get_buffer()
            hint = buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False)
            form = self.win.act("rotate")
            result = self.runner.execute(gm.audit_rotate())
            if mode == "none":
                if not self.win.audit_rows:
                    self.assertIn("keeps no audit log", hint)
                self.assertTrue(form.ok.get_sensitive())
                self.assertEqual(result.rc, 1)
                self.assertIn("keeps no audit log (mode none)", result.err)
            else:
                self.assertTrue(form.ok.get_sensitive())
                self.assertIn("RAM log", form.intro.get_text())
                self.assertEqual(result.rc, 0)
            form.destroy()
        self.assertIn("keeps no audit log", gm.audit_hint([], {"mode": "none"}))
        self.assertIn("RAM log", gm.audit_hint([], {"mode": "ram"}))

    def test_a_busy_hub_never_hides_the_operators_lines_from_its_caller_view(self):
        result = self.runner.execute(gm.role("manage", "ai-tpl-g"))   # an operator line
        self.assertEqual(result.rc, 0, result.err)
        for i in range(gm.AUDIT_TAIL + 5):                      # the hub floods the log
            self.call("qmcp.SetPropertyAIManaged", {"name": "ai-work2", "property": "memory",
                                                    "value": 900 + i % 2})
        self.win.refresh()
        callers = {r.get("caller") for r in self.win.audit_rows}
        self.assertNotIn("operator", callers)                   # every caller: pushed off
        self.win.audit_caller_combo.set_active_id("operator")
        self.assertTrue(self.win.audit_rows)
        self.assertEqual({r.get("caller") for r in self.win.audit_rows}, {"operator"})
        self.assertIn("operator", [r[0] for r in self.win.audit_caller_combo.get_model()])

    def audit_callers(self):
        return {r.get("caller") for r in self.win.audit_rows}

    def test_a_chosen_lead_that_is_removed_falls_back_to_every_caller(self):
        for _ in range(3):              # refused calls, logged under the lead's own cap
            self.call("qmcp.SetPropertyAIManaged", {"name": "no-such-qube", "property": "memory",
                                                    "value": 900}, caller=LEAD)
        self.win.refresh()
        self.win.audit_caller_combo.set_active_id(LEAD)
        self.assertEqual(self.audit_callers(), {LEAD})
        slot = next(r["label"] for r in self.win.project_rows if r.get("lead") == LEAD)
        self.assertEqual(self.runner.execute(gm.remove_lead(slot)).rc, 0)
        self.win.refresh()
        self.assertEqual(self.win.audit_caller_combo.get_active_id(), "")
        self.assertIsNone(self.win.audit_caller)
        self.assertNotEqual(self.audit_callers(), {LEAD})
        n = len(self.runner.calls)
        self.win.refresh()
        self.assertFalse(any("--caller" in c for c in self.runner.calls[n:]))

    def test_a_failed_fallback_read_never_brings_back_a_removed_caller(self):
        for _ in range(3):
            self.call("qmcp.SetPropertyAIManaged", {"name": "no-such-qube", "property": "memory",
                                                    "value": 900}, caller=LEAD)
        self.win.refresh()
        self.win.audit_caller_combo.set_active_id(LEAD)
        slot = next(r["label"] for r in self.win.project_rows if r.get("lead") == LEAD)
        self.assertEqual(self.runner.execute(gm.remove_lead(slot)).rc, 0)
        self.runner.fail.add(tuple(gm.audit_tail(None)))       # the fallback read fails once
        self.win.refresh()
        self.runner.fail.clear()
        self.assertIsNone(self.win.audit_caller)
        self.assertNotEqual(self.audit_callers(), {LEAD})
        buf = self.win.audit_detail.get_buffer()
        pane = buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False)
        self.assertFalse(pane.startswith("Nothing on"), pane)   # never an empty log
        self.assertIn("could not be read", pane)
        self.assertIn("no lines are on show", self.win.audit_note.get_text())
        n = len(self.runner.calls)
        self.win.refresh()
        self.assertFalse(any("--caller" in c for c in self.runner.calls[n:]))
        # A good read clears it: the pane no longer says the lines did not read.
        pane = buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False)
        self.assertNotIn("could not be read", pane)
        self.assertFalse(self.win.audit_unread)

    def test_a_refresh_read_for_another_caller_never_lands_under_the_chosen_one(self):
        self.runner.hold = True
        self.win.refresh()
        self.runner.release()                       # the gate; the other reads start, held
        self.win.audit_caller_combo.set_active_id("operator")
        chooser = self.runner.held.pop()            # the chooser's read answers first
        self.runner.held.insert(0, chooser)
        while self.runner.held:
            self.runner.release()
        self.runner.hold = False
        self.assertEqual(self.win.audit_caller_combo.get_active_id(), "operator")
        self.assertIn(self.audit_callers(), ({"operator"}, set()))

    def test_a_refresh_after_the_chooser_keeps_the_operators_lines(self):
        self.assertEqual(self.runner.execute(gm.role("manage", "ai-tpl-g")).rc, 0)
        for first in ("chooser", "refresh"):
            self.win.audit_caller_combo.set_active_id("")
            self.runner.hold = True
            self.win.refresh()
            self.runner.release()                   # the gate; the other reads start, held
            self.win.audit_caller_combo.set_active_id("operator")
            if first == "chooser":
                self.runner.held.insert(0, self.runner.held.pop())
            while self.runner.held:
                self.runner.release()
            self.runner.hold = False
            self.assertEqual(self.win.audit_rows_caller, "operator", first)
            self.assertEqual(self.audit_callers(), {"operator"}, first)

    def test_a_failed_chooser_read_keeps_the_rows_under_their_own_caller(self):
        before = self.audit_callers()
        self.runner.fail.add(tuple(gm.audit_tail("operator")))
        self.win.audit_caller_combo.set_active_id("operator")
        self.assertEqual(self.audit_callers(), before)
        self.assertEqual(self.win.audit_caller_combo.get_active_id(), "")   # back to theirs
        self.assertIn("could not be read", self.win.audit_note.get_text())
        self.runner.fail.clear()
        self.win.refresh()
        self.assertEqual(self.win.audit_note.get_text(), "")

    def test_an_empty_caller_view_names_the_caller_and_clears_the_pane(self):
        self.win.audit_view.get_selection().select_path(0)
        self.win.audit_caller_combo.set_active_id("rotate")     # never rotated here
        self.assertEqual(self.win.audit_rows, [])
        buf = self.win.audit_detail.get_buffer()
        hint = buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False)
        self.assertIn("No line of rotate", hint)
        self.assertNotIn("caller: mcp-control", hint)

    def test_every_field_of_the_status_read_is_named(self):
        doc = self.read_json("audit", "status", "--json")
        self.assertEqual(set(doc), {k for k, _ in gm.AUDIT_STATUS_FIELDS})

    def test_the_gauge_shows_the_log_and_each_budget(self):
        text = self.gauge()
        self.assertIn("Budget: mcp-control", text)
        self.assertIn("1 of 20000 lines this day", text)
        self.assertFalse(any("refuse changes below" in s for s in text), text)   # no floor
        bars = [c for c in self.win.audit_gauge.get_children()
                if isinstance(c, self.gui.Gtk.LevelBar)]
        self.assertEqual(len(bars), 1)                  # the hub's budget

    def test_a_status_read_that_fails_is_never_shown_as_state(self):
        before = self.gauge()
        self.runner.fail.add(tuple(gm.READS["audit_status"]))
        self.call("qmcp.SetPropertyAIManaged", {"name": "ai-work2", "property": "memory",
                                                "value": 901})
        self.win.refresh()
        self.assertFalse(self.win.complete)
        self.assertEqual(self.gauge(), before)          # the last complete view, whole
        fresh = self.gui.Window(runner=self.runner, show_forms=False, report=lambda *a: None)
        self.addCleanup(fresh.destroy)
        fresh.refresh()
        texts = [c.get_text() for c in fresh.audit_gauge.get_children()
                 if isinstance(c, self.gui.Gtk.Label)]
        self.assertIn("not read: Refresh", texts)
        self.assertNotIn("Budget: mcp-control", texts)

    def test_settings_show_both_and_the_form_sends_keep_days_only_when_changed(self):
        rows = dict(gm.settings_rows(self.win.settings))
        self.assertIn("disk: /var/log/qmcp/qmcp-audit.log", rows["Audit log (/etc/qmcp/audit-mode)"])
        self.assertIn("90 days", rows["Keep rotated audit logs"])
        form = self.gui.SettingsForm(self.win, self.win.settings, self.win.gateways)
        self.addCleanup(form.destroy)
        self.assertEqual(form.keep_days.get_text(), "90")
        with self.assertRaises(gm.FormError):
            form.argv()                                  # nothing changed
        form.keep_days.set_text("0")
        with self.assertRaises(gm.FormError):
            form.argv()                                  # the command's own reader refuses it
        form.keep_days.set_text("off")
        self.assertEqual(form.argv(), gm.write_cmd("settings", "set", "--audit-keep-days", "off"))
        # One that did not read starts empty, never a value the form guessed.
        self.assertEqual(gm.keep_days_field(None), "")
        self.assertIn("does not read", gm.keep_days_text(None))

    def test_a_level_is_a_number_never_text(self):
        for bad in ("0.5", None, True, 1.5, -0.1):
            with self.assertRaises(TypeError, msg=repr(bad)):
                self.gui._level(bad)
        self.assertEqual(self.gui._level(0.25).get_value(), 0.25)


if __name__ == "__main__":
    unittest.main()
