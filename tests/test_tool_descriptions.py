"""The hub's tool descriptions, annotations and initialize instructions.

What a tool's description promises is what the agent acts on; these pin
sentences that were once untrue to the code that decides them, and hold the
numbers and phrases the agent is told to the constants that produce them.
"""
from __future__ import annotations

import pathlib
import re
import sys
import unittest

PUBLIC_DIR = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PUBLIC_DIR))
sys.path.insert(0, str(PUBLIC_DIR / "dom0"))

from qubes_mcp import qrexec, tools  # noqa: E402
from qmcp import budget, core, proposals, services  # noqa: E402

HINTS = {"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"}
#: The tools that change nothing.
READ_ONLY = {"qubes_list", "qubes_props_get", "qubes_firewall_get", "qubes_overview",
             "qubes_proposals"}
#: The tools that may destroy something: overwrite, stop or remove it, or run
#: whatever the agent says.
DESTRUCTIVE = {"qubes_props_set", "qubes_shutdown", "qubes_remove", "qubes_run",
               "qubes_firewall_set", "qubes_feature_set",
               # Proposals that remove or kill something once accepted (project: a model qube is killed; lead firewall: likewise): a client
               # that auto-approves what is not destructive must not wave one through.
               "qubes_propose_project_delete", "qubes_propose_revoke", "qubes_propose_lead",
               "qubes_propose_project", "qubes_propose_lead_firewall"}
#: The tools whose repeat answers with an error: a stop of a halted qube is
#: "action failed", a removal of a removed one "not found".
NOT_REPEATABLE = {"qubes_shutdown", "qubes_remove"}


def flat(text: str) -> str:
    return " ".join(text.split())


def description(name: str) -> str:
    return flat(tools.TOOLS[name].description)


INSTRUCTIONS = flat(tools.INSTRUCTIONS)


class RemoveIsOperate(unittest.TestCase):
    def test_qubes_remove_states_the_rule_and_its_refusals(self):
        # services.svc_lifecycle: any qube the caller operates, but a lead and
        # a qube waiting for review.
        text = description("qubes_remove")
        self.assertIn("Any qube you may operate can be removed", text)
        self.assertIn("A lead,", text)
        self.assertIn("waits for the operator's review", text)
        self.assertIn("removing a lead takes the operator's approval", text)
        self.assertNotIn("qmcp-owner", text)
        self.assertNotIn("remove true", description("qubes_propose_revoke"))


class Annotations(unittest.TestCase):
    def test_every_tool_carries_all_four_hints(self):
        for tool in tools.TOOLS.values():
            with self.subTest(tool=tool.name):
                self.assertEqual(set(tool.annotations), HINTS)
                self.assertTrue(all(isinstance(v, bool) for v in tool.annotations.values()))

    def test_read_only_and_destructive_are_the_named_tools(self):
        read = {t.name for t in tools.TOOLS.values() if t.annotations["readOnlyHint"]}
        self.assertEqual(read, READ_ONLY)
        destructive = {t.name for t in tools.TOOLS.values()
                       if not t.annotations["readOnlyHint"] and t.annotations["destructiveHint"]}
        self.assertEqual(destructive, DESTRUCTIVE)

    def test_creates_proposals_and_ends_are_not_idempotent(self):
        # A second spawn makes a second qube, a second proposal a second
        # place in the queue, a second shutdown or removal an error: a client
        # must not repeat one on its own.
        for name in tools.TOOLS:
            if name.startswith("qubes_propose_") or name in NOT_REPEATABLE or name in (
                    "qubes_spawn", "qubes_clone", "qubes_spawn_disposable", "qubes_run"):
                with self.subTest(tool=name):
                    self.assertFalse(tools.TOOLS[name].annotations["idempotentHint"])

    def test_a_repeat_of_a_stop_or_removal_is_the_error_the_description_names(self):
        self.assertIn('"action failed"', description("qubes_shutdown"))
        self.assertIn("not running", description("qubes_shutdown"))
        self.assertIn('"' + core.NOT_FOUND["error"] + '"', description("qubes_remove"))

    def test_only_a_command_reaches_an_open_world(self):
        open_world = {t.name for t in tools.TOOLS.values() if t.annotations["openWorldHint"]}
        self.assertEqual(open_world, {"qubes_run"})


class Instructions(unittest.TestCase):
    def test_names_the_orientation_call_and_the_rules(self):
        for phrase in ("Start here: call qubes_overview", '"projects": the hub',
                       '"project": a lead', "do not guess or probe other names",
                       "Never retry a refused or unanswered dialog in a loop",
                       "Nothing ends what you start", "ask the operator in the chat"):
            self.assertIn(phrase, INSTRUCTIONS)

    def test_its_limits_are_the_code_s(self):
        self.assertIn(f"at most {core.MAX_CONCURRENT_CALLS} calls of the hub at once, and "
                      f"{core.LEAD_CALLS} of a lead", INSTRUCTIONS)
        self.assertIn('"too many concurrent calls"', INSTRUCTIONS)
        budget_head = services.NO_AUDIT_BUDGET.split(" (")[0]
        self.assertIn(budget_head, INSTRUCTIONS)
        self.assertTrue(core.BUSY_REFUSAL["error"].startswith("busy: "))
        self.assertTrue(budget.ERR_QUOTA_EXCEEDED in description("qubes_overview"))

    def test_the_overview_opens_with_call_this_first(self):
        self.assertTrue(tools.TOOLS["qubes_overview"].description.startswith("Call this first"))

    def test_every_tool_named_in_the_prose_exists(self):
        # A renamed tool must not live on in another tool's text.
        texts = [tools.INSTRUCTIONS] + [t.description for t in tools.TOOLS.values()]
        texts += [p.get("description", "") for t in tools.TOOLS.values()
                  for p in t.input_schema["properties"].values()]
        for text in texts:
            for name in re.findall(r"\bqubes_[a-z_]+", text):
                if name == "qubes_propose_":      # "the qubes_propose_* tools"
                    continue
                self.assertIn(name, tools.TOOLS, name)


class ProposalTypes(unittest.TestCase):
    def test_qubes_proposals_names_every_type(self):
        text = description("qubes_proposals")
        for kind in proposals.TYPES:
            self.assertIn(kind, text)


class Vocabulary(unittest.TestCase):
    def texts(self):
        out = [tools.INSTRUCTIONS] + [t.description for t in tools.TOOLS.values()]
        out += [p.get("description", "") for t in tools.TOOLS.values()
                for p in t.input_schema["properties"].values()]
        return [flat(t) for t in out]

    def test_a_dump_sink_has_one_name(self):
        # "drop box" was once used for it in one tool, and nowhere defined.
        for text in self.texts():
            self.assertNotIn("drop box", text.lower())

    def test_no_text_offers_a_proposal_for_a_sink_of_an_existing_project(self):
        # project-edit has no dump field, and no proposal type adds a sink.
        with self.assertRaises(proposals.Invalid):
            proposals.normalise({"type": "project-edit", "title": "t", "project": "osint",
                                 "dump": True})
        for text in self.texts():
            self.assertNotIn("propose the sink", text)
        self.assertIn("ask the operator for a sink once the project exists",
                      description("qubes_propose_project"))


class RunAndCopy(unittest.TestCase):
    def test_the_copy_recipe_runs_in_the_source_with_its_guard(self):
        # The "--" keeps an option-shaped target a name (measured on the box,
        # 2026-12-23): without it qvm-copy-to-vm prints its usage and exits 0.
        text = description("qubes_run")
        self.assertIn('["qvm-copy-to-vm", "--", DEST,', text)
        self.assertIn("in the SOURCE qube", text)
        self.assertIn('rc 126 and "Request refused"', text)

    def test_the_reply_texts_are_the_code_s(self):
        text = description("qubes_run")
        self.assertIn(tools._no_answer(0)["error"].split("0 s;")[1].strip(), text)
        self.assertIn("timeout + " + str(tools.EXEC_MARGIN) + " s", text)
        self.assertIn(qrexec.REFUSED, text)
        self.assertIn(qrexec.TOO_LARGE, text)
        self.assertEqual(qrexec.MAX_REPLY, 16 * 1024 * 1024)
        self.assertIn("16 MiB", text)
        self.assertIn("the command and its process group were killed", text)
        self.assertIn(qrexec.TOO_BIG.split(":")[0], text)
        self.assertEqual((qrexec.MAX_WORD + 1, qrexec.MAX_ARGV), (128 * 1024, 1024 * 1024))
        self.assertIn("128 KiB a word, 1 MiB in all", text)

    def test_the_dialogs_do_not_bind_what_the_agent_carries(self):
        # The hub operates all of AI space; what it reads in one qube it may
        # write into another, and the instructions say so rather than imply
        # the dialogs stop it.
        self.assertIn("The dialogs bind what qubes do to each other, not what you carry",
                      INSTRUCTIONS)

    def test_a_long_run_holds_no_qube_lock_and_one_long_worker(self):
        from qubes_mcp import server
        text = description("qubes_run")
        self.assertIn("holds no lock on the qube", text)
        self.assertIn(f"this server's {server.WORKERS} workers for long calls", text)
        self.assertIn("qubes_run", server.LONG_TOOLS)
        self.assertIn("setsid nohup", text)
        self.assertIn("/home, /usr/local and /rw", text)

    def test_a_disposable_is_shut_down_by_the_agent(self):
        for name in ("qubes_spawn_disposable", "qubes_run"):
            with self.subTest(tool=name):
                self.assertIn("qubes_shutdown with force true", description(name))
        self.assertIn("Nothing ends a disposable for you", description("qubes_spawn_disposable"))


class Refusals(unittest.TestCase):
    def test_each_operated_tool_names_the_state_refusals(self):
        for name in ("qubes_props_set", "qubes_start", "qubes_shutdown", "qubes_feature_set"):
            with self.subTest(tool=name):
                text = description(name)
                self.assertIn(core.GUARDED_REFUSAL["error"], text)
                self.assertIn(core.QUARANTINE_REFUSAL["error"], text)
                self.assertIn(core.BLOCKED_REFUSAL["error"].split(":")[0] + ":", text)
                self.assertIn('"' + core.NOT_FOUND["error"] + '"', text)

    def test_proposal_terms_are_said_once_and_name_the_queue_limit(self):
        self.assertIn(f"too many pending proposals (at most {proposals.MAX_PENDING})",
                      INSTRUCTIONS)
        for name in tools.TOOLS:
            if name.startswith("qubes_propose_"):
                with self.subTest(tool=name):
                    text = description(name)
                    self.assertIn("Proposals paragraph", text)
                    self.assertNotIn("too many pending proposals", text)

    def test_the_spawn_names_its_wait(self):
        self.assertIn(f"up to {int(budget.LOCK_TIMEOUT_S)} s", description("qubes_spawn"))


if __name__ == "__main__":
    unittest.main()
