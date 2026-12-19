"""Tests for the standard-library MCP server, the tool registry and the CLI.

Standard library only: no network, no Qubes. The server and the CLI run as
subprocesses with QUBES_MCP_QREXEC_CLIENT pointing at a launcher for
tests/fake_qrexec_client.py, which logs every qrexec call it receives and
answers from a per-test JSON file.

Run from the public/ directory:

    python3 -W error::DeprecationWarning -m unittest discover -s tests -p 'test_server.py' -v
"""
from __future__ import annotations

import contextlib
import io
import json
import logging
import os
import queue
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
PUBLIC_DIR = TESTS_DIR.parent
FAKE_CLIENT = TESTS_DIR / "fake_qrexec_client.py"
if str(PUBLIC_DIR) not in sys.path:
    sys.path.insert(0, str(PUBLIC_DIR))

import qubes_mcp  # noqa: E402
from qubes_mcp import qrexec, server, tools  # noqa: E402

REFUSED = {"ok": False, "error": "not found or refused"}
A = "@adminvm"
LIFE = "qmcp.LifecycleAIManaged"
PROP = "qmcp.GetPropertyAIManaged"
RECV_TIMEOUT = 20.0

EXPECTED_TOOLS = [
    "qubes_list", "qubes_spawn", "qubes_state", "qubes_props_get", "qubes_props_set",
    "qubes_start", "qubes_shutdown", "qubes_remove", "qubes_run", "qubes_copy",
    "qubes_firewall_get", "qubes_firewall_set", "qubes_clone", "qubes_spawn_disposable",
    "qubes_run_disposable", "qubes_feature_set", "qubes_events", "qubes_get_pool_stats",
    "qubes_propose_project", "qubes_propose_project_edit", "qubes_propose_dump",
    "qubes_propose_lead", "qubes_propose_lead_firewall", "qubes_propose_project_delete",
    "qubes_propose_open", "qubes_propose_manage", "qubes_propose_revoke",
    "qubes_propose_packages", "qubes_proposals",
]
# Each proposal tool and the dom0 proposal type it submits.
PROPOSAL_TYPES = {
    "qubes_propose_project": "project-create",
    "qubes_propose_project_edit": "project-edit",
    "qubes_propose_dump": "project-dump",
    "qubes_propose_lead": "project-lead",
    "qubes_propose_lead_firewall": "project-firewall",
    "qubes_propose_project_delete": "project-delete",
    "qubes_propose_open": "qube-open",
    "qubes_propose_manage": "qube-manage",
    "qubes_propose_revoke": "qube-revoke",
    "qubes_propose_packages": "template-install",
}
SUBMIT = "qmcp.SubmitProposal"
STATUS = "qmcp.ProposalStatus"
GiB = 1024 ** 3
# The smallest arguments each proposal tool accepts.
MINIMAL_PROPOSALS = {
    "qubes_propose_project": {"title": "OSINT", "label": "osint", "networks": ["ai-gw"],
                              "quota": 1, "lead": {"from": "template", "qube": "debian-12-xfce"}},
    "qubes_propose_project_edit": {"title": "More disk", "project": "osint", "quota": 1},
    "qubes_propose_dump": {"title": "A sink", "project": "osint"},
    "qubes_propose_lead": {"title": "No lead", "project": "osint", "remove": True},
    "qubes_propose_lead_firewall": {"title": "New model", "project": "osint",
                                    "model": "api.anthropic.com:443"},
    "qubes_propose_project_delete": {"title": "Done", "project": "osint"},
    "qubes_propose_open": {"title": "Install curl in the reference template",
                           "qube": "ai-tpl-g", "for": "2h"},
    "qubes_propose_manage": {"title": "Adopt the scratch qube", "qube": "scratch"},
    "qubes_propose_revoke": {"title": "Hand the report qube back", "qube": "ai-hub-report"},
    "qubes_propose_packages": {"title": "curl for the scrapers", "template": "ai-tpl-g",
                               "packages": ["curl"]},
}
REMOVED_TOOLS = ["qubes_device_list", "qubes_device_attach", "qubes_device_detach",
                 "qubes_install_pkg"]
VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"]


# --------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------

class FakeQrexec:
    """A temp dir holding the fake client's launcher, call log and answer file."""

    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="qmcp-test-")
        self.root = Path(self._tmp.name)
        self.log_path = self.root / "calls.jsonl"
        self.config_path = self.root / "answers.json"
        self.client = self.root / "qrexec-client-vm"
        # A launcher, so the suite does not depend on the fake's exec bit and
        # the fake runs on this interpreter. `exec` matters: a client-side
        # timeout kills the launcher's pid, which must be the fake itself.
        self.client.write_text("#!/bin/sh\nexec {} {} \"$@\"\n".format(
            shlex.quote(sys.executable), shlex.quote(str(FAKE_CLIENT))))
        self.client.chmod(0o755)
        self.log_path.touch()

    def overrides(self) -> dict:
        return {
            "QUBES_MCP_QREXEC_CLIENT": str(self.client),
            "QMCP_FAKE_LOG": str(self.log_path),
            "QMCP_FAKE_CONFIG": str(self.config_path),
        }

    def env(self) -> dict:
        env = dict(os.environ)
        env.update(self.overrides())
        env["PYTHONPATH"] = str(PUBLIC_DIR)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return env

    def answer(self, config: dict) -> None:
        self.config_path.write_text(json.dumps(config))

    def reset(self) -> None:
        self.log_path.write_text("")
        if self.config_path.exists():
            self.config_path.unlink()

    def calls(self) -> list:
        """(target, service, payload) per call: payload is the parsed JSON
        request (None when empty), or the raw text for admin.* methods."""
        out = []
        for line in self.log_path.read_text(encoding="utf-8").splitlines():
            entry = json.loads(line)
            target, service = entry["argv"]
            text = entry["stdin"]
            if service.startswith("admin."):
                out.append((target, service, text))
            else:
                out.append((target, service, json.loads(text) if text else None))
        return out

    def cleanup(self) -> None:
        self._tmp.cleanup()


_EOF = object()


def _is_reply(message) -> bool:
    if isinstance(message, list):        # a batch reply: a non-empty array of replies
        return bool(message) and all(isinstance(m, dict) and _is_reply(m) for m in message)
    return (isinstance(message, dict) and message.get("jsonrpc") == "2.0"
            and "id" in message and (("result" in message) != ("error" in message)))


class ServerProcess:
    """`python3 -m qubes_mcp` with pipes; every stdout line is checked."""

    def __init__(self, env: dict) -> None:
        self.proc = subprocess.Popen(
            [sys.executable, "-W", "error::DeprecationWarning", "-m", "qubes_mcp"],
            cwd=str(PUBLIC_DIR), env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.replies: queue.Queue = queue.Queue()
        self.stdout_lines: list[bytes] = []
        self.foreign_lines: list[bytes] = []    # anything on stdout but a JSON-RPC reply line
        self._stderr: list[bytes] = []
        self._next_id = 0
        self._threads = [threading.Thread(target=self._read_stdout, daemon=True),
                         threading.Thread(target=self._read_stderr, daemon=True)]
        for thread in self._threads:
            thread.start()

    def _read_stdout(self) -> None:
        for line in self.proc.stdout:
            self.stdout_lines.append(line)
            try:
                message = json.loads(line)
            except ValueError:
                self.foreign_lines.append(line)
                continue
            # One reply per line, newline-terminated, pure ASCII.
            if not (line.endswith(b"\n") and line.count(b"\n") == 1 and line.isascii()
                    and _is_reply(message)):
                self.foreign_lines.append(line)
                continue
            self.replies.put(message)
        self.replies.put(_EOF)

    def _read_stderr(self) -> None:
        for chunk in self.proc.stderr:
            self._stderr.append(chunk)

    def stderr_text(self) -> str:
        return b"".join(self._stderr).decode("utf-8", "replace")

    def send(self, message) -> None:
        self.send_raw(json.dumps(message).encode("utf-8") + b"\n")

    def send_raw(self, data: bytes) -> None:
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def recv(self, timeout: float = RECV_TIMEOUT):
        try:
            message = self.replies.get(timeout=timeout)
        except queue.Empty:
            raise AssertionError(f"no reply within {timeout}s; stderr:\n{self.stderr_text()}")
        if message is _EOF:
            raise AssertionError(f"server closed stdout; stderr:\n{self.stderr_text()}")
        return message

    def new_id(self) -> int:
        self._next_id += 1
        return self._next_id

    def request(self, method: str, params=None):
        msg_id = self.new_id()
        message = {"jsonrpc": "2.0", "id": msg_id, "method": method}
        if params is not None:
            message["params"] = params
        self.send(message)
        reply = self.recv()
        assert reply.get("id") == msg_id, f"expected a reply to {msg_id}, got {reply}"
        return reply

    def notify(self, method: str, params=None) -> None:
        message = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        self.send(message)

    def call(self, tool: str, arguments=None):
        params = {"name": tool}
        if arguments is not None:
            params["arguments"] = arguments
        return self.request("tools/call", params)

    def close(self, timeout: float = 30.0) -> int:
        if not self.proc.stdin.closed:
            self.proc.stdin.close()
        rc = self.proc.wait(timeout=timeout)
        for thread in self._threads:
            thread.join(timeout=5)
        return rc

    def stop(self) -> None:
        try:
            self.close(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        for stream in (self.proc.stdout, self.proc.stderr):
            stream.close()


class FakeCase(unittest.TestCase):
    def setUp(self) -> None:
        self.fake = FakeQrexec()
        self.addCleanup(self.fake.cleanup)


class InProcessFakeCase(FakeCase):
    """Runs qubes_mcp code in this process, against the fake client."""

    def setUp(self) -> None:
        super().setUp()
        patcher = mock.patch.dict(os.environ, self.fake.overrides())
        patcher.start()
        self.addCleanup(patcher.stop)


class ServerCase(FakeCase):
    def setUp(self) -> None:
        super().setUp()
        self._servers: list[ServerProcess] = []

    def tearDown(self) -> None:
        for proc in self._servers:
            proc.stop()
            self.assertEqual(proc.foreign_lines, [], "stdout carried something other than "
                             "JSON-RPC reply lines")

    def start_server(self, version: str | None = "2025-06-18") -> ServerProcess:
        proc = ServerProcess(self.fake.env())
        self._servers.append(proc)
        if version is not None:
            reply = proc.request("initialize", {"protocolVersion": version, "capabilities": {},
                                                "clientInfo": {"name": "test", "version": "0"}})
            self.assertEqual(reply["result"]["protocolVersion"], version)
            proc.notify("notifications/initialized")
        return proc

    def result_of(self, reply) -> dict:
        """The tool result of a tools/call reply, checked for shape."""
        self.assertIn("result", reply, reply)
        result = reply["result"]
        self.assertIs(result["isError"], False, result)
        [content] = result["content"]
        self.assertEqual(content["type"], "text")
        parsed = json.loads(content["text"])
        # Compact JSON of the result dict.
        self.assertEqual(content["text"],
                         json.dumps(parsed, separators=(",", ":"), ensure_ascii=False))
        if "structuredContent" in result:
            self.assertEqual(result["structuredContent"], parsed)
        return parsed

    def assert_error(self, reply, code: int, msg_id, fragment: str = "") -> None:
        self.assertEqual(reply.get("id"), msg_id, reply)
        self.assertIn("error", reply, reply)
        self.assertEqual(reply["error"]["code"], code, reply)
        self.assertIn(fragment, reply["error"]["message"])


# --------------------------------------------------------------------------
# Registry and validator (in process)
# --------------------------------------------------------------------------

_FORBIDDEN = re.compile(
    r"\btiers?\b|\bai-exec\b|\bai-net\b|\bai-full\b|compat|\bflip|consent|\brings?\b"
    r"|spend_gate|GATED_TIMEOUT|ai-net-router", re.IGNORECASE)


class VersionTests(unittest.TestCase):
    """Every documented install runs the server from a checkout or the release
    tarball and installs no package, so the metadata read always failed and the
    server told the client 0.0.0+unknown. It falls back to the pyproject.toml
    of the tree it was imported from."""

    def pyproject_version(self) -> str:
        import pathlib, re
        text = (pathlib.Path(qubes_mcp.__file__).resolve().parent.parent
                / "pyproject.toml").read_text(encoding="utf-8")
        return re.search(r'(?m)^version\s*=\s*"([^"]+)"', text).group(1)

    def test_the_version_is_the_trees_own_and_never_unknown(self):
        want = self.pyproject_version()
        self.assertRegex(want, r"^\d+\.\d+\.\d+$")
        self.assertEqual(qubes_mcp.__version__, want)
        self.assertNotEqual(qubes_mcp.__version__, "0.0.0+unknown")

    def test_the_trees_version_wins_over_an_installed_one(self):
        # A checkout run beside an older install reports the code it runs.
        import importlib, sys
        from importlib import metadata
        want = self.pyproject_version()
        saved = {k: v for k, v in sys.modules.items() if k.startswith("qubes_mcp")}
        try:
            for k in list(saved):
                del sys.modules[k]
            with mock.patch.object(metadata, "version", lambda name: "0.0.1"):
                mod = importlib.import_module("qubes_mcp")
            self.assertEqual(mod.__version__, want)
        finally:
            for k in list(sys.modules):
                if k.startswith("qubes_mcp"):
                    del sys.modules[k]
            sys.modules.update(saved)

    def test_a_tree_without_a_pyproject_still_imports(self):
        # The fallback reads a file, so it must answer when the file is gone
        # rather than raising inside an import.
        import importlib, pathlib, shutil, sys, tempfile
        src = pathlib.Path(qubes_mcp.__file__).resolve().parent
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copytree(src, pathlib.Path(tmp) / "qubes_mcp")
            sys.path.insert(0, tmp)
            saved = {k: v for k, v in sys.modules.items() if k.startswith("qubes_mcp")}
            try:
                for k in list(saved):
                    del sys.modules[k]
                mod = importlib.import_module("qubes_mcp")
                self.assertEqual(mod.__version__, "0.0.0+unknown")
            finally:
                for k in list(sys.modules):
                    if k.startswith("qubes_mcp"):
                        del sys.modules[k]
                sys.modules.update(saved)
                sys.path.remove(tmp)


class RegistryTests(unittest.TestCase):
    def test_exactly_the_29_tools(self):
        self.assertEqual(list(tools.TOOLS), EXPECTED_TOOLS)
        for name in REMOVED_TOOLS:
            self.assertNotIn(name, tools.TOOLS)

    def test_schemas_are_well_formed(self):
        for tool in tools.TOOLS.values():
            with self.subTest(tool=tool.name):
                schema = tool.input_schema
                self.assertEqual(schema["type"], "object")
                self.assertIs(schema["additionalProperties"], False)
                self.assertIsInstance(schema["properties"], dict)
                required = schema.get("required", [])
                self.assertLessEqual(set(required), set(schema["properties"]))
                self.assertEqual(len(required), len(set(required)))
                self.assertLessEqual(set(schema), tools.SCHEMA_KEYWORDS)
                for key, prop in schema["properties"].items():
                    self._check_property(f"{tool.name}.{key}", prop, key in required)

    def _check_property(self, where: str, prop: dict, required: bool) -> None:
        # Only keywords the validator implements, so it cannot silently ignore one.
        self.assertLessEqual(set(prop), tools.SCHEMA_KEYWORDS, where)
        types = prop["type"] if isinstance(prop["type"], list) else [prop["type"]]
        for json_type in types:
            self.assertIn(json_type, ("string", "integer", "boolean", "array", "object", "null"),
                          where)
        self.assertTrue(prop["description"].strip(), where)
        if "items" in prop:
            self.assertIn("array", types, where)
            self.assertLessEqual(set(prop["items"]), tools.SCHEMA_KEYWORDS, where)
        if required:
            self.assertNotIn("default", prop, f"{where}: a required argument has a default")
        if "default" in prop:
            self.assertIsNone(tools._problem(prop, prop["default"], where), where)
        if "object" in types:
            # An object argument (a lead's source) is held to the same rules one
            # level down: named properties only, each described and checked.
            self.assertIsInstance(prop.get("properties"), dict, where)
            self.assertIs(prop.get("additionalProperties"), False, where)
            inner = prop.get("required", [])
            self.assertLessEqual(set(inner), set(prop["properties"]), where)
            for key, sub in prop["properties"].items():
                self._check_property(f"{where}.{key}", sub, key in inner)
        else:
            self.assertFalse({"properties", "required", "additionalProperties"} & set(prop),
                             where)

    def test_proposal_descriptions_say_how_proposals_work(self):
        # What the operator asked every proposal tool to tell the model,
        # checked on the text with its line breaks folded.
        def flat(name: str) -> str:
            tool = tools.TOOLS[name]
            return " ".join((tool.description + json.dumps(tool.input_schema)).split())

        for name in PROPOSAL_TYPES:
            with self.subTest(tool=name):
                text = flat(name)
                for phrase in ("Nothing changes until the operator accepts the proposal in dom0",
                               "Only the hub can propose; a project's lead is refused.",
                               'closes as "failed"', "submit it again", "qubes_proposals",
                               "written by AI"):
                    self.assertIn(phrase, text)
                # A dump sink removes nothing and adds no network: no second tick.
                self.assertEqual("second tick" in text, name != "qubes_propose_dump")
        for phrase in ("keep_old, which has no default", "true keeps the old lead as a worker",
                       "false removes it with everything in it"):
            self.assertIn(phrase, flat("qubes_propose_lead"))
        self.assertIn("as it is when the operator accepts it", flat("qubes_propose_project_edit"))
        for phrase in ("pending", "accepted", "rejected", "expired", "failed",
                       "a project's lead is refused", "never a reason"):
            self.assertIn(phrase, flat("qubes_proposals"))
        for phrase in ('"projects"', "has_dump", '"projects" is null when'):
            self.assertIn(phrase, flat("qubes_get_pool_stats"))
        # A lead read "pool cap exceeded" beside its own quota's headroom and
        # asked for more quota three times: the refusal it gets is dom0's own.
        for phrase in ('"project quota exceeded" is the quota',
                       '"pool cap exceeded" is the pool cap', "more quota does not help"):
            self.assertIn(phrase, flat("qubes_get_pool_stats"))

    def test_descriptions_speak_the_two_state_model(self):
        for tool in tools.TOOLS.values():
            with self.subTest(tool=tool.name):
                text = tool.description + json.dumps(tool.input_schema)
                found = _FORBIDDEN.search(text)
                self.assertIsNone(found, found and found.group(0))
                first = tool.description.splitlines()[0]
                self.assertTrue(first.strip())
                self.assertLessEqual(len(first), 80)
        listing = tools.TOOLS["qubes_list"].description
        for word in ("managed", "guarded", "not found"):
            self.assertIn(word, listing)


class ValidatorTests(unittest.TestCase):
    def validate(self, name: str, arguments):
        return tools.validate_arguments(tools.TOOLS[name], arguments)

    def assert_rejected(self, name: str, arguments, fragment: str) -> None:
        with self.assertRaises(tools.ArgumentError) as caught:
            self.validate(name, arguments)
        self.assertIn(fragment, str(caught.exception))

    def test_a_boolean_is_not_an_integer(self):
        self.assert_rejected("qubes_run", {"name": "ai-a", "cmd": ["id"], "timeout": True},
                             "argument 'timeout': expected integer, got boolean")
        self.assert_rejected("qubes_spawn", {"name": "ai-a", "template": "t", "private_size": False},
                             "expected integer or null, got boolean")
        self.assert_rejected("qubes_events", {"duration": True}, "got boolean")

    def test_a_float_is_not_an_integer(self):
        for value in (1.5, 5.0):
            self.assert_rejected("qubes_events", {"duration": value}, "got number")

    def test_unknown_argument(self):
        self.assert_rejected("qubes_list", {"verbose": True}, "unknown argument 'verbose'")
        self.assert_rejected("qubes_start", {"name": "ai-a", "nmae": "x"}, "unknown argument 'nmae'")

    def test_missing_required_argument(self):
        self.assert_rejected("qubes_start", {}, "missing required argument 'name'")
        self.assert_rejected("qubes_props_set", {"name": "ai-a", "property": "label"},
                             "missing required argument 'value'")

    def test_array_items_are_checked(self):
        self.assert_rejected("qubes_run", {"name": "ai-a", "cmd": ["id", 1]},
                             "argument 'cmd'[1]: expected string, got integer")
        self.assert_rejected("qubes_events", {"duration": 1, "events": "domain-start"},
                             "expected array or null, got string")

    def test_enum(self):
        self.assert_rejected("qubes_spawn", {"name": "ai-a", "template": "t",
                                             "klass": "TemplateVM"}, "must be one of")

    def test_value_types(self):
        self.assert_rejected("qubes_feature_set", {"name": "ai-a", "feature": "service.x",
                                                   "value": None}, "got null")
        self.assert_rejected("qubes_props_set", {"name": "ai-a", "property": "memory",
                                                 "value": [1]}, "got array")
        self.validate("qubes_props_set", {"name": "ai-a", "property": "netvm", "value": None})

    def test_arguments_must_be_an_object(self):
        with self.assertRaises(tools.ArgumentError):
            self.validate("qubes_list", [])
        self.assertEqual(self.validate("qubes_list", None), {})

    def test_defaults_are_applied(self):
        self.assertEqual(self.validate("qubes_run", {"name": "ai-a", "cmd": "ls"}),
                         {"name": "ai-a", "cmd": "ls", "shell": False, "timeout": 60, "stdin": ""})
        self.assertEqual(self.validate("qubes_events", {"duration": 3}),
                         {"duration": 3, "qube": None, "events": None})
        self.assertEqual(self.validate("qubes_copy", {"source": "a", "target": "b", "path": "p"})
                         ["timeout"], 300)

    def test_omitted_netvm_and_explicit_null_stay_different(self):
        omitted = self.validate("qubes_spawn", {"name": "ai-a", "template": "t"})
        self.assertNotIn("netvm", omitted)
        self.assertEqual((omitted["klass"], omitted["label"], omitted["private_size"]),
                         ("AppVM", "gray", None))
        explicit = self.validate("qubes_spawn", {"name": "ai-a", "template": "t", "netvm": None})
        self.assertIn("netvm", explicit)
        self.assertIsNone(explicit["netvm"])

    def test_provides_network_is_a_boolean_sent_only_when_true(self):
        self.assertIs(self.validate("qubes_spawn", {"name": "ai-a", "template": "t"})
                      ["provides_network"], False)
        self.assert_rejected("qubes_spawn", {"name": "ai-a", "template": "t",
                                             "provides_network": "yes"}, "provides_network")
        sent = []
        with mock.patch.object(tools.qrexec, "call_qmcp",
                               lambda svc, payload, **kw: sent.append(payload) or {"ok": True}):
            tools.TOOLS["qubes_spawn"].handler({"name": "ai-a", "template": "t", "klass": "AppVM",
                                                "label": "gray", "private_size": None,
                                                "provides_network": False})
            tools.TOOLS["qubes_spawn"].handler({"name": "ai-a", "template": "t", "klass": "AppVM",
                                                "label": "gray", "private_size": None,
                                                "provides_network": True})
        self.assertNotIn("provides_network", sent[0])
        self.assertIs(sent[1]["provides_network"], True)

    def test_input_is_not_modified(self):
        arguments = {"name": "ai-a", "cmd": ["id"]}
        self.validate("qubes_run", arguments)
        self.assertEqual(arguments, {"name": "ai-a", "cmd": ["id"]})

    def test_strict_json(self):
        for text in ("NaN", "Infinity", "-Infinity", '{"a": NaN}'):
            with self.assertRaises(ValueError):
                tools.parse_json(text)
        self.assertEqual(tools.parse_json('{"a": 1}'), {"a": 1})

    def test_unknown_tool(self):
        with self.assertRaises(tools.UnknownTool):
            tools.call_tool("qubes_device_list", {})

    def test_proposal_arguments_are_checked_at_every_depth(self):
        lead = {"from": "template", "qube": "debian-12-xfce"}
        base = {"title": "OSINT", "label": "osint", "lead": lead, "networks": ["ai-gw"],
                "quota": 1}
        self.validate("qubes_propose_project", base)
        for arguments, fragment in [
                ({**base, "lead": {"from": "template"}}, "missing required argument 'lead'.qube"),
                ({**base, "lead": {**lead, "name": "x"}}, "unknown argument 'lead'.name"),
                ({**base, "lead": {"from": "copy", "qube": "t"}},
                 "argument 'lead'.from: must be one of \"template\", \"clone\", \"promote\""),
                ({**base, "lead": {"from": "clone", "qube": 7}},
                 "argument 'lead'.qube: expected string, got integer"),
                ({**base, "lead": "debian-12-xfce"}, "argument 'lead': expected object, got string"),
                ({**base, "lead": None}, "argument 'lead': expected object, got null"),
                ({**base, "networks": "ai-gw"}, "argument 'networks': expected array, got string"),
                ({**base, "networks": [7]},
                 "argument 'networks'[0]: expected string or null, got integer"),
                ({**base, "templates": ["t", 1]},
                 "argument 'templates'[1]: expected string, got integer"),
                ({**base, "dump": "yes"}, "argument 'dump': expected boolean, got string"),
                ({**base, "dump": None}, "argument 'dump': expected boolean, got null"),
                ({**base, "title": 5}, "argument 'title': expected string, got integer"),
                # The tool names the type itself; an agent cannot pick another.
                ({**base, "type": "project-delete"}, "unknown argument 'type'"),
                ({k: v for k, v in base.items() if k != "title"}, "missing required argument 'title'"),
                ({k: v for k, v in base.items() if k != "quota"}, "missing required argument 'quota'")]:
            with self.subTest(arguments=arguments):
                self.assert_rejected("qubes_propose_project", arguments, fragment)
        for name, minimal in MINIMAL_PROPOSALS.items():
            with self.subTest(tool=name):
                self.assertEqual(self.validate(name, minimal), minimal)
                self.assert_rejected(name, {k: v for k, v in minimal.items() if k != "title"},
                                     "missing required argument 'title'")
                self.assert_rejected(name, {**minimal, "yes": True}, "unknown argument 'yes'")
        self.assert_rejected("qubes_propose_project_edit",
                             {"title": "t", "project": "osint", "add_networks": [True]},
                             "argument 'add_networks'[0]: expected string or null, got boolean")
        self.assert_rejected("qubes_propose_dump", {"title": "t", "project": 3},
                             "argument 'project': expected string, got integer")
        self.assert_rejected("qubes_proposals", {"id": "3"},
                             "argument 'id': expected integer or null, got string")

    def test_a_boolean_is_not_an_integer_in_proposals(self):
        base = {"title": "t", "project": "osint"}
        self.assert_rejected("qubes_propose_project",
                             {**MINIMAL_PROPOSALS["qubes_propose_project"], "quota": True},
                             "argument 'quota': expected integer or string, got boolean")
        self.assert_rejected("qubes_propose_project_edit", {**base, "quota": False},
                             "argument 'quota': expected integer, string or null, got boolean")
        self.assert_rejected("qubes_proposals", {"id": True},
                             "argument 'id': expected integer or null, got boolean")
        self.assert_rejected("qubes_proposals", {"id": 3.0}, "got number")
        # ...and an integer is not a boolean either: keep_old must be said as one.
        self.assert_rejected("qubes_propose_lead", {**base, "remove": 1},
                             "argument 'remove': expected boolean or null, got integer")
        self.assert_rejected("qubes_propose_lead",
                             {**base, "lead": {"from": "clone", "qube": "ai-a"}, "keep_old": 0},
                             "argument 'keep_old': expected boolean or null, got integer")

    def test_proposal_arguments_pass_as_given_with_no_defaults(self):
        # dom0 fills in what an omitted field means; the tool adds nothing.
        removal = {"title": "t", "project": "osint", "remove": True, "lead": None, "keep_old": None}
        self.assertEqual(self.validate("qubes_propose_lead", removal), removal)
        delete = {"title": "t", "project": "osint"}
        self.assertEqual(self.validate("qubes_propose_project_delete", delete), delete)
        self.assertEqual(self.validate("qubes_proposals", {}), {"id": None})

    def test_a_long_key_inside_an_object_is_capped(self):
        with self.assertRaises(tools.ArgumentError) as caught:
            self.validate("qubes_propose_lead", {"title": "t", "project": "osint",
                                                 "lead": {"from": "clone", "qube": "ai-a",
                                                          "k" * 500: 1}})
        message = str(caught.exception)
        self.assertTrue(message.startswith("unknown argument 'lead'.kkk"), message)
        self.assertTrue(message.endswith("..."), message)
        self.assertLess(len(message), 100)


class QuotaTests(unittest.TestCase):
    """A quota reaches dom0 in bytes: a size string is converted on the way,
    and one that cannot be is an argument error, never a dom0 call."""

    CREATE = {"title": "OSINT", "label": "osint", "networks": ["ai-gw"],
              "lead": {"from": "template", "qube": "debian-12-xfce"}}
    EDIT = {"title": "More disk", "project": "osint"}

    def edit(self, quota) -> dict:
        return tools.validate_arguments(tools.TOOLS["qubes_propose_project_edit"],
                                        {**self.EDIT, "quota": quota})

    def assert_refused(self, quota, fragment: str) -> None:
        for name, base in (("qubes_propose_project", self.CREATE),
                           ("qubes_propose_project_edit", self.EDIT)):
            with self.subTest(tool=name, quota=quota), \
                    self.assertRaises(tools.ArgumentError) as caught:
                tools.validate_arguments(tools.TOOLS[name], {**base, "quota": quota})
            self.assertIn(fragment, str(caught.exception))

    def test_sizes_become_bytes(self):
        for text, expected in [("40G", 40 * GiB), ("512M", 512 * 1024 ** 2), ("1T", 1024 ** 4),
                               ("8K", 8192), ("100B", 100), ("4096", 4096), ("40GiB", 40 * GiB),
                               ("40gb", 40 * GiB), ("2t", 2 * 1024 ** 4), (" 40 G ", 40 * GiB),
                               ("1048576T", 2 ** 60)]:
            with self.subTest(text=text):
                self.assertEqual(self.edit(text)["quota"], expected)
        for number in (1, 40 * GiB, 2 ** 60):
            self.assertEqual(self.edit(number)["quota"], number)
        for past in ("9" * 20, 10 ** 30, 2 ** 60 + 1, "1048577T"):
            with self.subTest(past=past), self.assertRaises(tools.ArgumentError) as caught:
                self.edit(past)
            self.assertIn("at most 1 EiB", str(caught.exception))
        created = tools.validate_arguments(tools.TOOLS["qubes_propose_project"],
                                           {**self.CREATE, "quota": "40G"})
        self.assertEqual(created, {**self.CREATE, "quota": 40 * GiB})

    def test_junk_is_not_a_size(self):
        for text in ("", " ", "G", "40X", "forty", "1.5G", "-1G", "+1G", "1e9", "0x10", "40 G B",
                     "4O96", "40GG", "1" + "0" * 20, "40G\n\n1"):
            self.assert_refused(text, "is not a size: give bytes, or a whole number")

    def test_zero_and_negative_are_refused(self):
        for value in (0, -1, -(2 ** 40), "0", "0G", "000T"):
            self.assert_refused(value, "argument 'quota': must be more than zero bytes")

    def test_a_boolean_or_a_float_is_refused_by_type(self):
        self.assert_refused(True, "got boolean")
        self.assert_refused(False, "got boolean")
        self.assert_refused(4.5, "got number")
        self.assert_refused(4096.0, "got number")
        # The converter refuses a boolean by itself too, should a schema ever allow one.
        with self.assertRaises(tools.ArgumentError):
            tools._size_bytes(True, "argument 'quota'")

    def test_null_and_omitted_leave_an_edit_quota_unchanged(self):
        self.assertIsNone(self.edit(None)["quota"])
        omitted = tools.validate_arguments(tools.TOOLS["qubes_propose_project_edit"],
                                           {**self.EDIT, "add_templates": ["t"]})
        self.assertNotIn("quota", omitted)

    def test_a_new_project_needs_a_quota(self):
        with self.assertRaises(tools.ArgumentError) as caught:
            tools.validate_arguments(tools.TOOLS["qubes_propose_project"],
                                     {**self.CREATE, "quota": None})
        self.assertIn("argument 'quota': expected integer or string, got null",
                      str(caught.exception))

    def test_the_caller_s_arguments_are_not_modified(self):
        arguments = {**self.EDIT, "quota": "40G"}
        converted = tools.validate_arguments(tools.TOOLS["qubes_propose_project_edit"], arguments)
        self.assertEqual(converted["quota"], 40 * GiB)
        self.assertEqual(arguments["quota"], "40G")

    def test_only_the_tools_with_a_quota_convert(self):
        converting = {name for name, tool in tools.TOOLS.items() if tool.prepare is not None}
        self.assertEqual(converting, {"qubes_propose_project", "qubes_propose_project_edit"})


# --------------------------------------------------------------------------
# qrexec transport (in process, against the fake client)
# --------------------------------------------------------------------------

class QrexecTests(InProcessFakeCase):
    def test_target_shape(self):
        for name in ("ai-work", "a", "a" * 31, "Work_1.x-y"):
            self.assertTrue(qrexec._valid_target(name), name)
        for name in ("dom0", "DOM0", "Dom0", "@adminvm", "@dispvm", "@dispvm:ai-dvm",
                     "@tag:ai-managed", "@default", "a\n", "ai-x\n", "a\r", "a b", "", "-x",
                     "1abc", "a" * 32, "a\x00", "a/b", None, 5, ["a"]):
            self.assertFalse(qrexec._valid_target(name), repr(name))

    def test_default_client_path(self):
        self.assertEqual(qrexec.client_path(), str(self.fake.client))
        with mock.patch.dict(os.environ, {qrexec.CLIENT_ENV: ""}):
            self.assertEqual(qrexec.client_path(), "/usr/lib/qubes/qrexec-client-vm")
        with mock.patch.dict(os.environ):
            del os.environ[qrexec.CLIENT_ENV]
            self.assertEqual(qrexec.client_path(), "/usr/lib/qubes/qrexec-client-vm")

    def test_dom0_replies_pass_through(self):
        self.fake.answer({"qmcp.GetPoolStats": {"json": {"ok": True, "n": 1}}})
        self.assertEqual(qrexec.call_qmcp("qmcp.GetPoolStats"), {"ok": True, "n": 1})

    def test_a_dom0_refusal_passes_through_unchanged(self):
        # The dom0 services exit 1 after printing a refusal; it must still arrive.
        refusal = {"ok": False, "error": "pool cap exceeded", "detail": [1, 2]}
        self.fake.answer({"qmcp.GetPoolStats": {"json": refusal}})
        self.assertEqual(qrexec.call_qmcp("qmcp.GetPoolStats"), refusal)
        self.fake.answer({"ai-a qmcp.RunInAIManaged": {"json": refusal}})
        self.assertEqual(qrexec.call_service("ai-a", "qmcp.RunInAIManaged", {}), refusal)

    def test_every_transport_failure_is_the_same_refusal(self):
        cases = {
            "empty": {"raw": ""},
            "whitespace": {"raw": "  \n"},
            "garbage": {"raw": "Traceback (most recent call last):\n  oops"},
            "truncated": {"raw": '{"ok": tr'},
            "array": {"raw": "[1, 2]"},
            "string": {"raw": '"ok"'},
            "nan": {"raw": '{"ok": NaN}'},
            "not utf-8": {"raw_hex": "fffe7b7d"},
            "stderr detail": {"raw": "", "stderr": "qubesd: pool detail", "rc": 1},
            "policy denial": {"raw": "", "stderr": "Request refused", "rc": 126},
        }
        with self.assertLogs("qubes_mcp.qrexec", level="INFO"):
            for label, response in cases.items():
                with self.subTest(label):
                    self.fake.answer({"qmcp.GetPoolStats": response,
                                      "qmcp.RunInAIManaged": response})
                    self.assertEqual(qrexec.call_qmcp("qmcp.GetPoolStats"), REFUSED)
                    self.assertEqual(qrexec.call_service("ai-a", "qmcp.RunInAIManaged", {}),
                                     REFUSED)

    def test_a_timeout_is_the_same_refusal(self):
        self.fake.answer({"qmcp.GetPoolStats": {"sleep": 5, "json": {"ok": True}}})
        start = time.monotonic()
        with self.assertLogs("qubes_mcp.qrexec", level="WARNING") as logs:
            self.assertEqual(qrexec.call_qmcp("qmcp.GetPoolStats", timeout=0.5), REFUSED)
        self.assertLess(time.monotonic() - start, 4)
        self.assertIn("no answer within", "\n".join(logs.output))

    def test_an_absurd_timeout_is_clamped_not_raised(self):
        self.assertEqual(qrexec.call_qmcp("qmcp.GetPoolStats", timeout=10 ** 30), {"ok": True})

    def test_a_client_that_cannot_start_is_the_same_refusal(self):
        missing = self.fake.root / "absent"
        not_executable = self.fake.root / "plain-file"
        not_executable.write_text("#!/bin/sh\n")
        for client in (missing, not_executable):
            with self.subTest(client=client.name), \
                    mock.patch.dict(os.environ, {qrexec.CLIENT_ENV: str(client)}), \
                    self.assertLogs("qubes_mcp.qrexec", level="WARNING"):
                self.assertEqual(qrexec.call_qmcp("qmcp.GetPoolStats"), REFUSED)
                self.assertEqual(qrexec.call_service("ai-a", "qmcp.RunInAIManaged", {}), REFUSED)
                self.assertEqual(qrexec.call_admin("admin.vm.firewall.Get", "ai-a"), REFUSED)

    def test_invalid_targets_never_start_a_process(self):
        for name in ("dom0", "@adminvm", "a\n"):
            self.assertEqual(qrexec.call_service(name, "qmcp.RunInAIManaged", {}), REFUSED)
            self.assertEqual(qrexec.call_admin("admin.vm.firewall.Get", name), REFUSED)
        self.assertEqual(self.fake.calls(), [])

    def test_admin_framing(self):
        cases = [
            ({"raw": "0\x00action=drop\n"}, {"ok": True, "stdout": "action=drop\n"}),
            ({"raw": "0\x00"}, {"ok": True, "stdout": ""}),
            ({"raw": "2\x00QubesException\x00\x00internal detail\x00"}, REFUSED),
            ({"raw": "0\x00action=drop\n", "rc": 1}, REFUSED),
            ({"raw": "", "rc": 126}, REFUSED),
            # qubesd's empty answer to an exception it did not catch, exit 0.
            ({"raw": ""}, REFUSED),
            ({"raw": "action=drop\n"}, {"ok": True, "stdout": "action=drop\n"}),  # unframed
        ]
        for response, expected in cases:
            with self.subTest(response=response):
                self.fake.answer({"admin.vm.firewall.Get": response})
                self.assertEqual(qrexec.call_admin("admin.vm.firewall.Get", "ai-a"), expected)

    def test_requests_are_ascii_json(self):
        qrexec.call_qmcp("qmcp.GetPoolStats", {"name": "café"})
        [entry] = self.fake.log_path.read_text().splitlines()
        stdin = json.loads(entry)["stdin"]
        self.assertTrue(stdin.isascii())
        self.assertEqual(json.loads(stdin), {"name": "café"})


class ClientTimeoutTests(unittest.TestCase):
    """Which target, service and client-side timeout each tool uses."""

    def calls_made(self, name: str, arguments: dict) -> list:
        seen = []

        def fake_run(target, service, stdin, timeout):
            seen.append((target, service, timeout))
            killed = any(s == LIFE and b'"kill"' in i for _, s, i in requests)
            requests.append((target, service, stdin))
            if service.startswith("admin."):
                out = b"0\x00"
            elif service == "qmcp.SpawnDisposableAIManaged":
                out = b'{"ok": true, "name": "disp7"}'
            elif service == PROP:
                # A killed qube reads Halted, as dom0 reads it back.
                out = b'{"ok": true, "value": "%s"}' % (b"Halted" if killed else b"Running")
            else:
                out = b'{"ok": true}'
            return subprocess.CompletedProcess([target, service], 0, out, b"")

        requests: list = []
        with mock.patch.object(qrexec, "_run", fake_run):
            tools.call_tool(name, arguments)
        return seen

    def test_timeouts(self):
        cases = [
            ("qubes_list", {}, [(A, "qmcp.ListAIManagedQubes", 60)]),
            ("qubes_get_pool_stats", {}, [(A, "qmcp.GetPoolStats", 60)]),
            ("qubes_state", {"name": "ai-a"}, [(A, PROP, 60)] * 4),
            ("qubes_props_get", {"name": "ai-a", "properties": ["memory"]}, [(A, PROP, 60)]),
            ("qubes_props_set", {"name": "ai-a", "property": "vcpus", "value": 2},
             [(A, "qmcp.SetPropertyAIManaged", 60)]),
            ("qubes_feature_set", {"name": "ai-a", "feature": "service.x", "value": True},
             [(A, "qmcp.SetFeatureAIManaged", 60)]),
            ("qubes_spawn", {"name": "ai-b", "template": "ai-t"},
             [(A, "qmcp.SpawnAIManagedQube", 300)]),
            ("qubes_clone", {"source": "ai-a", "name": "ai-b"},
             [(A, "qmcp.CloneAIManagedQube", 300)]),
            ("qubes_spawn_disposable", {"template": "ai-dvm"},
             [(A, "qmcp.SpawnDisposableAIManaged", 300)]),
            ("qubes_start", {"name": "ai-a"}, [(A, LIFE, 120)]),
            ("qubes_shutdown", {"name": "ai-a"}, [(A, LIFE, 120)]),
            ("qubes_remove", {"name": "ai-a"}, [(A, LIFE, 120)]),
            ("qubes_events", {"duration": 45}, [(A, "qmcp.AIManagedEvents", 55)]),
            ("qubes_events", {"duration": 0}, [(A, "qmcp.AIManagedEvents", 11)]),
            ("qubes_events", {"duration": -7}, [(A, "qmcp.AIManagedEvents", 11)]),
            ("qubes_run", {"name": "ai-a", "cmd": "true"}, [("ai-a", "qmcp.RunInAIManaged", 90)]),
            ("qubes_run", {"name": "ai-a", "cmd": "true", "timeout": 7},
             [("ai-a", "qmcp.RunInAIManaged", 37)]),
            ("qubes_copy", {"source": "ai-a", "target": "ai-b", "path": "/x"},
             [("ai-a", "qmcp.CopyToAIManaged", 330)]),
            ("qubes_copy", {"source": "ai-a", "target": "ai-b", "path": "/x", "timeout": 10},
             [("ai-a", "qmcp.CopyToAIManaged", 40)]),
            ("qubes_firewall_get", {"name": "ai-a"}, [("ai-a", "admin.vm.firewall.Get", 60)]),
            ("qubes_firewall_set", {"name": "ai-a", "rules": "action=drop"},
             [("ai-a", "admin.vm.firewall.Set", 60), ("ai-a", "admin.vm.firewall.Reload", 60)]),
            ("qubes_run_disposable", {"template": "ai-dvm", "cmd": ["id"], "timeout": 5},
             [(A, "qmcp.SpawnDisposableAIManaged", 300), (A, LIFE, 120), (A, PROP, 60),
              ("disp7", "qmcp.RunInAIManaged", 35), (A, LIFE, 120), (A, PROP, 60)]),
            ("qubes_proposals", {}, [(A, STATUS, 60)]),
            ("qubes_proposals", {"id": 4}, [(A, STATUS, 60)]),
        ] + [(name, arguments, [(A, SUBMIT, 60)])
             for name, arguments in MINIMAL_PROPOSALS.items()]
        covered = {name for name, _, _ in cases}
        self.assertEqual(covered, set(EXPECTED_TOOLS))
        for name, arguments, expected in cases:
            with self.subTest(tool=name, arguments=arguments):
                self.assertEqual(self.calls_made(name, arguments), expected)


class RunDisposableWaitTests(InProcessFakeCase):
    def test_a_disposable_that_never_runs_is_killed(self):
        self.fake.answer({PROP: {"json": {"ok": True, "value": "Halted"}}})
        with mock.patch.object(tools, "_START_POLL_ATTEMPTS", 3), \
                mock.patch.object(tools, "_START_POLL_INTERVAL_SECONDS", 0.01):
            result = tools.call_tool("qubes_run_disposable", {"template": "ai-dvm", "cmd": ["id"]})
        self.assertEqual(result, {"ok": False, "name": "disp1234", "stage": "wait",
                                  "error": "disposable did not reach Running state in time",
                                  "teardown": "killed"})
        poll = (A, PROP, {"name": "disp1234", "property": "power_state"})
        self.assertEqual(self.fake.calls(), [
            (A, "qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm"}),
            (A, LIFE, {"name": "disp1234", "action": "start"}),
            poll, poll, poll,
            (A, LIFE, {"name": "disp1234", "action": "kill"}),
            poll,
        ])


# --------------------------------------------------------------------------
# The server in process: failure paths that need a custom registry
# --------------------------------------------------------------------------

# What the agent reads when the teardown could not be confirmed, and when the
# spawn's reply never came: fixed text, never dom0's.
TEARDOWN_FAILED = "the disposable could not be confirmed killed; it may still be running"
SPAWN_LOST = "no reply to the spawn in time: a disposable may exist; check qubes_list"
OUT_OF_REACH = ("the disposable left the caller's reach before its kill was confirmed; "
                "it may still be running")
GONE = {"ok": False, "error": "not found"}
BUSY = {"ok": False, "error": "busy: the qube is being changed; try again"}
SLOTS = {"ok": False, "error": "too many concurrent calls"}
# The teardown's waits, shortened so a test takes seconds, not minutes.
FAST = {"TEARDOWN_SECONDS": 3.0, "_KILL_RETRY_FIRST_SECONDS": 0.05,
        "_KILL_RETRY_MAX_SECONDS": 0.2, "_START_SETTLE_SECONDS": 0.6,
        "_START_POLL_INTERVAL_SECONDS": 0.05}


@contextlib.contextmanager
def _quiet():
    """Keep qubes_mcp's log lines off the test run's stderr, whether or not any come."""
    logger = logging.getLogger("qubes_mcp")
    handler = logging.NullHandler()
    logger.addHandler(handler)
    saved, logger.propagate = logger.propagate, False
    try:
        yield
    finally:
        logger.propagate = saved
        logger.removeHandler(handler)


class DisposableTeardownTests(InProcessFakeCase):
    """qubes_run_disposable ends its disposable, or says it could not.

    The fake models what the teardown has to get past: dom0's qube lock (a
    kill while dom0 still runs the start is refused as busy), Qubes' pre-start
    (a kill then returns success and changes nothing, and the qube reads
    Halted), and a kill on a halted qube failing "action failed"."""

    def run_disposable(self, args=None, **patch):
        patches = dict(FAST, **patch)
        with mock.patch.multiple(tools, **{k: v for k, v in patches.items()
                                           if hasattr(tools, k)}), \
                self._missing(patches):
            return tools.call_tool("qubes_run_disposable",
                                   args or {"template": "ai-dvm", "cmd": ["id"]})

    @staticmethod
    def _missing(patches):
        # Constants the code under test may not have yet: created for the
        # test, so a missing fix fails an assertion rather than erroring.
        stack = contextlib.ExitStack()
        for key, value in patches.items():
            if not hasattr(tools, key):
                stack.enter_context(mock.patch.object(tools, key, value, create=True))
        return stack

    def power(self) -> str:
        """The disposable's power state as the fake's dom0 reads it now (not logged)."""
        log = self.fake.log_path.read_text()
        try:
            return qrexec.call_qmcp(PROP, {"name": D, "property": "power_state"})["value"]
        finally:
            self.fake.log_path.write_text(log)

    def test_a_kill_refused_as_busy_is_tried_again_until_it_is_confirmed(self):
        self.fake.answer({LIFE: [{"match": {"action": "kill"},
                                  "sequence": [{"json": BUSY}, {"json": SLOTS},
                                               {"json": {"ok": True}}]}]})
        self.assertEqual(self.run_disposable(),
                         {"ok": True, "name": D, "rc": 0, "stdout": "out\n", "stderr": ""})
        poll = POLL
        run = (D, "qmcp.RunInAIManaged", {"cmd": ["id"], "shell": False, "timeout": 60,
                                          "stdin": ""})
        self.assertEqual(self.fake.calls(), [SPAWN, START, poll, run, KILL, KILL, KILL, poll])
        self.assertEqual(self.power(), "Halted")

    def test_a_kill_never_confirmed_says_so_within_one_deadline(self):
        self.fake.answer({LIFE: [{"match": {"action": "kill"}, "json": BUSY}]})
        began = time.monotonic()
        with self.assertLogs("qubes_mcp.tools", level="WARNING"):
            result = self.run_disposable(TEARDOWN_SECONDS=1.0)
        self.assertLess(time.monotonic() - began, 4)
        self.assertEqual(result, {"ok": False, "name": D, "stage": "kill",
                                  "error": TEARDOWN_FAILED, "teardown": "failed",
                                  "rc": 0, "stdout": "out\n", "stderr": ""})
        kills = [c for c in self.fake.calls() if c == KILL]
        self.assertGreater(len(kills), 2)
        self.assertNotIn(POLL, self.fake.calls()[4:])   # a busy kill is never read back

    def test_a_hung_kill_is_cut_to_the_deadline(self):
        # One kill that never answers must not outlast the teardown's deadline.
        self.fake.answer({LIFE: [{"match": {"action": "kill"}, "sleep": 10,
                                  "json": {"ok": True}}]})
        began = time.monotonic()
        with _quiet():
            result = self.run_disposable(TEARDOWN_SECONDS=1.0)
        self.assertLess(time.monotonic() - began, 4)
        self.assertEqual(result["teardown"], "failed", result)

    def test_a_start_refused_before_acting_is_not_started_and_never_killed(self):
        # The texts are dom0's: pinned to its source, so a reworded refusal
        # there cannot quietly fall back to a kill here.
        import re
        source = (PUBLIC_DIR / "dom0" / "qmcp" / "services.py").read_text()
        dom0s = set(re.findall(r'^NO_AUDIT_[A-Z]+ = "([^"]+)"$', source, re.M))
        self.assertEqual(len(dom0s), 3)
        self.assertEqual(tools.NOT_ACTED, dom0s)
        for text in sorted(dom0s):
            with self.subTest(text):
                self.fake.reset()
                self.fake.answer({LIFE: [{"match": {"action": "start"},
                                          "json": {"ok": False, "error": text}}],
                                  PROP: [{"match": {"property": "power_state"},
                                          "json": {"ok": True, "value": "Halted"}}]})
                self.assertEqual(self.run_disposable(),
                                 {"ok": False, "name": D, "stage": "start", "error": text,
                                  "teardown": "not started"})
                self.assertNotIn(KILL, self.fake.calls())

    def test_a_disposable_that_reads_halted_once_then_runs_is_killed(self):
        # Qubes' pre-start reads halted: one read is not enough to leave it.
        self.fake.answer({LIFE: [{"match": {"action": "start"},
                                  "json": {"ok": False, "error": sorted(tools.NOT_ACTED)[0]}}],
                          PROP: [{"match": {"property": "power_state"},
                                  "sequence": [{"json": {"ok": True, "value": "Halted"}},
                                               {"json": {"ok": True, "value": "Running"}},
                                               {"json": {"ok": True, "value": "Halted"}}]}]})
        result = self.run_disposable()
        self.assertEqual(result["teardown"], "killed", result)

    def test_a_preloaded_disposable_whose_start_was_refused_is_killed(self):
        # It arrives running: a start refused before acting leaves it running.
        self.fake.answer({LIFE: [{"match": {"action": "start"},
                                  "json": {"ok": False, "error": sorted(tools.NOT_ACTED)[0]}}],
                          PROP: [{"match": {"property": "power_state"},
                                  "sequence": [{"json": {"ok": True, "value": "Running"}},
                                               {"json": {"ok": True, "value": "Halted"}}]}]})
        result = self.run_disposable()
        self.assertEqual((result["stage"], result["teardown"]), ("start", "killed"), result)
        self.assertIn(KILL, self.fake.calls())

    def test_a_failed_run_says_whether_its_disposable_was_killed(self):
        failed = {"json": {"ok": False, "error": "no such file"}}
        self.fake.answer({"qmcp.RunInAIManaged": failed})
        self.assertEqual(self.run_disposable(),
                         {"ok": False, "name": D, "stage": "run", "error": "no such file",
                          "teardown": "killed"})
        self.fake.reset()
        self.fake.answer({"qmcp.RunInAIManaged": failed,
                          LIFE: [{"match": {"action": "kill"}, "json": BUSY}]})
        with self.assertLogs("qubes_mcp.tools", level="WARNING"):
            self.assertEqual(self.run_disposable(TEARDOWN_SECONDS=0.5),
                             {"ok": False, "name": D, "stage": "run",
                              "error": "no such file", "teardown": "failed"})

    def test_a_start_whose_reply_was_lost_is_killed_once_dom0_has_started_it(self):
        # The client gives up on a start dom0 goes on with. dom0's qube
        # lock refuses the kill as busy until the start is done; then it runs.
        self.fake.answer({LIFE: [{"match": {"action": "start"}, "sleep": 1.5,
                                  "json": {"ok": True}}]})
        with self.assertLogs("qubes_mcp.qrexec", level="WARNING"):
            result = self.run_disposable(LIFECYCLE_TIMEOUT=0.5, TEARDOWN_SECONDS=6.0)
        self.assertEqual(result, {"ok": False, "name": D, "stage": "start",
                                  "error": "not found or refused", "teardown": "killed"})
        time.sleep(0.2)
        self.assertEqual(self.power(), "Halted")

    def test_a_kill_during_pre_start_is_read_back_and_made_again(self):
        # Measured on hardware: a kill while Qubes is still starting the qube
        # returns success, the qube reads Halted, and it comes up afterwards.
        # A start outside dom0's qube lock (qrexec's own) meets it that way.
        self.fake.answer({LIFE: [{"match": {"action": "start"}, "sleep": 1.0,
                                  "unlocked": True, "json": {"ok": True}}]})
        with self.assertLogs("qubes_mcp.qrexec", level="WARNING"):
            result = self.run_disposable(LIFECYCLE_TIMEOUT=0.3, TEARDOWN_SECONDS=8.0,
                                         _START_SETTLE_SECONDS=1.5)
        self.assertEqual(result["teardown"], "killed", result)
        time.sleep(0.2)
        self.assertEqual(self.power(), "Halted")
        kills = [c for c in self.fake.calls() if c == KILL]
        self.assertGreaterEqual(len(kills), 2)

    def test_an_accepted_kill_during_a_pre_start_is_no_sign_it_was_down(self):
        # The start's reply was lost and the kill came back ok, which in a
        # pre-start changes nothing; a "not found" then may be the operator
        # taking a qube that is coming up out of reach.
        self.fake.answer({LIFE: [{"match": {"action": "start"}, "sleep": 1.0,
                                  "unlocked": True, "json": {"ok": True}}],
                          PROP: {"json": GONE}})
        with _quiet():
            result = self.run_disposable(LIFECYCLE_TIMEOUT=0.3)
        self.assertEqual(result, {"ok": False, "name": D, "stage": "start",
                                  "error": "not found or refused", "teardown": "out of reach"})

    def test_gone_is_confirmed_but_an_opaque_read_is_not(self):
        gone = GONE
        cases = [
            # dom0 says "not found" for a qube that left the caller's scope too
            # (revoked, moved): with no sign it was ever down, it is not "killed".
            ("the kill finds it gone", {LIFE: [{"match": {"action": "kill"}, "json": gone}]},
             "out of reach"),
            # "action failed" may be a kill that failed on a running qube: no sign it was down.
            ("gone after a failed kill", {
                LIFE: [{"match": {"action": "kill"},
                        "json": {"ok": False, "error": "action failed"}}],
                PROP: {"sequence": [{"json": {"ok": True, "value": "Running"}}, {"json": gone}]}},
             "out of reach"),
            # An accepted kill, then a read that it is up again, then gone: not "killed".
            ("up after an accepted kill, then gone", {
                LIFE: [{"match": {"action": "kill"},
                        "sequence": [{"json": {"ok": True}}, {"json": gone}]}],
                PROP: {"json": {"ok": True, "value": "Running"}}},
             "out of reach"),
            ("gone after a kill that was refused", {LIFE: [{"match": {"action": "kill"},
                                                            "sequence": [{"json": BUSY},
                                                                         {"json": gone}]}]},
             "out of reach"),
            ("the read-back finds it gone", {PROP: {"sequence": [
                {"json": {"ok": True, "value": "Running"}}, {"json": gone}]}}, "killed"),
            # The transport's refusal is no answer about the qube: never "gone".
            ("the read-back is refused", {PROP: {"sequence": [
                {"json": {"ok": True, "value": "Running"}}, {"raw": ""}]}}, "failed"),
        ]
        for label, answers, teardown in cases:
            with self.subTest(label):
                self.fake.reset()
                self.fake.answer(answers)
                with _quiet():
                    result = self.run_disposable(TEARDOWN_SECONDS=0.6)
                self.assertEqual(result.get("teardown", "killed"), teardown, result)
                self.assertEqual(result["ok"], teardown == "killed", result)
                if teardown == "out of reach":
                    self.assertEqual(result["error"], OUT_OF_REACH)

    def test_a_failed_run_whose_disposable_left_reach_says_so(self):
        self.fake.answer({"qmcp.RunInAIManaged": {"json": {"ok": False, "error": "no such file"}},
                          LIFE: [{"match": {"action": "kill"}, "json": GONE}]})
        self.assertEqual(self.run_disposable(),
                         {"ok": False, "name": D, "stage": "run", "error": "no such file",
                          "teardown": "out of reach"})

    def test_a_lost_spawn_reply_says_a_disposable_may_exist(self):
        self.fake.answer({"qmcp.SpawnDisposableAIManaged": {
            "sleep": 1.5, "json": {"ok": True, "name": D}}})
        with self.assertLogs("qubes_mcp.qrexec", level="WARNING"):
            self.assertEqual(self.run_disposable(CREATE_TIMEOUT=0.5),
                             {"ok": False, "stage": "spawn", "error": SPAWN_LOST})
        # A refusal, a policy denial among them, stays the opaque one.
        self.fake.reset()
        self.fake.answer({"qmcp.SpawnDisposableAIManaged": {"raw": "", "rc": 126}})
        self.assertEqual(self.run_disposable(),
                         {"ok": False, "stage": "spawn", "error": "not found or refused"})

    def test_a_disposable_is_registered_only_while_its_call_runs(self):
        seen = []
        real = tools._lifecycle

        def spy(name, action, *args, **kwargs):
            seen.append(sorted(getattr(tools, "_live", ())))
            return real(name, action, *args, **kwargs)

        with mock.patch.object(tools, "_lifecycle", spy):
            self.run_disposable()
        self.assertEqual(seen[0], [D])
        self.assertEqual(sorted(getattr(tools, "_live", ())), [])


class LostInQubeCallTests(InProcessFakeCase):
    """An in-qube call whose reply never came reached its qube (a refusal is
    answered at once), so the tool says the work may have run."""

    CASES = [
        ("qubes_run", {"name": "ai-a", "cmd": ["true"], "timeout": 1}, "qmcp.RunInAIManaged"),
        ("qubes_copy", {"source": "ai-a", "target": "ai-b", "path": "/x", "timeout": 1},
         "qmcp.CopyToAIManaged"),
    ]

    def test_no_answer_in_time_says_the_work_may_have_run(self):
        for tool, arguments, service in self.CASES:
            with self.subTest(tool):
                self.fake.answer({service: {"sleep": 1.5, "json": {"ok": True}}})
                with mock.patch.object(tools, "EXEC_MARGIN", -0.5), \
                        self.assertLogs("qubes_mcp.qrexec", level="WARNING"):
                    reply = tools.call_tool(tool, arguments)
                self.assertFalse(reply["ok"])
                self.assertIn("may have run, or may still be running", reply["error"])

    def test_a_refusal_stays_opaque(self):
        for tool, arguments, service in self.CASES:
            with self.subTest(tool):
                self.fake.answer({service: {"raw": "", "rc": 126}})
                with _quiet():
                    self.assertEqual(tools.call_tool(tool, arguments), REFUSED)


class LostCreateTests(InProcessFakeCase):
    """A create whose reply never came may still have made its qube: dom0 goes
    on after the client gives up. The tool says so; a refusal stays opaque."""

    CASES = [
        ("qubes_spawn", {"name": "ai-hub-x", "template": "ai-tpl"}, "qmcp.SpawnAIManagedQube",
         "no reply to the spawn in time: a qube may exist; check qubes_list"),
        ("qubes_clone", {"source": "ai-a", "name": "ai-hub-x"}, "qmcp.CloneAIManagedQube",
         "no reply to the clone in time: a qube may exist; check qubes_list"),
        ("qubes_spawn_disposable", {"template": "ai-dvm"}, "qmcp.SpawnDisposableAIManaged",
         SPAWN_LOST),
    ]

    def test_a_create_that_ran_its_full_timeout_says_a_qube_may_exist(self):
        for tool, arguments, service, text in self.CASES:
            with self.subTest(tool):
                self.fake.answer({service: {"sleep": 1.5, "json": {"ok": True, "name": "x"}}})
                with mock.patch.object(tools, "CREATE_TIMEOUT", 0.5), \
                        self.assertLogs("qubes_mcp.qrexec", level="WARNING"):
                    self.assertEqual(tools.call_tool(tool, arguments),
                                     {"ok": False, "error": text})

    def test_a_proposal_whose_reply_never_came_says_it_may_be_stored(self):
        self.fake.answer({"qmcp.SubmitProposal": {"sleep": 1.5, "json": {"ok": True, "id": 1}}})
        with mock.patch.object(tools, "DOM0_TIMEOUT", 0.5), \
                self.assertLogs("qubes_mcp.qrexec", level="WARNING"):
            r = tools.call_tool("qubes_propose_dump", {"title": "a sink", "project": "osint"})
        self.assertEqual(r, {"ok": False, "error": tools.PROPOSAL_LOST})

    def test_an_ordinary_refusal_stays_opaque(self):
        for tool, arguments, service, _ in self.CASES:
            for label, response in {"policy denial": {"raw": "", "rc": 126},
                                    "garbage": {"raw": "<html>"}}.items():
                with self.subTest(tool=tool, case=label):
                    self.fake.answer({service: response})
                    with _quiet():
                        self.assertEqual(tools.call_tool(tool, arguments), REFUSED)
            with self.subTest(tool=tool, case="client cannot start"), \
                    mock.patch.dict(os.environ, {qrexec.CLIENT_ENV: str(self.fake.root / "absent")}), \
                    _quiet():
                self.assertEqual(tools.call_tool(tool, arguments), REFUSED)
            with self.subTest(tool=tool, case="dom0's own refusal"):
                refusal = {"ok": False, "error": "pool cap exceeded"}
                self.fake.answer({service: {"json": refusal}})
                self.assertEqual(tools.call_tool(tool, arguments), refusal)


class ServerExitTests(FakeCase):
    """The server ends the disposables of calls it abandons at exit."""

    CHILD = ("import sys\n"
             "from qubes_mcp import server, tools\n"
             "server.EOF_GRACE_SECONDS = 1.0\n"
             "tools._START_SETTLE_SECONDS = 0.5\n"
             "sys.exit(server.main())\n")

    def test_an_abandoned_run_disposable_is_killed_before_the_server_exits(self):
        self.fake.answer({"qmcp.RunInAIManaged": {"sleep": 8, "json": {"ok": True, "rc": 0}}})
        call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "qubes_run_disposable",
                           "arguments": {"template": "ai-dvm", "cmd": ["make"], "timeout": 900}}}
        out_path, err_path = self.fake.root / "out", self.fake.root / "err"
        with open(out_path, "wb") as out, open(err_path, "wb") as err:
            proc = subprocess.Popen([sys.executable, "-W", "error::DeprecationWarning", "-c",
                                     self.CHILD], cwd=str(PUBLIC_DIR), env=self.fake.env(),
                                    stdin=subprocess.PIPE, stdout=out, stderr=err)
        proc.stdin.write(json.dumps(call).encode() + b"\n")
        proc.stdin.flush()
        deadline = time.monotonic() + 10
        while (D, "qmcp.RunInAIManaged") not in [c[:2] for c in self.fake.calls()]:
            self.assertLess(time.monotonic(), deadline, "the run never started")
            time.sleep(0.05)
        proc.stdin.close()
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            self.fail("the server did not exit after its grace")
        out, err = out_path.read_bytes(), err_path.read_bytes()
        self.assertEqual(proc.returncode, 0, err)
        self.assertEqual(out, b"")          # the abandoned call's reply never left
        calls = self.fake.calls()
        ran = [c[:2] for c in calls].index((D, "qmcp.RunInAIManaged"))
        self.assertIn(KILL, calls[ran:])
        self.assertIn(b"still running", err)
        with mock.patch.dict(os.environ, self.fake.overrides()):
            power = qrexec.call_qmcp(PROP, {"name": D, "property": "power_state"})
        self.assertEqual(power, {"ok": True, "value": "Halted"})


class ServerSignalTests(FakeCase):
    """A client that ends the server with SIGTERM or SIGINT: the disposable of
    a qubes_run_disposable in flight is killed before the process leaves."""

    CHILD = ("import sys\n"
             "from qubes_mcp import tools, server\n"
             "tools._START_SETTLE_SECONDS = 0.5\n"
             "sys.exit(server.main())\n")

    def test_a_signal_ends_the_disposables_in_flight(self):
        for signum, code in ((signal.SIGTERM, 143), (signal.SIGINT, 130)):
            with self.subTest(signal=signum.name):
                self.fake.reset()
                # Still running when the signal comes; the orphaned client ends by itself.
                self.fake.answer({"qmcp.RunInAIManaged": {"sleep": 10,
                                                          "json": {"ok": True, "rc": 0}}})
                err_path = self.fake.root / "err"
                with open(err_path, "wb") as err:
                    proc = subprocess.Popen(
                        [sys.executable, "-W", "error::DeprecationWarning", "-c", self.CHILD],
                        cwd=str(PUBLIC_DIR), env=self.fake.env(), stdin=subprocess.PIPE,
                        stdout=subprocess.DEVNULL, stderr=err)
                self.addCleanup(proc.kill)
                call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": "qubes_run_disposable",
                                   "arguments": {"template": "ai-dvm", "cmd": ["make"]}}}
                proc.stdin.write(json.dumps(call).encode() + b"\n")
                proc.stdin.flush()
                deadline = time.monotonic() + 10
                while (D, "qmcp.RunInAIManaged") not in [c[:2] for c in self.fake.calls()]:
                    self.assertLess(time.monotonic(), deadline, "the run never started")
                    time.sleep(0.05)
                proc.send_signal(signum)
                try:
                    proc.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    self.fail("the server did not leave after the signal")
                proc.stdin.close()
                self.assertEqual(proc.returncode, code, err_path.read_bytes())
                calls = self.fake.calls()
                ran = [c[:2] for c in calls].index((D, "qmcp.RunInAIManaged"))
                self.assertIn(KILL, calls[ran:])
                with mock.patch.dict(os.environ, self.fake.overrides()):
                    power = qrexec.call_qmcp(PROP, {"name": D, "property": "power_state"})
                self.assertEqual(power, {"ok": True, "value": "Halted"})


class ReplyCapTests(InProcessFakeCase):
    """A reply is read up to MAX_REPLY bytes, and no further."""

    HEAD = '{"ok": true, "rc": 0, "stdout": "'
    TAIL = '", "stderr": ""}\n'

    def big(self, fill: str, size: int) -> dict:
        return {"big": {"head": self.HEAD, "fill": fill, "size": size, "tail": self.TAIL}}

    def test_the_cap_is_16_mib(self):
        self.assertEqual(getattr(qrexec, "MAX_REPLY", None), 16 * 1024 * 1024)

    def test_a_reply_past_the_cap_is_refused_and_its_client_killed(self):
        too_large = {"ok": False, "error": "reply too large"}
        # 64 MiB: a client left running would block on its full pipe until the timeout.
        self.fake.answer({"qmcp.RunInAIManaged": self.big("é", 64 * 1024 * 1024),
                          "qmcp.GetPoolStats": self.big("A", 17 * 1024 * 1024),
                          "admin.vm.firewall.Get": {"big": {"head": "0\x00", "fill": "A",
                                                            "size": 17 * 1024 * 1024}}})
        began = time.monotonic()
        with self.assertLogs("qubes_mcp.qrexec", level="WARNING") as logs:
            self.assertEqual(qrexec.call_service("ai-a", "qmcp.RunInAIManaged", {},
                                                 timeout=30), too_large)
            self.assertEqual(qrexec.call_qmcp("qmcp.GetPoolStats", timeout=30), too_large)
            self.assertEqual(qrexec.call_admin("admin.vm.firewall.Get", "ai-a", timeout=30),
                             too_large)
        self.assertLess(time.monotonic() - began, 8)
        self.assertIn("too large", "\n".join(logs.output))

    def test_a_reply_up_to_the_cap_arrives_whole(self):
        size = 16 * 1024 * 1024 - len(self.HEAD) - len(self.TAIL)
        self.fake.answer({"qmcp.RunInAIManaged": self.big("A", size)})
        reply = qrexec.call_service("ai-a", "qmcp.RunInAIManaged", {}, timeout=30)
        self.assertEqual(len(reply["stdout"]), size)

    def test_a_large_request_and_a_large_early_reply_do_not_deadlock(self):
        # The client answers before it reads its request; both outgrow a pipe.
        rule = self.big("A", 4 * 1024 * 1024)
        rule["reply_first"] = True
        self.fake.answer({"qmcp.RunInAIManaged": rule})
        reply = qrexec.call_service("ai-a", "qmcp.RunInAIManaged",
                                    {"stdin": "x" * (4 * 1024 * 1024)}, timeout=10)
        self.assertEqual(len(reply.get("stdout", "")), 4 * 1024 * 1024, reply)
        [entry] = self.fake.log_path.read_text().splitlines()
        self.assertEqual(len(json.loads(json.loads(entry)["stdin"])["stdin"]), 4 * 1024 * 1024)

    def test_a_whole_reply_counts_when_the_client_exits_late(self):
        self.fake.answer({"qmcp.GetPoolStats": {"json": {"ok": True, "n": 1}, "linger": 5}})
        began = time.monotonic()
        with _quiet():
            self.assertEqual(qrexec.call_qmcp("qmcp.GetPoolStats", timeout=1), {"ok": True, "n": 1})
        self.assertLess(time.monotonic() - began, 3)
        # No exit status is known then: an admin call, which needs one, still refuses.
        self.fake.answer({"admin.vm.firewall.Get": {"raw": "0\x00action=drop\n", "linger": 5}})
        with _quiet():
            self.assertEqual(qrexec.call_admin("admin.vm.firewall.Get", "ai-a", timeout=1), REFUSED)

    def test_stderr_is_not_kept_and_cannot_block_the_client(self):
        # 8 MiB on stderr before any reply: a pipe nobody reads fills and stalls the client.
        self.fake.answer({"qmcp.GetPoolStats": {"stderr_size": 8 * 1024 * 1024,
                                                "json": {"ok": True}}})
        with mock.patch.object(qrexec.subprocess, "Popen", wraps=subprocess.Popen) as popen:
            self.assertEqual(qrexec.call_qmcp("qmcp.GetPoolStats", timeout=10), {"ok": True})
        self.assertIs(popen.call_args.kwargs.get("stderr"), subprocess.DEVNULL)


class ServerMemoryTests(FakeCase):
    """A flood from a qube stays a bounded cost to the server that reads it."""

    def peak_mib(self, answers: dict) -> tuple[int, int]:
        self.fake.answer(answers)
        proc = ServerProcess(self.fake.env())
        self.addCleanup(proc.stop)

        def hwm() -> int:
            for line in Path(f"/proc/{proc.proc.pid}/status").read_text().splitlines():
                if line.startswith("VmHWM"):
                    return int(line.split()[1]) // 1024
            raise AssertionError("no VmHWM")

        proc.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}})
        base = hwm()
        proc.call("qubes_run", {"name": "ai-a", "cmd": ["id"]})
        return base, hwm()

    def test_a_reply_up_to_the_cap_is_not_copied_needlessly(self):
        # 16 MiB of a two-byte character: escaped six bytes a character, twice
        # (text and structuredContent), a 96 MiB line. Measured growth: 312 MiB
        # as 0.9.30 read and wrote it; 215 with the reply read without copies
        # but the line encoded whole; about 170 written in pieces.
        head = '{"ok": true, "rc": 0, "stdout": "'
        tail = '", "stderr": ""}\n'
        base, peak = self.peak_mib({"qmcp.RunInAIManaged": {
            "big": {"head": head, "fill": "é", "size": 16 * 1024 * 1024 - 64, "tail": tail}}})
        self.assertLess(peak - base, 200, f"{base} MiB before, {peak} MiB after")

    def test_a_reply_flood_and_a_stderr_flood_cost_a_bounded_amount(self):
        head = '{"ok": true, "rc": 0, "stdout": "'
        base, peak = self.peak_mib({"qmcp.RunInAIManaged": {
            "stderr_size": 24 * 1024 * 1024,
            "big": {"head": head, "fill": "A", "size": 24 * 1024 * 1024,
                    "tail": '", "stderr": ""}\n'}}})
        self.assertLess(peak - base, 48, f"{base} MiB before, {peak} MiB after")


def _tool(name: str, handler) -> tools.Tool:
    return tools.Tool(name, "A test tool.", {"type": "object", "properties": {},
                                             "additionalProperties": False}, handler)


class InProcessServerTests(unittest.TestCase):
    def make(self, *registered: tools.Tool):
        out = io.BytesIO()
        srv = server.Server(out, registry={t.name: t for t in registered})
        self.addCleanup(srv.drain, 5)
        return srv, out

    @staticmethod
    def replies(out: io.BytesIO) -> list:
        return [json.loads(line) for line in out.getvalue().splitlines()]

    @staticmethod
    def call_line(name: str, msg_id=1) -> bytes:
        return json.dumps({"jsonrpc": "2.0", "id": msg_id, "method": "tools/call",
                           "params": {"name": name}}).encode() + b"\n"

    def queue_behind_a_running_call(self):
        """One worker, held by a running call (id 1); a second call (id 2)
        queued behind it, which records that it ran."""
        release, started, ran = threading.Event(), threading.Event(), []

        def hold(args):
            started.set()
            release.wait(10)
            return {"ok": True}

        out = io.BytesIO()
        srv = server.Server(out, registry={t.name: t for t in (
            _tool("hold", hold), _tool("mark", lambda args: ran.append(1) or {"ok": True}))},
            workers=1)
        self.addCleanup(srv.drain, 5)
        self.addCleanup(release.set)
        srv.handle_line(self.call_line("hold", 1))
        self.assertTrue(started.wait(5))
        srv.handle_line(self.call_line("mark", 2))
        return srv, out, release, ran

    def test_eight_long_calls_never_hold_up_a_short_one(self):
        release = threading.Event()
        started = threading.Semaphore(0)

        def long(args):
            started.release()
            release.wait(10)
            return {"ok": True}
        out = io.BytesIO()
        reg = {name: _tool(name, long) for name in server.LONG_TOOLS}
        reg["qubes_list"] = _tool("qubes_list", lambda args: {"ok": True, "qubes": []})
        srv = server.Server(out, registry=reg)
        self.addCleanup(srv.drain, 5)
        self.addCleanup(release.set)
        for i in range(server.WORKERS):
            srv.handle_line(self.call_line("qubes_run", 100 + i))
        for _ in range(server.WORKERS):
            self.assertTrue(started.acquire(timeout=5))
        srv.handle_line(self.call_line("qubes_list", 1))
        deadline = time.monotonic() + 5
        while b'"id":1,' not in out.getvalue() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertIn(b'"id":1,', out.getvalue())

    def test_a_queued_call_runs_when_nothing_cancels_it(self):
        # The positive for the two tests below.
        srv, out, release, ran = self.queue_behind_a_running_call()
        release.set()
        deadline = time.monotonic() + 5
        while not ran and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(srv.drain(5))
        self.assertEqual(ran, [1])
        self.assertEqual(sorted(r["id"] for r in self.replies(out)), [1, 2])

    def test_a_cancelled_queued_call_never_runs_and_is_not_answered(self):
        srv, out, release, ran = self.queue_behind_a_running_call()
        srv.handle_line(json.dumps({"jsonrpc": "2.0", "method": "notifications/cancelled",
                                    "params": {"requestId": "2"}}).encode() + b"\n")
        srv.handle_line(json.dumps({"jsonrpc": "2.0", "method": "notifications/cancelled",
                                    "params": {"requestId": 2}}).encode() + b"\n")
        release.set()
        self.assertTrue(srv.drain(5))
        self.assertEqual(ran, [])
        self.assertEqual([r["id"] for r in self.replies(out)], [1])

    def test_eof_still_answers_a_queued_call(self):
        # A client that writes its requests and closes its end at once (a pipe)
        # still reads every answer.
        srv, out, release, ran = self.queue_behind_a_running_call()
        threading.Timer(0.3, release.set).start()
        self.assertTrue(srv.drain(5))
        self.assertEqual(ran, [1])
        self.assertEqual(sorted(r["id"] for r in self.replies(out)), [1, 2])

    def test_an_exception_is_an_internal_error_and_its_text_stays_on_stderr(self):
        def boom(args):
            raise RuntimeError("detail that must not reach the agent")
        srv, out = self.make(_tool("boom", boom))
        with self.assertLogs("qubes_mcp.server", level="ERROR") as logs:
            srv.handle_line(self.call_line("boom"))
            self.assertTrue(srv.drain(5))
        [reply] = self.replies(out)
        self.assertEqual(reply["result"], {"content": [{"type": "text", "text": "internal error"}],
                                           "isError": True})
        self.assertNotIn(b"must not reach", out.getvalue())
        self.assertIn("detail that must not reach the agent", "\n".join(logs.output))

    def test_a_result_that_is_not_a_dict_or_not_json_is_an_internal_error(self):
        srv, out = self.make(_tool("listy", lambda args: ["x"]),
                             _tool("nan", lambda args: {"ok": True, "x": float("nan")}))
        with self.assertLogs("qubes_mcp.server", level="ERROR"):
            srv.handle_line(self.call_line("listy", 1))
            srv.handle_line(self.call_line("nan", 2))
            self.assertTrue(srv.drain(5))
        for reply in self.replies(out):
            self.assertIs(reply["result"]["isError"], True)

    def test_drain_reports_a_call_still_running(self):
        release = threading.Event()
        srv, out = self.make(_tool("slow", lambda args: (release.wait(10), {"ok": True})[1]))
        srv.handle_line(self.call_line("slow"))
        with self.assertLogs("qubes_mcp.server", level="WARNING"):
            self.assertFalse(srv.drain(0.2))
        release.set()

    def test_a_closed_stdout_does_not_stop_the_server(self):
        srv, out = self.make()
        out.close()
        with self.assertLogs("qubes_mcp.server", level="ERROR"):
            srv.handle_line(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
        srv.handle_line(b'{"jsonrpc":"2.0","id":2,"method":"ping"}\n')

    def test_claimed_stdout_carries_only_protocol_lines(self):
        # main() moves fd 1 to stderr: prints and child processes land there.
        script = ("import os, sys\n"
                  "from qubes_mcp import server\n"
                  "out = server._claim_stdout()\n"
                  "print('stray print')\n"
                  "os.system('echo child process')\n"
                  "out.write(b'protocol\\n'); out.flush()\n")
        done = subprocess.run([sys.executable, "-c", script], cwd=str(PUBLIC_DIR),
                              env={**os.environ, "PYTHONPATH": str(PUBLIC_DIR)},
                              capture_output=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout, b"protocol\n")
        self.assertIn(b"stray print", done.stderr)
        self.assertIn(b"child process", done.stderr)


# --------------------------------------------------------------------------
# MCP protocol, over a real stdio subprocess
# --------------------------------------------------------------------------

class ProtocolTests(ServerCase):
    def test_initialize_echoes_each_supported_version(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                proc = self.start_server(version=None)
                reply = proc.request("initialize", {"protocolVersion": version, "capabilities": {},
                                                    "clientInfo": {"name": "t", "version": "0"}})
                self.assertEqual(reply["result"], {
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "qubes-mcp", "version": qubes_mcp.__version__},
                })
                self.assertEqual(proc.close(), 0)

    def test_initialize_answers_the_latest_version_otherwise(self):
        proc = self.start_server(version=None)
        for params in ({"protocolVersion": "1999-01-01"}, {}, {"protocolVersion": 20250618}):
            with self.subTest(params=params):
                reply = proc.request("initialize", params)
                self.assertEqual(reply["result"]["protocolVersion"], "2025-06-18")

    def test_structured_content_only_on_2025_06_18(self):
        self.fake.answer({"qmcp.GetPoolStats": {"json": {"ok": True, "ai_managed_bytes_used": 5}}})
        for version in VERSIONS:
            with self.subTest(version=version):
                proc = self.start_server(version=version)
                result = proc.call("qubes_get_pool_stats")["result"]
                self.assertEqual(self.result_of({"result": result}),
                                 {"ok": True, "ai_managed_bytes_used": 5})
                if version == "2025-06-18":
                    self.assertEqual(result["structuredContent"],
                                     {"ok": True, "ai_managed_bytes_used": 5})
                else:
                    self.assertNotIn("structuredContent", result)

    def test_tools_list(self):
        proc = self.start_server()
        listed = proc.request("tools/list")["result"]["tools"]
        self.assertEqual([t["name"] for t in listed], EXPECTED_TOOLS)
        for entry in listed:
            with self.subTest(tool=entry["name"]):
                self.assertEqual(set(entry), {"name", "description", "inputSchema"})
                self.assertTrue(entry["description"].strip())
                schema = entry["inputSchema"]
                self.assertEqual(schema["type"], "object")
                self.assertIs(schema["additionalProperties"], False)
                self.assertLessEqual(set(schema.get("required", [])), set(schema["properties"]))

    def test_ping(self):
        proc = self.start_server(version=None)
        self.assertEqual(proc.request("ping")["result"], {})

    def test_unknown_method(self):
        proc = self.start_server()
        for method in ("resources/list", "prompts/list", "logging/setLevel"):
            reply = proc.request(method)
            self.assert_error(reply, server.METHOD_NOT_FOUND, reply["id"], method)

    def test_notifications_get_no_reply(self):
        proc = self.start_server()
        proc.notify("notifications/cancelled", {"requestId": 99, "reason": "test"})
        proc.notify("notifications/made-up")
        proc.notify("ping")
        # A tool call without an id is not executed.
        proc.notify("tools/call", {"name": "qubes_list"})
        proc.send({"jsonrpc": "2.0", "id": "after", "method": "ping"})
        self.assertEqual(proc.recv()["id"], "after")
        self.assertEqual(self.fake.calls(), [])

    def test_client_responses_are_ignored(self):
        proc = self.start_server()
        proc.send({"jsonrpc": "2.0", "id": 77, "result": {}})
        proc.send({"jsonrpc": "2.0", "id": 78, "error": {"code": 1, "message": "x"}})
        proc.send({"jsonrpc": "2.0", "id": "after", "method": "ping"})
        self.assertEqual(proc.recv()["id"], "after")

    def test_parse_errors(self):
        proc = self.start_server()
        for raw in (b"{not json\n", b"\xff\xfe\n", b"[1, 2\n", b'{"a": NaN}\n',
                    b"9" * 5000 + b"\n", b"[" * 100000 + b"\n"):
            with self.subTest(raw=raw[:20]):
                proc.send_raw(raw)
                self.assertEqual(proc.recv(), {"jsonrpc": "2.0", "id": None,
                                               "error": {"code": -32700, "message": "parse error"}})
        self.assertEqual(proc.request("ping")["result"], {})

    def test_blank_lines_are_ignored(self):
        proc = self.start_server()
        proc.send_raw(b"\n   \n\r\n")
        proc.send({"jsonrpc": "2.0", "id": "after", "method": "ping"})
        self.assertEqual(proc.recv()["id"], "after")

    def test_invalid_requests(self):
        proc = self.start_server()
        cases = [
            ({"jsonrpc": "2.0", "id": 1}, 1),                        # no method
            ({"jsonrpc": "1.0", "id": 2, "method": "ping"}, 2),
            ({"id": 3, "method": "ping"}, 3),                        # no jsonrpc
            ({"jsonrpc": "2.0", "id": 4, "method": 7}, 4),
            ({"jsonrpc": "2.0", "id": 5, "method": "ping", "params": 3}, 5),
            ({"jsonrpc": "2.0", "id": None, "method": "ping"}, None),
            ({"jsonrpc": "2.0", "id": True, "method": "ping"}, None),
            ({"jsonrpc": "2.0", "id": 1.5, "method": "ping"}, None),
            ({"jsonrpc": "2.0", "id": [1], "method": "ping"}, None),
            (7, None),
            ("ping", None),
        ]
        for message, reply_id in cases:
            with self.subTest(message=message):
                proc.send(message)
                self.assert_error(proc.recv(), server.INVALID_REQUEST, reply_id)

    def test_string_and_integer_ids_are_echoed(self):
        proc = self.start_server()
        for msg_id in ("abc", 0, -5, 2 ** 40):
            proc.send({"jsonrpc": "2.0", "id": msg_id, "method": "ping"})
            self.assertEqual(proc.recv(), {"jsonrpc": "2.0", "id": msg_id, "result": {}})

    def test_bad_tools_call_params(self):
        proc = self.start_server()
        cases = [
            ({"name": "qubes_device_list"}, "unknown tool: 'qubes_device_list'"),
            ({"name": "qubes_install_pkg", "arguments": {}}, "unknown tool"),
            ({}, "params.name"),
            ({"name": 5}, "params.name"),
            ({"name": "qubes_list", "arguments": [1]}, "arguments must be an object"),
        ]
        for params, fragment in cases:
            with self.subTest(params=params):
                reply = proc.request("tools/call", params)
                self.assert_error(reply, server.INVALID_PARAMS, reply["id"], fragment)
        reply = proc.request("tools/call", [1, 2])
        self.assert_error(reply, server.INVALID_PARAMS, reply["id"], "params must be an object")
        self.assertEqual(self.fake.calls(), [])

    def test_invalid_arguments(self):
        proc = self.start_server()
        cases = [
            ("qubes_run", {"name": "ai-a", "cmd": ["id"], "timeout": True},
             "argument 'timeout': expected integer, got boolean"),
            ("qubes_spawn", {"name": "ai-a", "template": "ai-t", "private_size": True},
             "got boolean"),
            ("qubes_events", {"duration": 1.5}, "got number"),
            ("qubes_list", {"verbose": True}, "unknown argument 'verbose'"),
            ("qubes_start", {}, "missing required argument 'name'"),
            ("qubes_spawn", {"name": "ai-a", "template": "ai-t", "klass": "TemplateVM"},
             "must be one of"),
            ("qubes_feature_set", {"name": "ai-a", "feature": "service.x", "value": None},
             "got null"),
            ("qubes_propose_project_edit", {"title": "t", "project": "osint", "quota": "lots"},
             "argument 'quota': 'lots' is not a size"),
            ("qubes_propose_project_edit", {"title": "t", "project": "osint", "quota": 0},
             "argument 'quota': must be more than zero bytes"),
            ("qubes_propose_project", {**MINIMAL_PROPOSALS["qubes_propose_project"],
                                       "quota": True}, "got boolean"),
            ("qubes_propose_project", {**MINIMAL_PROPOSALS["qubes_propose_project"],
                                       "lead": {"from": "steal", "qube": "x"}},
             "argument 'lead'.from: must be one of"),
            ("qubes_propose_lead", {"title": "t", "project": "osint", "keep_old": "no"},
             "argument 'keep_old': expected boolean or null, got string"),
            ("qubes_propose_project_delete", {"title": "t", "project": "osint", "type": "x"},
             "unknown argument 'type'"),
            ("qubes_proposals", {"id": False}, "got boolean"),
        ]
        for tool, arguments, fragment in cases:
            with self.subTest(tool=tool, arguments=arguments):
                reply = proc.call(tool, arguments)
                self.assert_error(reply, server.INVALID_PARAMS, reply["id"], fragment)
                self.assertTrue(reply["error"]["message"].startswith(
                    f"invalid arguments for {tool}: "), reply)
        self.assertEqual(self.fake.calls(), [])

    def test_batch(self):
        proc = self.start_server()
        proc.send([
            {"jsonrpc": "2.0", "id": "a", "method": "ping"},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": "b", "method": "tools/call", "params": {"name": "qubes_list"}},
            {"jsonrpc": "2.0", "id": "c", "method": "no/such/method"},
            5,
        ])
        replies = proc.recv()
        self.assertIsInstance(replies, list)
        self.assertEqual([r["id"] for r in replies], ["a", "b", "c", None])
        self.assertEqual(replies[0]["result"], {})
        self.assertEqual(self.result_of(replies[1]), {"ok": True, "qubes": []})
        self.assertEqual(replies[2]["error"]["code"], server.METHOD_NOT_FOUND)
        self.assertEqual(replies[3]["error"]["code"], server.INVALID_REQUEST)

    def test_empty_batch(self):
        proc = self.start_server()
        proc.send([])
        self.assert_error(proc.recv(), server.INVALID_REQUEST, None, "empty batch")

    def test_a_batch_of_notifications_gets_no_reply(self):
        proc = self.start_server()
        proc.send([{"jsonrpc": "2.0", "method": "notifications/initialized"},
                   {"jsonrpc": "2.0", "method": "notifications/cancelled"}])
        proc.send({"jsonrpc": "2.0", "id": "after", "method": "ping"})
        self.assertEqual(proc.recv()["id"], "after")

    def test_a_slow_events_call_does_not_block_a_fast_call(self):
        self.fake.answer({"qmcp.AIManagedEvents": {"sleep": 2.5, "json": {"ok": True, "events": []}}})
        proc = self.start_server()
        start = time.monotonic()
        proc.send({"jsonrpc": "2.0", "id": "slow", "method": "tools/call",
                   "params": {"name": "qubes_events", "arguments": {"duration": 2}}})
        proc.send({"jsonrpc": "2.0", "id": "fast", "method": "tools/call",
                   "params": {"name": "qubes_list"}})
        first = proc.recv()
        self.assertEqual(first["id"], "fast")
        self.assertLess(time.monotonic() - start, 2.0)
        second = proc.recv()
        self.assertEqual(second["id"], "slow")
        self.assertEqual(self.result_of(second), {"ok": True, "events": []})

    def test_clean_exit_on_eof(self):
        proc = self.start_server()
        self.assertEqual(proc.close(timeout=10), 0)
        quiet = self.start_server(version=None)
        self.assertEqual(quiet.close(timeout=10), 0)
        self.assertEqual(quiet.stdout_lines, [])

    def test_an_in_flight_call_is_answered_after_eof(self):
        self.fake.answer({"qmcp.RunInAIManaged": {"sleep": 1, "json": {"ok": True, "rc": 0}}})
        proc = self.start_server()
        proc.send({"jsonrpc": "2.0", "id": "last", "method": "tools/call",
                   "params": {"name": "qubes_run", "arguments": {"name": "ai-a", "cmd": ["true"]}}})
        proc.proc.stdin.close()
        reply = proc.recv()
        self.assertEqual(reply["id"], "last")
        self.assertEqual(self.result_of(reply), {"ok": True, "rc": 0})
        self.assertEqual(proc.close(timeout=10), 0)

    def test_stdout_carries_only_replies_while_logs_go_to_stderr(self):
        # A non-JSON reply from dom0 makes the transport log a warning.
        self.fake.answer({"qmcp.GetPoolStats": {"raw": "<html>not json</html>"},
                          "qmcp.RunInAIManaged": {"json": {"ok": True, "rc": 0,
                                                           "stdout": "café \u0085\nend"}}})
        proc = self.start_server()
        self.assertEqual(self.result_of(proc.call("qubes_get_pool_stats")), REFUSED)
        result = self.result_of(proc.call("qubes_run", {"name": "ai-a", "cmd": ["cat"]}))
        self.assertEqual(result["stdout"], "café \u0085\nend")
        self.assertEqual(proc.close(), 0)
        self.assertEqual(proc.foreign_lines, [])
        self.assertEqual(len(proc.stdout_lines), 3)        # initialize + two calls
        self.assertIn("not JSON", proc.stderr_text())


# --------------------------------------------------------------------------
# Tools, over the protocol, against the fake client
# --------------------------------------------------------------------------

D = "disp1234"
RUN_ARGS = {"template": "ai-dvm", "cmd": ["make", "test"], "timeout": 20, "stdin": "in"}
RUN_PAYLOAD = {"cmd": ["make", "test"], "shell": False, "timeout": 20, "stdin": "in"}
SPAWN = (A, "qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm"})
START = (A, LIFE, {"name": D, "action": "start"})
POLL = (A, PROP, {"name": D, "property": "power_state"})
RUN = (D, "qmcp.RunInAIManaged", RUN_PAYLOAD)
SHUTDOWN = (A, LIFE, {"name": D, "action": "shutdown"})
KILL = (A, LIFE, {"name": D, "action": "kill"})

_SPAWN_BASE = {"name": "ai-new", "template": "ai-tpl", "klass": "AppVM", "label": "gray"}
_RULES = "action=accept proto=tcp dstports=443\naction=drop\n"

PAYLOAD_CASES = [
    ("qubes_list", {}, [(A, "qmcp.ListAIManagedQubes", None)]),
    ("qubes_spawn", {"name": "ai-new", "template": "ai-tpl"},
     [(A, "qmcp.SpawnAIManagedQube", _SPAWN_BASE)]),
    ("qubes_spawn", {"name": "ai-new", "template": "ai-tpl", "private_size": None},
     [(A, "qmcp.SpawnAIManagedQube", _SPAWN_BASE)]),
    ("qubes_spawn", {"name": "ai-new", "template": "ai-tpl", "netvm": None},
     [(A, "qmcp.SpawnAIManagedQube", {**_SPAWN_BASE, "netvm": None})]),
    ("qubes_spawn", {"name": "ai-d", "template": "ai-dvm", "klass": "DispVM", "label": "red",
                     "netvm": "ai-gw", "private_size": 4294967296},
     [(A, "qmcp.SpawnAIManagedQube", {"name": "ai-d", "template": "ai-dvm", "klass": "DispVM",
                                      "label": "red", "netvm": "ai-gw",
                                      "private_size": 4294967296})]),
    ("qubes_state", {"name": "ai-a"},
     [(A, PROP, {"name": "ai-a", "property": p})
      for p in ("power_state", "netvm", "template", "provides_network")]),
    ("qubes_props_get", {"name": "ai-a", "properties": ["memory", "vcpus"]},
     [(A, PROP, {"name": "ai-a", "property": "memory"}),
      (A, PROP, {"name": "ai-a", "property": "vcpus"})]),
    ("qubes_props_set", {"name": "ai-a", "property": "memory", "value": 2048},
     [(A, "qmcp.SetPropertyAIManaged", {"name": "ai-a", "property": "memory", "value": 2048})]),
    ("qubes_props_set", {"name": "ai-a", "property": "netvm", "value": None},
     [(A, "qmcp.SetPropertyAIManaged", {"name": "ai-a", "property": "netvm", "value": None})]),
    ("qubes_start", {"name": "ai-a"}, [(A, LIFE, {"name": "ai-a", "action": "start"})]),
    ("qubes_shutdown", {"name": "ai-a"}, [(A, LIFE, {"name": "ai-a", "action": "shutdown"})]),
    ("qubes_shutdown", {"name": "ai-a", "force": True},
     [(A, LIFE, {"name": "ai-a", "action": "kill"})]),
    ("qubes_remove", {"name": "ai-a"}, [(A, LIFE, {"name": "ai-a", "action": "remove"})]),
    ("qubes_run", {"name": "ai-a", "cmd": ["id", "-u"]},
     [("ai-a", "qmcp.RunInAIManaged", {"cmd": ["id", "-u"], "shell": False, "timeout": 60,
                                        "stdin": ""})]),
    ("qubes_run", {"name": "ai-a", "cmd": "echo hi | wc -c", "shell": True, "timeout": 5,
                   "stdin": "x\n"},
     [("ai-a", "qmcp.RunInAIManaged", {"cmd": "echo hi | wc -c", "shell": True, "timeout": 5,
                                        "stdin": "x\n"})]),
    ("qubes_copy", {"source": "ai-a", "target": "ai-b", "path": "/srv/out.txt"},
     [("ai-a", "qmcp.CopyToAIManaged",
       {"target": "ai-b", "path": "/srv/out.txt", "timeout": 300})]),
    ("qubes_firewall_get", {"name": "ai-a"}, [("ai-a", "admin.vm.firewall.Get", "")]),
    ("qubes_firewall_set", {"name": "ai-a", "rules": _RULES},
     [("ai-a", "admin.vm.firewall.Set", _RULES), ("ai-a", "admin.vm.firewall.Reload", "")]),
    ("qubes_firewall_set", {"name": "ai-a", "rules": _RULES, "reload": False},
     [("ai-a", "admin.vm.firewall.Set", _RULES)]),
    ("qubes_clone", {"source": "ai-a", "name": "ai-a2"},
     [(A, "qmcp.CloneAIManagedQube", {"source": "ai-a", "name": "ai-a2"})]),
    ("qubes_spawn_disposable", {"template": "ai-dvm"},
     [(A, "qmcp.SpawnDisposableAIManaged", {"template": "ai-dvm"})]),
    ("qubes_run_disposable", RUN_ARGS, [SPAWN, START, POLL, RUN, KILL, POLL]),
    ("qubes_feature_set", {"name": "ai-a", "feature": "service.cups", "value": True},
     [(A, "qmcp.SetFeatureAIManaged", {"name": "ai-a", "feature": "service.cups", "value": True})]),
    ("qubes_feature_set", {"name": "ai-a", "feature": "vm-config.x", "value": 3},
     [(A, "qmcp.SetFeatureAIManaged", {"name": "ai-a", "feature": "vm-config.x", "value": 3})]),
    ("qubes_events", {"duration": 1},
     [(A, "qmcp.AIManagedEvents", {"duration": 1, "qube": None, "events": None})]),
    ("qubes_events", {"duration": 2, "qube": "ai-a", "events": ["domain-start", "property-set"]},
     [(A, "qmcp.AIManagedEvents", {"duration": 2, "qube": "ai-a",
                                   "events": ["domain-start", "property-set"]})]),
    ("qubes_get_pool_stats", {}, [(A, "qmcp.GetPoolStats", None)]),
] + [(name, arguments, [(A, SUBMIT, {"type": kind, **arguments})])
     for name, kind, arguments in (
        # Every field each proposal type takes, sent as given under its type,
        # with a quota in bytes. ProposalContractTests runs each of these
        # through dom0's own normalise().
        ("qubes_propose_project", "project-create", MINIMAL_PROPOSALS["qubes_propose_project"]),
        # An anonymous one: no label, a lead from a template; dom0 picks the label.
        ("qubes_propose_project", "project-create", {
            "title": "Anonymous research", "anonymous": True, "hub_sees": True,
            "lead": {"from": "template", "qube": "ai-tpl-g"}, "lead_netvm": "ai-tor",
            "model": "api.example.org:443", "networks": ["ai-tor"], "quota": 1024 ** 3}),
        ("qubes_propose_project", "project-create", {
            "title": "OSINT scraping", "label": "osint",
            "lead": {"from": "clone", "qube": "ai-agent"}, "lead_name": "ai-osint-boss",
            "lead_netvm": "none", "templates": ["ai-deb", "ai-dvm"],
            "networks": ["ai-tor", "none"], "quota": 512 * 1024 ** 2, "dump": True}),
        ("qubes_propose_project", "project-create", {
            "title": "Promote", "label": "web2", "lead": {"from": "promote", "qube": "ai-agent"},
            "lead_name": None, "lead_netvm": None, "templates": [], "networks": ["ai-gw"],
            "quota": 40 * GiB, "dump": False}),
        ("qubes_propose_project", "project-create", {
            "title": "With a model", "label": "res", "lead": {"from": "template", "qube": "deb"},
            "lead_netvm": "ai-gw", "networks": ["ai-gw"], "quota": 1, "model": "api.anthropic.com:443"}),
        ("qubes_propose_project", "project-create", {
            "title": "A self-hosted model", "label": "sealed",
            "lead": {"from": "template", "qube": "deb"}, "networks": ["none"], "quota": 1,
            "model_qube": "ai-hub-model"}),
        ("qubes_propose_project", "project-create", {
            "title": "A standalone lead", "label": "tools",
            "lead": {"from": "template", "qube": "deb"}, "lead_class": "standalone",
            "networks": ["none"], "quota": 40 * GiB}),
        ("qubes_propose_project_edit", "project-edit", MINIMAL_PROPOSALS["qubes_propose_project_edit"]),
        ("qubes_propose_project_edit", "project-edit", {
            "title": "Tor first", "project": "osint", "add_templates": ["ai-deb"],
            "remove_templates": ["ai-old"], "add_networks": ["ai-tor"],
            "remove_networks": ["none"], "default_network": "ai-tor", "quota": 1024 ** 4}),
        ("qubes_propose_project_edit", "project-edit", {
            "title": "Templates only", "project": "osint", "add_templates": ["ai-deb"],
            "default_network": None, "quota": None}),
        ("qubes_propose_dump", "project-dump", MINIMAL_PROPOSALS["qubes_propose_dump"]),
        ("qubes_propose_dump", "project-dump", {"title": "Hub sink", "project": "p00",
                                                "name": "hub-out"}),
        ("qubes_propose_dump", "project-dump", {"title": "Sink", "project": "p00", "name": None}),
        ("qubes_propose_lead", "project-lead", MINIMAL_PROPOSALS["qubes_propose_lead"]),
        ("qubes_propose_lead", "project-lead", {
            "title": "No lead", "project": "osint", "remove": True, "lead": None,
            "lead_name": None, "lead_netvm": None, "keep_old": None}),
        ("qubes_propose_lead", "project-lead", {
            "title": "Fresh lead", "project": "osint",
            "lead": {"from": "template", "qube": "debian-12-xfce"}, "keep_old": False}),
        ("qubes_propose_lead", "project-lead", {
            "title": "Keep the old lead", "project": "osint", "remove": False,
            "lead": {"from": "clone", "qube": "ai-agent"}, "lead_name": "ai-osint-lead2",
            "lead_netvm": "ai-gw", "keep_old": True}),
        ("qubes_propose_lead", "project-lead", {
            "title": "A new network", "project": "osint",
            "lead": {"from": "template", "qube": "deb"}, "lead_netvm": "ai-tor", "keep_old": True,
            "add_old_network": True, "model": "api.anthropic.com:443"}),
        ("qubes_propose_lead", "project-lead", {
            "title": "A sealed lead", "project": "osint",
            "lead": {"from": "template", "qube": "deb"}, "keep_old": False,
            "model_qube": "ai-hub-model"}),
        ("qubes_propose_lead", "project-lead", {
            "title": "No model qube", "project": "osint",
            "lead": {"from": "template", "qube": "deb"}, "keep_old": False, "model_qube": "none"}),
        ("qubes_propose_lead", "project-lead", {
            "title": "A standalone lead", "project": "osint",
            "lead": {"from": "template", "qube": "deb"}, "lead_class": "standalone",
            "keep_old": True}),
        ("qubes_propose_lead_firewall", "project-firewall",
         MINIMAL_PROPOSALS["qubes_propose_lead_firewall"]),
        ("qubes_propose_lead_firewall", "project-firewall", {
            "title": "Also the docs site", "project": "osint",
            "rules": ["action=accept proto=tcp dsthost=api.anthropic.com dstports=443",
                      "action=accept proto=tcp dsthost=docs.anthropic.com dstports=443",
                      "action=accept specialtarget=dns", "action=drop"]}),
        ("qubes_propose_lead_firewall", "project-firewall", {
            "title": "Self-hosted", "project": "osint", "model_qube": "ai-hub-model"}),
        ("qubes_propose_lead_firewall", "project-firewall", {
            "title": "No model qube", "project": "osint", "model_qube": "none"}),
        ("qubes_propose_project_delete", "project-delete",
         MINIMAL_PROPOSALS["qubes_propose_project_delete"]),
        ("qubes_propose_open", "qube-open", MINIMAL_PROPOSALS["qubes_propose_open"]),
        ("qubes_propose_open", "qube-open", {
            "title": "Update the model qube", "qube": "ai-hub-model", "for": "30m",
            "firewall": True}),
        ("qubes_propose_manage", "qube-manage", MINIMAL_PROPOSALS["qubes_propose_manage"]),
        ("qubes_propose_manage", "qube-manage", {
            "title": "Keep the model qube for good", "qube": "ai-hub-model"}),
        # shutdown omitted: dom0 stores true.
        ("qubes_propose_revoke", "qube-revoke", MINIMAL_PROPOSALS["qubes_propose_revoke"]),
        ("qubes_propose_revoke", "qube-revoke", {
            "title": "Hand it back running", "qube": "ai-hub-report", "shutdown": False}),
        ("qubes_propose_revoke", "qube-revoke", {
            "title": "Hand it back", "qube": "ai-osint-w2", "shutdown": True}),
        # null is "not given", as everywhere: stored as leaving it out is.
        ("qubes_propose_revoke", "qube-revoke", {
            "title": "Hand it back", "qube": "ai-osint-w2", "shutdown": None}),
        # remove true joins the normal form; false and null are left out, so
        # a proposal stored before 0.9.36 reads back as itself.
        ("qubes_propose_revoke", "qube-revoke", {
            "title": "Remove the qube I adopted", "qube": "ai-osint-w2", "remove": True}),
        ("qubes_propose_revoke", "qube-revoke", {
            "title": "Hand it back", "qube": "ai-osint-w2", "remove": False}),
        ("qubes_propose_packages", "template-install",
         MINIMAL_PROPOSALS["qubes_propose_packages"]),
        ("qubes_propose_packages", "template-install", {
            "title": "GTK and a compiler", "template": "ai-tpl-g",
            "packages": ["gir1.2-gtk-3.0", "g++", "python3-requests", "libc6-dev"]}),
     )
] + [
    ("qubes_proposals", {}, [(A, STATUS, {})]),
    ("qubes_proposals", {"id": None}, [(A, STATUS, {})]),
    ("qubes_proposals", {"id": 12}, [(A, STATUS, {"id": 12})]),
]
# A size string reaches dom0 in bytes; the expected payloads above give them so.
PAYLOAD_CASES += [
    ("qubes_propose_project", {**MINIMAL_PROPOSALS["qubes_propose_project"], "quota": "40G"},
     [(A, SUBMIT, {"type": "project-create",
                   **MINIMAL_PROPOSALS["qubes_propose_project"], "quota": 40 * GiB})]),
    ("qubes_propose_project_edit", {"title": "More disk", "project": "osint", "quota": "1T"},
     [(A, SUBMIT, {"type": "project-edit", "title": "More disk", "project": "osint",
                   "quota": 1024 ** 4})]),
]


class ToolCallTests(ServerCase):
    def setUp(self) -> None:
        super().setUp()
        self.proc = self.start_server()

    def call(self, tool: str, arguments=None) -> dict:
        return self.result_of(self.proc.call(tool, arguments))

    def test_every_tool_sends_the_right_target_service_and_payload(self):
        self.assertEqual({name for name, _, _ in PAYLOAD_CASES}, set(EXPECTED_TOOLS))
        for tool, arguments, expected in PAYLOAD_CASES:
            with self.subTest(tool=tool, arguments=arguments):
                self.fake.reset()
                self.call(tool, arguments)
                self.assertEqual(self.fake.calls(), expected)

    def test_a_refusal_passes_through_unchanged(self):
        refusal = {"ok": False, "error": "netvm may only be set to null", "hint": ["operator"]}
        self.fake.answer({"qmcp.SetPropertyAIManaged": {"json": refusal}})
        reply = self.proc.call("qubes_props_set", {"name": "ai-a", "property": "netvm",
                                                   "value": "ai-gw"})
        self.assertEqual(self.result_of(reply), refusal)
        self.assertEqual(reply["result"]["structuredContent"], refusal)

    def test_transport_failures_reach_the_agent_as_the_opaque_refusal(self):
        for label, response in {"empty": {"raw": ""},
                                "garbage": {"raw": "<html>oops</html>", "stderr": "detail"},
                                "denied": {"raw": "", "stderr": "Request refused", "rc": 126},
                                "not an object": {"raw": "[]"}}.items():
            with self.subTest(label):
                self.fake.answer({"qmcp.GetPoolStats": response})
                self.assertEqual(self.call("qubes_get_pool_stats"), REFUSED)

    def test_a_timeout_out_of_range_is_refused_before_any_call(self):
        for tool, arguments in (("qubes_run", {"name": "ai-a", "cmd": ["true"]}),
                                ("qubes_copy", {"source": "ai-a", "target": "ai-b", "path": "/x"}),
                                ("qubes_run_disposable", {"template": "ai-dvm", "cmd": ["true"]})):
            for bad in (0, -29, 86401):
                with self.subTest(tool=tool, timeout=bad):
                    error = self.proc.call(tool, dict(arguments, timeout=bad))["error"]
                    self.assertEqual(error["code"], -32602)
                    self.assertIn("'timeout': must be from 1 to 86400", error["message"])
        self.assertEqual(self.fake.calls(), [])

    def test_invalid_target_names_never_reach_qrexec(self):
        for bad in ("dom0", "@adminvm", "a\n", "DOM0", "@dispvm", "@default", "", "-x", "a" * 32):
            for tool, arguments in (("qubes_run", {"name": bad, "cmd": ["id"]}),
                                    ("qubes_copy", {"source": bad, "target": "ai-b", "path": "/x"}),
                                    ("qubes_copy", {"source": "ai-a", "target": bad, "path": "/x"}),
                                    ("qubes_firewall_get", {"name": bad}),
                                    ("qubes_firewall_set", {"name": bad, "rules": "action=drop"})):
                with self.subTest(tool=tool, name=bad):
                    self.assertEqual(self.call(tool, arguments), REFUSED)
        self.assertEqual(self.fake.calls(), [])

    def test_props_get_reports_per_property_errors(self):
        missing = {"ok": False, "error": "property 'template' does not exist"}
        self.fake.answer({PROP: [{"match": {"property": "template"}, "json": missing}]})
        self.assertEqual(
            self.call("qubes_props_get", {"name": "ai-tpl",
                                          "properties": ["memory", "template", "vcpus"]}),
            {"ok": True, "values": {"memory": "memory-value", "vcpus": "vcpus-value"},
             "errors": {"template": "property 'template' does not exist"}})

    def test_props_get_returns_the_first_error_when_nothing_reads(self):
        first = {"ok": False, "error": "not found"}
        self.fake.answer({PROP: [{"match": {"property": "memory"}, "json": first},
                                 {"json": {"ok": False, "error": "something else"}}]})
        self.assertEqual(self.call("qubes_props_get", {"name": "ai-x",
                                                       "properties": ["memory", "vcpus"]}), first)
        self.fake.answer({PROP: {"raw": ""}})
        self.assertEqual(self.call("qubes_props_get", {"name": "ai-x",
                                                       "properties": ["memory"]}), REFUSED)

    def test_state_reports_per_property_errors(self):
        missing = {"ok": False, "error": "property 'template' does not exist"}
        self.fake.answer({PROP: [{"match": {"property": "template"}, "json": missing}]})
        self.assertEqual(self.call("qubes_state", {"name": "ai-tpl"}), {
            "ok": True, "name": "ai-tpl", "power_state": "Running", "netvm": "netvm-value",
            "provides_network": "provides_network-value",
            "errors": {"template": "property 'template' does not exist"}})

    def test_state_returns_the_first_error_when_nothing_reads(self):
        self.fake.answer({PROP: {"json": {"ok": False, "error": "not found"}}})
        self.assertEqual(self.call("qubes_state", {"name": "ai-x"}),
                         {"ok": False, "error": "not found"})

    def test_run_disposable_success(self):
        self.fake.answer({"qmcp.RunInAIManaged": {"json": {"ok": True, "rc": 3, "stdout": "o",
                                                           "stderr": "e"}}})
        self.assertEqual(self.call("qubes_run_disposable", RUN_ARGS),
                         {"ok": True, "name": D, "rc": 3, "stdout": "o", "stderr": "e"})
        # The kill is read back: ok:true only once the disposable reads Halted.
        self.assertEqual(self.fake.calls(), [SPAWN, START, POLL, RUN, KILL, POLL])
        self.assertNotIn(SHUTDOWN, self.fake.calls())       # a request the guest may ignore

    def test_run_disposable_failed_run_is_killed(self):
        self.fake.answer({"qmcp.RunInAIManaged": {"json": {"ok": False, "error": "no such file"}}})
        self.assertEqual(self.call("qubes_run_disposable", RUN_ARGS),
                         {"ok": False, "name": D, "stage": "run", "error": "no such file",
                          "teardown": "killed"})
        self.assertEqual(self.fake.calls(), [SPAWN, START, POLL, RUN, KILL, POLL])

    # A kill that dom0 keeps refusing is tried again for up to TEARDOWN_SECONDS;
    # those cases run in process with the waits shortened (DisposableTeardownTests).

    def test_run_disposable_failed_start_is_killed(self):
        self.fake.answer({LIFE: [{"match": {"action": "start"},
                                  "json": {"ok": False, "error": "out of memory"}}]})
        self.assertEqual(self.call("qubes_run_disposable", RUN_ARGS),
                         {"ok": False, "name": D, "stage": "start", "error": "out of memory",
                          "teardown": "killed"})
        self.assertEqual(self.fake.calls(), [SPAWN, START, KILL, POLL])

    def test_run_disposable_failed_spawn_stops_there(self):
        self.fake.answer({"qmcp.SpawnDisposableAIManaged": {"json": {"ok": False,
                                                                     "error": "not found"}}})
        self.assertEqual(self.call("qubes_run_disposable", RUN_ARGS),
                         {"ok": False, "stage": "spawn", "error": "not found"})
        self.assertEqual(self.fake.calls(), [SPAWN])

    def test_run_disposable_waits_until_running(self):
        self.fake.answer({PROP: {"sequence": [{"json": {"ok": True, "value": "Halted"}},
                                              {"json": {"ok": True, "value": "Running"}},
                                              {"json": {"ok": True, "value": "Halted"}}]}})
        self.assertTrue(self.call("qubes_run_disposable", RUN_ARGS)["ok"])
        self.assertEqual(self.fake.calls(), [SPAWN, START, POLL, POLL, RUN, KILL, POLL])

    def test_run_disposable_never_targets_a_bad_name_from_dom0(self):
        # dom0 answers every call about "dom0", a name outside AI space, "not found".
        self.fake.answer({"qmcp.SpawnDisposableAIManaged": {"json": {"ok": True, "name": "dom0"}},
                          LIFE: [{"match": {"name": "dom0"}, "json": GONE}],
                          PROP: [{"match": {"name": "dom0"}, "json": GONE}]})
        result = self.call("qubes_run_disposable", RUN_ARGS)
        self.assertEqual(result, {"ok": False, "name": "dom0", "stage": "start",
                                  "error": "not found", "teardown": "out of reach"})
        calls = self.fake.calls()
        self.assertNotIn("dom0", [target for target, _, _ in calls])
        self.assertEqual(calls[-1], (A, LIFE, {"name": "dom0", "action": "kill"}))

    def test_firewall_set_reload_failure(self):
        self.fake.answer({"admin.vm.firewall.Reload": {"raw": "", "rc": 1}})
        # The rules are in force: the reply must not say nothing changed.
        self.assertEqual(self.call("qubes_firewall_set", {"name": "ai-a", "rules": _RULES}),
                         {"ok": True, "reloaded": False,
                          "warning": "rules saved, reload failed: not found or refused"})

    def test_firewall_set_failure_skips_the_reload(self):
        # qubesd's in-band refusal says so, without its exception text; a
        # policy denial (empty reply) stays the opaque refusal.
        self.fake.answer({"admin.vm.firewall.Set": {"raw": "2\x00QubesException\x00\x00x\x00"}})
        self.assertEqual(self.call("qubes_firewall_set", {"name": "ai-a", "rules": _RULES}),
                         {"ok": False, "error": "firewall rules refused by qubesd"})
        self.assertEqual(self.fake.calls(), [("ai-a", "admin.vm.firewall.Set", _RULES)])
        # What qubesd 4.3 sends for a ruleset it cannot parse (measured on the
        # development box): no reply, exit 0, the exception only in its journal.
        self.fake.answer({"admin.vm.firewall.Set": {"raw": ""}})
        self.assertEqual(self.call("qubes_firewall_set", {"name": "ai-a", "rules": _RULES}),
                         {"ok": False, "error": "firewall rules refused by qubesd"})
        self.fake.answer({"admin.vm.firewall.Set": {"raw": "", "rc": 126}})
        self.assertEqual(self.call("qubes_firewall_set", {"name": "ai-a", "rules": _RULES}),
                         REFUSED)
        self.assertEqual(self.fake.calls(), [("ai-a", "admin.vm.firewall.Set", _RULES)] * 3)

    def test_firewall_results(self):
        self.assertEqual(self.call("qubes_firewall_set", {"name": "ai-a", "rules": _RULES}),
                         {"ok": True, "reloaded": True})
        self.assertEqual(self.call("qubes_firewall_set", {"name": "ai-a", "rules": _RULES,
                                                          "reload": False}),
                         {"ok": True, "reloaded": False})
        self.fake.answer({"admin.vm.firewall.Get": {"raw": "0\x00action=drop\n"}})
        self.assertEqual(self.call("qubes_firewall_get", {"name": "ai-a"}),
                         {"ok": True, "rules": "action=drop\n"})

    def test_a_submitted_proposal_comes_back_as_dom0_says(self):
        stored = {"ok": True, "id": 7, "sha256": "ab" * 32, "state": "pending",
                  "expires": "2026-10-09T12:00:00Z"}
        self.fake.answer({SUBMIT: {"json": stored}})
        for name, arguments in MINIMAL_PROPOSALS.items():
            with self.subTest(tool=name):
                self.assertEqual(self.call(name, arguments), stored)
        refusal = {"ok": False, "error": "invalid proposal: keep_old: say whether the old lead "
                                         "stays as a worker (true) or is removed with "
                                         "everything in it (false)"}
        self.fake.answer({SUBMIT: {"json": refusal}})
        self.assertEqual(self.call("qubes_propose_lead", {
            "title": "New lead", "project": "osint",
            "lead": {"from": "template", "qube": "debian-12-xfce"}}), refusal)

    def test_a_lead_proposing_gets_the_opaque_refusal(self):
        # The policy refuses a lead's call before dom0 runs: an empty reply.
        self.fake.answer({SUBMIT: {"raw": "", "stderr": "Request refused", "rc": 126},
                          STATUS: {"raw": "", "stderr": "Request refused", "rc": 126}})
        self.assertEqual(self.call("qubes_propose_project_delete",
                                   MINIMAL_PROPOSALS["qubes_propose_project_delete"]), REFUSED)
        self.assertEqual(self.call("qubes_proposals"), REFUSED)

    def test_proposal_status_comes_back_as_dom0_says(self):
        row = {"id": 3, "state": "failed", "type": "project-delete", "title": "Done",
               "submitted": "2026-10-02T09:00:00Z", "expires": "2026-10-09T09:00:00Z",
               "sha256": "cd" * 32}
        listing = {"ok": True, "proposals": [row]}
        one = {"ok": True, **row, "proposal": {"type": "project-delete", "title": "Done",
                                               "project": "osint"}}
        self.fake.answer({STATUS: [{"match": {"id": 3}, "json": one},
                                   {"json": listing}]})
        self.assertEqual(self.call("qubes_proposals"), listing)
        self.assertEqual(self.call("qubes_proposals", {"id": 3}), one)
        self.assertEqual(self.fake.calls(), [(A, STATUS, {}), (A, STATUS, {"id": 3})])


class ProposalContractTests(unittest.TestCase):
    """The proposal tools against dom0's own schema, qmcp.proposals, which is
    standard library only, so this runs wherever the rest does. dom0 decides
    what a proposal is; these fail when the tools and dom0 come apart."""

    @classmethod
    def setUpClass(cls) -> None:
        dom0 = str(PUBLIC_DIR / "dom0")
        if dom0 not in sys.path:
            sys.path.insert(0, dom0)
        from qmcp import fleet, proposals
        cls.proposals, cls.fleet = proposals, fleet

    def submitted(self):
        for tool, arguments, expected in PAYLOAD_CASES:
            for _, service, payload in expected:
                if service == SUBMIT:
                    yield tool, arguments, payload

    def test_one_tool_per_proposal_type(self):
        self.assertEqual(sorted(PROPOSAL_TYPES.values()), sorted(self.proposals.TYPES))
        self.assertEqual(set(PROPOSAL_TYPES), set(MINIMAL_PROPOSALS))

    def test_dom0_stores_every_payload_as_the_tool_sent_it(self):
        seen = set()
        for tool, arguments, payload in self.submitted():
            with self.subTest(tool=tool, arguments=arguments):
                self.assertEqual(payload["type"], PROPOSAL_TYPES[tool])
                normal = self.proposals.normalise(payload, "ai-")
                optional = self.proposals.OPTIONAL.get(payload["type"], frozenset())
                for key, value in payload.items():
                    if key in normal and value is None and normal[key] is not None:
                        # A field the normal form always carries (a revoke's
                        # shutdown): null is "not given", so it is stored
                        # exactly as leaving the field out stores it.
                        omitted = {k: v for k, v in payload.items() if k != key}
                        self.assertEqual(normal[key],
                                         self.proposals.normalise(omitted, "ai-")[key], key)
                    elif key in normal:
                        self.assertEqual(normal[key], value, key)
                    else:
                        # A field added in 0.9.21 is stored only when given:
                        # null (or a false tick) is "not given".
                        self.assertIn(key, optional)
                        self.assertIn(value, (None, False), key)
                seen.add(tool)
        self.assertEqual(seen, set(PROPOSAL_TYPES))

    def test_each_tool_takes_exactly_the_fields_dom0_takes(self):
        # A proposal's normal form names every field its type stores, which is
        # every field it accepts, unless dom0 took a field and dropped it: a
        # dom0 bug this cannot see.
        stored = {}
        for tool, arguments, payload in self.submitted():
            with self.subTest(tool=tool):
                normal = self.proposals.normalise(payload, "ai-")
                schema = tools.TOOLS[tool].input_schema["properties"]
                optional = self.proposals.OPTIONAL.get(payload["type"], frozenset())
                self.assertTrue(set(schema) | {"type"} >= set(normal) >= (set(schema) | {"type"}) - optional,
                                (set(schema), set(normal)))
                stored.setdefault(tool, set()).update(normal)
                with self.assertRaises(self.proposals.Invalid):
                    self.proposals.normalise({**payload, "extra": 1}, "ai-")
        # Across its cases, every field a tool takes reaches dom0's normal form.
        for tool, keys in stored.items():
            self.assertEqual(keys, set(tools.TOOLS[tool].input_schema["properties"]) | {"type"}, tool)

    def test_the_lead_source_is_dom0_s(self):
        for name in ("qubes_propose_project", "qubes_propose_lead"):
            with self.subTest(tool=name):
                lead = tools.TOOLS[name].input_schema["properties"]["lead"]
                self.assertEqual(lead["properties"]["from"]["enum"],
                                 list(self.proposals.LEAD_SOURCES))
                self.assertEqual(set(lead["properties"]), {"from", "qube"})
                self.assertEqual(sorted(lead["required"]), ["from", "qube"])

    def test_a_size_means_what_the_operator_s_quota_means(self):
        # Every string either side reads, read the same; every one either
        # refuses, refused by both, the 1 EiB bound included.
        for text in ("40G", "40g", "40GB", "40GiB", "40gib", " 40 G ", "512M", "1T", "8K",
                     "100B", "4096", "40iB", "40BB", "0", "0G", "", "G", "1.5G", "-1G",
                     "40X", "4O96", "40 G B", "1e9", "9" * 20, str(2 ** 60), str(2 ** 60 + 1),
                     "1048576T", "1048577T"):
            with self.subTest(text=text):
                try:
                    operator = self.fleet._quota(text)
                except self.fleet.ProjectError:
                    operator = None
                try:
                    tool = tools._size_bytes(text, "argument 'quota'")
                except tools.ArgumentError:
                    tool = None
                self.assertEqual(tool, operator)

    def test_a_size_past_twenty_digits_is_refused_here(self):
        # More than 20 digits is never read here; the operator's parser reads it
        # and the 1 EiB bound then refuses it, so the two still agree.
        text = "1" + "0" * 20
        self.assertEqual(self.fleet.parse_size(text), 10 ** 20)
        with self.assertRaises(self.fleet.ProjectError):
            self.fleet._quota(text)
        with self.assertRaises(tools.ArgumentError):
            tools._size_bytes(text, "argument 'quota'")


# --------------------------------------------------------------------------
# The qubes-mcp CLI
# --------------------------------------------------------------------------

class CliTests(FakeCase):
    def cli(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-W", "error::DeprecationWarning", "-m", "qubes_mcp.cli", *args],
            cwd=str(PUBLIC_DIR), env=self.fake.env(), capture_output=True, timeout=60)

    def test_list_tools(self):
        done = self.cli("list-tools")
        self.assertEqual(done.returncode, 0, done.stderr)
        lines = done.stdout.decode().splitlines()
        self.assertEqual([line.split()[0] for line in lines], EXPECTED_TOOLS)
        self.assertTrue(all(len(line.split(None, 1)) == 2 for line in lines))

    def test_key_value_arguments_parse_as_json_when_they_can(self):
        done = self.cli("qubes_run", "name=ai-a", 'cmd=["ls", "-l"]', "timeout=5",
                        "shell=false", "stdin=hello world")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout),
                         {"ok": True, "rc": 0, "stdout": "out\n", "stderr": ""})
        self.assertEqual(self.fake.calls(), [("ai-a", "qmcp.RunInAIManaged",
                                              {"cmd": ["ls", "-l"], "shell": False, "timeout": 5,
                                               "stdin": "hello world"})])

    def test_a_lone_surrogate_in_a_result_is_printed_escaped(self):
        # The call has run; its result must reach the caller, not a traceback.
        self.fake.answer({"qmcp.RunInAIManaged": {"raw": '{"ok": true, "rc": 0, '
                                                         '"stdout": "a\\ud800b", "stderr": ""}'}})
        done = self.cli("qubes_run", "name=ai-a", 'cmd=["id"]')
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(b'"stdout": "a\\ud800b"', done.stdout)

    def test_terminal_controls_in_a_result_are_printed_escaped(self):
        # C1 controls (U+009B is CSI), DEL, bidi overrides and line separators
        # from a qube's output never reach the terminal raw.
        out = "a\u009b2Jb\u007fc\u202ed\u2028e\u0085f"
        self.fake.answer({"qmcp.RunInAIManaged": {"raw": json.dumps(
            {"ok": True, "rc": 0, "stdout": out, "stderr": ""})}})
        done = self.cli("qubes_run", "name=ai-a", 'cmd=["id"]')
        self.assertEqual(done.returncode, 0, done.stderr)
        raw = done.stdout
        self.assertFalse(any(b > 0x7e or (b < 0x20 and b not in (0x0a,)) for b in raw), raw)
        self.assertEqual(json.loads(raw)["stdout"], out)

    def test_null_and_quoted_strings(self):
        self.assertEqual(self.cli("qubes_spawn", "name=ai-new", "template=ai-tpl",
                                  "netvm=null").returncode, 0)
        self.assertEqual(self.cli("qubes_props_set", "name=ai-a", "property=label",
                                  'value="null"').returncode, 0)
        self.assertEqual(self.cli("qubes_props_set", "name=ai-a", "property=label",
                                  "value=blue").returncode, 0)
        self.assertEqual(self.fake.calls(), [
            (A, "qmcp.SpawnAIManagedQube", {**_SPAWN_BASE, "netvm": None}),
            (A, "qmcp.SetPropertyAIManaged", {"name": "ai-a", "property": "label", "value": "null"}),
            (A, "qmcp.SetPropertyAIManaged", {"name": "ai-a", "property": "label", "value": "blue"}),
        ])

    def test_json_object_form(self):
        done = self.cli("qubes_shutdown", "--json", '{"name": "ai-a", "force": true}')
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.fake.calls(), [(A, LIFE, {"name": "ai-a", "action": "kill"})])

    def test_output_is_indented_json(self):
        self.fake.answer({"qmcp.GetPoolStats": {"json": {"ok": True, "ai_managed_bytes_used": 1}}})
        done = self.cli("qubes_get_pool_stats")
        self.assertEqual(done.stdout.decode(),
                         json.dumps({"ok": True, "ai_managed_bytes_used": 1}, indent=2) + "\n")

    def test_a_refusal_exits_1(self):
        self.fake.answer({LIFE: {"json": {"ok": False, "error": "busy"}}})
        done = self.cli("qubes_start", "name=ai-a")
        self.assertEqual(done.returncode, 1)
        self.assertEqual(json.loads(done.stdout), {"ok": False, "error": "busy"})
        self.fake.answer({"qmcp.GetPoolStats": {"raw": ""}})
        done = self.cli("qubes_get_pool_stats")
        self.assertEqual(done.returncode, 1)
        self.assertEqual(json.loads(done.stdout), REFUSED)

    def test_invalid_arguments_exit_2_and_reach_nothing(self):
        for args, fragment in (
                (("qubes_run", "name=ai-a", "cmd=ls", "timeout=true"), "got boolean"),
                (("qubes_start", "name=ai-a", "colour=red"), "unknown argument 'colour'"),
                (("qubes_start",), "missing required argument 'name'"),
                (("qubes_events", "duration=1.5"), "got number")):
            with self.subTest(args=args):
                done = self.cli(*args)
                self.assertEqual(done.returncode, 2)
                self.assertIn(fragment, done.stderr.decode())
                self.assertEqual(done.stdout, b"")
        self.assertEqual(self.fake.calls(), [])

    def test_usage_errors_exit_2(self):
        for args in ((), ("qubes_device_list",), ("qubes_start", "name"), ("qubes_start", "=x"),
                     ("qubes_start", "name=a", "name=b"), ("qubes_start", "--json"),
                     ("qubes_start", "--json", "[1]"), ("qubes_start", "--json", "{"),
                     ("qubes_start", "--json", '{"name": "a"}', "force=true"),
                     ("list-tools", "extra")):
            with self.subTest(args=args):
                self.assertEqual(self.cli(*args).returncode, 2)
        self.assertEqual(self.fake.calls(), [])

    def test_help(self):
        done = self.cli("--help")
        self.assertEqual(done.returncode, 0)
        self.assertIn(b"usage: qubes-mcp", done.stdout)
        done = self.cli("qubes_spawn", "--help")
        self.assertEqual(done.returncode, 0)
        self.assertIn(b"netvm", done.stdout)
        self.assertIn(b"required", done.stdout)
        done = self.cli("qubes_propose_lead", "--help")
        self.assertEqual(done.returncode, 0)
        self.assertIn(b"keep_old (boolean or null)", done.stdout)
        self.assertIn(b"lead (object or null)", done.stdout)

    def test_a_proposal_from_the_command_line(self):
        done = self.cli("qubes_propose_project", "title=Scrape OSINT", "label=osint",
                        'lead={"from": "template", "qube": "debian-12-xfce"}',
                        'networks=["ai-gw", "none"]', "quota=40G", "dump=true")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.fake.calls(), [(A, SUBMIT, {
            "type": "project-create", "title": "Scrape OSINT", "label": "osint",
            "lead": {"from": "template", "qube": "debian-12-xfce"},
            "networks": ["ai-gw", "none"], "quota": 40 * GiB, "dump": True})])

    def test_a_bad_quota_exits_2_and_reaches_nothing(self):
        for value, fragment in (("40X", "argument 'quota': '40X' is not a size"),
                                ("0", "argument 'quota': must be more than zero bytes"),
                                ("true", "got boolean")):
            with self.subTest(value=value):
                done = self.cli("qubes_propose_project_edit", "title=t", "project=osint",
                                f"quota={value}")
                self.assertEqual(done.returncode, 2)
                self.assertIn(fragment, done.stderr.decode())
                self.assertEqual(done.stdout, b"")
        self.assertEqual(self.fake.calls(), [])


if __name__ == "__main__":
    unittest.main()
