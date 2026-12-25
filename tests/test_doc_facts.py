"""The docs against the code: every `qmcp ...` command the README shows
resolves in the command's own parser, and the counts the docs give (tools,
services, proposal kinds, the policy check's questions) are the code's."""
from __future__ import annotations

import argparse
import pathlib
import re
import shlex
import sys
import unittest

PUBLIC_DIR = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PUBLIC_DIR))
sys.path.insert(0, str(PUBLIC_DIR / "mgmt"))

from qubes_mcp import tools  # noqa: E402
from qmcp import cli, policyread, proposals, services  # noqa: E402

README = (PUBLIC_DIR / "README.md").read_text()
#: Commands 2.0 removed, which only the README's "Coming from 1.2?" may name.
REMOVED = {"open", "seal", "export", "import", "migrate", "gateway enroll", "gateway set",
           "gateway remove", "project audit", "project unblock", "template install",
           "template prepare", "template refresh", "audit verify"}
#: Words in a command that stand for something the reader fills in.
PLACEHOLDER = re.compile(r"\A(\.\.\.|[A-Z][A-Z0-9_]*(\.\.\.)?|\[.*|.*\]|<.*>)\Z")


def _sections(text: str) -> list:
    """(heading, body) of each `## ` section."""
    parts = re.split(r"^## (.+)$", text, flags=re.M)
    return list(zip(parts[1::2], parts[2::2]))


#: A fenced block, any info string (sh, console, text, ...), indented or not.
FENCE = re.compile(r"^[ \t]*```[^\n`]*\n(.*?)^[ \t]*```", flags=re.M | re.S)


def _qmcp_in(text: str) -> list:
    """The `qmcp ...` commands one line of code or one inline span holds: the
    line itself, after a `sudo` or a `$ ` prompt, and any quoted argument of a
    `qvm-run` that is one (`qvm-run -p qmcp-mgmt 'qmcp check'`)."""
    text = " ".join(text.split())
    out = []
    bare = re.sub(r"\A(?:\$ )?(?:sudo )?", "", text)
    if bare.startswith("qmcp "):
        out.append(bare)
    if "qvm-run" in text:
        for single, double in re.findall(r"'([^']*)'|\"([^\"]*)\"", text):
            quoted = re.sub(r"\A(?:sudo )?", "", (single or double).strip())
            if quoted.startswith("qmcp "):
                out.append(quoted)
    return out


def _commands(body: str) -> list:
    """Every `qmcp ...` in an inline code span or a line of a fenced block
    (_qmcp_in), with comments and continuation lines folded."""
    found = []
    for block in FENCE.findall(body):
        block = block.replace("\\\n", " ")
        for line in block.splitlines():
            found += _qmcp_in(line.split("#", 1)[0])
    for span in re.findall(r"`([^`]+)`", FENCE.sub("", body)):
        found += _qmcp_in(span)
    return found


def _subparsers(parser):
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action.choices
    return None


def _resolve(words: list) -> tuple:
    """(the parser the words reach, the command path, the words left)."""
    parser, path = cli.build_parser(), []
    while words:
        choices = _subparsers(parser)
        if choices is None or words[0] not in choices:
            break
        path.append(words[0])
        parser = choices[words.pop(0)]
    return parser, path, words


class ReadmeCommands(unittest.TestCase):
    def check(self, command: str, removed_ok: bool) -> list:
        """Problems with one README command, as strings."""
        words = shlex.split(command)[1:]
        if not words or PLACEHOLDER.match(words[0]):
            return []
        # `project list|show|create`: each alternative on its own.
        if "|" in words[1 if len(words) > 1 else 0]:
            at = 1 if len(words) > 1 and "|" in words[1] else 0
            out = []
            for alt in words[at].split("|"):
                out += self.check(shlex.join(["qmcp"] + words[:at] + [alt] + words[at + 1:]),
                                  removed_ok)
            return out
        parser, path, rest = _resolve(list(words))
        name = " ".join(path + rest[:1]) if _subparsers(parser) is not None else " ".join(path)
        if _subparsers(parser) is not None or not path:
            if removed_ok and (name in REMOVED or " ".join(words[:2]) in REMOVED
                               or words[0] in REMOVED):
                return []
            return [f"{command!r}: no such command ({name})"]
        known = set(parser._option_string_actions)
        out = []
        # A word given as a positional choice (`audit tail|rotate|status`).
        positionals = [a for a in parser._actions if not a.option_strings and a.choices]
        words_left = [w for w in rest if not w.startswith("-")]
        if positionals and words_left and not PLACEHOLDER.match(words_left[0]):
            if words_left[0] not in positionals[0].choices:
                name = " ".join(path + words_left[:1])
                if not (removed_ok and name in REMOVED):
                    out.append(f"{command!r}: no such command ({name})")
        for word in rest:
            if word.startswith("-"):
                option = word.split("=", 1)[0]
                if option not in known:
                    out.append(f"{command!r}: {' '.join(path)} has no option {option}")
        return out

    def test_every_command_the_readme_shows_resolves(self):
        problems, seen = [], 0
        for heading, body in _sections(README):
            migrating = heading.startswith("Coming from")
            for command in _commands(body):
                seen += 1
                problems += self.check(command, removed_ok=migrating)
        self.assertGreater(seen, 30)
        self.assertEqual(problems, [], "\n".join(problems))

    def test_the_check_has_teeth(self):
        self.assertTrue(self.check("qmcp audit verify", removed_ok=False))
        self.assertTrue(self.check("qmcp project create x --no-such-option", removed_ok=False))
        self.assertFalse(self.check("qmcp audit verify", removed_ok=True))
        self.assertFalse(self.check("qmcp project list|show", removed_ok=False))
        self.assertTrue(self.check("qmcp project list|nope", removed_ok=False))

    def test_commands_are_found_in_every_form(self):
        body = ("Run `qvm-run -p qmcp-mgmt 'qmcp\nlist --nope'` and `sudo qmcp audit verify`.\n"
                "```console\nqmcp project create x --bad\n```\n"
                "  ```text\n  sudo qmcp gateway enroll y\n  ```\n"
                "```\nqvm-run -p qmcp-mgmt \"qmcp settings --wrong\"  # note\n```\n")
        self.assertEqual(sorted(_commands(body)),
                         sorted(["qmcp list --nope", "qmcp audit verify",
                                 "qmcp project create x --bad", "qmcp gateway enroll y",
                                 "qmcp settings --wrong"]))
        for command in _commands(body):
            self.assertTrue(self.check(command, removed_ok=False), command)


WORDS = {w: i for i, w in enumerate(
    "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen "
    "fifteen sixteen seventeen eighteen nineteen".split())}
TENS = {w: 10 * i for i, w in enumerate(
    "twenty thirty forty fifty sixty seventy eighty ninety".split(), start=2)}


def _number(word: str):
    """The number a count word is (digits, words, or a hyphenated
    `twenty-two`), or None."""
    word = word.lower()
    if word.isdigit():
        return int(word)
    if word in WORDS or word in TENS:
        return WORDS.get(word, TENS.get(word))
    tens, _, unit = word.partition("-")
    if tens in TENS and 1 <= WORDS.get(unit, 0) <= 9:
        return TENS[tens] + WORDS[unit]
    return None


def _numberish(word: str) -> bool:
    """Whether a word that is no number still looks like a count (a digit in
    it, or a number word as one of its hyphenated parts): a count the test
    could not read, which must fail rather than pass unchecked."""
    parts = word.lower().split("-")
    return any(c.isdigit() for c in word) or any(p in WORDS or p in TENS for p in parts)


def _texts() -> list:
    """(file, text) of CLAUDE.md, README.md, CHANGELOG.md's newest entry and
    the policy baseline's README, whitespace folded."""
    out = []
    for name in ("CLAUDE.md", "README.md", "CHANGELOG.md",
                 "tests/data/upstream-policy-4.3/README.md"):
        text = (PUBLIC_DIR / name).read_text()
        if name == "CHANGELOG.md":
            starts = [m.start() for m in re.finditer(r"^## \[", text, flags=re.M)]
            text = text[starts[0]:starts[1]]
        out.append((name, " ".join(text.split())))
    return out


def _counts(noun: str, texts=None) -> list:
    """(file, number, match) for every "<number> <noun>" in _texts(); a number
    in words counts. A count word it cannot read raises AssertionError."""
    out = []
    for name, text in (texts if texts is not None else _texts()):
        for m in re.finditer(r"\b([\w-]+) (?:`qmcp\.\*` )?" + noun + r"\b(?! of principal)", text):
            n = _number(m.group(1))
            if n is not None:
                out.append((name, n, m))
            elif _numberish(m.group(1)):
                raise AssertionError(f"{name}: a count the test cannot read: {m.group(0)!r}")
    return out


def _service_problems(texts, total: int, lead: int) -> list:
    """Each services count against what its phrase says it counts: a lead's
    ("C: N services", "N services (C)", "N of ... M services", "a lead calls
    N") is the lead's; "N services" that many with "proposal" just after is
    the ones a lead does not call; any other is all of them."""
    bad = []
    for name, n, m in _counts("services", texts):
        text = m.string
        before, after = text[max(0, m.start() - 4):m.start()], text[m.end():m.end() + 40]
        if before.endswith("C: ") or after.startswith(" (C)"):
            want = lead
        elif n == total - lead and n != total and "proposal" in after:
            continue
        else:
            want = total
        if n != want:
            bad.append(f"{name}: {m.group(0)!r} is {n}, the code's is {want}")
    for name, text in texts:
        for m in re.finditer(r"\b([\w-]+) of (?:its|`qmcp-mgmt`'s) [\w-]+ services\b"
                             r"|\ba lead calls ([\w-]+)", text, flags=re.I):
            word = m.group(1) or m.group(2)
            n = _number(word)
            if n is None and _numberish(word):
                bad.append(f"{name}: a count the test cannot read: {m.group(0)!r}")
            elif n is not None and n != lead:
                bad.append(f"{name}: {m.group(0)!r} is {n}, a lead calls {lead}")
    return bad


class DocCounts(unittest.TestCase):
    def test_tools(self):
        got = _counts("tools")
        self.assertTrue(got)
        self.assertEqual({n for _, n, _ in got}, {len(tools.TOOLS)}, got)

    def lead_services(self) -> tuple:
        policy = (PUBLIC_DIR / "policy" / "30-qmcp.policy").read_text()
        lead = len(re.findall(r"^qmcp\.\S+\s+\*\s+@tag:qmcp-lead\s+qmcp-mgmt\s+allow$", policy,
                              flags=re.M))
        return len(services.SERVICES), lead

    def test_services(self):
        total, lead = self.lead_services()
        self.assertEqual((total, lead), (11, 9))
        self.assertIn(total, {n for _, n, _ in _counts("services")})
        bad = _service_problems(_texts(), total, lead)
        self.assertEqual(bad, [], "\n".join(bad))

    def test_the_services_check_has_teeth(self):
        total, lead = self.lead_services()
        for text in ("calls 9 services in all", "LEAD C: 11 services", "through 11 services (C)",
                     "a lead calls ten", "nine of its ten services", "ten of its eleven services",
                     "two services, the lifecycle ones", "twenty-too services"):
            with self.subTest(text):
                try:
                    bad = _service_problems([("X", text)], total, lead)
                except AssertionError:
                    bad = ["unreadable"]
                self.assertTrue(bad)
        for text in ("eleven `qmcp.*` services", "C: 9 services", "through nine services (C)",
                     "nine of its eleven services", "a lead calls 9", "two proposal services",
                     "two services, the proposal ones"):
            with self.subTest(text):
                self.assertEqual(_service_problems([("X", text)], total, lead), [])

    def test_numbers_in_words_and_hyphens(self):
        self.assertEqual([_number(w) for w in ("22", "eleven", "twenty-two", "Thirty-four",
                                               "forty")], [22, 11, 22, 34, 40])
        self.assertIsNone(_number("the"))
        with self.assertRaises(AssertionError):
            _counts("tools", [("X", "it has twenty-too tools")])
        with self.assertRaises(AssertionError):
            _counts("tools", [("X", "it has 22a tools")])
        self.assertEqual([n for _, n, _ in _counts("tools", [("X", "twenty-two tools")])], [22])

    def test_proposal_kinds(self):
        got = _counts("kinds")
        self.assertTrue(got)
        self.assertEqual({n for _, n, _ in got}, {len(proposals.TYPES)}, got)

    def test_policy_questions(self):
        got = _counts("questions")
        self.assertTrue(got)
        self.assertEqual({n for _, n, _ in got}, {len(policyread.CLAIMS)}, got)


if __name__ == "__main__":
    unittest.main()
