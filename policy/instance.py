"""The policy file of a second qmcp instance, from the default instance's file.

    python3 instance.py NAME [DEFAULT_FILE] > 30-qmcp-NAME.policy

The default instance's file, 30-qmcp.policy, is the source and is installed as
it is. Instance NAME's is the same file with the instance's names swapped in:
every tag goes under NAME- (ai-managed -> NAME-managed, qmcp-lead-p01 ->
NAME-lead-p01), its own qubes become qmcp-mgmt-NAME and mcp-control-NAME, and
policy.Get reads 30-qmcp-NAME. qmcp.* service names stay: they are the same
services. Run it outside dom0; dom0 only copies the result in and checks it
with qrexec's parser.

A name the table misses would leave a rule on the default instance's tags in
NAME's file, which grants across instances, so render() refuses to finish
while any rule still names a default name. Standard library only.
"""
from __future__ import annotations

import pathlib
import re
import sys

NAME_RE = re.compile(r"\A[a-z][a-z0-9]{0,7}\Z")
#: "tpl" because qmcp-mgmt-tpl is the default instance's template: instance
#: tpl's qmcp-mgmt would take its name, and its grants with it.
RESERVED = frozenset({"ai", "qmcp", "mcp", "created", "disp", "audiovm", "guivm",
                      "relayvm", "anon", "dm", "tpl", "hub", "whonix", "sdwdate"})
#: The default instance's badge words after "qmcp-", matched whole. A badge
#: outside them is refused by render(), so a new badge cannot slip through.
BADGE_RE = re.compile(r"\A(lead|blocked|guarded|quarantine|birth|adopt|use|proxy"
                      r"|(?:lead|proj|dump|model)-p(?:0[0-9]|1[0-5]))\Z")
#: The same words, for prose (comments grant nothing; a prefix is enough).
BADGES = ("lead", "proj", "dump", "model", "blocked", "guarded", "quarantine",
          "birth", "adopt", "use", "proxy", "owner")
QUBES = {"mcp-control": "mcp-control-{n}", "qmcp-mgmt": "qmcp-mgmt-{n}",
         "qmcp-mgmt-tpl": "qmcp-mgmt-tpl-{n}"}
#: Rule tokens that name no instance and stay as they are.
NEUTRAL = re.compile(r"\A(@anyvm|@adminvm|@default|@dispvm|dom0|sys-usb|\*"
                     r"|@type:(?:AppVM|StandaloneVM|DispVM|TemplateVM|RemoteVM))\Z")
#: Methods whose argument is a tag name, renamed like any tag.
TAG_METHODS = frozenset({"admin.vm.tag.Set", "admin.vm.tag.Remove", "admin.vm.tag.Get"})
#: Any other argument: "*", the empty "+", or a name with no hyphen (a
#: property, a volume, a port), which no instance's names can take.
PLAIN_ARG = re.compile(r"\A(\*|\+|\+[a-z0-9_]+)\Z")
#: Whonix's feature names, which every instance's file names as they are.
FIXED_ARGS = frozenset({("admin.vm.feature.Set", "+whonix-gw"),
                        ("admin.vm.feature.Remove", "+whonix-gw"),
                        ("admin.vm.feature.Set", "+tag-created-vm-with")})
#: Shared by every instance, never renamed: the tag every qmcp-mgmt wears; the
#: markers every held or blocked qube and every AI qube wear beside their own
#: badges, which every
#: file keeps its own sources out of whichever sorts first; and the fixed-name
#: 1.x tags 2.0 only takes off; and Whonix's own tags, which every instance
#: puts on as stock Qubes does.
SHARED_TAGS = frozenset({"mcp-mgmt", "mcp-held", "mcp-ai", "anon-vm", "whonix-updatevm",
                         "qmcp-stopped", "qmcp-hubblind", "qmcp-anon", "qmcp-open",
                         "qmcp-open-fw", "ai-exec", "ai-net", "ai-full"})
#: Line ends other than "\n" (Python's universal newlines, which qrexec reads
#: the file with) and other control characters: refused, so a "\r" inside a
#: comment cannot hide a rule from render() and the leftover check.
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\x85\u2028\u2029]")


class RenderError(ValueError):
    pass


def check_name(name: str) -> str:
    if not NAME_RE.match(name or ""):
        raise RenderError(f"instance name {name!r}: lowercase letters and digits, "
                          "a letter first, at most 8")
    if name in RESERVED:
        raise RenderError(f"instance name {name!r} is reserved")
    for default, form in QUBES.items():
        if form.format(n=name) in QUBES:
            raise RenderError(f"instance name {name!r}: {form.format(n=name)} is the "
                              f"default instance's")
    return name


def _tag(tag: str, n: str) -> str:
    if tag in SHARED_TAGS:
        return tag
    if tag in ("ai-managed", "ai-dump"):
        return f"{n}-{tag[3:]}"
    if tag.startswith("qmcp-") and BADGE_RE.match(tag[5:]):
        return f"{n}-{tag[5:]}"
    raise RenderError(f"unknown tag {tag!r}: add it to the table")


def _token(tok: str, n: str) -> str:
    if tok in QUBES:
        return QUBES[tok].format(n=n)
    for pre in ("@dispvm:@tag:", "@tag:"):
        if tok.startswith(pre):
            return pre + _tag(tok[len(pre):], n)
    if NEUTRAL.match(tok):
        return tok
    raise RenderError(f"unknown name {tok!r}: add it to the table")


def _rule(line: str, n: str) -> str:
    fields = line.split()
    if line.lstrip().startswith("!"):
        raise RenderError(f"a directive cannot be rendered: {line.strip()!r}")
    if len(fields) < 5:
        raise RenderError(f"not a rule: {line.strip()!r}")
    svc, arg, src, dst, action, *params = fields
    if svc == "policy.Get" and arg == "+30-qmcp":
        arg = f"+30-qmcp-{n}"
    elif svc in TAG_METHODS and arg.startswith("+"):
        arg = "+" + _tag(arg[1:], n)
    elif not PLAIN_ARG.match(arg) and (svc, arg) not in FIXED_ARGS:
        raise RenderError(f"unknown argument {arg!r} of {svc}: add it to the table")
    out = [svc, arg, _token(src, n), _token(dst, n), action]
    for p in params:
        key, eq, val = p.partition("=")
        out.append(f"{key}={_token(val, n)}" if eq and key in ("target", "default_target") else p)
    # Keep each run of whitespace (not the columns: a longer name pushes the
    # fields after it right), so a diff against the default file reads.
    return re.sub(r"\S+", lambda m, it=iter(out): next(it), line)


_AI_TAG = re.compile(r"(?<![\w.-])(ai-managed|ai-dump)(?![\w-])")
_BADGE = re.compile(r"(?<![\w.-])qmcp-((?:%s)[\w-]*)" % "|".join(BADGES))
_QUBE = re.compile(r"(?<![\w.-])(qmcp-mgmt-tpl|qmcp-mgmt|mcp-control)(?![\w-])")
_FILE = re.compile(r"30-qmcp\.policy")


def _comment(line: str, n: str) -> str:
    """Comments grant nothing; they are renamed so instance n's file reads true."""
    line = _AI_TAG.sub(lambda m: f"{n}-{m.group(1)[3:]}", line)
    line = _BADGE.sub(lambda m: f"{n}-{m.group(1)}", line)
    line = _QUBE.sub(lambda m: QUBES[m.group(1)].format(n=n), line)
    line = _FILE.sub(f"30-qmcp-{n}.policy", line)
    return line.replace("the default instance", f"instance {n}")


def render(text: str, name: str) -> str:
    n = check_name(name)
    out = []
    bad = _CONTROL.search(text)
    if bad:
        raise RenderError(f"control character {bad.group()!r} in the file")
    lines = text.split("\n")
    for i, body in enumerate(lines):
        line = body + ("\n" if i < len(lines) - 1 else "")
        if not body.strip():
            out.append(line)
        elif body.lstrip().startswith("#"):
            out.append(_comment(body, n) + line[len(body):])
        else:
            out.append(_rule(body, n) + line[len(body):])
    result = "".join(out)
    leftover = default_names_in_rules(result)
    if leftover:
        raise RenderError(f"default names left in rules: {sorted(leftover)[:5]}")
    return result


def default_names_in_rules(text: str) -> set[str]:
    """Every default-instance name a rule line of `text` still carries."""
    found = set()
    for line in text.split("\n"):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        for tok in re.split(r"[\s=:+]+", line):
            if tok in ("ai-managed", "ai-dump", "30-qmcp", *QUBES) or (
                    tok.startswith("qmcp-") and tok[5:].startswith(BADGES)):
                found.add(tok)
    return found


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3):
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    src = pathlib.Path(argv[2]) if len(argv) == 3 else pathlib.Path(__file__).with_name("30-qmcp.policy")
    try:
        sys.stdout.write(render(src.read_text(), argv[1]))
    except RenderError as exc:
        print(f"instance.py: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
