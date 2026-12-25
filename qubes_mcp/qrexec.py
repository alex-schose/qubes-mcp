"""qrexec transport for the qubes-mcp tools.

Every call leaves the hub (or a project's lead) through qrexec-client-vm, in one of three shapes:

- call_qmcp:    a qmcp.* service in qmcp-mgmt (named, `mgmt()`); JSON in, JSON out.
- call_shell:   Qubes' own qubes.VMShell in a named qube, as root (the policy's
                `user=root`), with one wrapper line that runs an argv under a
                time limit and ends its output with a trailer (`shell_line`).
- call_admin:   an admin.* method aimed at a named qube; Admin API framing.

Every failure the transport itself can produce collapses to exactly
{"ok": false, "error": "not found or refused"}: a policy refusal, a qube that
does not exist, a crashed service, empty stdout, output that is not a JSON
object, a timeout, a client binary that cannot be started. This is a security
property. A distinct answer per cause would let the agent tell "refused" from
"does not exist", which is an existence oracle for qubes it must not see, and
raw exception text can carry qmcp-mgmt's internals. qmcp-mgmt's own refusals
arrive as JSON objects and pass through unchanged.

Two answers are not that refusal, and neither is an oracle, because each can
only follow a call the policy allowed and its far end answered or worked on:
a reply longer than MAX_REPLY gives {"ok": false, "error": "reply too large"};
and the caller of call_qmcp or call_shell may name its own reply for a call
that got no answer in time (a create that qmcp-mgmt may still finish, a
command still running in its qube). A refused call, or one to a qube that
does not exist, is answered at once, so a timeout is no oracle either. A
shell call counts as answered only when its output ends in the wrapper's
trailer, which a refusal (qrexec-client-vm's exit status 126, no output) never
writes.
"""
from __future__ import annotations

import json
import logging
import os
import re
import selectors
import shlex
import subprocess
import threading
import time
from dataclasses import dataclass

log = logging.getLogger(__name__)

DEFAULT_CLIENT = "/usr/lib/qubes/qrexec-client-vm"
# The qube the qmcp.* services answer from. The default instance's name is
# fixed and documented, so naming it tells AI nothing. Instance N's hub,
# `mcp-control-N` (its name in N's policy file), finds `qmcp-mgmt-N` from its
# own name; a lead of instance N is started with QUBES_MCP_MGMT=qmcp-mgmt-N,
# which also overrides the hub's. A wrong answer fails closed: each
# instance's policy names its own hub and leads, and refuses everyone else.
DEFAULT_MGMT = "qmcp-mgmt"
MGMT_ENV = "QUBES_MCP_MGMT"
HUB_HEAD = "mcp-control-"
QUBESDB_READ = "/usr/bin/qubesdb-read"
# An instance name, as qmcp-mgmt's own rule has it: lowercase letters and
# digits, a letter first, at most 8 (tests/test_server.py holds the two in step).
_INSTANCE_RE = re.compile(r"\A[a-z][a-z0-9]{0,7}\Z")
#: The same reserved words as qmcp-mgmt's (tests/test_server.py holds them in step).
_INSTANCE_RESERVED = frozenset({"ai", "qmcp", "mcp", "created", "disp", "audiovm", "guivm",
                                "relayvm", "anon", "dm", "tpl", "hub", "whonix", "sdwdate"})
_own_name_cache: list = []
_own_name_warned: list = []
# The test suite points this at a fake client. Whoever can set the server's
# environment already controls the process, so the override widens nothing.
CLIENT_ENV = "QUBES_MCP_QREXEC_CLIENT"

REFUSED = "not found or refused"
TOO_LARGE = "reply too large"

# The longest reply read, in bytes, stdout and stderr together. qubes_run hands
# back whatever a command in a qube prints, so the qube decides the size; a
# reply is held, decoded and serialised for the agent, each a copy, and an
# unbounded one lets any qube the hub or a lead operates exhaust that server's
# memory.
MAX_REPLY = 16 * 1024 * 1024


def _own_name() -> str:
    """This qube's name from qubesdb, kept once read; "" when it cannot be
    read, which is not kept (the next call reads again) and is logged once."""
    if not _own_name_cache:
        try:
            r = subprocess.run([QUBESDB_READ, "/name"], capture_output=True, timeout=10,
                               stdin=subprocess.DEVNULL)
            name = r.stdout.decode("ascii", "replace").strip() if r.returncode == 0 else ""
        except (OSError, subprocess.TimeoutExpired):
            name = ""
        if not name:
            if not _own_name_warned:
                _own_name_warned.append(True)
                log.warning("this qube's name could not be read from qubesdb; the qmcp-mgmt "
                            "called is %s unless %s names another", DEFAULT_MGMT, MGMT_ENV)
            return ""
        _own_name_cache.append(name)
    return _own_name_cache[0]


def mgmt() -> str:
    """The qmcp-mgmt qube this server calls, or "" when the setting is no
    qube name (every call to it is then the opaque refusal): QUBES_MCP_MGMT
    when it is set, else `qmcp-mgmt-N` in a qube named `mcp-control-N`, else
    the default instance's."""
    name = os.environ.get(MGMT_ENV)
    if not name:
        own = _own_name()
        n = own[len(HUB_HEAD):] if own.startswith(HUB_HEAD) else ""
        name = (f"{DEFAULT_MGMT}-{n}" if _INSTANCE_RE.match(n) and n not in _INSTANCE_RESERVED
                else DEFAULT_MGMT)
    return name if _valid_target(name) else ""


def refused() -> dict:
    """The one opaque refusal. A fresh dict each time, so no caller can mutate a shared one."""
    return {"ok": False, "error": REFUSED}


def too_large() -> dict:
    return {"ok": False, "error": TOO_LARGE}


def client_path() -> str:
    return os.environ.get(CLIENT_ENV) or DEFAULT_CLIENT


# The shape a tool-supplied qube name must have before it may become a qrexec
# TARGET (qubes_run, the firewall tools). A Qubes VM name is a letter
# followed by up to 30 more of [A-Za-z0-9_.-] (Qubes' own 31-character limit).
# Anything else (a qrexec @-token such as @adminvm, @dispvm or @tag:..., the
# plain-name special target `dom0`, whitespace, argv metacharacters, empty, or
# overlong) is refused BEFORE any qrexec call, so an agent-supplied name cannot
# ride a policy line meant for another target, and cannot inject an option into
# qrexec-client-vm's argv. This is defence in depth in the untrusted process: a
# compromised hub or lead bypasses it, which is why the dom0 policy is scoped on its
# own. `dom0` passes the charset, so it is denied explicitly, in any letter case.
# \A ... \Z, not ^...$: Python's `$` also matches just before a trailing
# newline, so `^...$` would accept "dom0\n" and forward the newline to
# qrexec-client-vm, past both the charset and the reserved-name check.
_VALID_TARGET_RE = re.compile(r"\A[a-zA-Z][a-zA-Z0-9_.-]{0,30}\Z")
_RESERVED_TARGETS = {"dom0"}


def _valid_target(name) -> bool:
    return (isinstance(name, str)
            and _VALID_TARGET_RE.match(name) is not None
            and name.lower() not in _RESERVED_TARGETS)


def _reject_constant(token: str):
    # json.loads accepts NaN/Infinity by default; they are not JSON.
    raise ValueError(f"non-JSON constant {token}")


def _encode(payload: dict | None) -> bytes:
    # ensure_ascii (the default) keeps the request pure ASCII whatever it carries.
    return b"" if payload is None else json.dumps(payload).encode("ascii")


# qubes_run derives its wait from an agent-chosen
# integer, and subprocess raises OverflowError for an absurd one (10**30). Clamp instead,
# past the longest wait a tool asks for (a day, and its margin), so a call
# never gives up before the command in the qube has.
_MAX_WAIT = 86400.0 + 60
_CHUNK = 65536

# What _run returns, besides a CompletedProcess, when no whole reply was read.
_FAILED = None              # the client could not run, or its pipe broke
_TIMED_OUT = "timed out"    # no complete reply within the timeout
_OVERSIZE = "too large"     # the reply passed MAX_REPLY


def _feed(pipe, data: bytes, target: str, service: str) -> None:
    """Write the request and close the client's stdin, in a thread of its own:
    a client that answers before it has read the whole request would otherwise
    block on a full stdout pipe while this process blocks writing its stdin."""
    try:
        with pipe:
            pipe.write(data)
    except OSError as exc:
        # The client exited, or was killed, before it read everything: its
        # answer (or its absence) decides the call.
        log.info("qrexec %s -> %s: request not fully written: %s", service, target,
                 type(exc).__name__)


def _read(proc, deadline: float, with_stderr: bool = False):
    """stdout (and stderr, with `with_stderr`) until EOF: a bytearray, or a
    pair of them, _OVERSIZE once together past MAX_REPLY, or _TIMED_OUT at the
    deadline. Read in chunks, so at most MAX_REPLY plus one chunk is ever
    held, and handed back without a copy."""
    bufs = {proc.stdout.fileno(): bytearray()}
    if with_stderr:
        bufs[proc.stderr.fileno()] = bytearray()
    held = 0
    with selectors.DefaultSelector() as selector:
        for fd in bufs:
            selector.register(fd, selectors.EVENT_READ)
        open_fds = set(bufs)
        while open_fds:
            left = deadline - time.monotonic()
            if left <= 0:
                return _TIMED_OUT
            for key, _ in selector.select(left):
                chunk = os.read(key.fd, _CHUNK)
                if not chunk:
                    selector.unregister(key.fd)
                    open_fds.discard(key.fd)
                    continue
                bufs[key.fd] += chunk
                held += len(chunk)
                if held > MAX_REPLY:
                    return _OVERSIZE
    out = bufs[proc.stdout.fileno()]
    return (out, bufs[proc.stderr.fileno()]) if with_stderr else out


def _run(target: str, service: str, stdin: bytes, timeout: float,
         with_stderr: bool = False):
    """Run qrexec-client-vm once. Returns the CompletedProcess, or _FAILED,
    _TIMED_OUT or _OVERSIZE (the callers turn each into a fixed reply).

    stderr goes to /dev/null unless `with_stderr` (a shell call, whose
    stderr is the command's): a pipe nobody reads would stall a client that
    writes much there, and one read into memory counts against MAX_REPLY with
    stdout. The client is killed on any outcome but a complete reply from a
    client that then exits by the deadline."""
    timeout = min(timeout, _MAX_WAIT)
    deadline = time.monotonic() + timeout
    try:
        proc = subprocess.Popen([client_path(), target, service], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE if with_stderr else subprocess.DEVNULL)
    except (subprocess.SubprocessError, OSError, ValueError) as exc:
        # Operator-side detail only: stderr, never the agent.
        log.warning("qrexec %s -> %s failed: %s: %s", service, target, type(exc).__name__, exc)
        return _FAILED
    writer = threading.Thread(target=_feed, args=(proc.stdin, stdin, target, service),
                              name="qubes-mcp-qrexec-stdin", daemon=True)
    writer.start()
    outcome = _FAILED
    lagged = False
    try:
        outcome = _read(proc, deadline, with_stderr)
        if isinstance(outcome, (bytearray, tuple)):
            # stdout is closed, so the reply is whole; give the client what is
            # left to exit. One that does not is killed, and the reply stands
            # with no exit status known.
            proc.wait(timeout=max(deadline - time.monotonic(), 0.001))
    except subprocess.TimeoutExpired:
        lagged = True
        log.info("qrexec %s -> %s: whole reply read, client still running at the deadline",
                 service, target)
    except OSError as exc:
        log.warning("qrexec %s -> %s failed: %s: %s", service, target, type(exc).__name__, exc)
        outcome = _FAILED
    finally:
        if lagged or not isinstance(outcome, (bytearray, tuple)):
            proc.kill()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            log.warning("qrexec %s -> %s: client did not exit after a kill", service, target)
        proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
        writer.join(timeout=5)
    if outcome is _TIMED_OUT:
        log.warning("qrexec %s -> %s: no answer within %.0fs", service, target, timeout)
        return _TIMED_OUT
    if outcome is _OVERSIZE:
        log.warning("qrexec %s -> %s: reply too large (over %d bytes); client killed", service,
                    target, MAX_REPLY)
        return _OVERSIZE
    if outcome is _FAILED:
        return _FAILED
    # A client killed after its reply has no exit status of its own: None,
    # which call_admin, the one caller that reads it, refuses.
    out, err = outcome if with_stderr else (outcome, None)
    return subprocess.CompletedProcess(proc.args, None if lagged else proc.returncode,
                                       out, err)


def _no_reply(proc, on_timeout: dict | None = None) -> dict | None:
    """The fixed reply for a call that produced no reply to parse, else None."""
    if proc is _OVERSIZE:
        return too_large()
    if proc is _TIMED_OUT and on_timeout is not None:
        return dict(on_timeout)
    if proc is _FAILED or proc is _TIMED_OUT:
        return refused()
    return None


def _decode(stdout: bytes | bytearray, service: str) -> dict:
    """Parse a qmcp.* reply: exactly one JSON object, else the opaque refusal.

    The exit status is deliberately not consulted. The qmcp-mgmt services print a
    JSON refusal and exit 1, and that refusal ("pool cap exceeded", say) is
    meant to reach the agent. A policy denial or a crash leaves stdout empty or
    unparseable, and collapses here.
    """
    try:
        # Not stripped: json.loads skips surrounding whitespace itself, and a
        # strip would copy a reply that may be MAX_REPLY long.
        text = stdout.decode("utf-8")
    except UnicodeDecodeError:
        log.warning("qrexec %s: reply is not UTF-8", service)
        return refused()
    if not text or text.isspace():
        # The normal shape of a policy denial, so not worth a warning.
        log.info("qrexec %s: empty reply", service)
        return refused()
    try:
        obj = json.loads(text, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        log.warning("qrexec %s: reply is not JSON (%d bytes)", service, len(stdout))
        return refused()
    if not isinstance(obj, dict):
        log.warning("qrexec %s: reply is JSON but not an object", service)
        return refused()
    return obj


def call_qmcp(service: str, payload: dict | None = None, timeout: float = 60.0, *,
              on_timeout: dict | None = None) -> dict:
    """Invoke a qmcp.* service in qmcp-mgmt and return its JSON reply.

    Convention: every qmcp.* service writes one JSON object to stdout,
    {"ok": true, ...} or {"ok": false, "error": "..."}. Qube names travel in the
    payload, where qmcp-mgmt checks them; the target is qmcp-mgmt itself.

    `on_timeout`: the reply to give, in place of the opaque refusal, when no
    answer came within `timeout`. qmcp-mgmt goes on with a call whose client
    gave up, so a create may yet make its qube; the caller says so with fixed
    text.
    """
    target = mgmt()
    if not target:
        return refused()
    proc = _run(target, service, _encode(payload), timeout)
    failed = _no_reply(proc, on_timeout)
    if failed is not None:
        return failed
    return _decode(proc.stdout, service)


#: Qubes' own service that runs its stdin with /bin/bash in the target qube;
#: the policy line that allows it says `user=root`.
VMSHELL = "qubes.VMShell"
#: The first word of the trailer the wrapper line writes after the command's
#: output: `\n<mark> <exit status> <k>\n`, where k is 1 if the time limit
#: killed it, 0 if not, `?` if it ended with 137 and /proc/uptime did not read
#: (so whether the limit killed it is unknown), and `n` if the command was never
#: started (see NOT_STARTED).
SHELL_MARK = "__qmcp_end"
_TRAILER_RE = re.compile(rb"\n" + SHELL_MARK.encode() + rb" ([0-9]{1,3}) ([01n?])\n\Z")
#: The limits the kernel puts on an exec's arguments, which the wrapper line's
#: `exec /bin/bash -c` meets in the qube: one word, its NUL counted, at most
#: MAX_ARG_STRLEN (32 pages, 131072 bytes on Linux), and every word with its NUL
#: and its 8-byte pointer, the environment's too, within ARG_MAX (a quarter of
#: the stack limit: 2 MiB under the usual 8 MiB). A larger exec fails with E2BIG
#: and writes no trailer, which the caller could only read as the refusal. So
#: the hub refuses before sending: a word over MAX_WORD, or the whole argv
#: (bash, the script and `qmcp` included) over MAX_ARGV, half the usual ARG_MAX,
#: which leaves root's environment in the qube 1 MiB.
MAX_WORD = 128 * 1024 - 1
MAX_ARGV = 1024 * 1024
TOO_BIG = ("command too large: a word of 128 KiB or more, or arguments over 1 MiB in "
           "total; pass large data on stdin")
#: Seconds `timeout` waits, past the limit, before its KILL is sent again.
KILL_AFTER = 5
#: Why the wrapper did not start the command, by the status its `n` trailer
#: carries. Each follows a call the policy allowed into a qube that exists and
#: answered, so naming it is no oracle.
NOT_STARTED = {
    125: "the command was not started: the qube could not make a temporary directory "
         "(mktemp -d failed)",
    126: "the command was not started: the qube has no GNU coreutils `timeout` that takes "
         "--kill-after (a busybox or minimal userland), which the time limit needs",
}


#: Read by the wrapper line for its clock; a test points it elsewhere.
UPTIME = "/proc/uptime"


def _body(limit: int) -> str:
    """The wrapper's script for a limit of `limit` seconds (shell_line)."""
    mark = SHELL_MARK
    body = ("exec 3>&2 2>/dev/null; "
            f"t=$(mktemp -d) || {{ printf \"\\n{mark} 125 n\\n\"; exit 125; }}; "
            f"timeout -s KILL --kill-after=1 9 true </dev/null >/dev/null "
            f"|| {{ rm -rf \"$t\"; printf \"\\n{mark} 126 n\\n\"; exit 126; }}; "
            f"s=; e=; read -r s _ <{UPTIME}; "
            f"timeout -s KILL --kill-after={KILL_AFTER} {limit} \"$@\" >\"$t/o\" 2>\"$t/e\" 3>&-; "
            f"rc=$?; read -r e _ <{UPTIME}; s=${{s/./}}; e=${{e/./}}; k=0; "
            "if [ \"$rc\" = 137 ]; then if [[ $s =~ ^[0-9]+$ && $e =~ ^[0-9]+$ ]]; then "
            f"if (( 10#$e - 10#$s >= {limit * 100} )); then k=1; fi; else k=\"?\"; fi; fi; "
            "cat \"$t/o\"; cat \"$t/e\" >&3; rm -rf \"$t\"; "
            f"printf \"\\n{mark} %s %s\\n\" \"$rc\" \"$k\"; exit \"$rc\"")
    return body


def argv_too_big(argv: list, seconds: int) -> bool:
    """Whether the exec the wrapper line makes in the qube (bash, `-c`, the
    script, `qmcp`, then `argv`) passes the kernel's limits as this module
    counts them (MAX_WORD, MAX_ARGV): each word with its NUL and its 8-byte
    pointer."""
    words = [b"/bin/bash", b"-c", _body(int(seconds)).encode(), b"qmcp"] + [
        str(w).encode("utf-8", errors="surrogateescape") for w in argv]
    return (any(len(w) > MAX_WORD for w in words)
            or sum(len(w) + 1 + 8 for w in words) > MAX_ARGV)


def shell_line(argv: list, seconds: int) -> bytes:
    """The one line qubes.VMShell's bash runs before the command's stdin (the
    rest of the call's stdin is the command's: bash reads its script a byte at
    a time from the pipe, measured on Qubes 4.3).

    The line's first word is `exec`: the shell reading the stream is replaced
    by a `bash -c` whose script is a constant and whose arguments are `argv`,
    so nothing that fails later can hand the rest of the stream to a shell
    (an `exec` that fails ends a non-interactive bash). The script checks that
    `timeout` is GNU coreutils' (a busybox one rejects --kill-after), runs
    `argv` under `timeout -s KILL`, so at the limit the command's process
    group is killed (a descendant that left it with setsid survives); its
    stdout and stderr go to files in the qube, printed once it has ended, so a
    descendant that keeps them open cannot hold the call open (measured);
    then the trailer. The limit killed it when the status is 137 and `seconds`
    have passed on /proc/uptime (monotonic; no `date`, whose %N a busybox
    lacks): a command that kills itself sooner is its own exit. Every number
    is checked to be digits before any arithmetic, so the trailer is always
    written; a 137 with an uptime that did not read is `?`, unknown. bash's
    own messages go nowhere, the command's stderr to the caller's stderr.
    An argv the exec could not take (argv_too_big) is a ValueError."""
    if not argv:
        raise ValueError("an empty command")
    if argv_too_big(argv, seconds):
        raise ValueError(TOO_BIG)
    body = _body(int(seconds))
    assert "'" not in body
    words = " ".join(shlex.quote(str(w)) for w in argv)
    return f"exec /bin/bash -c '{body}' qmcp {words}\n".encode()


@dataclass(frozen=True)
class ShellRun:
    """A command the wrapper line ran to its end, or killed at its limit."""
    rc: int
    timed_out: bool
    stdout: bytes
    stderr: bytes


def call_shell(qube: str, argv: list, seconds: int, stdin: bytes = b"", *,
               timeout: float, on_timeout: dict | None = None):
    """Run `argv` as root in the NAMED qube through qubes.VMShell (`shell_line`),
    feeding it `stdin`. The policy decides whether the caller may reach the
    qube. Returns a ShellRun, or a fixed reply: the opaque refusal for a name
    that is not a qube name (no subprocess is started), a refused call, a
    qube that does not exist and any output without the trailer; TOO_BIG for
    an argv the qube's exec could not take (no subprocess is started); the
    NOT_STARTED reason when the wrapper did not start the command; an unknown
    end when the command ended with 137 and the qube's clock did not read;
    "reply too large"; `on_timeout` (else the refusal) when nothing came
    within `timeout`."""
    if not _valid_target(qube):
        # Byte-identical to a policy denial, so a rejected name is no
        # validation oracle; no subprocess is started.
        return refused()
    if argv_too_big(argv, seconds):
        # Judged on the argv alone, before any call, so it says nothing of
        # the qube; sent, it would fail in the qube's exec with no trailer.
        return {"ok": False, "error": TOO_BIG}
    proc = _run(qube, VMSHELL, shell_line(argv, seconds) + stdin, timeout, with_stderr=True)
    failed = _no_reply(proc, on_timeout)
    if failed is not None:
        return failed
    out = bytes(proc.stdout)
    match = _TRAILER_RE.search(out)
    if match is None:
        # A refusal writes nothing; a wrapper that did not reach its end (a
        # qube with no qrexec agent, a command that killed its shell) no
        # trailer either: neither ran to an answer.
        log.info("qrexec %s -> %s: no trailer in the reply", VMSHELL, qube)
        return refused()
    if match.group(2) == b"n":
        why = NOT_STARTED.get(int(match.group(1)))
        if why is None:
            log.info("qrexec %s -> %s: an unknown not-started status", VMSHELL, qube)
            return refused()
        return {"ok": False, "error": why}
    if match.group(2) == b"?":
        return {"ok": False, "error": f"the command ended with {int(match.group(1))}; whether "
                                      "by the time limit is unknown (the qube's /proc/uptime "
                                      "did not read)"}
    return ShellRun(int(match.group(1)), match.group(2) == b"1", out[:match.start()],
                    bytes(proc.stderr or b""))


def call_admin(method: str, vm_name: str, payload: bytes = b"", timeout: float = 60.0, *,
               in_band: dict | None = None) -> dict:
    """Invoke an admin.* qrexec method aimed at a named qube (the firewall
    methods). Returns {"ok": true, "stdout": "<payload>"} or the opaque refusal.

    Admin API framing: a reply starts with a status byte and a NUL, b"0\\x00" on
    success or b"2\\x00<exception>..." on an in-band failure, followed by the
    payload. The header is stripped on success. An in-band failure, or an
    empty reply from a call that exited 0 (qubesd's answer to an exception
    its handler did not catch), collapses to the opaque refusal, or gives
    `in_band` when the caller names one: qubesd sends either only for a call
    the policy allowed, into a qube that exists, so naming it is no oracle;
    its exception text is never forwarded.
    A reply without the header is refused: every allowed admin.* call is
    answered by qubesd (`target=@adminvm`), which always frames its replies.
    """
    if not _valid_target(vm_name):
        return refused()
    proc = _run(vm_name, method, payload, timeout)
    failed = _no_reply(proc)
    if failed is not None:
        return failed
    if proc.returncode != 0:
        return refused()
    raw = proc.stdout
    if not raw:
        # No reply at all from a call that exited 0: qubesd's answer to an
        # exception its handler did not catch (a ruleset it cannot parse, as
        # measured on Qubes 4.3), which the policy allowed. Never a success.
        return refused() if in_band is None else dict(in_band)
    if len(raw) < 2 or raw[1:2] != b"\x00":
        return refused()
    if raw[0:1] != b"0":
        return refused() if in_band is None else dict(in_band)
    return {"ok": True, "stdout": raw[2:].decode("utf-8", errors="replace")}
