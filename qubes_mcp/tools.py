"""The qubes-mcp tool registry: name -> description, inputSchema, handler.

server.py (MCP over stdio) and cli.py (the `qubes-mcp` command) share this
registry and its argument validator, so both accept exactly the same calls.

Nothing in this module is a security control. It runs in the hub qube or in a
project's lead, on the agent's side of the boundary, and an agent that controls the process skips any
check made here. Enforcement is the qrexec policy in dom0 and the qmcp
services in qmcp-mgmt: which qubes are in scope, what is settable, which
feature keys are allowed, the name prefix and the network a new qube gets are
all decided there. A check up here that resembled one of those rules would only mislead
the next reader into thinking it enforces something, so none is made. The
validator checks the SHAPE of the arguments, so that a malformed call gets a
clear error and never reaches qmcp-mgmt at all.
"""
from __future__ import annotations

import copy
import inspect
import json
import logging
import re
from dataclasses import dataclass
from typing import Callable

from qubes_mcp import qrexec

log = logging.getLogger(__name__)

# Client-side timeouts, in seconds.
MGMT_TIMEOUT = 60.0
# A create may first wait in qmcp-mgmt for the create lock (up to 120 s), then build.
CREATE_TIMEOUT = 300.0
# What a create says when its reply never came: qmcp-mgmt goes on with a call whose
# client gave up, so the qube may exist. Only a timeout says this; a refusal,
# a policy denial among them, stays the opaque one.
SPAWN_LOST_QUBE = "no reply to the spawn in time: a qube may exist; check qubes_list"
CLONE_LOST = "no reply to the clone in time: a qube may exist; check qubes_list"
SPAWN_LOST = "no reply to the spawn in time: a disposable may exist; check qubes_list"
RULES_REFUSED = "firewall rules refused by qubesd"
LIFECYCLE_TIMEOUT = 120.0
# qubes_run waits for the agent's own timeout plus this margin.
EXEC_MARGIN = 30


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    input_schema: dict
    handler: Callable[[dict], dict]
    # Runs on the validated arguments, after the schema check, for what the
    # schema subset cannot say: it converts an argument that may be written
    # two ways (a quota as bytes or as "40G") and raises ArgumentError for a
    # value of the right type that cannot be sent. Shape only, like the rest
    # of the validator; never a security check.
    prepare: Callable[[dict], dict] | None = None
    # MCP tool annotations (readOnlyHint, destructiveHint, idempotentHint,
    # openWorldHint): hints for the client, which may auto-approve a read or
    # warn before a removal. Like the description, never a control.
    annotations: dict | None = None


class UnknownTool(LookupError):
    """No tool has this name."""


class ArgumentError(ValueError):
    """The arguments do not match the tool's inputSchema."""


TOOLS: dict[str, Tool] = {}


def _register(name: str, description: str, properties: dict, required: tuple = (),
              prepare: Callable[[dict], dict] | None = None, *, annotations: dict):
    schema: dict = {"type": "object", "properties": copy.deepcopy(properties),
                    "additionalProperties": False}
    if required:
        schema["required"] = list(required)

    def register(handler: Callable[[dict], dict]) -> Callable[[dict], dict]:
        if name in TOOLS:
            raise RuntimeError(f"tool {name} registered twice")
        TOOLS[name] = Tool(name, inspect.cleandoc(description), schema, handler, prepare,
                           dict(annotations))
        return handler
    return register


def _prop(json_type, description: str, **extra) -> dict:
    schema = {"type": json_type, "description": description}
    schema.update(extra)
    return schema


# --------------------------------------------------------------------------
# Argument validation: a small subset of JSON Schema (type, with unions as a
# list; items; properties; required; additionalProperties: false; enum;
# minimum and maximum, for integers), at any depth, then the tool's prepare
# hook, if it has one.
# --------------------------------------------------------------------------

SCHEMA_KEYWORDS = frozenset({
    "type", "description", "default", "enum", "items",
    "properties", "required", "additionalProperties", "minimum", "maximum",
})

_TYPE_CHECKS: dict[str, Callable[[object], bool]] = {
    "string": lambda v: isinstance(v, str),
    # bool is a subclass of int in Python, so True would otherwise pass as 1
    # and a boolean would silently become a byte count or a timeout. JSON keeps
    # the two apart, and so does this check. A float is refused even when it is
    # integral (5.0): qmcp-mgmt checks integers by type and would refuse it anyway.
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "array": lambda v: isinstance(v, list),
    "object": lambda v: isinstance(v, dict),
    "null": lambda v: v is None,
}


def json_type(value) -> str:
    """The JSON type name of a decoded value, for error messages."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def _shown(key: str) -> str:
    # Keys come from the caller; cap what is echoed back.
    text = repr(key)
    return text if len(text) <= 66 else text[:63] + "...'"


def _same(a, b) -> bool:
    # Type-strict equality, so True does not match an enum entry of 1.
    return type(a) is type(b) and a == b


def _problem(schema: dict, value, where: str) -> str | None:
    """The first way `value` fails `schema`, or None."""
    types = schema.get("type")
    if types is not None:
        allowed = [types] if isinstance(types, str) else list(types)
        if not any(_TYPE_CHECKS[t](value) for t in allowed):
            wanted = " or ".join(allowed) if len(allowed) < 3 else \
                ", ".join(allowed[:-1]) + " or " + allowed[-1]
            return f"{where}: expected {wanted}, got {json_type(value)}"
    if "enum" in schema and not any(_same(value, e) for e in schema["enum"]):
        choices = ", ".join(json.dumps(e) for e in schema["enum"])
        return f"{where}: must be one of {choices}"
    if _TYPE_CHECKS["integer"](value):
        low, high = schema.get("minimum"), schema.get("maximum")
        if (low is not None and value < low) or (high is not None and value > high):
            return f"{where}: must be from {low} to {high}"
    if isinstance(value, list) and "items" in schema:
        for index, item in enumerate(value):
            problem = _problem(schema["items"], item, f"{where}[{index}]")
            if problem:
                return problem
    if isinstance(value, dict):
        properties = schema.get("properties", {})

        def named(key: str) -> str:
            # A key inside an object argument (lead.from) comes from the caller
            # too, so it is capped the same way, without the quotes.
            return f"{where}.{_shown(key)[1:-1]}" if where else f"argument {_shown(key)}"

        for key in schema.get("required", ()):
            if key not in value:
                return f"missing required {named(key)}"
        if schema.get("additionalProperties") is False:
            for key in value:
                if key not in properties:
                    return f"unknown {named(key)}"
        for key, sub in properties.items():
            if key in value:
                problem = _problem(sub, value[key], named(key))
                if problem:
                    return problem
    return None


def _reject_constant(token: str):
    raise ValueError(f"{token} is not JSON")


def parse_json(text: str):
    """json.loads, minus the non-standard NaN and Infinity it accepts by default.
    Shared by the server and the CLI. Raises ValueError (or RecursionError)."""
    return json.loads(text, parse_constant=_reject_constant)


def get_tool(name) -> Tool:
    tool = TOOLS.get(name) if isinstance(name, str) else None
    if tool is None:
        raise UnknownTool(name)
    return tool


def validate_arguments(tool: Tool, arguments) -> dict:
    """Check `arguments` against the tool's inputSchema and return a copy with
    the defaults of omitted optional arguments filled in, then passed through
    the tool's prepare hook if it has one. Raises ArgumentError."""
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise ArgumentError(f"arguments must be an object, got {json_type(arguments)}")
    problem = _problem(tool.input_schema, arguments, "")
    if problem:
        raise ArgumentError(problem)
    out = dict(arguments)
    for key, sub in tool.input_schema["properties"].items():
        if key not in out and "default" in sub:
            out[key] = copy.deepcopy(sub["default"])
    return out if tool.prepare is None else tool.prepare(out)


# --------------------------------------------------------------------------
# Shared pieces
# --------------------------------------------------------------------------

_CMD = _prop(["array", "string"],
             "The command: an argv list (the default), or one string run by "
             "/bin/sh -c when shell is true.",
             items={"type": "string"})
_SHELL = _prop("boolean", "Run cmd through /bin/sh -c.", default=False)
# The longest a command or a copy may be given inside a qube: one day.
MAX_TIMEOUT = 86400
_RUN_TIMEOUT = _prop("integer", "Time limit for the command inside the qube, in seconds "
                                f"(1 to {MAX_TIMEOUT}).",
                     default=60, minimum=1, maximum=MAX_TIMEOUT)
_STDIN = _prop("string", "Text fed to the command's standard input.", default="")

# A size as the operator's `qmcp project --quota` reads one: a whole number and
# an optional unit in powers of 1024 (K, M, G or T), which may be followed by B
# or iB, in any letter case: "40G", "40GiB" and "40gb" are all 40 * 1024**3
# bytes; and, as there, at most 1 EiB, past any disk. At most 20 digits are
# read, so the number always converts before that bound is applied.
_SIZE_RE = re.compile(r"\s*([0-9]{1,20})\s*([BKMGT]?)(?:i?B)?\s*", re.IGNORECASE | re.ASCII)
_SIZE_UNITS = {"": 1, "B": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4}
_MAX_QUOTA = 2 ** 60


def _size_bytes(value, where: str) -> int:
    """A positive whole number of bytes, from an integer or a size string.
    Raises ArgumentError, so a size that cannot be sent never reaches qmcp-mgmt."""
    # The schema refuses a boolean already. bool is an int subclass, so it is
    # refused here too rather than let True become one byte.
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ArgumentError(f"{where}: expected integer or string, got {json_type(value)}")
    if isinstance(value, str):
        match = _SIZE_RE.fullmatch(value)
        if match is None:
            raise ArgumentError(f"{where}: {_shown(value)} is not a size: give bytes, or a "
                                f"whole number and K, M, G or T (512M, 40G, 1T)")
        value = int(match.group(1)) * _SIZE_UNITS[match.group(2).upper()]
    if value <= 0:
        raise ArgumentError(f"{where}: must be more than zero bytes")
    if value > _MAX_QUOTA:
        raise ArgumentError(f"{where}: at most 1 EiB")
    return value


def _quota_in_bytes(args: dict) -> dict:
    """The prepare hook of the tools that take a quota, which qmcp-mgmt takes in bytes."""
    if args.get("quota") is None:      # omitted, or null for "unchanged" in an edit
        return args
    return dict(args, quota=_size_bytes(args["quota"], "argument 'quota'"))


def _get_property(name: str, prop: str, timeout: float = MGMT_TIMEOUT) -> dict:
    return qrexec.call_qmcp("qmcp.GetPropertyAIManaged",
                            {"name": name, "property": prop}, timeout=timeout)


def _read_properties(name: str, props) -> tuple[dict, dict, dict | None]:
    """Read each property separately: (values, errors, first error reply).

    Per property, not abort-on-first-failure. A property that does not exist
    on the target's class (`template` on a TemplateVM, say) must not discard
    the ones that read fine, and qmcp-mgmt already answers per property.

    Opacity: when NOTHING reads, the callers return the first error reply as
    it came, so a qube that is out of scope or does not exist collapses to the
    same opaque "not found" as on every other tool. The richer shape appears
    only once a property has been read, which itself proves the qube is in
    scope, so the per-property errors are no existence oracle.
    """
    values: dict = {}
    errors: dict = {}
    first_error: dict | None = None
    for prop in props:
        reply = _get_property(name, prop)
        if reply.get("ok"):
            values[prop] = reply.get("value")
        else:
            errors[prop] = reply.get("error", qrexec.REFUSED)
            if first_error is None:
                first_error = reply
    return values, errors, first_error


def _lifecycle(name: str, action: str, timeout: float | None = None) -> dict:
    return qrexec.call_qmcp("qmcp.LifecycleAIManaged", {"name": name, "action": action},
                            timeout=LIFECYCLE_TIMEOUT if timeout is None else timeout)


def _command_shape(args: dict) -> dict:
    """The prepare hook of the tools that run a command: `cmd` is a string
    when shell is true, else a list of at least one word, and carries no NUL
    (no argv can). Shape only, so a command that cannot be sent is refused
    before anything is started."""
    cmd = args["cmd"]
    if args["shell"] and not isinstance(cmd, str):
        raise ArgumentError("cmd: must be a string when shell is true")
    if not args["shell"]:
        if not isinstance(cmd, list):
            raise ArgumentError("cmd: must be a list of strings (or set shell to true)")
        if not cmd:
            raise ArgumentError("cmd: an empty command")
    if "\0" in (cmd if isinstance(cmd, str) else "".join(cmd)):
        raise ArgumentError("cmd: contains a NUL character")
    return args


def _argv(args: dict) -> list:
    """The command qubes_run runs: its argv, or `/bin/sh -c` and the string."""
    return ["/bin/sh", "-c", args["cmd"]] if args["shell"] else list(args["cmd"])


# --------------------------------------------------------------------------
# What the server tells the agent: the initialize instructions and each
# tool's annotations. The shared rules live here once; each description says
# only what is its own.
# --------------------------------------------------------------------------

INSTRUCTIONS = inspect.cleandoc("""
    qubes-mcp lets you operate part of a Qubes OS machine: the qubes in "AI space".
    You are either the hub, which operates all of AI space and asks the operator,
    by proposal, for what only the operator may do, or a project's lead, which
    operates its own project's workers. Every call is decided outside your qube,
    by Qubes' qrexec policy in dom0 and by the management qube qmcp-mgmt; nothing
    you send can widen what you may do.

    Start here: call qubes_overview. Its reply says who you are ("projects": the
    hub; "project": a lead), the prefix your new qubes' names must carry, your
    disk headroom and, for a lead, the templates and networks it may use. Then
    qubes_list shows every qube in your reach: managed (guarded false, you may
    operate it) or guarded (reference only: read it, spawn from it).

    Reach. You never operate a guarded qube, a qube held for the operator's
    review or blocked while it is being changed, a dump sink, a network gateway,
    the hub, qmcp-mgmt, a qube outside AI space, or, as a lead, a qube outside
    your project. A qube qubes_list does not show is answered like one that does
    not exist ("not found", or "not found or refused"). For a listed qube you may
    not operate, qubes_run, qubes_firewall_set and qubes_firewall_get give that
    same opaque answer (but the hub reads a guarded qube's firewall); the other
    tools that operate a qube name the reason ("guarded: reference
    only", "held for the operator's review", "blocked: ..."). That is
    deliberate: do not guess or probe other names; work with what qubes_list
    shows.

    Dialogs. A file copy between members of one slot, from a lead into its
    members, or from a member into its slot's dump sink needs no dialog. Every
    other copy, and opening a file or URL in another qube, pasting the clipboard
    into it or starting an app there, raises a Qubes dialog for the operator in
    dom0, or is refused. The operator decides; your command waits until then or
    until its timeout, and a decline reads like any refusal. Never retry a
    refused or unanswered dialog in a loop: say in the chat what you need and
    why. The dialogs bind what qubes do to each other, not what you carry: what
    you can read in one qube you operate, you can write into another you operate.

    Results. Every tool returns JSON with "ok". With "ok": false, "error" is a
    fixed phrase and the whole answer; each tool's description says what its
    phrases mean and what to do. A create whose reply never came may still have
    made its qube: check qubes_list before trying again.

    Clean up. Nothing ends what you start: a disposable you spawn, and any qube
    you start, runs until it is shut down (qubes_shutdown; force true ends it at
    once), even after this session ends. Shut down what you no longer need, and
    remove what you made and no longer want.

    Limits. qmcp-mgmt answers at most 8 calls of the hub at once, and 4 of a lead
    ("too many concurrent calls": let your calls finish, then go on); qubes_run
    and the firewall tools are not counted. "busy: ..."
    means another call holds the same qube or the create lock; try again shortly.
    Your changes may be logged where you cannot read them, and past a daily
    budget a caller's changes are refused ("refused: this caller's audit budget
    for the day ... is spent"): stop and tell the operator.

    Proposals, the hub's only (a lead is refused). A qubes_propose_* call stores
    a request; nothing changes until the operator accepts it in qmcp-mgmt.
    Submitting checks its shape and looks no qube up, so a name that does not fit
    fails at accept, against the fleet as it is then. At most 10 are pending
    ("too many pending proposals (at most 10)": wait), and each expires after 7
    days. Each returns {"ok": true, "id": <int>, "sha256": "<fingerprint>",
    "state": "pending", "expires": "<UTC time>"}. Follow it with qubes_proposals
    now and then, not in a loop, and tell the operator in the chat what waits and
    why. The second tick a tool mentions is an extra confirmation the operator
    must give.

    What you cannot do yourself: work in a guarded qube (install packages in a
    guarded template, say), make a dump sink, give an existing qube a network or
    move it to another, change a quota or the pool cap. The hub proposes what the
    qubes_propose_* tools cover (a project's quota included); for the pool cap,
    a network for an existing qube, and a dump sink for an existing project, and
    as a lead for all of it, ask the operator in the chat.
    """)


def _hints(read_only: bool, destructive: bool, idempotent: bool,
           open_world: bool = False) -> dict:
    return {"readOnlyHint": read_only, "destructiveHint": destructive,
            "idempotentHint": idempotent, "openWorldHint": open_world}


# Changes nothing.
READ = _hints(True, False, True)
# Makes something new (a qube, a proposal): a second call makes a second one.
ADDS = _hints(False, False, False)
# Starts a qube: nothing is lost, and a second call adds nothing.
STARTS = _hints(False, False, True)
# Overwrites something: a second call adds nothing and answers the same.
CHANGES = _hints(False, True, True)
# Stops or removes a qube, whose repeat answers with an error ("action failed",
# "not found"); or a proposal that removes or kills something once accepted.
ENDS = _hints(False, True, False)
# Runs whatever the agent says, as root, in a qube that may have a network.
RUNS = _hints(False, True, False, open_world=True)


# --------------------------------------------------------------------------
# The tools
# --------------------------------------------------------------------------

@_register("qubes_list", """
    List the qubes in your reach: names, power state, which you may operate.

    Call it to find a name before acting on it, and to watch power_state (after
    qubes_shutdown, before qubes_remove). qubes_overview says what you may create;
    qubes_props_get reads more of one qube (netvm, template_for_dispvms: true for
    a disposable template, provides_network: true for a proxy).

    Each entry is {name, klass, label, template, power_state, guarded, slot, lead}:
    - guarded false: managed. You may operate it: start and stop it, run
      commands in it, change its settings and firewall, clone and remove it. A
      lead is the exception, below.
    - guarded true: reference only. It can be read and spawned from (as a
      template or a disposable template), never operated.
    - slot: the project slot it belongs to (p00 is the hub's own qubes, p01-p15
      are projects), or null (templates, the hub's disposables). lead: true for a
      project's lead.
    - A value that cannot be read is "<unreadable>" (a power state "NA" or
      "unknown"), a template out of your reach "<out-of-scope>"; a qube whose
      tags or class cannot be read is left out.
    - A qube out of your reach is not listed and answers "not found" (Reach,
      in the instructions).
    - No field says a qube is held for review or blocked: a managed entry may be
      either. The tools that operate a qube refuse it with "held for the
      operator's review" (ask the operator) or "blocked: ..." (being created or
      moved: try again later; one being revoked leaves your reach).

    The hub's list is all of AI space: its own qubes, every project's workers and
    leads, the templates and disposable templates, and the guarded qubes. It
    operates a lead but never removes one and never writes its firewall (ask with
    qubes_propose_lead, qubes_propose_lead_firewall). A lead's list is its
    project's workers (the entries with slot set, the only ones it operates), plus
    the templates its project may spawn from and its worker networks in AI space.

    Returns {"ok": true, "qubes": [...]} or {"ok": false, "error": "..."}.
    """, {}, annotations=READ)
def _qubes_list(args: dict) -> dict:
    return qrexec.call_qmcp("qmcp.ListAIManagedQubes", timeout=MGMT_TIMEOUT)


@_register("qubes_spawn", """
    Create a lasting qube: AppVM, StandaloneVM, disposable template or proxy.

    For throwaway work use qubes_spawn_disposable; to copy a qube, qubes_clone.
    Read qubes_overview first: your name prefix, your disk headroom and, for a
    lead, the templates and networks it may use. The new qube is managed and
    halted; qubes_start starts it, and qubes_run starts it to run a command.

    Example: {"name": "ai-hub-browser", "template": TPL}, TPL a TemplateVM from
    qubes_list (a lead: from qubes_overview's templates).

    - name: must start with qubes_overview's name_prefix (the hub's is by default
      "ai-hub-", a lead's its project's, e.g. "ai-osint-").
    - template: the TemplateVM to build on, managed or guarded. A lead may use
      only its project's approved templates.
    - klass: "AppVM" (the default), "StandaloneVM" or "DispVMTemplate". A lead
      cannot create a DispVMTemplate. An AppVM keeps only /home, /usr/local and
      /rw across a restart; its system comes from the template. A StandaloneVM
      gets its own copy of the template's root, as the template was when it
      last shut down: what is installed in it stays, and nothing reaches it from
      the template later. Its root counts against the disk budget at the
      template root's full size (often 20 GiB), on top of its private volume.
    - netvm: omit it for the default; null for no network, always allowed.
      For the hub the default is the birth egress (qubes_overview's
      birth_egress), and a name must equal it or be one of p00's project
      proxies; with none, only null or a proxy is accepted. To put a qube on
      another enrolled gateway, clone a qube already on it (qubes_clone), spawn
      a disposable from a disposable template on it (qubes_spawn_disposable), or
      ask the operator. For a lead the default is its project's first worker
      network, and a name may be another on its list or one of its project's
      proxies; a lead's own network is never used. A proxy name is for an
      AppVM or StandaloneVM; any other name answers as one that does not exist.
      After birth a qube's network can only be cleared (netvm null).
    - provides_network: true makes the new AppVM or StandaloneVM a project
      proxy, serving its own slot's members only, which may then be born on it.
      It sits on a network as any new qube does (none for an internal network).
      This is the only way to make one. Behind a proxy, firewall rules are
      advisory (you have root in the proxy); the topmost proxy's rules, carried
      out by the gateway above it, bound them.
    - private_size: optional, in bytes. Grows the persistent private volume
      beyond the Qubes default. It counts against your disk budget, and a size
      above the operator's per-qube limit is refused.

    Returns {"ok": true, "name": "<name>"}, with "warning": "private_resize_failed"
    when the qube was made but its private volume kept the default size, or
    {"ok": false, "error": "<reason>"}. What to do on a refusal:
    - "template must reference an ai-managed qube": no such template in your
      reach, whether it exists or not; pick one from qubes_list.
    - "netvm must ...", "no birth egress is set: ...": pass netvm null or the
      network the reply names. Networks are the operator's; ask in the chat.
    - "pool cap exceeded", "project quota exceeded", "private size exceeds
      per-qube limit": no room. Remove what you no longer need, or tell the
      operator (qubes_overview says which limit).
    - "qube '<name>' already exists": choose another name.
    - "busy: another create is in progress": creates run one at a time, and
      this call already waited up to 120 s; try again later.
    - "no reply to the spawn in time: a qube may exist; check qubes_list"
      before you create it again.
    """, {
        "name": _prop("string", "Name of the new qube, inside the caller's own names "
                                "(the hub's: ai-hub-...)."),
        "template": _prop("string", "TemplateVM to build on; managed or guarded."),
        "klass": _prop("string", "Kind of qube to create.",
                       enum=["AppVM", "StandaloneVM", "DispVMTemplate"],
                       default="AppVM"),
        "label": _prop("string", "Qubes label colour: red, orange, yellow, green, gray, "
                                 "blue, purple or black.", default="gray"),
        # No default on purpose: an omitted netvm (inherit) and an explicit
        # null (no network) are different requests, and qmcp-mgmt tells them apart
        # by whether the key is present.
        "netvm": _prop(["string", "null"], "Omit for the default network; null for none; "
                                           "which names are allowed: the description."),
        "private_size": _prop(["integer", "null"], "Size of the private volume in bytes; "
                                                   "omit for the Qubes default.", default=None),
        "provides_network": _prop("boolean", "Make the new AppVM or StandaloneVM a project "
                                             "proxy for its own slot's members.",
                                  default=False),
    }, required=("name", "template"), annotations=ADDS)
def _qubes_spawn(args: dict) -> dict:
    payload = {"name": args["name"], "template": args["template"],
               "klass": args["klass"], "label": args["label"]}
    if "netvm" in args:
        payload["netvm"] = args["netvm"]
    if args["provides_network"]:
        payload["provides_network"] = True
    if args["private_size"] is not None:
        payload["private_size"] = args["private_size"]
    return qrexec.call_qmcp("qmcp.SpawnAIManagedQube", payload, timeout=CREATE_TIMEOUT,
                            on_timeout={"ok": False, "error": SPAWN_LOST_QUBE})


@_register("qubes_props_get", """
    Read properties of a qube in your reach, managed or guarded.

    Example: {"name": "ai-hub-web", "properties": ["netvm", "memory",
    "template_for_dispvms"]}. Any property qubesd lists for the qube can be read,
    plus "power_state" and "tags" (only ai-managed and qmcp-guarded are shown). A
    network, template or disposable template out of your reach reads
    "<out-of-scope>"; an enrolled gateway is named.

    Each property is read separately. One that cannot be read (for example one
    the qube's class does not have: "property does not exist") is reported under
    "errors" and the rest are still returned. If none can be read the first error
    is returned as it is, so a qube that is out of reach or does not exist gives
    the usual opaque "not found".

    Returns {"ok": true, "values": {property: value}} plus
    "errors": {property: reason} when some could not be read, or
    {"ok": false, "error": "..."}.
    """, {
        "name": _prop("string", "The qube to read."),
        "properties": _prop("array", "Property names, e.g. [\"memory\", \"vcpus\"].",
                            items={"type": "string"}),
    }, required=("name", "properties"), annotations=READ)
def _qubes_props_get(args: dict) -> dict:
    values, errors, first_error = _read_properties(args["name"], args["properties"])
    if not values and first_error is not None:
        return first_error
    out: dict = {"ok": True, "values": values}
    if errors:
        out["errors"] = errors
    return out


@_register("qubes_props_set", """
    Set one property of a managed qube: label, memory, maxmem, vcpus, or netvm null.

    Examples: {"name": Q, "property": "memory", "value": 4000} (MiB; vcpus and
    maxmem likewise a positive integer), {"name": Q, "property": "label",
    "value": "blue"}, {"name": Q, "property": "netvm", "value": null}.
    netvm null disconnects the qube for good: nothing here can give it a network
    again. It takes effect at once on a running qube, and the qubes behind a
    proxy you disconnect reach nothing past it. Every other property, and any
    other netvm, is the operator's: ask in the chat. A changed memory or vcpus
    takes effect at the qube's next start.

    Returns {"ok": true} (also when the value was already set) or {"ok": false,
    "error": "<reason>"}: "property not settable", "label must be one of: ...",
    "<property> must be a positive integer", "netvm change is operator-only; null
    (disconnect) is permitted", "guarded: reference only", "held for the
    operator's review", "blocked: ...", or "not found" for a qube out of reach.
    """, {
        "name": _prop("string", "The qube to change."),
        "property": _prop("string", "label, memory, maxmem, vcpus or netvm."),
        "value": _prop(["string", "integer", "boolean", "null"],
                       "The new value: a label name, an integer, or null for netvm."),
    }, required=("name", "property", "value"), annotations=CHANGES)
def _qubes_props_set(args: dict) -> dict:
    return qrexec.call_qmcp(
        "qmcp.SetPropertyAIManaged",
        {"name": args["name"], "property": args["property"], "value": args["value"]},
        timeout=MGMT_TIMEOUT)


@_register("qubes_start", """
    Start a managed qube; qubes_run starts a halted qube by itself.

    A qube you start runs until you shut it down (qubes_shutdown): nothing stops
    it when your task or this session ends.

    Returns {"ok": true} once started, or {"ok": false, "error": "<reason>"}:
    "action failed" (qubesd refused or the start failed, e.g. not enough memory:
    shut down qubes you no longer use), "guarded: reference only", "held for the
    operator's review", "blocked: ...", or "not found" for a qube out of reach.
    """, {
        "name": _prop("string", "The qube to start."),
    }, required=("name",), annotations=STARTS)
def _qubes_start(args: dict) -> dict:
    return _lifecycle(args["name"], "start")


@_register("qubes_shutdown", """
    Shut down a managed qube, or kill it with force true; a disposable then goes.

    A plain shutdown asks the qube's own system to stop and returns at once; the
    guest may take a while or ignore it, so read power_state with qubes_list
    before you rely on it being halted (qubes_remove refuses a running qube).
    force true kills it at once; what was unsaved in it is lost. A disposable
    made without keep is removed by Qubes once it halts; qubes_list shows when.

    Returns {"ok": true} or {"ok": false, "error": "<reason>"}: "action failed"
    (qubesd refused it, e.g. the qube was not running), "guarded: reference
    only", "held for the operator's review", "blocked: ...", or "not found" for a
    qube out of reach.
    """, {
        "name": _prop("string", "The qube to shut down."),
        "force": _prop("boolean", "Kill the qube instead of a clean shutdown.",
                       default=False),
    }, required=("name",), annotations=ENDS)
def _qubes_shutdown(args: dict) -> dict:
    return _lifecycle(args["name"], "kill" if args["force"] else "shutdown")


@_register("qubes_remove", """
    Remove a halted managed qube and all its storage. This cannot be undone.

    Shut it down first (qubes_shutdown, then qubes_list until power_state is
    "Halted"). Any qube you may operate can be removed, whoever created it, one
    the operator brought into AI space included; a lead removes only qubes of its
    own project. No backup is made, and no revision is left to revert to: be sure
    you mean it.

    A lead, a model qube, a qube that waits for the operator's review, and a
    guarded or blocked qube are refused. Returns {"ok": true} or {"ok": false,
    "error": "<reason>"}:
    - "removing a lead takes the operator's approval": only the operator removes
      a lead (the hub asks with qubes_propose_lead, remove true).
    - "removing a model qube takes the operator's approval ...": a project's
      record names it (the hub asks with qubes_propose_lead_firewall,
      model_qube "none").
    - "held for the operator's review": the qube is held, or waits for the
      operator's review without being held yet (a copy made by hand, a qube
      restored from a backup). "guarded: reference only", "blocked: ...": as on
      every tool that operates a qube.
    - "action failed": Qubes itself refused: the qube runs, other qubes use it
      as their template, network or disposable template, or it is a template
      installed as a package.
    - "not found": out of reach or does not exist.
    """, {
        "name": _prop("string", "The qube to remove."),
    }, required=("name",), annotations=ENDS)
def _qubes_remove(args: dict) -> dict:
    return _lifecycle(args["name"], "remove")


@_register("qubes_run", """
    Run a command as root in a qube you operate; it is also how you copy a file.

    Uses:
    - A command: {"name": Q, "cmd": ["apt-get", "install", "-y", "jq"],
      "timeout": 600}, or one shell line with shell true: {"name": Q, "cmd":
      "df -h / | tail -1", "shell": true}. `stdin` is text fed to the command, with no
      size limit but the MCP message's own; cmd's is 128 KiB a word, 1 MiB in all
      ("command too large"): pass large data on stdin. It runs through Qubes' own qubes.VMShell, so any qube with a qrexec agent
      answers, from its first start. A halted qube is started for the call and
      left running. What it writes belongs to root (chown user:user what the
      user should own). In an AppVM or a disposable only /home, /usr/local and
      /rw survive a restart (a disposable: nothing): install packages in its
      template, or in a StandaloneVM. A template reaches package mirrors through
      Qubes' updates proxy when the operator's Qubes
      settings allow it, even with no netvm; an AppVM sees it after the template
      shuts down and the AppVM restarts.
    - A long job: the call holds no lock on the qube, so other calls on it go
      on, but it holds one of this server's 8 workers for long calls (runs,
      creates, starts) until it ends; a ninth waits. Start it in the background
      and poll it with later calls: {"cmd": "setsid nohup make > /home/user/job.log
      2>&1 < /dev/null &", "shell": true}, or "systemd-run --unit=job make".
    - Copy a file to another qube: run qvm-copy-to-vm in the SOURCE qube, which
      holds the file: {"name": SRC, "cmd": ["qvm-copy-to-vm", "--", DEST,
      "/home/user/out.tar"], "timeout": 900}. It lands in DEST's
      /home/user/QubesIncoming/SRC/, and a halted DEST is started. Use it when
      the operator should see or decide the copy; carrying data through stdin
      between qubes you operate raises no dialog. Which copies
      need no dialog: Dialogs, in the instructions. For any other the operator
      gets a Qubes dialog in dom0, and the command waits for the answer:
      give it a timeout long enough for a person to answer, since at the limit
      the copy is killed. A refused or declined copy ends with rc 126 and
      "Request refused" on stderr; a retry raises the dialog again: ask in the
      chat instead. Copies
      into a held or blocked qube, qmcp-mgmt, its template, dom0 or Qubes'
      bare @dispvm are always refused.
    - A job in a throwaway qube: qubes_spawn_disposable, then this call with its
      name, then qubes_shutdown with force true.

    Result, once the command has ended:
    {"ok": true, "rc": <int>, "stdout": "...", "stderr": "..."}. rc is the
    command's own exit status: 127 when the command is not found, 126 when it
    cannot be run (and for a refused copy), and the reason is on stderr. Output
    is text (non-UTF-8 bytes become U+FFFD): base64-encode binary output.
    - {"ok": false, "error": "timeout after Ns; the command and its process
      group were killed"}: your `timeout` ran out. A process the command
      detached with setsid survives. Raise the timeout, or run the job in the
      background as above.
    - {"ok": false, "error": "no answer within N s; the work in the qube may
      have run, or may still be running"}: the call itself got no answer within
      timeout + 30 s. Check the qube's state before running it again.
    - {"ok": false, "error": "reply too large"}: the command ended, but stdout
      and stderr together passed 16 MiB. Write the output to a file and read it
      in parts.
    - {"ok": false, "error": "not found or refused"}, at once: a qube you may
      not operate or that does not exist (Reach, in the instructions), or one
      with no qrexec agent.
    """, {
        "name": _prop("string", "The qube to run in."),
        "cmd": _CMD,
        "shell": _SHELL,
        "timeout": _RUN_TIMEOUT,
        "stdin": _STDIN,
    }, required=("name", "cmd"), prepare=_command_shape, annotations=RUNS)
def _qubes_run(args: dict) -> dict:
    return _run_in(args["name"], _argv(args), args["timeout"], args["stdin"])


def _shell(name: str, argv: list, seconds: int, stdin: bytes = b""):
    """`qrexec.call_shell` with the tools' wait (the limit and EXEC_MARGIN):
    a qrexec.ShellRun, or the fixed reply to hand back as it is."""
    return qrexec.call_shell(name, argv, seconds, stdin, timeout=seconds + EXEC_MARGIN,
                             on_timeout=_no_answer(seconds + EXEC_MARGIN))


def _run_in(name: str, argv: list, seconds: int, stdin: str) -> dict:
    """qubes_run's reply: {ok, rc, stdout, stderr}, or why not."""
    try:
        data = stdin.encode("utf-8", errors="surrogateescape")
    except UnicodeEncodeError:
        return {"ok": False, "error": "'stdin' cannot be encoded as UTF-8"}
    ran = _shell(name, argv, seconds, data)
    if isinstance(ran, dict):
        return ran
    if ran.timed_out:
        return {"ok": False, "error": f"timeout after {seconds}s; the command and its process "
                                      f"group were killed"}
    return {"ok": True, "rc": ran.rc, "stdout": ran.stdout.decode(errors="replace"),
            "stderr": ran.stderr.decode(errors="replace")}


def _no_answer(seconds: int) -> dict:
    """The reply for an in-qube call that got no answer in time. The qube was
    reached (a refused or missing one answers at once), and the command there
    is killed at the caller's limit, so the work may have run."""
    return {"ok": False, "error": f"no answer within {seconds} s; the work in the qube may "
                                  f"have run, or may still be running"}


@_register("qubes_firewall_get", """
    Read a qube's firewall rules, before you change them or to see what it reaches.

    Example: {"name": "ai-hub-web"}. The hub reads any qube in AI space, guarded
    ones and leads included, except one blocked or held for review; a lead reads
    its own workers'.

    Returns {"ok": true, "rules": "<one rule per line>"} in the Qubes Admin API
    rule grammar, for example "action=accept proto=tcp dstports=443" and a final
    "action=drop". Any other qube, or one that does not exist, gives the opaque
    {"ok": false, "error": "not found or refused"}.
    """, {
        "name": _prop("string", "The qube whose rules to read."),
    }, required=("name",), annotations=READ)
def _qubes_firewall_get(args: dict) -> dict:
    reply = qrexec.call_admin("admin.vm.firewall.Get", args["name"], timeout=MGMT_TIMEOUT)
    if not reply.get("ok"):
        return reply
    return {"ok": True, "rules": reply.get("stdout", "")}


@_register("qubes_firewall_set", """
    Replace the whole firewall ruleset of a managed qube (a lead: of its workers).

    Read the current rules with qubes_firewall_get first: `rules` replaces all of
    them. Example: {"name": "ai-hub-web", "rules": "action=accept
    specialtarget=dns\\naction=accept proto=tcp dsthost=example.org
    dstports=443\\naction=drop"}. Rules are lines in the Qubes Admin API grammar
    (keys action, proto, dsthost, dst4, dst6, dstname, dstports, specialtarget,
    icmptype, expire, comment last), checked in order, the first match deciding; end with
    "action=drop" to deny the rest. With reload (the default) they apply at once
    in the qube's netvm; pass reload false when that netvm is not running yet:
    the rules are saved and apply when it starts.

    These rules only narrow what the qube's network allows; the enrolled
    gateway's own rules, the operator's, are the ceiling. Behind a project
    proxy the rules are carried out by that proxy, which AI has root in, so they
    are advisory there.

    Not writable here: a guarded qube's, and a project's lead's (the
    operator's: ask with qubes_propose_lead_firewall).

    Returns {"ok": true, "reloaded": <bool>}, with a "warning" when the rules
    were saved but the reload failed (they apply when the netvm next loads
    them); {"ok": false, "error": "firewall rules refused by qubesd"} for a
    ruleset qubesd would not take (nothing was changed: fix the grammar); or the
    opaque {"ok": false, "error": "not found or refused"} for a qube you may not
    write or that does not exist.
    """, {
        "name": _prop("string", "The qube whose rules to replace."),
        "rules": _prop("string", "The new ruleset, one rule per line."),
        "reload": _prop("boolean", "Apply the rules in the netvm at once.", default=True),
    }, required=("name", "rules"), annotations=CHANGES)
def _qubes_firewall_set(args: dict) -> dict:
    name = args["name"]
    try:
        body = args["rules"].encode("utf-8")
    except UnicodeEncodeError:
        # Only a lone surrogate escape in the JSON string gets here.
        return {"ok": False, "error": "rules must be valid Unicode text"}
    set_reply = qrexec.call_admin("admin.vm.firewall.Set", name, payload=body,
                                  timeout=MGMT_TIMEOUT,
                                  in_band={"ok": False, "error": RULES_REFUSED})
    if not set_reply.get("ok"):
        return set_reply
    if not args["reload"]:
        return {"ok": True, "reloaded": False}
    reload_reply = qrexec.call_admin("admin.vm.firewall.Reload", name, timeout=MGMT_TIMEOUT)
    if not reload_reply.get("ok"):
        # The rules are in force in qubesd: a failure here must not read as
        # "nothing changed".
        return {"ok": True, "reloaded": False,
                "warning": f"rules saved, reload failed: {reload_reply.get('error')}"}
    return {"ok": True, "reloaded": True}


@_register("qubes_clone", """
    Copy a managed qube, its files and settings, into a new managed qube.

    Use it to duplicate a prepared qube or template; for a fresh one use
    qubes_spawn. Example: {"source": "ai-hub-web", "name": "ai-hub-web2"}.
    The clone is halted when it is made.

    The source must be one you operate: for the hub anything it operates,
    templates included; for a lead one of its project's workers. Never a
    disposable ("a disposable is not cloned; spawn a new disposable") or a
    project proxy ("a qube that provides network is not cloned; spawn a new
    proxy"). The clone copies the source's settings, files and class (a
    StandaloneVM's clone is one too) and keeps the source's network, "none"
    included. Refused: a source whose network is not an enrolled gateway, a
    proxy of the slot, or none (for a lead, or for the hub's clone of a
    project's member, one of that project's worker networks), and a source built on a template that is blocked, held for
    the operator's review, or for a lead off its project's approved list. A
    cloned TemplateVM keeps its source's network, which is normally none.

    A clone lands where its source is: a clone of one of p00's qubes joins p00,
    and a clone of a project's member joins that project, counts against its
    quota and is named inside its names (for the hub too, e.g.
    "ai-osint-..." for a member of osint). A clone of a lead, of a template or
    of a qube in no slot joins no slot, and is named as for qubes_spawn.

    Returns {"ok": true, "name": "<new name>"}, with "not_copied": the settings
    that stayed at Qubes' defaults (kernel, virt_mode and the like) when the
    source had changed them; or {"ok": false, "error": "<reason>"}: "guarded:
    reference only" (a guarded source: ask the operator to manage it, or clone
    something else), "not found" for a source out of reach, and the disk and
    "busy" refusals of qubes_spawn. A clone whose reply never came says a qube
    may exist; check qubes_list.
    """, {
        "source": _prop("string", "Managed qube to clone."),
        "name": _prop("string", "Name of the clone, inside the caller's own names "
                                "(the hub's: ai-hub-...)."),
    }, required=("source", "name"), annotations=ADDS)
def _qubes_clone(args: dict) -> dict:
    return qrexec.call_qmcp("qmcp.CloneAIManagedQube",
                            {"source": args["source"], "name": args["name"]},
                            timeout=CREATE_TIMEOUT,
                            on_timeout={"ok": False, "error": CLONE_LOST})


@_register("qubes_spawn_disposable", """
    Create a disposable qube for throwaway work; you must shut it down yourself.

    Example: {"template": "ai-hub-dvm"}, then qubes_run with the returned name
    (that starts it), then qubes_shutdown with force true when done; Qubes
    removes it once it halts. Nothing ends a disposable for you, not the end of
    your task, not the end of this session: a disposable left running holds its
    memory until it is shut down. A plain shutdown only asks the guest, which may
    ignore it; force true kills it at once.

    - template: a disposable template in your reach, managed or guarded (a qube
      with template_for_dispvms true: qubes_list, then qubes_props_get). A lead
      may use only its project's approved disposable templates (qubes_overview),
      and only one whose network is on its project's list (or none). The hub's
      must sit on an enrolled gateway, or on none.
    - keep: true keeps it after it halts (Qubes' auto_cleanup off) until you
      remove it with qubes_remove; for a disposable you need across restarts.

    The disposable is managed, gets a name from Qubes (e.g. disp1234) and its
    template's network ("none" included); for untrusted input, pick a template
    with no network or set netvm null (qubes_props_set) before you hand it the
    input. A
    lead's joins its project; the hub's joins no slot, so every copy into or out
    of it takes the operator's dialog (qubes_run's stdin and output need none).

    Returns {"ok": true, "name": "<auto-assigned, e.g. disp1234>"} or
    {"ok": false, "error": "<reason>"}: "template must reference an ai-managed
    qube" (none in your reach by that name, whether it exists or not), "template
    is not on this project's approved list" (a lead), "template '<name>' must be
    a disposable template", network and disk refusals as for qubes_spawn. A
    spawn whose reply never came says a disposable may exist; check qubes_list.
    """, {
        "template": _prop("string", "Disposable template to start from; managed or guarded."),
        "keep": _prop("boolean", "Keep it after it halts (until qubes_remove).",
                      default=False),
    }, required=("template",), annotations=ADDS)
def _qubes_spawn_disposable(args: dict) -> dict:
    payload = {"template": args["template"]}
    if args.get("keep"):
        payload["keep"] = True
    return qrexec.call_qmcp("qmcp.SpawnDisposableAIManaged",
                            payload, timeout=CREATE_TIMEOUT,
                            on_timeout={"ok": False, "error": SPAWN_LOST})


@_register("qubes_feature_set", """
    Set a Qubes feature on a managed qube: service.*, vm-config.* or menu items.

    Examples: {"name": Q, "feature": "service.cups", "value": false} (turns a
    qvm-service off at the next start), {"name": Q, "feature": "vm-config.foo",
    "value": "bar"}, and "menu-items" or "default-menu-items" (the app menu
    entries, space-separated .desktop names). Every other key is the operator's and refused ("feature not
    settable"). Booleans are stored as "1" (true) or "" (false); integers and
    strings pass through. null is rejected: this sets a feature, it never removes
    one.

    Returns {"ok": true, "feature": "<key>", "value": "<value read back>"},
    with "<unreadable>" when it was set but could not be read back and null
    when the qube or the feature was gone by then, or
    {"ok": false, "error": "<reason>"}: "guarded: reference only", "held for the
    operator's review", "blocked: ...", or "not found" for a qube out of reach.
    """, {
        "name": _prop("string", "The qube to change."),
        "feature": _prop("string", "Feature key, e.g. service.cups."),
        "value": _prop(["string", "integer", "boolean"], "The value to set."),
    }, required=("name", "feature", "value"), annotations=CHANGES)
def _qubes_feature_set(args: dict) -> dict:
    return qrexec.call_qmcp(
        "qmcp.SetFeatureAIManaged",
        {"name": args["name"], "feature": args["feature"], "value": args["value"]},
        timeout=MGMT_TIMEOUT)


@_register("qubes_overview", """
    Call this first: who you are, your name prefix, disk headroom, what you may use.

    No arguments. Call it at the start of a task and again before you create
    anything or, as the hub, before you propose a change to a project.

    Every reply has "ai_managed_bytes_used", "ai_managed_bytes_cap",
    "ai_managed_bytes_headroom" (your disk budget, provisioned size, not bytes
    written) and "name_prefix" (what the names of your spawns must start with; a
    clone's: see qubes_clone).

    A model qube, in "model_qube" below and in the proposals, is a project's
    self-hosted model: a guarded qube with no network, which the project's lead,
    itself then with no network, reaches on port 11434 through Qubes'
    qubes.ConnectTCP (`qvm-connect-tcp 11434:<model_qube>:11434` in the lead,
    then localhost:11434). Nothing else in AI space reaches it but by the
    operator's dialog. One serving several projects is a path between them.

    If the reply has "projects", you are the hub. The figures are all of AI
    space against the operator's pool cap. The reply adds "reserved_prefix" (a
    project's names are <reserved_prefix><label>-...); "gateways": the networks
    the operator enrolled, [{name}, ...], none marked as to what it reaches;
    "birth_egress": the gateway a spawn from a TemplateVM gets by default (null:
    none set or no longer usable, so such a spawn needs netvm null or a proxy);
    and "projects": one entry per slot in use, {slot, label, lead, templates,
    networks, quota, used, has_dump, model, model_qube}, starting with p00, the
    hub's own qubes, which has no label, lead, templates, networks or quota.
    model is the lead's remote endpoint (host:port); at most one of model and
    model_qube is set. In networks null is "none" and the first entry is the
    default; a recorded name that has left AI space reads "<out-of-scope>",
    unless it is an enrolled gateway. used is null when it cannot be read;
    has_dump says whether the slot has a dump sink, whose name the hub is not
    told. "projects" is null when the records cannot be read, "gateways" when
    enrolment cannot be.

    If the reply has "project", you are that project's lead. The figures are
    its workers against the project's quota, and the reply adds "project" (its
    label), "templates" (what it may spawn from), "networks" (where its workers
    may be born; null is "none", the first entry is the default), "dump" (its
    dump sink, which its workers copy into with no dialog, or null), "model"
    (host:port or null), "model_qube" ("<out-of-scope>" once it has left AI
    space, or null) and "model_port" (11434 with a model qube, else null). A
    lead cannot propose: what its project lacks it asks the operator for in
    the chat. Its creates must also fit the operator's pool cap, which it is
    never shown: "project quota exceeded" is the quota, and "pool cap exceeded"
    is the pool cap: the rest of AI space is full, even with headroom left here;
    more quota does not help, so tell the operator.

    Check the headroom before a create (qubes_spawn, qubes_clone, a disposable)
    and stop creating when it falls below the next allocation; remove what you
    no longer need. The cap and the quota are the operator's. {"ok": false,
    "error": "pool cap not configured"} means the operator has removed the cap:
    create nothing new, and ask the operator.
    """, {}, annotations=READ)
def _qubes_overview(args: dict) -> dict:
    return qrexec.call_qmcp("qmcp.GetPoolStats", timeout=MGMT_TIMEOUT)


# --------------------------------------------------------------------------
# Proposals: the hub asks, and the operator accepts or rejects in qmcp-mgmt
# --------------------------------------------------------------------------

# Each tool sends its arguments as the caller gave them (a quota converted to
# bytes), under the proposal's type. qmcp-mgmt checks the shape with its own rules
# and stores its own normal form, which fills in the optional fields it has
# defaults for, so no default is filled in here: there would be two places
# deciding what an omitted field means.

_PROPOSAL_TERMS = inspect.cleandoc("""
    Only the hub can propose; a project's lead is refused. Nothing changes until
    the operator accepts the proposal in qmcp-mgmt; if the change is then refused
    or fails, it closes as "failed": submit it again if it is still wanted. Follow
    it with qubes_proposals; the instructions' Proposals paragraph has the rest
    (queue limit, expiry, what this returns).
    """)


def _proposal_doc(text: str) -> str:
    """A proposal tool's description: its own part, then what every proposal shares."""
    return inspect.cleandoc(text) + "\n\n" + _PROPOSAL_TERMS


#: A proposal whose reply never came: qmcp-mgmt may have stored it, and the same
#: one submitted again would take a second place in the queue.
PROPOSAL_LOST = ("no answer from qmcp-mgmt in time: the proposal may have been stored; check "
                 "qubes_proposals before submitting it again")


def _submit(kind: str, args: dict) -> dict:
    return qrexec.call_qmcp("qmcp.SubmitProposal", dict(args, type=kind), timeout=MGMT_TIMEOUT,
                            on_timeout={"ok": False, "error": PROPOSAL_LOST})


_TITLE = _prop("string", "What the proposal asks for, in 1-100 printable ASCII characters. "
                         'The operator sees it labelled "written by AI".')
_PROJECT = _prop("string", "The project's label (never its slot: by the time the operator "
                           "accepts, a slot can hold another project).")
_LEAD = _prop("object", 'Where the lead comes from: {"from": "template", "clone" or '
                        '"promote", "qube": NAME}.',
              properties={
                  "from": _prop("string", "template: a fresh lead built on the TemplateVM "
                                          "`qube`. clone: a copy of `qube`, one of the hub's "
                                          "own managed AppVMs or StandaloneVMs. promote: "
                                          "`qube` itself, one of the hub's own AppVMs or "
                                          "StandaloneVMs, becomes the lead.",
                                enum=["template", "clone", "promote"]),
                  "qube": _prop("string", "The TemplateVM, or the hub's own AppVM or "
                                          "StandaloneVM, the lead comes from."),
              }, required=["from", "qube"], additionalProperties=False)
_LEAD_CLASS = _prop(["string", "null"], 'With "from": "template", "standalone" makes the lead '
                                        "a StandaloneVM: its own copy of the template's root, "
                                        "so its tools stay after a restart (and so does anything "
                                        'left in it). Omit for an AppVM. A cloned or promoted '
                                        "lead keeps its source's class.",
                   enum=["appvm", "standalone", None])
_LEAD_NAME = _prop(["string", "null"], "A fresh lead's name, inside the project's names; "
                                       "omit it for <reserved_prefix><label>-lead.")
_LEAD_NETVM = _prop(["string", "null"], "The lead's own network: an enrolled gateway "
                                        "(qubes_overview lists them), or \"none\". "
                                        "Omitted or null (the same thing here, never \"none\"), "
                                        "a fresh lead has none and a promoted one keeps its own.")
_MODEL = _prop(["string", "null"], "The lead's model endpoint, host:port, e.g. "
                                   '"api.anthropic.com:443". Needed when the lead has a network, '
                                   "unless the project already has one: qmcp-mgmt writes the lead's "
                                   "firewall to allow that endpoint, DNS when it is a host name, "
                                   "and nothing else.")
_MODEL_QUBE = _prop(["string", "null"], "The project's model qube (qubes_overview explains "
                                        "them), instead of model; the lead then has no network. "
                                        "At accept qmcp-mgmt takes the qube out of p00, removes "
                                        "its network, guards it and kills it if it runs, unless "
                                        "it already serves a project as a model qube.")
_QUOTA_TEXT = ("the workers' disk quota: bytes, or a whole number and K, M, G or T, powers of "
               '1024 (e.g. "40G").')
_NETWORKS_TEXT = ('Worker networks: enrolled gateways (qubes_overview lists them), or '
                  '"none" (or null, as qubes_overview shows it) for no network.')
_TEMPLATES_TEXT = "Templates or disposable templates in AI space the lead may spawn from."


@_register("qubes_propose_project", _proposal_doc("""
    Propose a new project, for the operator to accept or reject in qmcp-mgmt.

    A project is a lead, the workers it creates and optionally a dump sink, in
    the lowest free slot (p01-p15). A fresh lead and the qubes it creates are
    named <reserved_prefix><label>-..., e.g. "ai-osint-scraper"; Qubes names
    disposables, and a promoted lead keeps its own name.

    - label: 1-8 lowercase letters or digits, not one that reads as a slot
      ("p03") or a keyword ("none", "hub").
    - lead: {"from": ..., "qube": NAME}. "template": a fresh lead built on the
      TemplateVM NAME. "clone": a copy of NAME, one of the hub's own managed
      AppVMs or StandaloneVMs (in p00 or in no slot). "promote": NAME itself,
      one of the hub's own AppVMs or StandaloneVMs, becomes the lead, keeping
      its files, its template if it has one, and its network.
    - lead_class: with "from": "template", "standalone" for a StandaloneVM
      lead, whose tools stay installed across restarts. Omit it for an AppVM.
    - lead_name: a fresh lead's name, inside <reserved_prefix><label>-; omit
      it for <reserved_prefix><label>-lead.
    - lead_netvm: the lead's own network, an enrolled gateway, or "none".
      Omitted (or null), a fresh lead has no network and a promoted one keeps
      its own; a promoted lead takes only "none", since no network moves. For
      another network later, the project needs a new lead (qubes_propose_lead).
    - model: the lead's model endpoint, host:port, needed when the lead has a
      network: qmcp-mgmt writes the lead's firewall to allow that endpoint, DNS
      when it is a host name, and nothing else. Change it later with
      qubes_propose_lead_firewall.
    - model_qube: instead of model, a model qube (qubes_overview), with no
      lead_netvm; what you started in it ends at accept.
    - templates: up to 15 more templates or disposable templates in AI space
      the lead may spawn from. The lead's own template is added at accept when
      it is in AI space; when it is not, give at least one here.
    - networks: 1-8 worker networks, enrolled gateways or "none" for no
      network; the first is the default for new workers.
    - quota: the workers' disk, in bytes or as a size ("512M", "40G", "1T";
      K, M, G and T are powers of 1024). The pool cap still applies.
    - dump: true to also make the project's dump sink, <label>-dump, offline.
      Refused when that name would start with reserved_prefix (a label such as
      "ai") or would be no qube name (a label starting with a digit): choose
      another label, or ask the operator for a sink once the project exists.
      No proposal adds a sink to an existing project.

    It needs the operator's second tick when the lead is promoted, when
    lead_netvm or a worker network is one AI space does not use today, when
    the model is one no project uses today, when it names a model qube, or
    when the quota makes the projects' quotas add up to more than the pool cap.
    """), {
        "title": _TITLE,
        "label": _prop("string", "The new project's label: 1-8 lowercase letters or digits."),
        "lead": _LEAD,
        "lead_class": _LEAD_CLASS,
        "lead_name": _LEAD_NAME,
        "lead_netvm": _LEAD_NETVM,
        "model": _MODEL,
        "model_qube": dict(_MODEL_QUBE, description=_MODEL_QUBE["description"]
                           + " Give no lead_netvm with it."),
        "templates": _prop("array", _TEMPLATES_TEXT + " Omit for none beyond the lead's own.",
                           items={"type": "string"}),
        "networks": _prop("array", _NETWORKS_TEXT + " The first is the default.",
                          items={"type": ["string", "null"]}),
        "quota": _prop(["integer", "string"], "The project's quota: " + _QUOTA_TEXT),
        "dump": _prop("boolean", "Also make the project's dump sink; omit for false."),
    }, required=("title", "lead", "networks", "quota"), prepare=_quota_in_bytes, annotations=ENDS)
def _qubes_propose_project(args: dict) -> dict:
    return _submit("project-create", args)


@_register("qubes_propose_project_edit", _proposal_doc("""
    Propose a change to a project's templates, worker networks or quota.

    The edit is applied to the project as it is when the operator accepts it,
    and changes only the entries it names. Adding what is there, or removing what is not, changes
    nothing. A network a worker still sits on cannot be taken off the list: the
    accept fails until no worker uses it. qubes_overview shows every project.

    - project: the project's label.
    - add_templates, remove_templates: templates or disposable templates in AI
      space that the lead may spawn from.
    - add_networks, remove_networks: worker networks, enrolled gateways or
      "none" (or null) for no network.
    - default_network: this network, already listed or added here, goes first,
      as the default for new workers.
    - quota: the new disk quota, as for qubes_propose_project.

    null in default_network or quota leaves it as it is. An entry cannot be
    both added and removed, and an edit must change something. It needs the
    operator's second tick when it adds a network AI space does not use today,
    or sets a quota that makes the projects' quotas add up to more than the
    pool cap. A dump sink is no edit: ask the operator for one.
    """), {
        "title": _TITLE,
        "project": _PROJECT,
        "add_templates": _prop("array", "Add these: " + _TEMPLATES_TEXT,
                               items={"type": "string"}),
        "remove_templates": _prop("array", "Remove these from the approved templates.",
                                  items={"type": "string"}),
        "add_networks": _prop("array", "Add these: " + _NETWORKS_TEXT,
                              items={"type": ["string", "null"]}),
        "remove_networks": _prop("array", 'Remove these from the worker networks ("none", or '
                                          "null, is the no-network entry).",
                                 items={"type": ["string", "null"]}),
        "default_network": _prop(["string", "null"], "Put this worker network first, as the "
                                                     "default; null or omitted leaves it."),
        "quota": _prop(["integer", "string", "null"],
                       "The new quota, " + _QUOTA_TEXT + " Null or omitted leaves it."),
    }, required=("title", "project"), prepare=_quota_in_bytes, annotations=ADDS)
def _qubes_propose_project_edit(args: dict) -> dict:
    return _submit("project-edit", args)


@_register("qubes_propose_lead", _proposal_doc("""
    Propose a new lead for a project, or removing its lead.

    - To remove the lead: remove=true and no other lead field. The lead's qube
      is removed with everything in it; the project keeps its workers, which
      only the hub reaches until the project has a lead again.
    - To give the project a new lead: lead, and optionally lead_class,
      lead_name, lead_netvm and model or model_qube, as for
      qubes_propose_project, and keep_old, which has no default and is
      required (even for a project with no lead now): true keeps the old lead
      as a worker of the project, false removes it with everything in it.
    - model: without it, a new lead with a network takes the project's
      endpoint (refused while the project's model is a qube); a new lead with
      no network keeps the project's model qube; model_qube "none" takes it
      away.
    - A kept lead keeps its name and its network when the project lists that
      network; add_old_network=true adds it to the list, and without it the
      kept lead loses its network. When the kept lead is named
      <reserved_prefix><label>-lead, give a fresh new lead a lead_name.

    This is also how a lead moves to another network: a new lead on it, which
    can take what it needs from the old one, kept as a worker. It needs the
    operator's second tick when it removes a lead, promotes one of the hub's
    qubes, gives the lead a network AI space does not use today, changes the
    project's model endpoint, or names or takes away a model qube.
    """), {
        "title": _TITLE,
        "project": _PROJECT,
        "remove": _prop(["boolean", "null"], "true to remove the lead; then give no other "
                                             "lead field."),
        "lead": dict(_LEAD, type=["object", "null"]),
        "lead_class": _LEAD_CLASS,
        "lead_name": _LEAD_NAME,
        "lead_netvm": _LEAD_NETVM,
        "keep_old": _prop(["boolean", "null"], "Required with a new lead, no default: true keeps "
                                               "the old lead as a worker of the project, false "
                                               "removes it with everything in it."),
        "model": _MODEL,
        "model_qube": dict(_MODEL_QUBE, description=_MODEL_QUBE["description"]
                           + ' Give no lead_netvm with it. "none" takes the project\'s model '
                             'qube away.'),
        "add_old_network": _prop(["boolean", "null"], "With keep_old true: add the old lead's "
                                                      "network to the worker networks, so it keeps "
                                                      "it. Omitted, a kept lead on a network the "
                                                      "project does not list loses its network."),
    }, required=("title", "project"), annotations=ENDS)
def _qubes_propose_lead(args: dict) -> dict:
    return _submit("project-lead", args)


@_register("qubes_propose_lead_firewall", _proposal_doc("""
    Propose a change to a project's lead firewall.

    A lead's firewall is the operator's: qmcp-mgmt writes it when a lead with a
    network is made (its model endpoint, DNS when that is a host name, and
    nothing else), and the hub's own writes are refused. Give one of:
    - model: a new endpoint, host:port; the firewall becomes that endpoint,
      DNS when it is a host name, and nothing else.
    - model_qube: a model qube (qubes_overview; the lead loses its network),
      or "none" to take the project's away (nothing else changes).
    - rules: exactly these rules, one per entry, in the Qubes Admin API
      grammar, e.g. "action=accept proto=tcp dsthost=api.example.com
      dstports=443" (up to 32; keys action, proto, dsthost, dst4, dst6,
      dstname, dstports, specialtarget, icmptype, unlike qubes_firewall_set no
      expire or comment; usually last "action=drop").
    While the project's model is a qube, model and rules are refused: a remote
    model takes a new lead on a network (qubes_propose_lead).

    qubes_firewall_get reads the lead's rules as they are. Every such proposal
    needs the operator's second tick.
    """), {
        "title": _TITLE,
        "project": _PROJECT,
        "model": _prop(["string", "null"], "A new model endpoint, host:port; the firewall becomes "
                                           "that endpoint, DNS when it is a host name, and "
                                           "nothing else. Give one of model, model_qube or "
                                           "rules."),
        "model_qube": dict(_MODEL_QUBE, description=_MODEL_QUBE["description"]
                           + ' "none" takes the project\'s model qube away. Give one of model, '
                             "model_qube or rules."),
        "rules": _prop(["array", "null"], "Exactly these rules, one per entry. Give one of model, "
                                          "model_qube or rules.",
                       items={"type": "string"}),
    }, required=("title", "project"), annotations=ENDS)
def _qubes_propose_lead_firewall(args: dict) -> dict:
    return _submit("project-firewall", args)


@_register("qubes_propose_project_delete", _proposal_doc("""
    Propose deleting a project, with its lead and every worker.

    Accepting it removes the project's lead and every worker with everything
    in them, keeps its dump sink (outside AI space, no longer the project's)
    and frees the slot. It always needs the operator's second tick.
    """), {
        "title": _TITLE,
        "project": _PROJECT,
    }, required=("title", "project"), annotations=ENDS)
def _qubes_propose_project_delete(args: dict) -> dict:
    return _submit("project-delete", args)


@_register("qubes_propose_manage", _proposal_doc("""
    Propose managing a guarded qube: taking it out of the guarded state.

    Use it when your work must happen inside a guarded qube, such as packages in
    a guarded template. For a one-off change there, asking the operator in the
    chat to make it keeps the qube guarded.

    Accepting runs `qmcp manage QUBE`, on a qube in AI space or one the operator
    adopted by hand in dom0 (`qvm-tags QUBE add qmcp-adopt`); this hub cannot
    add any other to AI space. There is no time limit: from then on this hub may
    run commands in it as root, copy files out of it, write its firewall, clone
    it and remove it, until the operator guards or revokes it. Its network stays,
    and a qube adopted this way joins no slot. Managing a template lets this hub
    change what every qube built on it runs, from their first start after the
    template has shut down. Say in the title which qube and what for: it always
    needs the operator's second tick, and those words are what they read.

    Refused at accept, among others: dom0, the hub, a dump sink, a gateway, a
    held qube, a lead, a qube with stray project badges, another instance's
    qube, a qube on a network that is no enrolled gateway, and a template that
    a qube this hub does not operate is built on (or whose dependants cannot
    be read).
    """), {
        "title": _TITLE,
        "qube": _prop("string", "The qube to manage: a guarded one to take out of the guarded "
                                "state, or one the operator adopted (qmcp-adopt)."),
    }, required=("title", "qube"), annotations=ADDS)
def _qubes_propose_manage(args: dict) -> dict:
    return _submit("qube-manage", args)


@_register("qubes_propose_revoke", _proposal_doc("""
    Propose revoking a qube: handing it back to the operator, out of reach.

    Accepting runs `qmcp revoke QUBE`: it is guarded first and keeps
    qmcp-guarded (which only keeps AI space out); every other qmcp badge comes
    off, so the qube leaves AI space and any slot, with its files, and its default disposable
    template is set to none. From then on it answers as a name that does not
    exist (an enrolled gateway stays enrolled and named); bringing it back
    takes the operator. Nothing is removed but a disposable, which Qubes
    removes when it stops. To remove a qube, use qubes_remove.

    Refused at accept: a project's lead (use qubes_propose_lead), a held qube,
    a qube outside AI space. Say in the title which qube and why: it
    always needs the operator's second tick, and those words are what they read.

    - qube: the qube to revoke.
    - shutdown: omitted, null or true, it is killed if it runs; killing a
      gateway cuts every qube on it. false leaves it running, and is accepted
      only for a guarded qube.
    """), {
        "title": _TITLE,
        "qube": _prop("string", "The qube to revoke."),
        "shutdown": _prop(["boolean", "null"], "false leaves the qube running. Omitted or null, "
                                               "it is killed if it runs (true)."),
    }, required=("title", "qube"), annotations=ENDS)
def _qubes_propose_revoke(args: dict) -> dict:
    return _submit("qube-revoke", args)


@_register("qubes_proposals", """
    List the hub's proposals and what became of them, or show one in full.

    Returns {"ok": true, "proposals": [{id, state, type, title, submitted,
    expires, sha256}, ...]}, newest first. type is project-create,
    project-edit, project-lead, project-firewall, project-delete, qube-manage
    or qube-revoke. With id, the reply is that entry plus "proposal": the
    options as qmcp-mgmt stored them, defaults filled in, which is what the
    operator reads and accepts.

    state is one of:
    - pending: waiting for the operator (an accept running now reads pending).
    - accepted: the operator accepted it and the change was made.
    - rejected: the operator turned it down; nothing changed.
    - expired: 7 days passed without a decision; nothing changed.
    - failed: the operator accepted it, but the change was refused or stopped
      part of the way, so the fleet may show part of it. Submit it again if
      it is still wanted. One this release can no longer read (a kind an
      earlier release had) is failed too, with type, title and the rest
      null.

    The hub learns the state only, never a reason or the operator's report:
    read the fleet (qubes_list, qubes_overview) to see what changed.
    Only the hub reads proposals; a project's lead is refused. An id that is
    not one of the hub's proposals gives {"ok": false, "error": "no such
    proposal"}.
    """, {
        "id": _prop(["integer", "null"], "A proposal's id, to show that one with its stored "
                                         "options; omit it to list them all.", default=None),
    }, annotations=READ)
def _qubes_proposals(args: dict) -> dict:
    payload = {} if args["id"] is None else {"id": args["id"]}
    return qrexec.call_qmcp("qmcp.ProposalStatus", payload, timeout=MGMT_TIMEOUT)
