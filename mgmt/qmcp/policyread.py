"""qmcp.policyread — what qmcp-mgmt can learn about dom0's policy, and how.

qmcp-mgmt cannot read dom0's policy directory. It has two grants, both to
dom0 and both its own (no other qube has either):

- `policy.Get +30-qmcp` (instance N: `+30-qmcp-N`): the installed file. The
  reply is `sha256:<64 hex>\\n` and then the file; the hex is the file's own
  sha256. The byte check compares the file with the one this release ships,
  rendered for this instance.
- `policy.EvalSimple`: qrexec's own answer, allow or deny, for a request
  from any qube to any qube, as the policy daemon would decide it. An ask
  reads as allow only for a named target the ask may go to: the daemon
  answers as if the target asked for were chosen, and `@default` is never one
  an ask offers, so an ask for a request to `@default` reads as deny
  (measured against python3-qrexec's handle_request). It cannot
  answer for a target that holds a `:` (`@dispvm:<template>`): qrexec
  refuses that name and sends nothing.

Neither shows another file that sorts before ours. The byte check proves our
file is the one shipped; the behaviour check asks, for real qubes of each
role on the box now, the answers the file exists to give, so a rule in an
earlier file that decides one of them shows as a wrong answer. A role with
no qube on the box is a claim not asked, and the check says which.
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess

from qmcp import names

CLIENT = "/usr/bin/qrexec-client-vm"
SHARE_DIR = "/usr/lib/qmcp/share"
DEFAULT_FILE = "30-qmcp"  # the shipped file; installed as names.POLICY_FILE
TIMEOUT_S = 20
_HEADER = re.compile(rb"\Asha256:([0-9a-f]{64})\n")


class PolicyReadError(Exception):
    """A policy read that did not answer: never a pass, never a fail."""


def _run(argv, data: bytes = b"") -> bytes:
    try:
        r = subprocess.run(argv, input=data, capture_output=True, timeout=TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise PolicyReadError(f"{argv[-1]}: {type(e).__name__}") from None
    if r.returncode != 0:
        raise PolicyReadError(f"{argv[-1]}: refused or failed (exit {r.returncode})")
    return r.stdout


def file_name(instance: str | None) -> str:
    """The policy file's name without `.policy`, as policy.Get takes it."""
    return DEFAULT_FILE if not instance else f"{DEFAULT_FILE}-{instance}"


def get_installed(instance: str | None = None, run=_run) -> bytes:
    """The installed file's bytes, its header checked against them."""
    out = run([CLIENT, "dom0", f"policy.Get+{file_name(instance)}"])
    m = _HEADER.match(out)
    if not m:
        raise PolicyReadError("policy.Get: the reply has no sha256 header")
    body = out[m.end():]
    if hashlib.sha256(body).hexdigest().encode() != m.group(1):
        raise PolicyReadError("policy.Get: the body does not hash to its header")
    return body


def expected(instance: str | None = None, share_dir: str | None = None) -> bytes:
    """The file this release ships, rendered for this instance (the default
    instance's file as it is; another's through the same renderer the
    operator ran to make it)."""
    share = SHARE_DIR if share_dir is None else share_dir
    with open(os.path.join(share, f"{DEFAULT_FILE}.policy"), "rb") as f:
        text = f.read()
    if not instance:
        return text
    import importlib.util
    spec = importlib.util.spec_from_file_location("qmcp_instance_policy",
                                                  os.path.join(share, "instance.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.render(text.decode("utf-8"), instance).encode("utf-8")


def evaluate(service: str, source: str, target: str, run=_run) -> str:
    """qrexec's answer, "allow" or "deny", for `service` (with its `+arg`)
    from `source` to `target`."""
    if ":" in target or "\0" in source + target:
        raise PolicyReadError(f"EvalSimple cannot ask about {target!r}")
    out = run([CLIENT, "dom0", f"policy.EvalSimple+{service}"],
              f"{source}\0{target}".encode())
    answer = out.decode("ascii", "replace").strip()
    if answer not in ("result=allow", "result=deny"):
        raise PolicyReadError(f"EvalSimple+{service}: unexpected reply")
    return answer[len("result="):]


def own_name(run=_run) -> str:
    """This qube's own name, as dom0 gave it (qubesdb)."""
    out = run(["/usr/bin/qubesdb-read", "/name"]).decode("ascii", "replace").strip()
    if not out:
        raise PolicyReadError("qubesdb-read /name: no answer")
    return out


def instance_of(mgmt: str) -> str | None:
    """The instance a qmcp-mgmt's name says: None for the default one
    (`qmcp-mgmt`), N for `qmcp-mgmt-N`."""
    if mgmt != "qmcp-mgmt" and not (mgmt.startswith("qmcp-mgmt-") and mgmt != "qmcp-mgmt-tpl"
                                    and not mgmt.startswith("qmcp-mgmt-tpl-")):
        raise PolicyReadError(f"this qube is {mgmt!r}, not a qmcp-mgmt")
    try:
        n = names.of_qube(mgmt)
    except names.InstanceError as e:
        raise PolicyReadError(f"this qube is {mgmt!r}: {e}") from None
    if n != names.INSTANCE:
        # The library loaded another instance's names (QMCP_INSTANCE): it
        # would judge this instance's file by another's tags.
        raise PolicyReadError(f"this qube is {mgmt!r}, but qmcp runs as instance "
                              f"{names.INSTANCE or 'default'}")
    return n


def gets_updates(name: str, run=_run) -> bool:
    """Whether dom0's policy gives `name` Qubes' update proxy without a click.

    A qube calls `qubes.UpdatesProxy` to `@default`, and EvalSimple reads an
    ask for a request to `@default` as deny (see the module's docstring), so
    an `ask` rule that would give it the proxy after one click is NOT seen
    here: True means an allow, False means no allow, never "no proxy". A
    caller that reports False says so. A qube held or blocked is denied every
    call, so the answer for one is the hold's, not its cause's: callers ask
    only of a qube that wears neither."""
    return evaluate("qubes.UpdatesProxy+", name, "@default", run=run) == "allow"


#: What the file exists to decide, asked live: (label, service, source role,
#: target role, answer). Roles are qubes found on the box (see roles()); a
#: role with no qube is not asked. Denies are what an earlier file could
#: silently undo; the allows prove qmcp-mgmt's own grants still hold.
_M = names.MGMT
CLAIMS = (
    ("AI space running a command in the hub", "qubes.VMShell", "ai", "hub", "deny"),
    (f"AI space reaching {_M}", "qubes.Filecopy", "ai", "mgmt", "deny"),
    (f"AI space calling {_M}'s services", "qmcp.ListAIManagedQubes", "ai", "mgmt", "deny"),
    ("AI space exec into a peer", "qubes.VMShell", "ai", "peer", "deny"),
    ("AI space reaching a lead", "qubes.VMShell", "ai", "lead", "deny"),
    ("AI space reaching a guarded qube", "qubes.VMShell", "ai", "guarded", "deny"),
    ("AI space reaching a held qube", "qubes.Filecopy", "ai", "held", "deny"),
    ("a held qube reaching AI space", "qubes.Filecopy", "held", "ai", "deny"),
    ("the Admin API from AI space", "admin.vm.List", "ai", "dom0", "deny"),
    ("the policy API from AI space", "policy.Replace", "ai", "dom0", "deny"),
    ("the Admin API from AI space onto a peer", "admin.vm.Kill", "ai", "peer", "deny"),
    (f"AI space reaching {_M}'s template", "qubes.Filecopy", "ai", "mgmt-tpl", "deny"),
    ("the hub's exec into a guarded qube", "qubes.VMShell", "hub", "guarded", "deny"),
    ("the hub's exec into a held qube", "qubes.VMShell", "hub", "held", "deny"),
    ("the hub's exec into AI space", "qubes.VMShell", "hub", "ai", "allow"),
    (f"the hub calling {_M}'s services", "qmcp.ListAIManagedQubes", "hub", "mgmt", "allow"),
    (f"a lead calling {_M}'s services", "qmcp.ListAIManagedQubes", "lead", "mgmt", "allow"),
    ("a sink reaching back into AI space", "qubes.VMShell", "sink", "ai", "deny"),
    ("exec into a sink", "qubes.VMShell", "hub", "sink", "deny"),
    ("AI space running a command in a sink", "qubes.VMShell", "ai", "sink", "deny"),
    ("a lead's connection to its slot's model qube", "qubes.ConnectTCP+11434", "lead", "model",
     "allow"),
    (f"a lead's command in {_M}", "qubes.VMShell", "lead", "mgmt", "deny"),
    ("a lead's command in its own member", "qubes.VMShell", "lead", "member", "allow"),
    ("a lead's command in another slot's member", "qubes.VMShell", "lead", "foreign", "deny"),
    ("the hub writing a lead's firewall", "admin.vm.firewall.Set", "hub", "lead", "deny"),
    ("the hub's connection to a model qube", "qubes.ConnectTCP+11434", "hub", "model", "deny"),
    ("a TCP connection from AI space into another qube", "qubes.ConnectTCP+22", "ai", "peer",
     "deny"),
    ("a command started from AI space in a peer", "qubes.VMExec", "ai", "peer", "deny"),
    (f"{_M} listing qubes", "admin.vm.List", "mgmt", "dom0", "allow"),
    (f"{_M} removing a sink", "admin.vm.Remove", "mgmt", "sink", "deny"),
    (f"{_M}'s shell into AI space", "qubes.VMShell", "mgmt", "ai", "deny"),
    (f"{_M}'s shell into a qube it is still birthing", "qubes.VMShell", "mgmt",
     "birth", "deny"),
    (f"{_M} listing a qube outside its scope", "admin.vm.List", "mgmt", "outside", "deny"),
    (f"{_M} reading a qube outside its scope", "admin.vm.property.Get+netvm", "mgmt",
     "outside", "deny"),
    (f"{_M} copying a volume into a finished qube", "admin.vm.volume.CloneTo+private", "mgmt",
     "finished", "deny"),
    (f"{_M} copying a guarded qube's private volume", "admin.vm.volume.CloneFrom+private",
     "mgmt", "guarded", "deny"),
)


def roles(hub: str, mgmt: str, tags_by: dict) -> dict:
    """A qube for each role, read from the fleet qmcp-mgmt sees (`tags_by`:
    name -> its tags, read already). The first in name order, so a run asks
    the same qubes each time. `mgmt-tpl` is qmcp-mgmt's template, named by
    its instance; `birth` a qube wearing qmcp-birth and not yet ai-managed;
    `finished` a managed qube whose qmcp-birth came off;
    `outside` the hub when qmcp-mgmt does not see it (outside its scope and
    not tagged qmcp-use), the one qube outside its sight it knows by name;
    `member` a qube in the chosen lead's slot, `foreign` one in another slot
    (neither a lead, held or blocked)."""
    from qmcp import core, projects
    ai, lead, guarded, held, sink, birth, finished = [], [], [], [], [], [], []
    for name in sorted(tags_by):
        t = tags_by[name]
        if core.UMBRELLA in t and not t & {core.QUARANTINE, projects.BLOCKED}:
            if projects.LEAD in t:
                lead.append(name)
            elif core.GUARDED in t:
                guarded.append(name)
            else:
                ai.append(name)
                if core.BIRTH_TAG not in t:
                    finished.append(name)
        if core.QUARANTINE in t:
            held.append(name)
        if projects.DROP_BOX in t:
            sink.append(name)
        if (core.BIRTH_TAG in t and core.UMBRELLA not in t
                and not t & {core.QUARANTINE, projects.BLOCKED, projects.DROP_BOX}):
            birth.append(name)
    out = {"hub": hub, "mgmt": mgmt, "dom0": "dom0"}
    if hub not in tags_by:
        out["outside"] = hub
    try:
        n = names.of_qube(mgmt)
        out["mgmt-tpl"] = "qmcp-mgmt-tpl" if n is None else f"qmcp-mgmt-tpl-{n}"
    except names.InstanceError:
        pass
    for role, found in (("ai", ai), ("lead", lead), ("guarded", guarded),
                        ("held", held), ("sink", sink), ("birth", birth),
                        ("finished", finished)):
        if found:
            out[role] = found[0]
    if len(ai) > 1:
        out["peer"] = ai[1]
    # A model qube of the chosen lead's own slot: the lead's line to it is
    # the claim, and another slot's model qube is denied to it rightly.
    if "lead" in out:
        slots = {parts[1] for parts in map(projects.slot_badge_parts, tags_by[out["lead"]])
                 if parts and parts[0] == "lead"}
        for name in ai:
            member_of = {parts[1] for parts in map(projects.slot_badge_parts, tags_by[name])
                         if parts and parts[0] == "proj"}
            if member_of & slots:
                out.setdefault("member", name)
            elif member_of:
                out.setdefault("foreign", name)
        model = next((n for n in sorted(tags_by)
                      if any(projects.model_badge(sl) in tags_by[n] for sl in slots)
                      and not tags_by[n] & {core.QUARANTINE, projects.BLOCKED}), None)
        if model is not None:
            out["model"] = model
    return out


def behaviour(by_role: dict, run=_run) -> tuple:
    """(wrong, not_asked): the claims answered otherwise, as lines, and the
    claims with no qube to ask about. Raises PolicyReadError when an answer
    cannot be had."""
    wrong, not_asked = [], []
    for label, service, src, dst, want in CLAIMS:
        s, d = by_role.get(src), by_role.get(dst)
        if s is None or d is None:
            not_asked.append(label)
            continue
        got = evaluate(service, s, d, run=run)
        if got != want:
            wrong.append(f"{label} ({s} -> {d}): {got}, should be {want}")
    return wrong, not_asked


def findings(hub: str | None, mgmt: str, instance: str | None, tags_by: dict,
             run=_run, share_dir: str | None = None) -> list:
    """`qmcp check`'s policy items, as (status, item, detail). `hub` None:
    the hub file does not read, so which qube is the hub is not known and
    the behaviour check is an error, never asked about a guessed name."""
    out = []
    try:
        installed = get_installed(instance, run=run)
        want = expected(instance, share_dir)
        if installed == want:
            out.append(("pass", "policy file", f"{file_name(instance)}.policy is the one this "
                                                f"release ships"))
        else:
            out.append(("fail", "policy file", f"{file_name(instance)}.policy in dom0 differs "
                                                f"from the one this release ships"))
    except PolicyReadError as e:
        out.append(("error", "policy file", f"could not read it: {e}"))
    except OSError as e:
        out.append(("error", "policy file", f"the shipped file does not read ({e.strerror})"))
    if not hub:
        out.append(("error", "policy behaviour", "the hub file does not read, so which qube "
                                                 "is the hub is not known; nothing was asked"))
        return out
    try:
        wrong, not_asked = behaviour(roles(hub, mgmt, tags_by), run=run)
        note = f"; not asked, no such qube now: {', '.join(not_asked)}" if not_asked else ""
        if wrong:
            out.append(("fail", "policy behaviour", "; ".join(wrong) + note))
        else:
            out.append(("pass", "policy behaviour",
                        f"{len(CLAIMS) - len(not_asked)} claims answered as the file says{note}"))
    except PolicyReadError as e:
        out.append(("error", "policy behaviour", f"could not ask qrexec: {e}"))
    return out
